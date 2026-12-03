"""Compare Garage and Strata sequentially with the Garage baseline workload."""

import argparse
import hashlib
import json
import os
import platform
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
import zlib
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


LINUX_IMAGE = "rust@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86"
ADDRESS = "127.0.0.1:3900"
REGION = "us-east-1"
OPERATIONS = ("PUT", "GET", "Range 64 KiB")
STORES = ("Garage", "Strata")
PAIRS = 5


def allocated_bytes():
    result = subprocess.check_output(["du", "-sx", "-B1", "/store"], text=True)
    return int(result.split()[0])


def measure_in_linux(store):
    from botocore.exceptions import EndpointConnectionError
    from garage_baseline import BUCKET, boto3, botocore, check_auth, corpus, describe, make_client, measure

    objects = list(corpus())
    cpu_info = Path("/proc/cpuinfo").read_text(encoding="ascii")
    cpu = next(line.split(":", 1)[1].strip() for line in cpu_info.splitlines()
               if line.startswith("model name"))
    report = {
        "environment": {
            "architecture": platform.machine(), "kernel": platform.release(), "cpu": cpu,
            "filesystem": subprocess.check_output(["df", "--output=fstype", "/store"], text=True).split()[-1],
            "python": platform.python_version(), "boto3": boto3.__version__,
            "botocore": botocore.__version__, "zlib": zlib.ZLIB_RUNTIME_VERSION, "s3_region": REGION,
        },
        "corpus": describe(objects), "operations": {}, "errors": [],
    }
    key, secret = os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"]
    phase = "setup"
    try:
        with closing(make_client(ADDRESS, key, secret, region=REGION)) as client:
            if store == "Strata":
                deadline = time.monotonic() + 30
                while True:
                    try:
                        client.create_bucket(Bucket=BUCKET)
                        break
                    except EndpointConnectionError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.1)
            with closing(make_client(ADDRESS, key, secrets.token_hex(32), region=REGION)) as wrong_client:
                check_auth(client, wrong_client)
            phase = "empty allocation"
            report["empty_allocated_bytes"] = allocated_bytes()
            for phase in OPERATIONS:
                report["operations"][phase] = measure(client, objects, phase)
            phase = "final allocation"
            report["final_allocated_bytes"] = allocated_bytes()
            report["net_allocated_bytes"] = report["final_allocated_bytes"] - report["empty_allocated_bytes"]
    except Exception as error:
        # The baseline stops on its first failed request. Keep completed phases and mark the trial incomplete.
        report["errors"].append({"phase": phase, "type": type(error).__name__, "message": str(error)})
    return report


def cleanup_trial(docker, label):
    containers = docker("container", "ls", "--all", "--quiet", "--filter", f"label={label}").splitlines()
    if containers:
        docker("rm", "--force", *containers)
    volumes = docker("volume", "ls", "--quiet", "--filter", f"label={label}").splitlines()
    if volumes:
        docker("volume", "rm", *volumes)


def trial(docker, baseline, store, binary, packages, config_path):
    name = f"strata-compare-{secrets.token_hex(8)}"
    key, secret = f"GK{secrets.token_hex(12)}", secrets.token_hex(32)
    env = dict(os.environ, AWS_ACCESS_KEY_ID=key, AWS_SECRET_ACCESS_KEY=secret,
               GARAGE_DEFAULT_ACCESS_KEY=key, GARAGE_DEFAULT_SECRET_KEY=secret,
               GARAGE_DEFAULT_BUCKET=baseline.BUCKET)
    if store == "Garage":
        config = baseline.GARAGE_CONFIG.format(rpc_secret=secrets.token_hex(32))
        config = config.replace("/tmp/strata-meta", "/store/meta").replace("/tmp/strata-data", "/store/data")
        config = config.replace("0.0.0.0:3900", ADDRESS).replace('s3_region = "garage"', f's3_region = "{REGION}"')
        config_path.write_text(config, encoding="utf-8")
        command = ["--mount", f"type=bind,source={config_path},target=/etc/garage.toml,readonly",
                   "--env", "GARAGE_DEFAULT_ACCESS_KEY", "--env", "GARAGE_DEFAULT_SECRET_KEY",
                   "--env", "GARAGE_DEFAULT_BUCKET", "--entrypoint", "/garage", baseline.IMAGE,
                   "server", "--single-node", "--default-bucket"]
    else:
        command = ["--mount", f"type=bind,source={binary},target=/input-server,readonly",
                   "--env", "AWS_ACCESS_KEY_ID", "--env", "AWS_SECRET_ACCESS_KEY", LINUX_IMAGE,
                   "sh", "-ec", 'install -m 755 /input-server /tmp/strata-server; '
                   'exec /tmp/strata-server --data-dir /store --listen "$1"', "sh", ADDRESS]

    label = f"org.strata.comparison={name}"
    print(f"Docker label: {label}", file=sys.stderr, flush=True)
    try:
        volume = docker("volume", "create", "--label", label, name)
        mount = f"type=volume,source={volume},target=/store,volume-nocopy"
        server = docker("create", "--pull", "never", "--platform", "linux/amd64", "--name", name, "--label", label,
                        "--network", "none", "--cpus", "2", "--memory", "1g", "--memory-swap", "1g",
                        "--mount", mount, *command, env=env)
        limits = docker("inspect", server, "--format", "{{.HostConfig.NanoCpus}} "
                        "{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}")
        if limits.split() != ["2000000000", "1073741824", "1073741824"]:
            raise RuntimeError(f"unexpected server resource limits: {limits}")
        docker("start", server)
        client = docker("create", "--pull", "never", "--platform", "linux/amd64", "--label", label,
                        "--network", f"container:{server}", "--mount", f"{mount},readonly",
                        "--mount", f"type=bind,source={packages},target=/py,readonly",
                        "--mount", f"type=bind,source={Path(__file__).resolve().parent},target=/tools,readonly",
                        "--env", "PYTHONPATH=/py", "--env", "AWS_ACCESS_KEY_ID", "--env", "AWS_SECRET_ACCESS_KEY",
                        LINUX_IMAGE, "python3", "-B", "/tools/compare_stores.py", "--client", store, env=env)
        result = json.loads(docker("start", "--attach", client, timeout=600))
    except BaseException as error:
        # A timed-out Docker create can still register resources after the CLI exits.
        deadline = time.monotonic() + (10 if isinstance(error, subprocess.TimeoutExpired) else 0)
        while True:
            try:
                cleanup_trial(docker, label)
            except Exception as cleanup_error:
                if time.monotonic() >= deadline:
                    error.add_note(f"Check resources with label {label}: {cleanup_error}")
                    break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        raise
    cleanup_trial(docker, label)
    return result


def spread(values):
    return {"median": statistics.median(values), "min": min(values), "max": max(values)}


def summarize(runs):
    summary = {}
    for store in STORES:
        trials = [run for run in runs if run["store"] == store]
        stats = summary[store] = {"observed_errors": sum(len(run["errors"]) for run in trials), "operations": {}}
        for operation in OPERATIONS:
            phases = [run["operations"][operation] for run in trials if operation in run["operations"]]
            if phases:
                stats["operations"][operation] = {
                    "completed_runs": len(phases),
                    "requests": sum(phase["n"] for phase in phases),
                    **{metric: spread([phase[metric] for phase in phases])
                       for metric in ("seconds", "MiB_per_s", "ops_per_s", "median_ms", "p99_ms")},
                }
        allocations = [run["net_allocated_bytes"] for run in trials if "net_allocated_bytes" in run]
        if allocations:
            stats["net_allocated_bytes"] = spread(allocations)
    return summary


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--client" and sys.argv[2] in STORES:
        print(json.dumps(measure_in_linux(sys.argv[2])))
        return 0

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strata-bin", required=True, type=Path, help="Linux/amd64 release executable")
    parser.add_argument("--python-packages", required=True, type=Path, help="directory containing boto3 and botocore")
    parser.add_argument("--output", type=Path, help="write JSON here instead of stdout")
    args = parser.parse_args()
    binary, packages = args.strata_bin.resolve(strict=True), args.python_packages.resolve(strict=True)
    sys.path.insert(0, str(packages))
    import garage_baseline as baseline

    prefix = baseline.local_docker()

    def docker(*command, **kwargs):
        return baseline.docker(*command, prefix=prefix, **kwargs)

    for image in (LINUX_IMAGE, baseline.IMAGE):
        docker("image", "inspect", image, "--format", "{{.Id}}")
    with binary.open("rb") as handle:
        strata_digest = hashlib.file_digest(handle, "sha256").hexdigest()
    report = {
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "docker_engine": docker("version", "--format", "{{.Server.Version}}"),
        "linux_image": LINUX_IMAGE, "garage_image": baseline.IMAGE,
        "garage_version": docker("run", "--rm", "--pull", "never", "--network", "none", "--entrypoint", "/garage",
                                 baseline.IMAGE, "--version"),
        "strata_binary_sha256": strata_digest, "runs": [],
    }
    with tempfile.TemporaryDirectory(prefix="strata-compare-") as temp:
        for pair in range(1, PAIRS + 1):
            for store in STORES if pair % 2 else reversed(STORES):
                print(f"Pair {pair}/{PAIRS}: {store}", file=sys.stderr, flush=True)
                run = trial(docker, baseline, store, binary, packages, Path(temp) / "garage.toml")
                if not run["errors"]:
                    requests = sum(phase["n"] for phase in run["operations"].values())
                    print(f"  {requests} requests verified", file=sys.stderr, flush=True)
                for error in run["errors"]:
                    print(f"  {error['phase']}: {error['type']}: {error['message']}", file=sys.stderr, flush=True)
                for key in ("environment", "corpus"):
                    if report.setdefault(key, run[key]) != run.pop(key):
                        raise RuntimeError(f"{key} changed between trials")
                report["runs"].append({"pair": pair, "store": store, **run})
    report["summary"] = summarize(report["runs"])
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return int(any(run["errors"] for run in report["runs"]))


if __name__ == "__main__":
    sys.exit(main())
