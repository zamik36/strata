"""Compare two local Linux Strata release binaries over durable S3 PUT."""

import argparse
import gzip
import hashlib
import json
import math
import os
import platform
import secrets
import shutil
import socket
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from ctypes import CDLL, byref, c_int
from datetime import datetime, timezone
from pathlib import Path

from compare_stores import LINUX_IMAGE


STORE = Path("/store")
BIN = Path("/tmp/strata-server")
ADDRESS = "127.0.0.1:3900"
REGION = "us-east-1"
MIB = 1024**2
GIB = 1024**3
OBJECT_BYTES = 16 * MIB
KINDS = ("jsonl", "gzip", "noise")
WARMUP = 8
SEED = "strata-put-v1"
CHECKED = (0, 1, 2, 3, 4)


def corpus(kind):
    objects = []
    for index in range(WARMUP):
        label = f"{SEED}:{kind}:{index}".encode()
        if kind == "jsonl":
            records = [
                f'{{"node":{index},"seq":{row},"value":{(row * 7919) % 10000}}}'
                .ljust(63).encode("ascii") + b"\n"
                for row in range(4096)
            ]
            body = b"".join(records) * (OBJECT_BYTES // (4096 * 64))
        elif kind == "gzip":
            original = hashlib.shake_256(label).digest(OBJECT_BYTES - 16 * 1024)
            body = gzip.compress(original, compresslevel=6, mtime=0)
            if gzip.decompress(body) != original:
                raise RuntimeError("gzip fixture failed round-trip")
        else:
            body = hashlib.shake_256(label).digest(OBJECT_BYTES)
        if not 0 < len(body) <= OBJECT_BYTES:
            raise RuntimeError("fixture exceeds the 16 MiB PUT limit")
        objects.append((body, f'"{hashlib.md5(body).hexdigest()}"'))
    return objects


def readiness(child):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and child.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", 3900), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start")


def kv(path):
    return dict(line.split(maxsplit=1) for line in Path(path).read_text().splitlines())


def cpu_clock(pid):
    clock = c_int()
    error = CDLL(None).clock_getcpuclockid(pid, byref(clock))
    if error:
        raise OSError(error, os.strerror(error))
    return clock.value


def run_worker(kind, concurrency, n):
    from garage_baseline import BUCKET, boto3, botocore, check_auth, make_client
    from s3_smoke import read

    free = shutil.disk_usage(STORE).free
    if any(STORE.iterdir()) or free < 12 * GIB:
        raise RuntimeError("expected an empty Docker volume and at least 12 GiB free")
    group = Path("/sys/fs/cgroup")
    limits = {name: (group / name).read_text().strip() for name in
              ("cpu.max", "cpuset.cpus.effective", "memory.max", "memory.swap.max")}
    if [limits[k] for k in ("cpu.max", "memory.max", "memory.swap.max")] != [
        "200000 100000", str(GIB), "0",
    ]:
        raise RuntimeError("unexpected container limits")

    objects = corpus(kind)
    encoding = {"ContentEncoding": "gzip"} if kind == "gzip" else {}
    key, secret = f"SP{secrets.token_hex(12)}", secrets.token_hex(32)
    shutil.copyfile("/input-server", BIN)
    BIN.chmod(0o755)
    child = subprocess.Popen(
        [BIN, "--data-dir", STORE, "--listen", ADDRESS],
        env=dict(os.environ, AWS_ACCESS_KEY_ID=key, AWS_SECRET_ACCESS_KEY=secret),
    )
    try:
        readiness(child)
        with closing(make_client(ADDRESS, key, secret, region=REGION)) as client:
            client.create_bucket(Bucket=BUCKET)
            with closing(make_client(ADDRESS, key, secrets.token_hex(32), region=REGION)) as wrong:
                check_auth(client, wrong)
            return measure(child, client, read, BUCKET, objects, encoding, n, concurrency, free, group, {
                "kernel": platform.release(),
                "cpu": next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                            if line.startswith("model name")),
                "filesystem": subprocess.check_output(["df", "--output=fstype", STORE], text=True).split()[-1],
                "python": platform.python_version(), "boto3": boto3.__version__,
                "botocore": botocore.__version__, "zlib": zlib.ZLIB_RUNTIME_VERSION, "limits": limits,
            })
    finally:
        child.kill()
        child.wait(timeout=10)


def measure(child, client, read, bucket, objects, encoding, n, concurrency, free, group, environment):
    def params(prefix, index):
        return {"Bucket": bucket, "Key": f"{prefix}/{index:04d}"}

    def put(prefix, index):
        body, etag = objects[index % len(objects)]
        started = time.perf_counter_ns()
        try:
            response = client.put_object(**params(prefix, index), Body=body, **encoding)
        except Exception as error:
            return type(error).__name__, 0, 0
        elapsed = (time.perf_counter_ns() - started) / 1e6
        if (response["ResponseMetadata"]["HTTPStatusCode"], response.get("ETag")) != (200, etag):
            return "PUT status or ETag", 0, 0
        return None, elapsed, len(body)

    proc = Path("/proc", str(child.pid))
    clock = cpu_clock(child.pid)
    with ThreadPoolExecutor(concurrency) as pool:
        warm = list(pool.map(lambda i: put("warm", i), range(WARMUP)))
        errors = Counter(error for error, _, _ in warm if error)
        if errors:
            return {"warmup_errors": dict(errors), "valid": False}
        (proc / "clear_refs").write_text("5\n")
        throttle_before = int(kv(group / "cpu.stat")["throttled_usec"])
        oom_before = kv(group / "memory.events")["oom_kill"]
        server_start = time.clock_gettime_ns(clock)
        client_start = time.process_time_ns()
        start = time.perf_counter_ns()
        results = list(pool.map(lambda i: put("measured", i), range(n)))
        seconds = (time.perf_counter_ns() - start) / 1e9
        client_s = (time.process_time_ns() - client_start) / 1e9
        server_s = (time.clock_gettime_ns(clock) - server_start) / 1e9
        throttle_s = (int(kv(group / "cpu.stat")["throttled_usec"]) - throttle_before) / 1e6
        oom_kills = int(kv(group / "memory.events")["oom_kill"]) - int(oom_before)
        peak_rss = next(int(line.split()[1]) for line in (proc / "status").read_text().splitlines()
                        if line.startswith("VmHWM:"))

    errors = Counter(error for error, _, _ in results if error)
    latencies = sorted(ms for error, ms, _ in results if not error)
    logical = sum(size for _, _, size in results)
    checks = Counter()
    for sample in CHECKED:
        index = sample * (n - 1) // (len(CHECKED) - 1)
        body, etag = objects[index % len(objects)]
        lo = (sample + 1) * 256 * 1024 - 32 * 1024
        hi = lo + 64 * 1024
        for operation, status, expected, content_range, headers in (
            ("get", 200, body, None, {}),
            ("range", 206, body[lo:hi], f"bytes {lo}-{hi - 1}/{len(body)}", {"Range": f"bytes={lo}-{hi - 1}"}),
        ):
            try:
                response, actual = read(client, params("measured", index), **headers)
                expected_headers = (status, etag, len(expected), content_range, encoding.get("ContentEncoding"))
                actual_headers = (response["ResponseMetadata"]["HTTPStatusCode"], response.get("ETag"),
                                  response.get("ContentLength"), response.get("ContentRange"),
                                  response.get("ContentEncoding"))
                if actual_headers != expected_headers or actual != expected:
                    errors[f"{operation} headers or body"] += 1
                else:
                    checks[operation] += 1
            except Exception as error:
                errors[f"{operation} {type(error).__name__}"] += 1

    generations = list((STORE / "generations").iterdir())
    return {
        "valid": not errors and not oom_kills and len(generations) == n + WARMUP,
        "environment": environment, "attempts": n, "ok": len(latencies), "errors": dict(errors),
        "warmup": WARMUP, "checks": dict(checks), "logical_bytes": logical, "seconds": seconds,
        "successful_put_ms": latencies,
        "p50_ms": statistics.median(latencies) if latencies else None,
        "p99_ms": latencies[math.ceil(0.99 * len(latencies)) - 1] if latencies else None,
        "mib_per_s": logical / MIB / seconds, "server_cpu_s": server_s, "client_cpu_s": client_s,
        "server_cpu_s_per_gib": server_s * GIB / logical if logical else None,
        "server_peak_rss_kib": peak_rss, "cgroup_throttled_s": throttle_s, "oom_kills": oom_kills,
        "volume_allocated_bytes": int(subprocess.check_output(["du", "-sx", "-B1", STORE]).split()[0]),
        "generation_bytes": sum(file.stat().st_size for file in generations), "generations": len(generations),
        "wal_bytes": (STORE / "catalog.sqlite3-wal").stat().st_size, "initial_free_bytes": free,
        "fixture_bytes": [len(body) for body, _ in objects],
        "fixture_manifest_sha256": hashlib.sha256(
            b"".join(hashlib.sha256(body).digest() for body, _ in objects)
        ).hexdigest(),
    }


def run_trials(args):
    sys.path.insert(0, str(args.python_packages.resolve(strict=True)))
    from garage_baseline import docker, local_docker

    prefix = local_docker()
    docker("image", "inspect", LINUX_IMAGE, prefix=prefix)
    files = {variant: path.resolve(strict=True) for variant, path in
             (("fresh", args.fresh), ("context", args.context))}
    digests = {variant: hashlib.sha256(path.read_bytes()).hexdigest() for variant, path in files.items()}
    profiles = [(kind, concurrency) for concurrency in (1, 8) for kind in KINDS]
    invalid = False
    with tempfile.TemporaryDirectory(prefix="strata-put-") as tmp, args.output.open("x", encoding="utf-8") as output:
        # A single bind-mounted archive avoids per-module reads on Docker Desktop's host filesystem.
        packages = Path(tmp, "packages.tar")
        with tarfile.open(packages, "w") as archive:
            archive.add(args.python_packages.resolve(), arcname=".")
        metadata = {
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
            "docker_engine": docker("version", "--format", "{{.Server.Version}}", prefix=prefix),
            "image": LINUX_IMAGE, "binaries_sha256": digests, "seed": SEED,
        }
        print(json.dumps(metadata), file=output, flush=True)
        for pair in range(1, args.pairs + 1):
            offset = (pair - 1) % len(profiles)
            for kind, concurrency in profiles[offset:] + profiles[:offset]:
                variants = ("fresh", "context") if pair % 2 else ("context", "fresh")
                for variant in variants:
                    print(f"pair {pair} {kind} c{concurrency} {variant}", file=sys.stderr, flush=True)
                    name = f"strata-put-{secrets.token_hex(8)}"
                    command = [
                        "run", "--rm", "--name", name, "--pull", "never", "--platform", "linux/amd64",
                        "--network", "none",
                        "--cpus", "2", "--memory", "1g", "--memory-swap", "1g", "--volume", "/store",
                        "--mount", f"type=bind,source={files[variant]},target=/input-server,readonly",
                        "--mount", f"type=bind,source={packages},target=/packages.tar,readonly",
                        "--mount", f"type=bind,source={Path(__file__).resolve().parent},target=/tools,readonly",
                        LINUX_IMAGE, "sh", "-ec",
                        'mkdir /tmp/py; tar -xf /packages.tar -C /tmp/py; PYTHONPATH=/tmp/py exec python3 -B "$@"',
                        "sh", "/tools/compression_put.py", "--worker", kind, str(concurrency),
                        str(args.requests),
                    ]
                    try:
                        result = json.loads(docker(*command, prefix=prefix, timeout=300))
                    except (KeyboardInterrupt, subprocess.TimeoutExpired):
                        if docker("ps", "-aq", "--filter", f"name=^{name}$", prefix=prefix):
                            docker("rm", "--force", "--volumes", name, prefix=prefix)
                        raise
                    except (subprocess.SubprocessError, ValueError) as error:
                        result = {"valid": False, "trial_error": type(error).__name__}
                    print(json.dumps(dict(pair=pair, kind=kind, concurrency=concurrency, variant=variant, **result)),
                          file=output, flush=True)
                    invalid |= not result["valid"]
    return int(invalid)


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "--worker":
        print(json.dumps(run_worker(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("fresh", "context", "python-packages", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--pairs", type=int, default=6)
    parser.add_argument("--requests", type=int, default=128)
    args = parser.parse_args()
    if not 1 <= args.pairs <= 24 or not 8 <= args.requests <= 128:
        parser.error("use 1–24 pairs and 8–128 PUTs per profile")
    return run_trials(args)


if __name__ == "__main__":
    sys.exit(main())
