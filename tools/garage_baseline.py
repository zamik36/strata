"""Run a single-node Garage v2.6.0 S3 baseline on a local Linux/amd64 Docker daemon."""

import gzip
import hashlib
import io
import json
import math
import os
import secrets
import statistics
import subprocess
import tempfile
import time
import zlib
from contextlib import closing, contextmanager
from pathlib import Path

import boto3
import botocore
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError


IMAGE = "dxflrs/garage@sha256:353a3f29291482faa51ef34de76508e0df448d37842eeeef5f0b69a5f9274eb3"
BUCKET = "strata-baseline"
KIB = 1024
MIB = KIB * KIB
RANGE_SIZE = 64 * KIB
SEED = 42
OBJECTS_PER_CLASS = 40

GARAGE_CONFIG = """\
metadata_dir = "/tmp/strata-meta"
data_dir = "/tmp/strata-data"
db_engine = "lmdb"
replication_factor = 1
consistency_mode = "consistent"
data_fsync = true
metadata_fsync = true
block_size = "1MiB"
compression_level = 1
rpc_bind_addr = "127.0.0.1:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "{rpc_secret}"

[s3_api]
api_bind_addr = "0.0.0.0:3900"
s3_region = "garage"
"""


def docker(*args, env=None, prefix=("docker",), timeout=30):
    return subprocess.run(
        [*prefix, *args], env=env, check=True, stdout=subprocess.PIPE,
        text=True, timeout=timeout,
    ).stdout.strip()


def local_docker():
    host = os.environ.get("DOCKER_HOST")
    if host and not os.environ.get("DOCKER_CONTEXT"):
        prefix = ("docker", "--host", host)
    else:
        context = docker("context", "show")
        host = docker("context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}")
        prefix = ("docker", "--context", context)
    if not host.startswith(("unix://", "npipe:////./pipe/")):
        raise RuntimeError("use a local Docker context backed by a Unix socket or named pipe")
    if docker("info", "--format", "{{.OSType}}/{{.Architecture}}", prefix=prefix) not in (
        "linux/x86_64", "linux/amd64",
    ):
        raise RuntimeError("the pinned image requires a native Linux/amd64 Docker daemon")
    return prefix


@contextmanager
def running_garage():
    prefix = local_docker()
    name = f"strata-garage-baseline-{secrets.token_hex(16)}"
    label = f"org.strata.garage-baseline={name}"
    env = os.environ.copy()
    env.update(
        GARAGE_DEFAULT_ACCESS_KEY=f"GK{secrets.token_hex(16)}",
        GARAGE_DEFAULT_SECRET_KEY=secrets.token_hex(32),
        GARAGE_DEFAULT_BUCKET=BUCKET,
    )
    with tempfile.TemporaryDirectory(prefix="strata-garage-") as temp:
        config = Path(temp, "garage.toml")
        config.write_text(GARAGE_CONFIG.format(rpc_secret=secrets.token_hex(32)), encoding="utf-8")
        try:
            container = docker(
                "create", "--rm", "--name", name, "--label", label,
                "--platform", "linux/amd64", "--cpus", "2", "--memory", "1g",
                "--memory-swap", "1g", "--publish", "127.0.0.1::3900",
                "--mount", f"type=bind,source={config},target=/etc/garage.toml,readonly",
                "--env", "GARAGE_DEFAULT_ACCESS_KEY", "--env", "GARAGE_DEFAULT_SECRET_KEY",
                "--env", "GARAGE_DEFAULT_BUCKET", "--entrypoint", "/garage",
                IMAGE, "server", "--single-node", "--default-bucket",
                env=env, prefix=prefix, timeout=300,
            )
            docker("start", container, prefix=prefix)
            address = docker("port", container, "3900/tcp", prefix=prefix)
            ip, port = address.split(":")
            if ip != "127.0.0.1" or not 1 <= int(port) <= 65535:
                raise RuntimeError(f"unexpected S3 port binding {address!r}")
            image_id, cpus, ram, swap = docker(
                "inspect", container, "--format",
                "{{.Image}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}",
                prefix=prefix,
            ).split()
            if (int(cpus), int(ram), int(swap)) != (2_000_000_000, 1024 * MIB, 1024 * MIB):
                raise RuntimeError("Docker did not configure the expected CPU and memory limits")
            version = docker("exec", container, "/garage", "--version", prefix=prefix)
            yield address, env, image_id, version
        finally:
            # The unique label also identifies a container created before an interrupted return.
            owned = docker(
                "container", "ls", "--all", "--quiet", "--no-trunc", "--filter", f"label={label}",
                prefix=prefix,
            ).splitlines()
            if owned:
                docker("rm", "--force", "--volumes", *owned, prefix=prefix)


def make_client(address, access_key, secret_key, *, region="garage"):
    return boto3.session.Session().client(
        "s3", endpoint_url=f"http://{address}", region_name=region,
        aws_access_key_id=access_key, aws_secret_access_key=secret_key,
        config=Config(
            signature_version="s3v4", s3={"addressing_style": "path", "payload_signing_enabled": True},
            request_checksum_calculation="when_required", response_checksum_validation="when_required",
            retries={"total_max_attempts": 1}, connect_timeout=2, read_timeout=15, proxies={},
        ),
    )


def check_auth(client, wrong_client):
    deadline = time.monotonic() + 30
    while True:
        try:
            client.head_bucket(Bucket=BUCKET)
            break
        except EndpointConnectionError:
            pass
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] not in (404, 503):
                raise
        if time.monotonic() >= deadline:
            raise RuntimeError("Garage did not make its default bucket available")
        time.sleep(0.1)

    try:
        wrong_client.head_bucket(Bucket=BUCKET)
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
            raise
    else:
        raise RuntimeError("Garage accepted a request signed with the wrong secret")


def corpus():
    for index in range(OBJECTS_PER_CLASS):
        # Fixed 64-byte JSONL records with an object-specific node ID.
        records = [
            f'{{"node":"{index:04}","seq":"{row:04}","ts":1796230000,"value":"{(SEED + row) % 1000:03}"}}'
            .ljust(63).encode("ascii") + b"\n"
            for row in range(4096)
        ]
        log = b"".join(records)
        entropy = hashlib.shake_256(f"{SEED}:{index}".encode("ascii"))
        artifact = hashlib.shake_256(f"{SEED}:gzip:{index}".encode("ascii")).digest(96 * KIB)
        compressed = io.BytesIO()
        with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0, compresslevel=6) as archive:
            archive.write(log[:16 * KIB] + artifact)
        yield f"small/{index:03}.jsonl", log[:4 * KIB]
        yield f"log/{index:03}.jsonl", log
        yield f"archive/{index:03}.gz", compressed.getvalue()
        yield f"binary/{index:03}.bin", entropy.digest(2 * MIB + 32 * KIB)


def describe(objects):
    manifest = hashlib.sha256()
    classes = {}
    for key, payload in objects:
        manifest.update(f"{key} {len(payload)} {hashlib.sha256(payload).hexdigest()}\n".encode("ascii"))
        sizes = classes.setdefault(key.split("/")[0], [])
        sizes.append(len(payload))
    return {
        "seed": SEED,
        "manifest_sha256": manifest.hexdigest(),
        "classes": {
            kind: {"n": len(sizes), "bytes": sum(sizes), "min_bytes": min(sizes), "max_bytes": max(sizes)}
            for kind, sizes in classes.items()
        },
    }


def measure(client, objects, operation):
    transferred = 0
    latencies = []
    wall_start = time.perf_counter()
    for index, (key, payload) in enumerate(objects):
        params = {"Bucket": BUCKET, "Key": key}
        expected = payload
        content_range = None
        if operation == "Range 64 KiB":
            if len(payload) < RANGE_SIZE:
                continue
            offset = (index * 7919) % (len(payload) - RANGE_SIZE + 1)
            if key.startswith("binary/"):
                offset = MIB - 1 - (index * 1373) % (RANGE_SIZE - 1)
            end = offset + RANGE_SIZE
            params["Range"] = f"bytes={offset}-{end - 1}"
            content_range = f"bytes {offset}-{end - 1}/{len(payload)}"
            expected = payload[offset:end]

        started = time.perf_counter()
        if operation == "PUT":
            response = client.put_object(**params, Body=payload)
            elapsed = time.perf_counter() - started
        else:
            response = client.get_object(**params)
            with response["Body"] as body:
                actual = body.read(len(expected) + 1)
            elapsed = time.perf_counter() - started
            if actual != expected or response["ContentLength"] != len(expected):
                raise RuntimeError(f"{operation} {key}: body or length mismatch")

        expected_status = 206 if content_range else 200
        status = response["ResponseMetadata"]["HTTPStatusCode"]
        if status != expected_status or response.get("ContentRange") != content_range:
            raise RuntimeError(f"{operation} {key}: unexpected status or Content-Range")
        transferred += len(expected)
        latencies.append(elapsed * 1000)
    wall = time.perf_counter() - wall_start
    return {
        "n": len(latencies), "bytes": transferred, "seconds": wall,
        "MiB_per_s": transferred / MIB / wall, "ops_per_s": len(latencies) / wall,
        "median_ms": statistics.median(latencies),
        "p99_ms": sorted(latencies)[math.ceil(0.99 * len(latencies)) - 1],
    }


def main():
    objects = list(corpus())
    report = {"corpus": describe(objects)}
    with running_garage() as (address, env, image_id, version):
        report.update(image=IMAGE, image_id=image_id, garage_version=version,
                      boto3=boto3.__version__, botocore=botocore.__version__,
                      zlib=zlib.ZLIB_RUNTIME_VERSION)
        key = env["GARAGE_DEFAULT_ACCESS_KEY"]
        with closing(make_client(address, key, env["GARAGE_DEFAULT_SECRET_KEY"])) as client:
            with closing(make_client(address, key, secrets.token_hex(32))) as wrong_client:
                check_auth(client, wrong_client)
            report["operations"] = {
                operation: measure(client, objects, operation)
                for operation in ("PUT", "GET", "Range 64 KiB")
            }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
