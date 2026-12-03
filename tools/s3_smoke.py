"""Exercise a fresh local Strata server with boto3 and optionally an AWS CLI v2 binary."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


@contextmanager
def running_server(binary, root, port, env):
    child = subprocess.Popen(
        [binary, "--data-dir", root, "--listen", f"127.0.0.1:{port}"], env=env
    )
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError(f"server exited during startup ({child.returncode})")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("timed out waiting for the local server")
        yield
    finally:
        # Exercise abrupt process loss even when a test raises an exception.
        child.kill()
        child.wait(timeout=10)


def expect_error(call, statuses):
    try:
        call()
    except ClientError as error:
        status = error.response["ResponseMetadata"]["HTTPStatusCode"]
        if status not in statuses:
            raise AssertionError(f"expected {statuses}, received {status}") from error
    else:
        raise AssertionError(f"expected an HTTP error in {statuses}")


def read(client, obj, **params):
    response = client.get_object(**obj, **params)
    with response["Body"] as body:
        return response, body.read()


def filesystem_bytes(root):
    """Allocated file bytes, including SQLite sidecars, where the OS exposes blocks."""
    entries = [path.stat() for path in root.rglob("*") if path.is_file()]
    if not entries or not hasattr(entries[0], "st_blocks"):
        return None
    return sum(entry.st_blocks * 512 for entry in entries)


def exercise(binary, aws, admin, directory, profile):
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    root = directory / "store"
    root.mkdir()
    env = os.environ.copy()
    env.update(
        AWS_ACCESS_KEY_ID="strata-smoke",
        AWS_SECRET_ACCESS_KEY=secrets.token_urlsafe(32),
        AWS_CONFIG_FILE=str(directory / "config"),
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "credentials"),
        AWS_DEFAULT_REGION="us-east-1",
        AWS_REQUEST_CHECKSUM_CALCULATION="when_required",
        AWS_RESPONSE_CHECKSUM_VALIDATION="when_required",
        AWS_EC2_METADATA_DISABLED="true",
        NO_PROXY="127.0.0.1,localhost",
    )
    for key in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        env.pop(key, None)
    endpoint = f"http://127.0.0.1:{port}"
    config = Config(
        signature_version="s3v4",
        s3={"addressing_style": "path"},
        request_checksum_calculation="when_required",
        response_checksum_validation="when_required",
        retries={"total_max_attempts": 1},
        connect_timeout=3,
        read_timeout=10,
        proxies={},
    )

    def client(secret):
        return boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1", config=config,
            aws_access_key_id=env["AWS_ACCESS_KEY_ID"], aws_secret_access_key=secret,
        )

    sdk = client(env["AWS_SECRET_ACCESS_KEY"])
    obj = {"Bucket": "demo-bucket", "Key": "telemetry/day 01/лог.bin"}
    payload = bytes(range(251)) * 3000
    etag = '"' + hashlib.md5(payload, usedforsecurity=False).hexdigest() + '"'
    with running_server(binary, root, port, env):
        sdk.create_bucket(Bucket=obj["Bucket"])
        sdk.head_bucket(Bucket=obj["Bucket"])
        expect_error(lambda: client("intentionally-wrong").head_bucket(Bucket=obj["Bucket"]), {403})
        result = sdk.put_object(**obj, Body=payload, ContentType="application/x-strata-demo")
        assert result["ETag"] == etag
        metadata = sdk.head_object(**obj)
        assert (metadata["ContentLength"], metadata["ETag"]) == (len(payload), etag)
        assert metadata["ContentType"] == "application/x-strata-demo"
        # Invalid integrity or a failed precondition must leave the visible object intact.
        wrong_digest = base64.b64encode(bytes(16)).decode("ascii")
        expect_error(lambda: sdk.put_object(**obj, Body=b"changed", ContentMD5=wrong_digest),
                     {400, 501})
        expect_error(lambda: sdk.put_object(**obj, Body=b"changed", IfNoneMatch="*"),
                     {400, 412, 501})
        if aws:
            upload = directory / "upload.bin"
            upload.write_bytes(payload)
            downloaded = directory / "download.bin"
            cli = [aws, "--no-cli-pager", "--endpoint-url", endpoint, "s3api"]
            target = ["--bucket", obj["Bucket"], "--key", "from-cli"]
            for operation in (["put-object", *target, "--body", str(upload)],
                              ["get-object", *target, str(downloaded)]):
                subprocess.run(cli + operation, env=env, check=True,
                               stdout=subprocess.DEVNULL, timeout=30)
            assert downloaded.read_bytes() == payload

    if admin:
        snapshot, restored = directory / "snapshot", directory / "restored"
        subprocess.run([admin, "export", root, snapshot], check=True, timeout=30)
        subprocess.run([admin, "restore", snapshot, restored], check=True, timeout=30)
        with running_server(binary, restored, port, env):
            recovered = sdk.head_object(**obj)
            assert (recovered["ETag"], recovered["ContentType"]) == (etag, metadata["ContentType"])
            assert read(sdk, obj, Range="bytes=262140-262155")[1] == payload[262140:262156]

    with running_server(binary, root, port, env):
        assert read(sdk, obj)[1] == payload
        for header, start, end in [
            ("bytes=262140-262155", 262140, 262156),
            ("bytes=-7", len(payload) - 7, len(payload)),
            ("bytes=500000-", 500000, len(payload)),
        ]:
            response, data = read(sdk, obj, Range=header)
            assert response["ResponseMetadata"]["HTTPStatusCode"] == 206
            assert response["ContentRange"] == f"bytes {start}-{end - 1}/{len(payload)}"
            assert data == payload[start:end]
        expect_error(lambda: sdk.get_object(**obj, Range=f"bytes={len(payload)}-"), {416})
        sdk.put_object(**obj, Body=b"")
        assert read(sdk, obj)[1] == b""
        sdk.delete_object(**obj)

    with running_server(binary, root, port, env):
        expect_error(lambda: sdk.head_object(**obj), {404})
    print("S3 smoke passed: signed PUT/GET/HEAD/DELETE, Range, rejection and two restarts")
    if profile:
        from garage_baseline import BUCKET, corpus, describe, measure

        fresh = directory / "profile-store"
        objects = list(corpus())
        with running_server(binary, fresh, port, env):
            sdk.create_bucket(Bucket=BUCKET)
            before = filesystem_bytes(fresh)
            operations = {op: measure(sdk, objects, op) for op in ("PUT", "GET", "Range 64 KiB")}
            after = filesystem_bytes(fresh)
        print(json.dumps({"corpus": describe(objects), "operations": operations,
                          "allocated_file_bytes_before": before,
                          "allocated_file_bytes_after": after}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", help="optional path to an AWS CLI v2 executable")
    parser.add_argument("--admin", type=Path, help="also export and restore with this strata-admin binary")
    parser.add_argument("--profile", action="store_true", help="also measure the Garage baseline corpus")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="strata-smoke-") as workdir:
        exercise(args.binary.resolve(), args.aws_cli, args.admin, Path(workdir), args.profile)
