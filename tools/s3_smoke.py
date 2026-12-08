"""Exercise a fresh local Strata server with boto3 and optionally an AWS CLI v2 binary."""

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection, parse_headers
from urllib.parse import urlsplit
from xml.etree import ElementTree
from zlib import crc32

import boto3
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError


@contextmanager
def running_server(binary, root, port, env, *options, stderr=None):
    child = subprocess.Popen(
        [binary, "--data-dir", root, "--listen", f"127.0.0.1:{port}", *options],
        env=env, stderr=stderr,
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


def expect_error(call, statuses, code=None):
    try:
        call()
    except ClientError as error:
        status = error.response["ResponseMetadata"]["HTTPStatusCode"]
        if status not in statuses:
            raise AssertionError(f"expected {statuses}, received {status}") from error
        if code is not None:
            assert error.response["Error"]["Code"] == code, error.response
        return error.response
    else:
        raise AssertionError(f"expected an HTTP error in {statuses}")


def read(client, obj, **params):
    response = client.get_object(**obj, **params)
    with response["Body"] as body:
        return response, body.read()


def check_checksum_headers(response, expected):
    headers = response["ResponseMetadata"]["HTTPHeaders"]
    checksums = {name: value for name, value in headers.items()
                 if name.startswith("x-amz-checksum-")}
    if expected:
        expected = {**expected, "x-amz-checksum-type": "FULL_OBJECT"}
    assert checksums == expected, checksums


def check_checksum_read(sdk, obj, payload, expected):
    mode = {"ChecksumMode": "ENABLED"}
    for params, checksums in ((mode, expected), ({}, {})):
        metadata = sdk.head_object(**obj, **params)
        assert metadata["ContentLength"] == len(payload)
        check_checksum_headers(metadata, checksums)
        response, data = read(sdk, obj, **params)
        assert response["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert data == payload
        check_checksum_headers(response, checksums)
    if len(payload) > 1:
        response, data = read(sdk, obj, Range="bytes=0-0", **mode)
        assert response["ResponseMetadata"]["HTTPStatusCode"] == 206
        assert data == payload[:1]
        check_checksum_headers(response, {})
        metadata = sdk.head_object(**obj, Range="bytes=0-0", **mode)
        assert metadata["ContentLength"] == 1
        check_checksum_headers(metadata, {})


def check_object(sdk, obj, payload, etag, encoding):
    metadata = sdk.head_object(**obj)
    assert (metadata["ContentLength"], metadata["ETag"]) == (len(payload), etag)
    assert metadata.get("ContentEncoding") == encoding
    modified = metadata["LastModified"]
    assert modified.microsecond == 0 and modified.utcoffset().total_seconds() == 0
    response, data = read(sdk, obj)
    assert response.get("ContentEncoding") == encoding and response["ETag"] == etag
    assert response["LastModified"] == modified
    assert data == payload
    response, data = read(sdk, obj, Range="bytes=1-7")
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 206
    assert response["ContentRange"] == f"bytes 1-7/{len(payload)}"
    assert response.get("ContentEncoding") == encoding and response["ETag"] == etag
    assert response["LastModified"] == modified
    assert data == payload[1:8]
    matches = sdk.list_objects_v2(Bucket=obj["Bucket"], Prefix=obj["Key"])["Contents"]
    listed = next(entry for entry in matches if entry["Key"] == obj["Key"])
    assert (listed["LastModified"], listed["ETag"], listed["Size"]) == (modified, etag, len(payload))
    return modified


def change_generation_mtimes(root):
    for path in (root / "generations").glob("*.gen"):
        previous = path.stat()
        newer = previous.st_mtime_ns + 86_400_000_000_000
        os.utime(path, ns=(previous.st_atime_ns, newer))
        assert path.stat().st_mtime_ns > previous.st_mtime_ns


def check_aws_chunked_rejected(endpoint, credentials, region, obj):
    address = urlsplit(endpoint)
    path = f"/{obj['Bucket']}/{obj['Key']}"
    body = b"changed"
    checksum = base64.b64encode(crc32(body).to_bytes(4, "big"))
    wire = b"7\r\n" + body + b"\r\n0\r\nx-amz-checksum-crc32:" + checksum + b"\r\n\r\n"
    request = AWSRequest(method="PUT", url=endpoint + path, data=wire, headers={
        "Content-Encoding": "aws-chunked",
        "Content-Length": str(len(wire)),
        "X-Amz-Decoded-Content-Length": str(len(body)),
        "X-Amz-Trailer": "x-amz-checksum-crc32",
    })
    request.context["checksum"] = {"request_algorithm": {"in": "trailer"}}
    S3SigV4Auth(credentials, "s3", region).add_auth(request)
    with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as connection:
        connection.request("PUT", path, body=wire, headers=dict(request.headers))
        with connection.getresponse() as response:
            payload = response.read()
            assert response.status == 501, payload
            assert ElementTree.fromstring(payload).findtext("Code") == "NotImplemented"


def filesystem_bytes(root):
    """Allocated file bytes, including SQLite sidecars, where the OS exposes blocks."""
    entries = [path.stat() for path in root.rglob("*") if path.is_file()]
    if not entries or not hasattr(entries[0], "st_blocks"):
        return None
    return sum(entry.st_blocks * 512 for entry in entries)


def check_delete_bucket_uploads(sdk, endpoint, credentials):
    bucket = {"Bucket": "upload-fence-bucket"}
    obj = {**bucket, "Key": "staged"}
    address = urlsplit(endpoint)
    path = f"/{bucket['Bucket']}/{obj['Key']}"
    body = b"staged upload"

    for mode in ("ordinary", "create-only", "matching"):
        sdk.create_bucket(**bucket)
        assert sdk.list_objects_v2(**bucket)["KeyCount"] == 0
        headers = {"Host": address.netloc, "Content-Length": str(len(body)),
                   "Expect": "100-continue"}
        if mode == "create-only":
            headers["If-None-Match"] = "*"
        elif mode == "matching":
            headers["If-Match"] = sdk.put_object(**obj, Body=b"old")["ETag"]
        request = AWSRequest(method="PUT", url=endpoint + path, data=body, headers=headers)
        S3SigV4Auth(credentials, "s3", sdk.meta.region_name).add_auth(request)

        with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as connection:
            connection.putrequest("PUT", path, skip_host=True, skip_accept_encoding=True)
            for name, value in request.headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            # The server polls the body only after registering the upload.
            with connection.sock.makefile("rb", buffering=0) as interim:
                status = interim.readline(1024).split(maxsplit=2)
                assert status[:2] == [b"HTTP/1.1", b"100"], (mode, status)
                parse_headers(interim)
            if mode == "matching":
                expect_error(lambda: sdk.delete_bucket(**bucket), {409}, "BucketNotEmpty")
                sdk.delete_object(**obj)
            expect_error(lambda: sdk.delete_bucket(**bucket), {409}, "OperationAborted")
            expect_error(lambda: sdk.create_bucket(**bucket), {409}, "BucketAlreadyOwnedByYou")
            connection.send(body)
            with connection.getresponse() as response:
                payload = response.read()
                if mode == "matching":
                    assert response.status == 404, payload
                    assert ElementTree.fromstring(payload).findtext("Code") == "NoSuchKey"
                else:
                    assert response.status == 200, (mode, response.status, payload)

        if mode != "matching":
            assert read(sdk, obj)[1] == body
            expect_error(lambda: sdk.delete_bucket(**bucket), {409}, "BucketNotEmpty")
            sdk.delete_object(**obj)
        assert sdk.delete_bucket(**bucket)["ResponseMetadata"]["HTTPStatusCode"] == 204
        expect_error(lambda: sdk.delete_bucket(**bucket), {404}, "NoSuchBucket")

    sdk.create_bucket(**bucket)
    assert sdk.list_objects_v2(**bucket)["KeyCount"] == 0
    # Read the wire to verify that the DELETE response contains no body.
    path = f"/{bucket['Bucket']}"
    request = AWSRequest(method="DELETE", url=endpoint + path, headers={"Host": address.netloc})
    S3SigV4Auth(credentials, "s3", sdk.meta.region_name).add_auth(request)
    with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as connection:
        connection.request("DELETE", path, headers=dict(request.headers))
        with connection.sock.makefile("rb") as wire:
            assert wire.readline(1024).split(maxsplit=2)[:2] == [b"HTTP/1.1", b"204"]
            headers = parse_headers(wire)
            assert headers.get("Content-Length", "0") == "0"
            assert "Transfer-Encoding" not in headers
            assert wire.read() == b""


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
    bad_sdk = client("intentionally-wrong")
    credentials = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"])
    obj = {"Bucket": "demo-bucket", "Key": "telemetry/day 01/лог.bin"}
    bucket = {"Bucket": obj["Bucket"]}
    payload = bytes(range(251)) * 3000
    etag = '"' + hashlib.md5(payload, usedforsecurity=False).hexdigest() + '"'
    encoded_obj = {**bucket, "Key": "encoded"}
    encoded = gzip.compress(payload, mtime=0)
    encoded_etag = '"' + hashlib.md5(encoded, usedforsecurity=False).hexdigest() + '"'
    checksum_obj = {**bucket, "Key": "checksum"}
    checksum_payload = b"123456789"
    checksum = "y/Q5Jg=="
    checksum_headers = {"x-amz-checksum-crc32": checksum}
    with running_server(binary, root, port, env):
        sdk.create_bucket(Bucket=obj["Bucket"])
        sdk.head_bucket(Bucket=obj["Bucket"])
        expect_error(lambda: bad_sdk.head_bucket(**bucket), {403})
        before_put = int(time.time())
        result = sdk.put_object(**obj, Body=payload, ContentType="application/x-strata-demo")
        after_put = int(time.time())
        assert result["ETag"] == etag
        metadata = sdk.head_object(**obj)
        assert before_put <= int(metadata["LastModified"].timestamp()) <= after_put
        assert (metadata["ContentLength"], metadata["ETag"]) == (len(payload), etag)
        assert metadata["ContentType"] == "application/x-strata-demo"
        expect_error(lambda: sdk.delete_bucket(**bucket), {409}, "BucketNotEmpty")
        # Invalid integrity or a failed precondition must leave the visible object intact.
        wrong_digest = base64.b64encode(bytes(16)).decode("ascii")
        expect_error(lambda: sdk.put_object(**obj, Body=b"changed", ContentMD5=wrong_digest),
                     {400, 501})
        expect_error(lambda: sdk.put_object(**obj, Body=b"changed", IfNoneMatch="*"),
                     {400, 412, 501})
        modified = check_object(sdk, obj, payload, etag, None)
        assert modified == metadata["LastModified"]
        check_checksum_read(sdk, obj, payload, {})
        assert sdk.put_object(**checksum_obj, Body=checksum_payload,
                              ChecksumCRC32=checksum)["ChecksumCRC32"] == checksum
        expect_error(lambda: sdk.put_object(**checksum_obj, Body=b"changed",
                                           ChecksumCRC32=checksum), {400}, "BadDigest")
        check_checksum_read(sdk, checksum_obj, checksum_payload, checksum_headers)
        for operation in (sdk.get_object, sdk.head_object):
            for conditions, status in (({"IfNoneMatch": "*"}, 304), ({"IfMatch": '"stale"'}, 412)):
                response = expect_error(
                    lambda: operation(**checksum_obj, ChecksumMode="ENABLED", **conditions), {status}
                )
                check_checksum_headers(response, {})
        assert sdk.put_object(**encoded_obj, Body=payload, ContentEncoding="identity")["ETag"] == etag
        check_object(sdk, encoded_obj, payload, etag, "identity")
        assert sdk.put_object(**encoded_obj, Body=encoded, ContentEncoding="gzip")["ETag"] == encoded_etag
        check_object(sdk, encoded_obj, encoded, encoded_etag, "gzip")
        assert sdk.put_object(**encoded_obj, Body=encoded, ContentEncoding="gzip, identity",
                              IfMatch=encoded_etag)["ETag"] == encoded_etag
        for value in ("", "gzip; q=1", "gzip,,identity", "x" * 257):
            expect_error(lambda: sdk.put_object(**encoded_obj, Body=b"changed", ContentEncoding=value),
                         {400}, "InvalidArgument")
        for value in ("aws-chunked", "gzip, AWS-CHUNKED"):
            expect_error(lambda: sdk.put_object(**encoded_obj, Body=b"changed", ContentEncoding=value),
                         {501}, "NotImplemented")
        check_aws_chunked_rejected(endpoint, credentials, sdk.meta.region_name, encoded_obj)
        encoded_modified = check_object(sdk, encoded_obj, encoded, encoded_etag, "gzip, identity")
        check_delete_bucket_uploads(sdk, endpoint, credentials)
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
            nonempty = subprocess.run(cli + ["delete-bucket", "--bucket", obj["Bucket"]],
                                      env=env, capture_output=True, timeout=30)
            assert nonempty.returncode != 0 and b"(BucketNotEmpty)" in nonempty.stderr, nonempty
            target = ["--bucket", "cli-delete-bucket"]
            for operation in ("create-bucket", "delete-bucket"):
                subprocess.run(cli + [operation, *target], env=env, check=True,
                               stdout=subprocess.DEVNULL, timeout=30)
            missing = subprocess.run(cli + ["delete-bucket", *target],
                                     env=env, capture_output=True, timeout=30)
            assert missing.returncode != 0 and b"(NoSuchBucket)" in missing.stderr, missing

    change_generation_mtimes(root)
    if admin:
        snapshot, restored = directory / "snapshot", directory / "restored"
        subprocess.run([admin, "export", root, snapshot], check=True, timeout=30)
        change_generation_mtimes(snapshot)
        subprocess.run([admin, "restore", snapshot, restored], check=True, timeout=30)
        change_generation_mtimes(restored)
        with running_server(binary, restored, port, env):
            recovered = sdk.head_object(**obj)
            assert (recovered["ETag"], recovered["ContentType"]) == (etag, metadata["ContentType"])
            assert read(sdk, obj, Range="bytes=262140-262155")[1] == payload[262140:262156]
            assert check_object(sdk, obj, payload, etag, None) == modified
            assert check_object(
                sdk, encoded_obj, encoded, encoded_etag, "gzip, identity"
            ) == encoded_modified
            check_checksum_read(sdk, checksum_obj, checksum_payload, checksum_headers)

    with running_server(binary, root, port, env):
        assert check_object(sdk, obj, payload, etag, None) == modified
        check_checksum_read(sdk, checksum_obj, checksum_payload, checksum_headers)
        sdk.put_object(**checksum_obj, Body=b"checksum cleared")
        check_checksum_read(sdk, checksum_obj, b"checksum cleared", {})
        sdk.delete_object(**checksum_obj)
        assert check_object(
            sdk, encoded_obj, encoded, encoded_etag, "gzip, identity"
        ) == encoded_modified
        assert sdk.put_object(**encoded_obj, Body=encoded)["ETag"] == encoded_etag
        check_object(sdk, encoded_obj, encoded, encoded_etag, None)
        sdk.delete_object(**encoded_obj)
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
        if aws:
            sdk.delete_object(**bucket, Key="from-cli")
        # These failures are checked against an empty bucket that a valid DELETE can remove.
        expect_error(lambda: bad_sdk.delete_bucket(**bucket), {403}, "SignatureDoesNotMatch")
        sdk.head_bucket(**bucket)
        expect_error(lambda: sdk.delete_bucket(**bucket, ExpectedBucketOwner="123456789012"),
                     {501}, "NotImplemented")
        sdk.head_bucket(**bucket)
        assert sdk.delete_bucket(**bucket)["ResponseMetadata"]["HTTPStatusCode"] == 204

    with running_server(binary, root, port, env):
        expect_error(lambda: sdk.delete_bucket(**bucket), {404}, "NoSuchBucket")
        expect_error(lambda: sdk.put_object(**obj, Body=b"stale"), {404}, "NoSuchBucket")
        sdk.create_bucket(**bucket)
        expect_error(lambda: sdk.head_object(**obj), {404})
    print("S3 smoke passed: signed object operations, Range, CRC, Content-Encoding, "
          "LastModified, DeleteBucket, upload races and restarts")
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
