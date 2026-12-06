"""Check request correlation with boto3 and botocore 1.36.0 against loopback Strata."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from xml.etree import ElementTree

import boto3
import botocore
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from s3_smoke import running_server


@contextmanager
def captured_server(binary, root, port, env, log, *options):
    with log.open("wb") as output:
        with running_server(binary, root, port, env, *options, stderr=output):
            yield


def fill_pipe(fd):
    os.set_blocking(fd, False)
    try:
        # A partial page can still admit a short diagnostic.
        for chunk in (bytes(4096), b"."):
            try:
                while True:
                    os.write(fd, chunk)
            except BlockingIOError:
                continue
    finally:
        os.set_blocking(fd, True)


def exercise(binary, directory):
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    endpoint = f"http://127.0.0.1:{port}"
    access, secret = "smoke-request-id-access", secrets.token_urlsafe(32)
    env = dict(os.environ, AWS_ACCESS_KEY_ID=access, AWS_SECRET_ACCESS_KEY=secret)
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

    def client(signing_secret):
        return boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1", config=config,
            aws_access_key_id=access, aws_secret_access_key=signing_secret,
        )

    sdk, bad = client(secret), client("wrong-secret")
    bucket = "request-id-bucket"
    obj = {"Bucket": bucket, "Key": "request-id-object"}
    missing = dict(obj, Key="request-id-missing")
    payload = b"request-id-payload"
    caller_id = "f" * 48
    observed = {}

    def record(request_id, status):
        assert re.fullmatch(r"[0-9a-f]{48}", request_id), request_id
        assert request_id != caller_id and request_id not in observed, request_id
        observed[request_id] = status

    def metadata(expected, call, **kwargs):
        try:
            result = call(**kwargs)
        except ClientError as error:
            result = error.response
        meta = result["ResponseMetadata"]
        assert meta["HTTPStatusCode"] == expected, meta
        request_id = meta["HTTPHeaders"]["x-amz-request-id"]
        assert meta["RequestId"] == request_id, meta
        record(request_id, expected)
        return result

    def raw(method, path, status, *, signing_secret=secret, headers=None, error=None):
        request = AWSRequest(method=method, url=endpoint + path, headers=headers)
        if signing_secret is not None:
            S3SigV4Auth(Credentials(access, signing_secret), "s3", "us-east-1").add_auth(request)
        connection = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request(method, path, headers=dict(request.headers))
            response = connection.getresponse()
            body = response.read()
            assert response.status == status, (response.status, body)
            ids = [value for name, value in response.getheaders() if name.lower() == "x-amz-request-id"]
            request_id, = ids
            if error:
                xml = ElementTree.fromstring(body)
                assert xml.findtext("Code") == error, body
                assert [node.text for node in xml.findall("RequestId")] == [request_id], body
            if status == 416:
                assert response.getheader("Content-Range") == f"bytes */{len(payload)}"
            if method == "HEAD" or status == 304:
                assert body == b"", body
            return request_id, status
        finally:
            connection.close()

    log = directory / "requests.log"
    root = directory / "store"
    with captured_server(binary, root, port, env, log, "--log-requests"):
        metadata(200, sdk.create_bucket, Bucket=bucket)
        etag = metadata(200, sdk.put_object, **obj, Body=payload)["ETag"]
        with metadata(200, sdk.get_object, **obj)["Body"] as body:
            assert body.read() == payload
        metadata(200, sdk.head_object, **obj)
        metadata(404, sdk.get_object, **missing)
        metadata(404, sdk.head_object, **missing)
        metadata(403, bad.get_object, **obj)
        metadata(304, sdk.get_object, **obj, IfNoneMatch=etag)
        path = f"/{bucket}/{obj['Key']}"
        missing_path = f"/{bucket}/{missing['Key']}"
        record(*raw("GET", missing_path, 404, error="NoSuchKey"))
        record(*raw("HEAD", missing_path, 404))
        record(*raw("GET", path, 403, signing_secret="wrong-secret", error="SignatureDoesNotMatch"))
        record(*raw("GET", path, 403, signing_secret=None, error="AccessDenied"))
        record(*raw("GET", path, 304, headers={"If-None-Match": etag}))
        record(*raw("GET", path, 412, headers={"If-Match": '"different"'}, error="PreconditionFailed"))
        record(*raw("GET", path, 416, headers={"Range": "bytes=999-"}, error="InvalidRange"))

        # The existing S3 header policy rejects this signed request header.
        record(*raw("HEAD", path, 501, headers={"x-amz-request-id": caller_id}))

        def concurrent_head(_):
            return raw("HEAD", path, 200)

        with ThreadPoolExecutor(max_workers=8) as pool:
            for request_id, status in pool.map(concurrent_head, range(64)):
                record(request_id, status)
        # The harness kills the server on context exit. Allow the local log
        # writer to finish these records before exercising that boundary.
        deadline = time.monotonic() + 5
        while log.read_bytes().count(b"\n") < len(observed) + 1:
            if time.monotonic() >= deadline:
                raise AssertionError("request log did not drain before shutdown")
            time.sleep(0.02)

    logged = {}
    startup, *lines = log.read_text().splitlines()
    assert startup == f"Strata S3 listening on 127.0.0.1:{port}", startup
    for line in lines:
        match = re.fullmatch(r"s3 request_id=([0-9a-f]{48}) status=([0-9]{3})", line)
        assert match, line
        request_id, status = match.groups()
        assert request_id not in logged, line
        logged[request_id] = int(status)
    assert logged == observed

    with captured_server(binary, root, port, env, log):
        record(*raw("HEAD", path, 200))
    assert log.read_text().splitlines() == [startup]
    if sys.platform.startswith("linux"):
        read_fd, write_fd = os.pipe()
        try:
            with running_server(binary, root, port, env, "--log-requests", stderr=write_fd):
                # The startup banner is complete by the time the listener is ready.
                with os.fdopen(os.dup(read_fd), "rb") as reader:
                    assert reader.readline().decode().strip() == startup
                fill_pipe(write_fd)
                record(*raw("HEAD", path, 200))
                record(*raw("GET", missing_path, 404, error="NoSuchKey"))
            # A fatal diagnostic should also let the supervisor see an exit code.
            result = subprocess.run([binary, "--invalid-option"], stderr=write_fd, timeout=5)
            assert result.returncode == 1, result.returncode
        finally:
            os.close(write_fd)
            os.close(read_fd)
    print(f"Correlated {len(logged)} responses and verified restart with diagnostics disabled")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path)
    args = parser.parse_args()
    assert boto3.__version__ == botocore.__version__ == "1.36.0"
    with tempfile.TemporaryDirectory() as temp:
        exercise(args.server.resolve(), Path(temp))
