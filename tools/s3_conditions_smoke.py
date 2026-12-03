"""Exercise conditional PutObject through AWS clients against a local Strata server."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, parse_headers
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
from threading import Barrier
from urllib.parse import urlsplit
from xml.etree import ElementTree

import boto3
import botocore
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError, ConnectionClosedError

from s3_smoke import read, running_server


def expect_error(call, status, code):
    try:
        call()
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] == status, error.response
        assert error.response["Error"]["Code"] == code, error.response
    else:
        raise AssertionError(f"expected {status} {code}")


def assert_object(sdk, obj, body, etag, content_type):
    response, actual = read(sdk, obj)
    assert (actual, response["ETag"], response["ContentType"]) == (body, etag, content_type)


def race(sdk, obj, condition):
    payloads = [f"writer {index}".encode() for index in range(4)]
    ready = Barrier(len(payloads), timeout=10)

    def put(body):
        ready.wait()
        try:
            result = sdk.put_object(**obj, Body=body, ContentType="text/plain", **condition)
        except ClientError as error:
            assert error.response["ResponseMetadata"]["HTTPStatusCode"] == 412, error.response
            assert error.response["Error"]["Code"] == "PreconditionFailed", error.response
            return None
        return body, result["ETag"]

    with ThreadPoolExecutor(len(payloads)) as writers:
        winners = [result for result in writers.map(put, payloads) if result is not None]
    assert len(winners) == 1, winners
    body, etag = winners[0]
    assert_object(sdk, obj, body, etag, "text/plain")


def check_delete_during_create(sdk, deleter, bucket, endpoint, credentials):
    obj = {"Bucket": bucket, "Key": "delete-during-create"}
    sdk.put_object(**obj, Body=b"initial")
    body = b"first half\nsecond half\n"
    midpoint = len(body) // 2
    address = urlsplit(endpoint)
    path = f"/{bucket}/{obj['Key']}"
    request = AWSRequest(method="PUT", url=endpoint + path, data=body, headers={
        "Host": address.netloc,
        "Content-Length": str(len(body)),
        "Expect": "100-continue",
        "If-None-Match": "*",
    })
    S3SigV4Auth(credentials, "s3", sdk.meta.region_name).add_auth(request)

    with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as connection:
        connection.putrequest("PUT", path, skip_host=True, skip_accept_encoding=True)
        for name, value in request.headers.items():
            connection.putheader(name, value)
        connection.endheaders()
        # An unbuffered reader leaves the final response for getresponse().
        with connection.sock.makefile("rb", buffering=0) as interim:
            status_line = interim.readline(1024).split(maxsplit=2)
            assert status_line[:2] == [b"HTTP/1.1", b"100"], "PUT did not receive 100 Continue"
            parse_headers(interim)
        connection.send(body[:midpoint])
        # Keep the PUT incomplete until the separate connection acknowledges DELETE.
        deleter.delete_object(**obj)
        connection.send(body[midpoint:])
        with connection.getresponse() as response:
            status = response.status
            code = ElementTree.fromstring(response.read()).findtext("Code") if status == 409 else None

    try:
        read(sdk, obj)
    except ClientError as error:
        get_result = (error.response["ResponseMetadata"]["HTTPStatusCode"],
                      error.response["Error"]["Code"])
    else:
        get_result = (200, None)
    assert (status, code, get_result) == (409, "ConditionalRequestConflict", (404, "NoSuchKey")), (
        f"create-only PUT returned {status} {code}, GET returned {get_result}"
    )


def check_cli(aws, sdk, bucket, directory, endpoint, env):
    upload = directory / "cli-body"
    obj = {"Bucket": bucket, "Key": "cli"}

    def put(flag, value, body, error=None):
        upload.write_bytes(body)
        result = subprocess.run(
            [aws, "--no-cli-pager", "--endpoint-url", endpoint, "--output", "json",
             "s3api", "put-object", "--bucket", bucket, "--key", obj["Key"],
             "--body", str(upload), "--content-type", "text/plain", flag, value],
            env=env, capture_output=True, text=True, timeout=30,
        )
        if error is not None:
            assert result.returncode != 0 and f"({error})" in result.stderr, result
            return None
        result.check_returncode()
        return json.loads(result.stdout)["ETag"]

    first = put("--if-none-match", "*", b"cli create")
    put("--if-none-match", "*", b"rejected", "PreconditionFailed")
    assert_object(sdk, obj, b"cli create", first, "text/plain")
    updated = put("--if-match", first, b"cli update")
    put("--if-match", first, b"rejected", "PreconditionFailed")
    assert_object(sdk, obj, b"cli update", updated, "text/plain")
    sdk.delete_object(**obj)
    put("--if-match", updated, b"rejected", "NoSuchKey")


def exercise(binary, aws, directory):
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    endpoint = f"http://127.0.0.1:{port}"
    root = directory / "store"
    env = os.environ.copy()
    env.update(
        AWS_ACCESS_KEY_ID="strata-conditions-smoke",
        AWS_SECRET_ACCESS_KEY=secrets.token_urlsafe(32),
        AWS_CONFIG_FILE=str(directory / "config"),
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "credentials"),
        AWS_DEFAULT_REGION="us-east-1",
        AWS_REQUEST_CHECKSUM_CALCULATION="when_required",
        AWS_RESPONSE_CHECKSUM_VALIDATION="when_required",
        AWS_MAX_ATTEMPTS="1",
        AWS_EC2_METADATA_DISABLED="true",
        NO_PROXY="127.0.0.1,localhost",
    )
    for var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        env.pop(var, None)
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
    credentials = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"])

    def client():
        return boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1", config=config,
            aws_access_key_id=credentials.access_key, aws_secret_access_key=credentials.secret_key,
        )

    sdk = client()
    bucket = "conditions-bucket"
    obj = {"Bucket": bucket, "Key": "current"}
    replace = {"Bucket": bucket, "Key": "replace"}
    body = b"{}"
    with running_server(binary, root, port, env):
        sdk.create_bucket(Bucket=bucket)
        first = sdk.put_object(**obj, Body=b"initial", ContentType="text/plain", IfNoneMatch="*")["ETag"]
        expect_error(lambda: sdk.put_object(**obj, Body=body, IfNoneMatch="*"), 412, "PreconditionFailed")
        assert_object(sdk, obj, b"initial", first, "text/plain")

        for invalid in (
            {"IfMatch": "*"}, {"IfMatch": f"W/{first}"}, {"IfMatch": first.strip('"')},
            {"IfMatch": f'{first}, "other"'}, {"IfNoneMatch": first},
            {"IfMatch": first, "IfNoneMatch": "*"},
        ):
            expect_error(lambda: sdk.put_object(**obj, Body=body, **invalid), 400, "InvalidRequest")
        wrong_digest = base64.b64encode(bytes(16)).decode("ascii")
        expect_error(lambda: sdk.put_object(**obj, Body=body, IfMatch=first, ContentMD5=wrong_digest),
                     400, "BadDigest")
        assert_object(sdk, obj, b"initial", first, "text/plain")

        etag = sdk.put_object(**obj, Body=body, ContentType="text/plain", IfMatch=first)["ETag"]
        assert etag != first
        expect_error(lambda: sdk.put_object(**obj, Body=body, IfMatch=first), 412, "PreconditionFailed")
        expect_error(lambda: sdk.put_object(Bucket=bucket, Key="missing", Body=body, IfMatch=etag),
                     404, "NoSuchKey")
        expect_error(lambda: sdk.put_object(Bucket="missing-bucket", Key="missing", Body=body, IfMatch=etag),
                     404, "NoSuchBucket")
        assert_object(sdk, obj, body, etag, "text/plain")

        race(sdk, {"Bucket": bucket, "Key": "create-race"}, {"IfNoneMatch": "*"})
        initial = sdk.put_object(**replace, Body=b"initial")["ETag"]
        race(sdk, replace, {"IfMatch": initial})
        with closing(client()) as deleter:
            check_delete_during_create(sdk, deleter, bucket, endpoint, credentials)
        if aws:
            check_cli(aws, sdk, bucket, directory, endpoint, env)

        def drop_success(http_response, **_):
            assert http_response.status_code == 200
            raise ConnectionClosedError(endpoint_url=endpoint)

        # Discard the server's successful response before boto3 returns it to the caller.
        event = "after-call.s3.PutObject"
        sdk.meta.events.register(event, drop_success)
        try:
            sdk.put_object(**obj, Body=body, ContentType="application/json", IfMatch=etag)
        except ConnectionClosedError:
            pass
        else:
            raise AssertionError("the PUT acknowledgement reached the caller")
        finally:
            sdk.meta.events.unregister(event, drop_success)

    with running_server(binary, root, port, env):
        assert_object(sdk, obj, body, etag, "application/json")
        retry = sdk.put_object(**obj, Body=body, ContentType="application/json", IfMatch=etag)
        assert retry["ETag"] == etag
        assert_object(sdk, obj, body, etag, "application/json")
    print(f"boto3 {boto3.__version__} / botocore {botocore.__version__}: conditional PUT passed")
    if aws:
        print("AWS CLI: conditional create, replace, 412 and 404 passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", type=Path, help="optional path to an AWS CLI v2 executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="strata-conditions-") as directory:
        exercise(args.binary.resolve(), args.aws_cli, Path(directory))
