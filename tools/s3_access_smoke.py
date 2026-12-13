"""Exercise loopback bucket grants with boto3/botocore 1.36.0 and optional AWS CLI 2.23.0.

Install with `python -m pip install boto3==1.36.0 botocore==1.36.0`.
Run with `python tools/s3_access_smoke.py PATH_TO_STRATA_SERVER [--aws-cli PATH_TO_AWS]`.
"""

import argparse
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from http.client import HTTPConnection, parse_headers
from pathlib import Path
from xml.etree import ElementTree

import boto3
import botocore
from botocore.config import Config
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from s3_smoke import expect_error, read, running_server


ADMIN_ID = "access-smoke-admin"
READER_ID = "access-smoke-reader"
WRITER_ID = "access-smoke-writer"
OTHER_READER_ID = "access-smoke-other-reader"
READER_ENV = "STRATA_ACCESS_SMOKE_READER"
WRITER_ENV = "STRATA_ACCESS_SMOKE_WRITER"
OTHER_READER_ENV = "STRATA_ACCESS_SMOKE_OTHER_READER"
MISSING_ENV = "STRATA_ACCESS_SMOKE_UNSET"
OWN = {"Bucket": "access-own"}
OTHER = {"Bucket": "access-other"}
MISSING = {"Bucket": "access-absent"}


def bucket_names(response):
    return [bucket["Name"] for bucket in response.get("Buckets", [])]


def check_listing(client, owner, names, **params):
    response = client.list_buckets(**params)
    assert bucket_names(response) == names, response
    assert response["Owner"] == owner, response
    assert "ContinuationToken" not in response, response
    if "Prefix" in params:
        assert response.get("Prefix") == params["Prefix"], response


def check_denied(client, bucket, key):
    obj = {**bucket, "Key": key}
    expect_error(lambda: client.head_bucket(**bucket), {403})
    expect_error(lambda: client.list_objects_v2(**bucket), {403}, "AccessDenied")
    expect_error(lambda: client.head_object(**obj), {403})
    expect_error(lambda: client.get_object(**obj), {403}, "AccessDenied")
    expect_error(lambda: client.put_object(**obj, Body=b"forbidden"), {403}, "AccessDenied")
    expect_error(lambda: client.delete_object(**obj), {403}, "AccessDenied")
    expect_error(lambda: client.delete_bucket(**bucket), {403}, "AccessDenied")
    expect_error(lambda: client.create_bucket(**bucket), {403}, "AccessDenied")


def check_invalid_startup(binary, directory, port, env, grants):
    config = directory / "invalid-keys.json"
    root = directory / "invalid-store"
    reader = grants[0]
    inline_secret = secrets.token_urlsafe(32)
    missing_file = directory / "absent-keys.json"
    invalid = {
        "missing file": (missing_file, None),
        "malformed JSON": (config, '[{"secret":"' + inline_secret + '"'),
        "inline secret": (config, json.dumps([dict(reader, secret=inline_secret)])),
        "missing environment secret": (config, json.dumps([dict(reader, secret_env=MISSING_ENV)])),
        "invalid access": (config, json.dumps([dict(reader, access="admin")])),
        "duplicate key ID": (config, json.dumps([reader, reader])),
        "admin key ID": (config, json.dumps([dict(reader, access_key_id=ADMIN_ID)])),
        "duplicate scoped secret": (config, json.dumps([reader, dict(grants[1], secret_env=READER_ENV)])),
        "admin secret": (config, json.dumps([dict(reader, secret_env="AWS_SECRET_ACCESS_KEY")])),
        "duplicate limit": (config, "[" + json.dumps(reader)[:-1]
                            + ', "max_in_flight": 1, "max_in_flight": 2}]'),
    }
    for limit in (None, True, 0, -1, 17, 1.0, inline_secret):
        invalid[f"invalid limit {type(limit).__name__} {len(invalid)}"] = (
            config, json.dumps([dict(reader, max_in_flight=limit)]),
        )
    forbidden = [inline_secret, env["AWS_SECRET_ACCESS_KEY"]]
    forbidden.extend(env[entry["secret_env"]] for entry in grants)
    for label, (path, contents) in invalid.items():
        if contents is not None:
            path.write_text(contents, encoding="utf-8")
        result = subprocess.run(
            [binary, "--data-dir", root, "--listen", f"127.0.0.1:{port}", "--bucket-keys", path],
            env=env, capture_output=True, timeout=15,
        )
        output = result.stdout + result.stderr
        assert all(secret.encode() not in output for secret in forbidden), f"{label}: leaked a secret"
        assert result.returncode != 0, f"{label}: startup succeeded"
        assert b"--bucket-keys" in output, f"{label}: missing bucket-key diagnostic"
        assert not root.exists(), f"{label}: opened the store before rejecting the config"
        print(f"Invalid startup rejected ({label})")


@contextmanager
def signed_connection(port, key_id, secret, method, obj, body=None):
    host = f"127.0.0.1:{port}"
    path = f"/{obj['Bucket']}/{obj['Key']}"
    headers = {"Host": host}
    if body is not None:
        headers.update({"Content-Length": str(len(body)), "Expect": "100-continue"})
    request = AWSRequest(method=method, url=f"http://{host}{path}", data=body, headers=headers)
    S3SigV4Auth(Credentials(key_id, secret), "s3", "us-east-1").add_auth(request)
    connection = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        # Advertise a small receive window during the handshake. The slow GET
        # should still be streaming when we check the writer's other request.
        connection.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connection.sock.settimeout(connection.timeout)
        connection.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
        connection.sock.connect(("127.0.0.1", port))
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in request.headers.items():
            connection.putheader(name, value)
        connection.endheaders()
        yield connection
    finally:
        connection.close()


def expect_continue(connection):
    with connection.sock.makefile("rb", buffering=0) as interim:
        assert interim.readline(1024).split(maxsplit=2)[:2] == [b"HTTP/1.1", b"100"]
        parse_headers(interim)


def check_concurrency(port, env, admin, reader, writer):
    upload = {**OWN, "Key": "slow-upload"}
    cancelled = {**OWN, "Key": "cancelled-upload"}
    protected = {**OWN, "Key": "throttled-overwrite"}
    large = {**OWN, "Key": "slow-download"}
    body = b"first half\nsecond half\n"
    payload = secrets.token_bytes(8 * 1024 * 1024)
    writer_signer = (port, WRITER_ID, env[WRITER_ENV])
    reader_signer = (port, READER_ID, env[READER_ENV])
    admin.put_object(**protected, Body=b"original")
    admin.put_object(**large, Body=payload)
    upload_id = writer.create_multipart_upload(**protected)["UploadId"]
    session = {**protected, "UploadId": upload_id}
    part = writer.upload_part(**session, PartNumber=1, Body=b"pending")
    selection = {"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]}

    def wait_for_release():
        deadline = time.monotonic() + 5
        while True:
            try:
                writer.put_object(**protected, Body=b"retry")
                return
            except ClientError as error:
                if error.response["Error"]["Code"] != "SlowDown" or time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)

    with signed_connection(*writer_signer, "PUT", upload, body) as slow:
        expect_continue(slow)
        slow.send(body[:5])
        # getresponse() skips interim 100 responses. Check the first status
        # directly so a client waiting for Continue can keep its body unsent.
        with signed_connection(*writer_signer, "PUT", protected, b"overwrite") as rejected:
            with rejected.sock.makefile("rb") as response:
                status = response.readline(1024)
                assert status.split(maxsplit=2)[:2] == [b"HTTP/1.1", b"503"], status
                headers = parse_headers(response)
                error = ElementTree.fromstring(response.read(int(headers["Content-Length"])))
                assert error.findtext("Code") == "SlowDown"
                assert headers["x-amz-request-id"] == error.findtext("RequestId")
                assert error.findtext("RequestId")
        expect_error(lambda: writer.complete_multipart_upload(**session, MultipartUpload=selection),
                     {503}, "SlowDown")
        assert read(reader, protected)[1] == b"original"
        expect_error(lambda: writer.put_object(**OTHER, Key="forbidden", Body=b"x"),
                     {403}, "AccessDenied")
        slow.send(body[5:])
        with slow.getresponse() as response:
            assert response.status == 200
    wait_for_release()
    assert writer.list_parts(**session)["Parts"][0]["ETag"] == part["ETag"]
    writer.abort_multipart_upload(**session)
    assert read(writer, upload)[1] == body

    with signed_connection(*writer_signer, "PUT", cancelled, body) as slow:
        expect_continue(slow)
        slow.send(body[:5])
        expect_error(writer.list_buckets, {503}, "SlowDown")
    wait_for_release()
    expect_error(lambda: writer.get_object(**cancelled), {404}, "NoSuchKey")

    # Keep the client connected so only the server's 60 s connection deadline
    # cancels this incomplete upload. Other operations should reclaim the slot.
    started = time.monotonic()
    with signed_connection(*writer_signer, "PUT", cancelled, body) as expired:
        expect_continue(expired)
        expired.send(body[:5])
        expect_error(writer.list_buckets, {503}, "SlowDown")
        expired.sock.settimeout(75)
        try:
            assert expired.sock.recv(1) == b""
        except ConnectionResetError:
            pass
        assert time.monotonic() - started >= 55, "connection closed before its deadline"
        wait_for_release()
        expect_error(lambda: writer.get_object(**cancelled), {404}, "NoSuchKey")

    with signed_connection(*writer_signer, "GET", large) as slow:
        with slow.getresponse() as response:
            assert response.status == 200
            first = response.read(1)
            expect_error(writer.list_buckets, {503}, "SlowDown")
            assert read(reader, protected)[1] == b"retry"
            assert first + response.read() == payload
    wait_for_release()

    with signed_connection(*writer_signer, "GET", large) as slow:
        with slow.getresponse() as response:
            assert response.status == 200 and response.read(1) == payload[:1]
            expect_error(writer.list_buckets, {503}, "SlowDown")
    wait_for_release()

    with signed_connection(*reader_signer, "GET", large) as slow:
        with slow.getresponse() as response:
            assert response.status == 200
            first = response.read(1)
            assert read(reader, protected)[1] == b"retry"
            assert first + response.read() == payload
    for obj in (upload, protected, large):
        admin.delete_object(**obj)
    print("Per-key admission, early SlowDown, PUT completion/cancel/deadline, GET EOF/cancel, "
          "and absent-limit concurrency passed")


def check_cli(aws, endpoint, directory, env):
    base = [aws, "--no-cli-pager", "--endpoint-url", endpoint, "s3api"]
    upload, download = directory / "cli-upload", directory / "cli-download"
    payload = b"scoped CLI round trip"
    upload.write_bytes(payload)
    target = ["--bucket", OWN["Bucket"], "--key", "from-cli"]

    def call(key_id, secret_env, *args, error=None):
        cli_env = dict(env, AWS_ACCESS_KEY_ID=key_id, AWS_SECRET_ACCESS_KEY=env[secret_env])
        result = subprocess.run(base + list(args), env=cli_env, capture_output=True, timeout=30)
        if error is None:
            assert result.returncode == 0, (args, result.stderr)
        else:
            assert result.returncode != 0 and error in result.stderr, (args, result.stderr)
        return result.stdout

    listing = json.loads(call(READER_ID, READER_ENV, "list-buckets"))
    assert bucket_names(listing) == [OWN["Bucket"]], listing
    call(WRITER_ID, WRITER_ENV, "put-object", *target, "--body", str(upload))
    call(READER_ID, READER_ENV, "get-object", *target, str(download))
    assert download.read_bytes() == payload
    call(READER_ID, READER_ENV, "delete-object", *target, error=b"(AccessDenied)")
    for bucket in (OTHER, MISSING):
        call(WRITER_ID, WRITER_ENV, "list-objects-v2", "--bucket", bucket["Bucket"],
             error=b"(AccessDenied)")
    call(WRITER_ID, WRITER_ENV, "delete-object", *target)
    call(READER_ID, READER_ENV, "get-object", *target, str(download), error=b"(NoSuchKey)")
    print("AWS CLI scoped S3 smoke passed")


def exercise(binary, aws, directory):
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    endpoint = f"http://127.0.0.1:{port}"
    env = dict(
        os.environ,
        AWS_ACCESS_KEY_ID=ADMIN_ID,
        AWS_SECRET_ACCESS_KEY=secrets.token_urlsafe(32),
        AWS_CONFIG_FILE=str(directory / "aws-config"),
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "aws-credentials"),
        AWS_DEFAULT_REGION="us-east-1",
        AWS_REQUEST_CHECKSUM_CALCULATION="when_required",
        AWS_RESPONSE_CHECKSUM_VALIDATION="when_required",
        AWS_EC2_METADATA_DISABLED="true",
        NO_PROXY="127.0.0.1,localhost",
    )
    for key in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", MISSING_ENV):
        env.pop(key, None)
    for key in (READER_ENV, WRITER_ENV, OTHER_READER_ENV):
        env[key] = secrets.token_urlsafe(32)
    grants = [
        dict(access_key_id=READER_ID, secret_env=READER_ENV, bucket=OWN["Bucket"], access="read"),
        dict(access_key_id=WRITER_ID, secret_env=WRITER_ENV, bucket=OWN["Bucket"],
             access="read-write", max_in_flight=1),
        dict(access_key_id=OTHER_READER_ID, secret_env=OTHER_READER_ENV,
             bucket=OTHER["Bucket"], access="read", max_in_flight=16),
    ]
    check_invalid_startup(binary, directory, port, env, grants)
    config = Config(
        signature_version="s3v4", s3={"addressing_style": "path"}, proxies={},
        request_checksum_calculation="when_required", response_checksum_validation="when_required",
        retries={"total_max_attempts": 1}, connect_timeout=3, read_timeout=10,
    )

    def client(key_id, secret):
        return boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1", config=config,
            aws_access_key_id=key_id, aws_secret_access_key=secret,
        )

    admin = client(ADMIN_ID, env["AWS_SECRET_ACCESS_KEY"])
    reader = client(READER_ID, env[READER_ENV])
    writer = client(WRITER_ID, env[WRITER_ENV])
    other_reader = client(OTHER_READER_ID, env[OTHER_READER_ENV])
    root = directory / "store"
    root.mkdir()
    with running_server(binary, root, port, env):
        admin.create_bucket(**OTHER)
        baseline = admin.list_buckets()
        assert bucket_names(baseline) == [OTHER["Bucket"]], baseline
        owner = baseline["Owner"]
        assert owner["ID"], baseline
        expect_error(reader.list_buckets, {403})

    grant_file = directory / "keys.json"
    grant_file.write_text(json.dumps(grants), encoding="utf-8")
    own_object = {**OWN, "Key": "prefix/object"}
    other_object = {**OTHER, "Key": "protected"}
    other_absent = {**OTHER, "Key": "absent"}
    with running_server(binary, root, port, env, "--bucket-keys", grant_file):
        for scoped in (reader, writer):
            check_listing(scoped, owner, [])
            check_listing(scoped, owner, [], Prefix="access-own")
            expect_error(lambda: scoped.list_objects_v2(**OWN), {404}, "NoSuchBucket")
            expect_error(lambda: scoped.create_bucket(**OWN), {403}, "AccessDenied")
        admin.create_bucket(**OWN)
        check_concurrency(port, env, admin, reader, writer)
        for scoped in (reader, writer):
            # An empty bucket would allow deletion if the permission check were absent.
            expect_error(lambda: scoped.delete_bucket(**OWN), {403}, "AccessDenied")
            expect_error(lambda: scoped.create_bucket(**OWN), {403}, "AccessDenied")
        admin.put_object(**other_object, Body=b"protected by bucket scope")
        writer.put_object(**own_object, Body=b"written by scoped writer")
        check_listing(other_reader, owner, [OTHER["Bucket"]])
        assert read(other_reader, other_object)[1] == b"protected by bucket scope"
        expect_error(lambda: other_reader.get_object(**own_object), {403}, "AccessDenied")
        for scoped in (reader, writer):
            scoped.head_bucket(**OWN)
            listing = scoped.list_objects_v2(**OWN, Prefix="prefix/")
            assert [entry["Key"] for entry in listing["Contents"]] == [own_object["Key"]], listing
            data = b"written by scoped writer"
            assert scoped.head_object(**own_object)["ContentLength"] == len(data)
            assert read(scoped, own_object)[1] == data
            check_listing(scoped, owner, [OWN["Bucket"]])
            check_listing(scoped, owner, [OWN["Bucket"]], Prefix="access-", MaxBuckets=1)
            check_listing(scoped, owner, [], Prefix=OTHER["Bucket"], MaxBuckets=1)
            check_denied(scoped, OTHER, other_object["Key"])
            check_denied(scoped, OTHER, other_absent["Key"])
            check_denied(scoped, MISSING, other_absent["Key"])

        own_absent = {**OWN, "Key": "absent"}
        for obj in (own_object, own_absent):
            expect_error(lambda: reader.put_object(**obj, Body=b"forbidden"), {403}, "AccessDenied")
            expect_error(lambda: reader.delete_object(**obj), {403}, "AccessDenied")
        assert read(admin, own_object)[1] == b"written by scoped writer"
        expect_error(lambda: admin.get_object(**own_absent), {404}, "NoSuchKey")
        assert read(admin, other_object)[1] == b"protected by bucket scope"
        expect_error(lambda: admin.get_object(**other_absent), {404}, "NoSuchKey")
        expect_error(lambda: admin.list_objects_v2(**MISSING), {404}, "NoSuchBucket")
        writer.delete_object(**own_object)
        expect_error(lambda: reader.get_object(**own_object), {404}, "NoSuchKey")
        check_listing(admin, owner, [OTHER["Bucket"], OWN["Bucket"]])

        query = {"Prefix": "access-", "MaxBuckets": 1}
        page = admin.list_buckets(**query)
        assert bucket_names(page) == [OTHER["Bucket"]], page
        query["ContinuationToken"] = page["ContinuationToken"]
        check_listing(admin, owner, [OWN["Bucket"]], **query)
        for scoped in (reader, writer):
            expect_error(lambda: scoped.list_buckets(**query), {400}, "InvalidArgument")

        if aws:
            check_cli(aws, endpoint, directory, env)
        admin.delete_object(**other_object)
        admin.delete_bucket(**OTHER)
        writer.put_object(**own_object, Body=b"persisted across rotation")

    env[WRITER_ENV] = secrets.token_urlsafe(32)
    rotated = client(WRITER_ID, env[WRITER_ENV])
    with running_server(binary, root, port, env, "--bucket-keys", grant_file):
        expect_error(writer.list_buckets, {403}, "SignatureDoesNotMatch")
        expect_error(lambda: writer.put_object(**own_object, Body=b"old secret"),
                     {403}, "SignatureDoesNotMatch")
        check_listing(rotated, owner, [OWN["Bucket"]])
        assert read(rotated, own_object)[1] == b"persisted across rotation"
        rotated.put_object(**own_object, Body=b"written after rotation")
        assert read(reader, own_object)[1] == b"written after rotation"
        assert read(admin, own_object)[1] == b"written after rotation"
    print(f"Bucket access smoke passed with boto3 {boto3.__version__} / botocore {botocore.__version__}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", help="optional path to an AWS CLI v2 executable")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without Python optimization so that assertions are enabled")
    if args.aws_cli:
        version = subprocess.run([args.aws_cli, "--version"], capture_output=True, check=True, timeout=15)
        print((version.stdout + version.stderr).decode().strip())
    with tempfile.TemporaryDirectory(prefix="strata-access-smoke-") as workdir:
        exercise(args.binary.resolve(), args.aws_cli, Path(workdir))
