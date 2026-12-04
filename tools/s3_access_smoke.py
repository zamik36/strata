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
from pathlib import Path

import boto3
import botocore
from botocore.config import Config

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
    }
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
        dict(access_key_id=WRITER_ID, secret_env=WRITER_ENV, bucket=OWN["Bucket"], access="read-write"),
        dict(access_key_id=OTHER_READER_ID, secret_env=OTHER_READER_ENV,
             bucket=OTHER["Bucket"], access="read"),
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
