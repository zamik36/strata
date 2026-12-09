"""Exercise multipart session lifecycle with boto3/botocore 1.36.0.

Install with `python -m pip install boto3==1.36.0 botocore==1.36.0`.
Run with `python tools/s3_multipart_sessions_smoke.py SERVER ADMIN`.
Pass `--aws-cli PATH_TO_AWS` to also exercise AWS CLI 2.23.0.
"""

import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
from contextlib import closing

import boto3
import botocore
from botocore.config import Config

from s3_smoke import expect_error, read, running_server


OWN = {"Bucket": "multipart-own"}
OTHER = {"Bucket": "multipart-other"}
KEY = "nested/a + & b"
OBJECT = {**OWN, "Key": KEY}
MISSING = {**OWN, "Key": "unpublished"}
SESSION_LIMIT = 32


def create(client, obj, **kwargs):
    response = client.create_multipart_upload(**obj, **kwargs)
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 200, response
    assert response["Bucket"] == obj["Bucket"] and response["Key"] == obj["Key"], response
    assert response["UploadId"], response
    return {**obj, "UploadId": response["UploadId"]}


def check_listing(response, bucket, expected):
    assert response["Bucket"] == bucket["Bucket"], response
    assert response["IsTruncated"] is False, response
    assert response["MaxUploads"] == SESSION_LIMIT, response
    uploads = response.get("Uploads", [])
    actual = {(entry["Key"], entry["UploadId"]): entry for entry in uploads}
    pairs = {(entry["Key"], entry["UploadId"]) for entry in expected}
    assert len(uploads) == len(pairs) and actual.keys() == pairs, response
    for entry in uploads:
        assert entry["Initiated"].utcoffset().total_seconds() == 0, entry
    return actual


def listing(client, bucket, expected):
    return check_listing(client.list_multipart_uploads(**bucket), bucket, expected)


def abort(client, session):
    response = client.abort_multipart_upload(**session)
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 204, response


def object_state(client):
    response, payload = read(client, OBJECT)
    metadata = {k: response.get(k) for k in ("ETag", "LastModified", "ContentType", "ContentEncoding")}
    expect_error(lambda: client.get_object(**MISSING), {404}, "NoSuchKey")
    keys = [entry["Key"] for entry in client.list_objects_v2(**OWN)["Contents"]]
    assert keys == [KEY], keys
    return metadata, payload


def check_access(admin, writer, peer, reader, outsider, own_session, admin_session):
    for client, obj, session in (
        (reader, OBJECT, own_session),
        (outsider, OBJECT, own_session),
        (writer, {**OBJECT, **OTHER}, {**own_session, **OTHER}),
    ):
        bucket = {"Bucket": obj["Bucket"]}
        expect_error(lambda: client.create_multipart_upload(**obj), {403}, "AccessDenied")
        expect_error(lambda: client.list_multipart_uploads(**bucket), {403}, "AccessDenied")
        expect_error(lambda: client.abort_multipart_upload(**session), {403}, "AccessDenied")
    listing(peer, OWN, [])
    expect_error(lambda: peer.abort_multipart_upload(**own_session), {404}, "NoSuchUpload")
    expect_error(lambda: writer.abort_multipart_upload(**admin_session), {404}, "NoSuchUpload")
    for mismatch in ({"Key": "wrong-key"}, OTHER):
        wrong = {**own_session, **mismatch}
        expect_error(lambda: admin.abort_multipart_upload(**wrong), {404}, "NoSuchUpload")


def check_scope_of_slice(admin, session):
    for option in (
        {"Prefix": "nested/"}, {"Delimiter": "/"}, {"KeyMarker": KEY},
        {"UploadIdMarker": session["UploadId"]}, {"MaxUploads": 1}, {"EncodingType": "url"},
    ):
        expect_error(lambda: admin.list_multipart_uploads(**OWN, **option), {501}, "NotImplemented")
    for option in ({"Metadata": {"unsupported": "value"}}, {"ChecksumAlgorithm": "CRC32"}):
        expect_error(lambda: admin.create_multipart_upload(**OBJECT, **option), {501}, "NotImplemented")
    expect_error(lambda: admin.list_parts(**session), {501}, "NotImplemented")
    expect_error(lambda: admin.upload_part(**session, PartNumber=1, Body=b"part"),
                 {501}, "NotImplemented")
    expect_error(lambda: admin.complete_multipart_upload(**session), {501}, "NotImplemented")


def check_xml_key_round_trip(admin):
    session = create(admin, {**OTHER, "Key": "a\rb"})
    listing(admin, OTHER, [session])
    abort(admin, session)
    expect_error(lambda: admin.create_multipart_upload(**OTHER, Key="unsupported\x01"),
                 {400}, "InvalidArgument")
    listing(admin, OTHER, [])


def check_stored_metadata(root, session):
    # S3 exposes the session ID and initiation time, but no metadata readback.
    catalog = (root / "catalog.sqlite3").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(catalog, uri=True)) as connection:
        fields = connection.execute(
            "SELECT content_type, content_encoding FROM multipart_uploads WHERE upload_id = ?",
            (bytes.fromhex(session["UploadId"]),),
        ).fetchone()
    assert fields == ("text/plain", "gzip"), fields


def check_limit(admin, writer, active):
    extra = [create(writer, MISSING) for _ in range(SESSION_LIMIT - len(active))]
    assert len({session["UploadId"] for session in active + extra}) == SESSION_LIMIT
    listing(admin, OWN, active + extra)
    # A different bucket and initiator still share the same node limit.
    expect_error(lambda: admin.create_multipart_upload(**OTHER, Key="overflow"), {503}, "SlowDown")
    abort(writer, extra.pop())
    recovered = create(admin, {**OTHER, "Key": "slot-reclaimed"})
    expect_error(lambda: admin.delete_bucket(**OTHER), {409}, "BucketNotEmpty")
    abort(admin, recovered)
    admin.delete_bucket(**OTHER)
    for session in extra:
        abort(writer, session)
    listing(admin, OWN, active)


def check_cli(aws, endpoint, env, writer_id, profile):
    base = [aws, "--no-cli-pager", "--endpoint-url", endpoint, "s3api"]
    cli_env = dict(env, AWS_ACCESS_KEY_ID=writer_id, AWS_SECRET_ACCESS_KEY=env[writer_id],
                   AWS_REQUEST_CHECKSUM_CALCULATION=profile, AWS_RESPONSE_CHECKSUM_VALIDATION=profile)
    bucket = ["--bucket", OWN["Bucket"]]
    obj = [*bucket, "--key", "from-cli"]

    def call(*args, expected_error=None):
        result = subprocess.run(base + list(args), env=cli_env, capture_output=True, timeout=30)
        if expected_error is None:
            assert result.returncode == 0, (args, result.stderr)
        else:
            assert result.returncode != 0 and expected_error in result.stderr, (args, result.stderr)
        return result.stdout

    response = json.loads(call("create-multipart-upload", *obj, "--content-type", "text/plain"))
    assert response["Bucket"] == OWN["Bucket"] and response["Key"] == "from-cli", response
    upload_id = response["UploadId"]
    for options in ((), ("--no-paginate",)):
        response = json.loads(call("list-multipart-uploads", *bucket, *options))
        assert [(entry["Key"], entry["UploadId"]) for entry in response["Uploads"]] == [
            ("from-cli", upload_id)
        ], response
        if options:
            assert response["IsTruncated"] is False and response["MaxUploads"] == SESSION_LIMIT, response
    call("abort-multipart-upload", *obj, "--upload-id", upload_id)
    call("abort-multipart-upload", *obj, "--upload-id", upload_id, expected_error=b"(NoSuchUpload)")
    print(f"AWS CLI multipart session smoke passed ({profile})")


def exercise(binary, maintenance, aws, directory):
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    endpoint = f"http://127.0.0.1:{port}"
    env = dict(
        os.environ,
        AWS_ACCESS_KEY_ID="multipart-admin",
        AWS_SECRET_ACCESS_KEY=secrets.token_urlsafe(32),
        AWS_CONFIG_FILE=str(directory / "aws-config"),
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "aws-credentials"),
        AWS_DEFAULT_REGION="us-east-1",
        AWS_DEFAULT_OUTPUT="json",
        AWS_REQUEST_CHECKSUM_CALCULATION="when_required",
        AWS_RESPONSE_CHECKSUM_VALIDATION="when_required",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_MAX_ATTEMPTS="1",
        NO_PROXY="127.0.0.1,localhost",
    )
    for key in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        env.pop(key, None)

    writer_id = "STRATA_MULTIPART_SMOKE_WRITER"
    grants = []
    for key_id, bucket, access in (
        (writer_id, OWN, "read-write"),
        ("STRATA_MULTIPART_SMOKE_PEER", OWN, "read-write"),
        ("STRATA_MULTIPART_SMOKE_READER", OWN, "read"),
        ("STRATA_MULTIPART_SMOKE_OUTSIDER", OTHER, "read-write"),
    ):
        env[key_id] = secrets.token_urlsafe(32)
        grants.append(dict(access_key_id=key_id, secret_env=key_id, bucket=bucket["Bucket"],
                           access=access))
    grant_file = directory / "keys.json"
    grant_file.write_text(json.dumps(grants), encoding="utf-8")
    options = ("--bucket-keys", grant_file)

    config = Config(
        signature_version="s3v4", s3={"addressing_style": "path"}, proxies={},
        request_checksum_calculation="when_required", response_checksum_validation="when_required",
        retries={"total_max_attempts": 1}, connect_timeout=3, read_timeout=10,
    )

    def client(key_id, secret, config=config):
        return boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1", config=config,
            aws_access_key_id=key_id, aws_secret_access_key=secret,
        )

    admin = client(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"])
    default_writer = client(writer_id, env[writer_id], config.merge(Config(
        request_checksum_calculation="when_supported", response_checksum_validation="when_supported",
    )))
    writer, peer, reader, outsider = (
        client(grant["access_key_id"], env[grant["secret_env"]]) for grant in grants
    )
    root = directory / "store"
    root.mkdir()
    with running_server(binary, root, port, env, *options):
        admin.create_bucket(**OWN)
        admin.create_bucket(**OTHER)
        admin.put_object(**OBJECT, Body=b"previous object", ContentType="application/octet-stream")
        baseline = object_state(admin)
        if aws:
            for profile in ("when_required", "when_supported"):
                check_cli(aws, endpoint, env, writer_id, profile)
        default_session = create(default_writer, MISSING)
        listing(default_writer, OWN, [default_session])
        abort(default_writer, default_session)
        print("Boto3 multipart session smoke passed (when_supported)")
        check_xml_key_round_trip(admin)
        own_session = create(writer, OBJECT, ContentType="text/plain", ContentEncoding="gzip")
        admin_session = create(admin, OBJECT)
        unpublished = create(writer, MISSING)
        active = [own_session, admin_session, unpublished]
        check_access(admin, writer, peer, reader, outsider, own_session, admin_session)
        check_scope_of_slice(admin, own_session)
        check_limit(admin, writer, active)
        all_entries = listing(admin, OWN, active)
        own_entries = listing(writer, OWN, [own_session, unpublished])
        assert object_state(admin) == baseline

    check_stored_metadata(root, own_session)
    with running_server(binary, root, port, env, *options):
        assert listing(admin, OWN, active) == all_entries
        assert listing(writer, OWN, [own_session, unpublished]) == own_entries
        assert object_state(admin) == baseline
    snapshot, restored = directory / "snapshot", directory / "restored"
    subprocess.run([maintenance, "export", root, snapshot], check=True, timeout=30)
    subprocess.run([maintenance, "restore", snapshot, restored], check=True, timeout=30)
    check_stored_metadata(restored, own_session)

    with running_server(binary, restored, port, env, *options):
        assert listing(admin, OWN, active) == all_entries
        assert listing(writer, OWN, [own_session, unpublished]) == own_entries
        assert object_state(admin) == baseline
        expect_error(lambda: peer.abort_multipart_upload(**own_session), {404}, "NoSuchUpload")
        abort(writer, own_session)
        expect_error(lambda: writer.abort_multipart_upload(**own_session), {404}, "NoSuchUpload")
        # Recover a lost upload ID from the admin list.
        lost = next(entry for entry in admin.list_multipart_uploads(**OWN)["Uploads"]
                    if entry["Key"] == "unpublished")
        abort(admin, {**MISSING, "UploadId": lost["UploadId"]})
        listing(admin, OWN, [admin_session])
        abort(admin, admin_session)
        assert object_state(admin) == baseline
        listing(writer, OWN, [])
        listing(admin, OWN, [])
        admin.delete_object(**OBJECT)
        admin.delete_bucket(**OWN)
    print(f"Multipart session smoke passed with boto3 {boto3.__version__} / "
          f"botocore {botocore.__version__}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path)
    parser.add_argument("admin", type=Path)
    parser.add_argument("--aws-cli", help="optional path to an AWS CLI v2 executable")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without Python optimization so that assertions are enabled")
    if args.aws_cli:
        version = subprocess.run([args.aws_cli, "--version"], capture_output=True, check=True, timeout=15)
        print((version.stdout + version.stderr).decode().strip())
    with tempfile.TemporaryDirectory(prefix="strata-multipart-smoke-") as workdir:
        exercise(args.server.resolve(), args.admin.resolve(), args.aws_cli, Path(workdir))
