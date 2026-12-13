"""Exercise multipart upload, recovery and publication with boto3/botocore 1.36.0.

Install with `python -m pip install boto3==1.36.0 botocore==1.36.0 s3transfer==0.11.3`.
Run with `python tools/s3_multipart_sessions_smoke.py SERVER ADMIN`.
Pass `--aws-cli PATH_TO_AWS` to also exercise AWS CLI 2.23.0.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
from collections import Counter
from contextlib import closing
from http.client import HTTPConnection
from urllib.parse import quote, urlsplit
from xml.etree import ElementTree
from zlib import crc32

import boto3
import botocore
from boto3.s3.transfer import TransferConfig
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials

from s3_smoke import expect_error, read, running_server


OWN = {"Bucket": "multipart-own"}
OTHER = {"Bucket": "multipart-other"}
KEY = "nested/a + & b"
OBJECT = {**OWN, "Key": KEY}
MISSING = {**OWN, "Key": "unpublished"}
SESSION_LIMIT = 32
MIB = 1024 * 1024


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


def check_unsupported_options(admin, session):
    for option in (
        {"Prefix": "nested/"}, {"Delimiter": "/"}, {"KeyMarker": KEY},
        {"UploadIdMarker": session["UploadId"]}, {"MaxUploads": 1}, {"EncodingType": "url"},
    ):
        expect_error(lambda: admin.list_multipart_uploads(**OWN, **option), {501}, "NotImplemented")
    for option in ({"Metadata": {"unsupported": "value"}}, {"ChecksumAlgorithm": "SHA1"}):
        expect_error(lambda: admin.create_multipart_upload(**OBJECT, **option), {501}, "NotImplemented")
    for algorithm, kind in (("CRC32", "FULL_OBJECT"), ("CRC64NVME", "COMPOSITE")):
        expect_error(lambda: admin.create_multipart_upload(
            **OBJECT, ChecksumAlgorithm=algorithm, ChecksumType=kind), {400}, "InvalidRequest")


def selection(number, body):
    return {"PartNumber": number, "ETag": f'"{hashlib.md5(body).hexdigest()}"'}


def composite_etag(parts):
    digests = b"".join(hashlib.md5(part).digest() for part in parts)
    return f'"{hashlib.md5(digests).hexdigest()}-{len(parts)}"'


def complete(client, session, parts):
    return client.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})


def check_invalid_completion(writer, peer, reader, session):
    first = selection(1, b"first")
    second = selection(2, b"replacement")
    for parts, code in (
        ([second, first], "InvalidPartOrder"),
        ([first, first], "InvalidPartOrder"),
        ([selection(2, b"previous")], "InvalidPart"),
        ([selection(3, b"missing")], "InvalidPart"),
        ([first, second], "EntityTooSmall"),
    ):
        expect_error(lambda: complete(writer, session, parts), {400}, code)
    expect_error(lambda: complete(peer, session, [second]), {404}, "NoSuchUpload")
    expect_error(lambda: complete(reader, session, [second]), {403}, "AccessDenied")


def check_completion_wire(endpoint, credentials, session):
    address = urlsplit(endpoint)
    path = f"/{session['Bucket']}/{quote(session['Key'])}?uploadId={session['UploadId']}"
    digest = selection(1, b"first")["ETag"]
    xml = (f"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber>"
           f"<ETag>{digest}</ETag></Part></CompleteMultipartUpload>").encode()

    def reject(payload, code, *, signed=None, suffix=""):
        headers = {"Host": address.netloc, "Content-Length": str(len(payload))}
        request = AWSRequest(method="POST", url=endpoint + path + suffix,
                             data=payload if signed is None else signed, headers=headers)
        S3SigV4Auth(credentials, "s3", "us-east-1").add_auth(request)
        with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as connection:
            connection.request("POST", path + suffix, body=payload, headers=dict(request.headers))
            response = connection.getresponse()
            error = ElementTree.fromstring(response.read())
            assert response.status == 400 and error.findtext("Code") == code, (response.status, error.findtext("Code"))
            assert error.findtext("RequestId") == response.getheader("x-amz-request-id")

    # Both bodies are valid XML of equal length. Only the signed whitespace differs.
    reject(xml + b" ", "BadDigest", signed=xml + b"\n")
    reject(xml, "InvalidArgument", suffix=f"&uploadId={session['UploadId']}")
    reject(b'<?xml version="1.0" junk="ignored"?>' + xml, "MalformedXML")
    reject(b'<?xml version="1.0" encoding="UTF-8" encoding="UTF-16"?>' + xml, "MalformedXML")
    reject(xml.replace(b'"', b""), "InvalidPart")
    crc = b"<ChecksumCRC32>AAAAAA==</ChecksumCRC32>"
    reject(xml.replace(b"</Part>", crc + b"</Part>"), "InvalidPart")
    reject(xml.replace(b"</Part>", crc * 2 + b"</Part>"), "MalformedXML")
    reject(xml.replace(b"</Part>", crc.replace(b"AAAAAA", b"AAAAAB") + b"</Part>"), "BadDigest")
    reject(xml.ljust(64 * 1024 + 1), "EntityTooLarge")


def start_crc_uploads(client):
    # Known check values for b"123456789", with no optional AWS CRT dependency.
    client.create_bucket(**OTHER)
    sessions = []
    for algorithm, kind, value in (("CRC32", "COMPOSITE", "y/Q5Jg=="),
                                   ("CRC64NVME", "FULL_OBJECT", "rosUhgp5mIg=")):
        obj = {**OTHER, "Key": algorithm}
        client.put_object(**obj, Body=b"old")
        options = {"ChecksumAlgorithm": algorithm, "ChecksumType": kind}
        created = client.create_multipart_upload(**obj, **options)
        session = {**obj, "UploadId": created["UploadId"]}
        for result in (created, client.list_parts(**session)):
            assert all(result[name] == expected for name, expected in options.items())
        field = "Checksum" + algorithm
        part = {**selection(1, b"123456789"), field: value}
        result = client.upload_part(**session, PartNumber=1, Body=b"123456789", **{field: value})
        assert result[field] == value and result["ETag"] == part["ETag"]
        expect_error(lambda: client.upload_part(**session, PartNumber=1, Body=b"changed",
                                                **{field: value}), {400}, "BadDigest")
        expect_error(lambda: client.upload_part(**session, PartNumber=1, Body=b"changed"),
                     {400}, "InvalidPart")
        bad = base64.b64encode(bytes(len(base64.b64decode(value)))).decode()
        expect_error(lambda: complete(client, session, [{**part, field: bad}]), {400}, "InvalidPart")
        expect_error(lambda: complete(client, session, [selection(1, b"123456789")]),
                     {400}, "InvalidPart")
        assert read(client, obj)[1] == b"old"
        sessions.append((session, options, field, part))
    return sessions


def complete_crc_uploads(client, sessions):
    listed = listing(client, OTHER, [s[0] for s in sessions])
    completed = []
    for session, options, field, part in sessions:
        parts = client.list_parts(**session)
        entry = listed[session["Key"], session["UploadId"]]
        for result in (parts, entry):
            assert all(result[name] == expected for name, expected in options.items())
        assert len(parts["Parts"]) == 1
        assert all(parts["Parts"][0][k] == v for k, v in part.items())
        expected = part[field]
        if field == "ChecksumCRC32":
            composite = crc32(base64.b64decode(expected)).to_bytes(4, "big")
            expected = base64.b64encode(composite).decode() + "-1"
        result = complete(client, session, [part])
        assert result[field] == expected and result["ChecksumType"] == options["ChecksumType"]
        completed.append(({**OTHER, "Key": session["Key"]}, field, expected, options["ChecksumType"]))
    listing(client, OTHER, [])
    return completed


def check_completed_crc(client, completed):
    for obj, field, expected, kind in completed:
        response, payload = read(client, obj, ChecksumMode="ENABLED")
        assert payload == b"123456789"
        for result in (response, client.head_object(**obj, ChecksumMode="ENABLED")):
            assert result[field] == expected and result["ChecksumType"] == kind
        ranged, span = read(client, obj, Range="bytes=3-5", ChecksumMode="ENABLED")
        assert span == b"456" and field not in ranged and "ChecksumType" not in ranged
        client.put_object(**obj, Body=b"new")
        assert field not in client.head_object(**obj, ChecksumMode="ENABLED")
        client.delete_object(**obj)


def upload_large_object(writer, directory):
    # Distinct bytes on either side of both 8 MiB boundaries.
    chunks = [b"a" * (8 * MIB), b"b" * (8 * MIB), b"c" * (5 * MIB)]
    source = directory / "large.bin"
    with source.open("wb") as file:
        for chunk in chunks:
            file.write(chunk)
    config = TransferConfig(multipart_threshold=16 * MIB, multipart_chunksize=8 * MIB,
                            max_concurrency=2, preferred_transfer_client="classic")
    calls = Counter()

    def observe(model, **kwargs):
        calls[model.name] += 1

    writer.meta.events.register("after-call.s3", observe)
    try:
        writer.upload_file(str(source), OWN["Bucket"], KEY, Config=config,
                           ExtraArgs={"ContentType": "application/octet-stream", "ContentEncoding": "identity"})
    finally:
        writer.meta.events.unregister("after-call.s3", observe)
    assert calls == {"CreateMultipartUpload": 1, "UploadPart": 3, "CompleteMultipartUpload": 1}, calls
    print("Transfer manager uploaded 21 MiB in three parts")
    return composite_etag(chunks), source


def verify_large_object(client, etag, source):
    head = client.head_object(**OBJECT, IfMatch=etag, ChecksumMode="ENABLED")
    assert head["ETag"] == etag and head["ContentLength"] == source.stat().st_size
    assert head["ContentEncoding"] == "identity" and head["ContentType"] == "application/octet-stream"
    metadata, payload = read(client, OBJECT, ChecksumMode="ENABLED")
    assert metadata["ETag"] == etag and payload == source.read_bytes()
    part_size = 8 * MIB
    sums = b"".join(crc32(payload[i:i + part_size]).to_bytes(4, "big")
                    for i in range(0, len(payload), part_size))
    expected = base64.b64encode(crc32(sums).to_bytes(4, "big")).decode() + "-3"
    for result in (head, metadata):
        assert result["ChecksumCRC32"] == expected and result["ChecksumType"] == "COMPOSITE"
    for offset in (8 * MIB, 16 * MIB):
        response, span = read(client, OBJECT, Range=f"bytes={offset - 7}-{offset + 8}")
        assert response["ETag"] == etag and span == payload[offset - 7:offset + 9]
    assert client.list_objects_v2(**OWN)["Contents"][0]["ETag"] == etag
    expect_error(lambda: client.get_object(**OBJECT, IfNoneMatch=etag), {304})


def check_parts(client, session, expected):
    response = client.list_parts(**session)
    assert all(response[field] == value for field, value in session.items()), response
    assert response["IsTruncated"] is False and response["MaxParts"] == 128, response
    entries = response.get("Parts", [])
    assert [part["PartNumber"] for part in entries] == sorted(expected), entries
    for part in entries:
        body = expected[part["PartNumber"]]
        assert part["Size"] == len(body), part
        assert part["ETag"] == f'"{hashlib.md5(body).hexdigest()}"', part
        assert part["LastModified"].utcoffset().total_seconds() == 0, part
    return entries


def send_part(client, session, number, body):
    digest = hashlib.md5(body)
    result = client.upload_part(**session, PartNumber=number, Body=body,
                                ContentMD5=base64.b64encode(digest.digest()).decode("ascii"))
    assert result["ETag"] == f'"{digest.hexdigest()}"', result


def check_part_replacement(admin, writer, peer, reader, outsider, session):
    check_parts(writer, session, {})
    send_part(writer, session, 128, b"")
    send_part(writer, session, 2, b"previous")
    send_part(writer, session, 1, b"first")
    send_part(writer, session, 2, b"replacement")
    expected = {1: b"first", 2: b"replacement", 128: b""}
    entries = check_parts(admin, session, expected)
    for client, status, code in ((peer, 404, "NoSuchUpload"), (reader, 403, "AccessDenied"),
                                 (outsider, 403, "AccessDenied")):
        expect_error(lambda: client.list_parts(**session), {status}, code)
        expect_error(lambda: client.upload_part(**session, PartNumber=1, Body=b"denied"),
                     {status}, code)
    for mismatch in ({"Key": "wrong-key"}, OTHER):
        wrong = {**session, **mismatch}
        expect_error(lambda: admin.list_parts(**wrong), {404}, "NoSuchUpload")
        expect_error(lambda: admin.upload_part(**wrong, PartNumber=1, Body=b"wrong"),
                     {404}, "NoSuchUpload")
    expect_error(lambda: writer.upload_part(**session, PartNumber=2, Body=b"corrupt",
                                           ContentMD5="1B2M2Y8AsgTpgAmY7PhCfg=="), {400}, "BadDigest")
    expect_error(lambda: writer.upload_part(**session, PartNumber=129, Body=b"invalid"),
                 {400}, "InvalidArgument")
    expect_error(lambda: writer.upload_part(**session, PartNumber=2, Body=b"checksum",
                                           ChecksumAlgorithm="CRC32"), {400}, "InvalidPart")
    expect_error(lambda: writer.list_parts(**session, MaxParts=1), {501}, "NotImplemented")
    assert check_parts(writer, session, expected) == entries
    return expected, entries


def check_xml_key_round_trip(admin):
    session = create(admin, {**OTHER, "Key": "a\rb"})
    listing(admin, OTHER, [session])
    check_parts(admin, session, {})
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
    if profile == "when_required":
        body = Path(env["AWS_CONFIG_FILE"]).parent / "part.bin"
        body.write_bytes(b"cli part")
        session = [*obj, "--upload-id", upload_id]
        part = json.loads(call("upload-part", *session, "--part-number", "1", "--body", str(body)))
        parts = json.loads(call("list-parts", *session))
        assert [(p["PartNumber"], p["ETag"], p["Size"]) for p in parts["Parts"]] == [
            (1, part["ETag"], body.stat().st_size)
        ], parts
        document = body.with_suffix(".json")
        document.write_text(json.dumps({"Parts": [selection(1, body.read_bytes())]}), encoding="utf-8")
        completed = json.loads(call("complete-multipart-upload", *session,
                                    "--multipart-upload", f"file://{document}"))
        assert completed["ETag"] == composite_etag([body.read_bytes()]), completed
        call("delete-object", *obj)
    else:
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
        admin_session = create(admin, OBJECT, ContentType="text/plain")
        unpublished = create(writer, MISSING)
        active = [own_session, admin_session, unpublished]
        check_access(admin, writer, peer, reader, outsider, own_session, admin_session)
        check_unsupported_options(admin, own_session)
        expected, entries = check_part_replacement(admin, writer, peer, reader, outsider, own_session)
        check_invalid_completion(writer, peer, reader, own_session)
        check_completion_wire(endpoint, Credentials(writer_id, env[writer_id]), own_session)
        check_parts(admin, admin_session, {})
        send_part(admin, admin_session, 3, b"restored")
        check_limit(admin, writer, active)
        all_entries = listing(admin, OWN, active)
        own_entries = listing(writer, OWN, [own_session, unpublished])
        crc_sessions = start_crc_uploads(admin)
        assert object_state(admin) == baseline

    check_stored_metadata(root, own_session)
    subprocess.run([maintenance, "gc", root, "--apply"], check=True, timeout=30)
    with running_server(binary, root, port, env, *options):
        assert check_parts(writer, own_session, expected) == entries
        assert listing(admin, OWN, active) == all_entries
        assert listing(writer, OWN, [own_session, unpublished]) == own_entries
        assert object_state(admin) == baseline
    snapshot, restored = directory / "snapshot", directory / "restored"
    subprocess.run([maintenance, "export", root, snapshot], check=True, timeout=30)
    subprocess.run([maintenance, "restore", snapshot, restored], check=True, timeout=30)
    check_stored_metadata(restored, own_session)

    with running_server(binary, restored, port, env, *options):
        completed_crc = complete_crc_uploads(admin, crc_sessions)
        assert listing(admin, OWN, active) == all_entries
        assert listing(writer, OWN, [own_session, unpublished]) == own_entries
        assert object_state(admin) == baseline
        expect_error(lambda: peer.abort_multipart_upload(**own_session), {404}, "NoSuchUpload")
        assert check_parts(writer, own_session, expected) == entries
        abort(writer, own_session)
        expect_error(lambda: writer.list_parts(**own_session), {404}, "NoSuchUpload")
        expect_error(lambda: writer.upload_part(**own_session, PartNumber=1, Body=b"late"),
                     {404}, "NoSuchUpload")
        expect_error(lambda: writer.abort_multipart_upload(**own_session), {404}, "NoSuchUpload")
        # Recover a lost upload ID from the admin list.
        lost = next(entry for entry in admin.list_multipart_uploads(**OWN)["Uploads"]
                    if entry["Key"] == "unpublished")
        abort(admin, {**MISSING, "UploadId": lost["UploadId"]})
        listing(admin, OWN, [admin_session])
        assert object_state(admin) == baseline
        parts = [selection(3, b"restored")]
        result = complete(admin, admin_session, parts)
        assert result["ETag"] == composite_etag([b"restored"]), result
        assert result["Key"] == KEY and result["Bucket"] == OWN["Bucket"]
        expect_error(lambda: complete(admin, admin_session, parts), {404}, "NoSuchUpload")
        restored_meta, restored_body = read(admin, OBJECT)
        assert restored_meta["ContentType"] == "text/plain" and restored_body == b"restored"
        listing(writer, OWN, [])
        listing(admin, OWN, [])
        etag, source = upload_large_object(default_writer, directory)
        verify_large_object(admin, etag, source)
        listing(admin, OWN, [])

    final_snapshot, final_root = directory / "completed-snapshot", directory / "completed"
    subprocess.run([maintenance, "gc", restored, "--apply"], check=True, timeout=30)
    subprocess.run([maintenance, "export", restored, final_snapshot], check=True, timeout=30)
    subprocess.run([maintenance, "restore", final_snapshot, final_root], check=True, timeout=30)
    with running_server(binary, final_root, port, env, *options):
        check_completed_crc(admin, completed_crc)
        admin.delete_bucket(**OTHER)
        verify_large_object(writer, etag, source)
        expect_error(lambda: writer.put_object(**OBJECT, Body=b"denied", IfMatch='"wrong"'),
                     {412}, "PreconditionFailed")
        single = writer.put_object(**OBJECT, Body=b"single", IfMatch=etag)
        assert single["ETag"] == selection(1, b"single")["ETag"]
        assert admin.head_object(**OBJECT)["ETag"] == single["ETag"]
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
