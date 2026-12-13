"""Check Strata's current 21 MiB multipart profile over HTTP and HTTPS.

Requires boto3==1.36.0, botocore==1.36.0, s3transfer==0.11.3, AWS CLI 2.23.0,
and OpenSSL.
Example: python tools/s3_multipart_probe.py target/debug/strata-server --aws-cli aws
"""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import boto3
import botocore
import s3transfer
from boto3.s3.transfer import TransferConfig
from botocore.config import Config
from botocore.exceptions import ClientError

from s3_checksum_probe import CHECKSUM_SETTINGS, FIELDS, describe
from s3_smoke import running_server
from s3_tls_smoke import REGION, make_certificates


BUCKET = "multipart-probe"
MIB = 1024 * 1024
PART_SIZES = {1: 8 * MIB, 2: 8 * MIB, 3: 5 * MIB}
SIZE = sum(PART_SIZES.values())
# 8 MiB of 'a', 8 MiB of 'b', 5 MiB of 'c'. CRC32 covers the three
# big-endian part CRCs. CRC64NVME covers all 21 MiB in plaintext order.
EXPECTED = {
    "CRC32": {"ChecksumCRC32": "Zbwu7g==-3", "ChecksumType": "COMPOSITE"},
    "CRC64NVME": {"ChecksumCRC64NVME": "0hUBdtDSDpM=", "ChecksumType": "FULL_OBJECT"},
    None: {},
}
EXTRA_FIELDS = {
    "x-amz-checksum-algorithm": {"CRC32", "CRC32C", "CRC64NVME", "SHA1", "SHA256"},
    "x-amz-checksum-type": {"FULL_OBJECT", "COMPOSITE"},
}
METHODS = {
    "CreateMultipartUpload": "POST",
    "UploadPart": "PUT",
    "CompleteMultipartUpload": "POST",
    "AbortMultipartUpload": "DELETE",
}


def identify(method, url):
    query = parse_qs(urlsplit(url).query, keep_blank_values=True)
    if "uploads" in query and method == "POST":
        return "CreateMultipartUpload", None
    if "partNumber" in query and method == "PUT":
        return "UploadPart", int(query["partNumber"][0])
    if "uploadId" in query and method == "POST":
        return "CompleteMultipartUpload", None
    if "uploadId" in query and method == "DELETE":
        return "AbortMultipartUpload", None
    raise RuntimeError("Unexpected multipart request")


def summarize(headers):
    result = describe(headers)
    for name, allowed in EXTRA_FIELDS.items():
        value = next((value for key, value in headers.items() if key.lower() == name), None)
        if isinstance(value, bytes):
            value = value.decode("ascii")
        result[name] = value if value is None or value in allowed else "other"
    return result


def record_once(trace, operation, value):
    if operation in trace:
        raise RuntimeError(f"Duplicate trace entry for {operation[0]}")
    trace[operation] = value


def cli_upload(aws, endpoint, key, payload, env):
    result = subprocess.run(
        [aws, "--debug", "--no-cli-pager", "--endpoint-url", endpoint,
         "s3", "cp", str(payload), f"s3://{BUCKET}/{key}", "--no-progress"],
        env=env, capture_output=True, timeout=90,
    )
    requests, statuses = {}, {}
    expected_path = f"/{BUCKET}/{key}"
    trace = result.stderr.decode("utf-8", errors="replace")
    for line in trace.splitlines():
        prepared = re.search(r"Sending http request: <AWSPreparedRequest .*?method=(\w+), url=([^,]+), headers=(.*)", line)
        if prepared:
            method, url, fields = prepared.groups()
            if urlsplit(url).path != expected_path:
                raise RuntimeError("Unexpected AWS CLI multipart request path")
            headers = {}
            for name in (*FIELDS, *EXTRA_FIELDS):
                match = re.search(rf"'({name})': b?'([^']*)'", fields, re.IGNORECASE)
                if match:
                    headers[name] = match[2]
            record_once(requests, identify(method, url), summarize(headers))
        response = re.search(r'"(\w+) (\S+) HTTP/1\.[01]" (\d{3})\b', line)
        if response:
            method, url, status = response.groups()
            if urlsplit(url).path == expected_path:
                record_once(statuses, identify(method, url), int(status))
    if not requests or requests.keys() != statuses.keys():
        raise RuntimeError(
            f"AWS CLI trace incomplete (exit {result.returncode}, "
            f"prepared requests {len(requests)}, HTTP statuses {len(statuses)})"
        )
    errors = re.findall(r"An error occurred \(([a-zA-Z0-9]+)\) when calling the (\w+) operation", trace)

    def error_code(operation, part):
        # CLI error messages identify an operation but omit its part number.
        if statuses[operation, part] < 400:
            return None
        failures = sum(stage == operation and status >= 400 for (stage, _), status in statuses.items())
        codes = {code for code, stage in errors if stage == operation}
        return codes.pop() if failures == 1 and len(codes) == 1 else None

    return [
        {"operation": operation, "part": part, "prepared_headers": headers,
         "status": statuses[operation, part],
         "error": error_code(operation, part)}
        for (operation, part), headers in requests.items()
    ], result.returncode


def sdk_upload(sdk, key, payload):
    requests, outcomes = {}, {}

    def before_send(request, **_):
        record_once(requests, identify(request.method, request.url), summarize(request.headers))

    def after_call(http_response, parsed, model, **_):
        operation = identify(METHODS[model.name], http_response.url)
        record_once(outcomes, operation, (http_response.status_code, parsed.get("Error", {}).get("Code")))

    for operation in METHODS:
        sdk.meta.events.register(f"before-send.s3.{operation}", before_send)
        sdk.meta.events.register(f"after-call.s3.{operation}", after_call)
    try:
        sdk.upload_file(str(payload), BUCKET, key, Config=TransferConfig(preferred_transfer_client="classic"))
    except boto3.exceptions.S3UploadFailedError:
        exit_code = 1
    else:
        exit_code = 0
    if not requests or requests.keys() != outcomes.keys():
        raise RuntimeError("boto3 trace incomplete")
    return [
        {"operation": operation, "part": part, "prepared_headers": headers,
         "status": outcomes[operation, part][0], "error": outcomes[operation, part][1]}
        for (operation, part), headers in requests.items()
    ], exit_code


def check_profile(name, scheme, mode, requests, exit_code):
    create = requests[0]
    headers = create["prepared_headers"]
    if create["operation"] != "CreateMultipartUpload" or headers["x-amz-checksum-type"] is not None:
        raise RuntimeError("Unexpected multipart initiation")
    algorithm = "CRC64NVME" if name == "aws-cli" else ("CRC32" if mode == "default" else None)
    if headers["x-amz-checksum-algorithm"] != algorithm:
        raise RuntimeError("Unexpected checksum algorithm on CreateMultipartUpload")
    if (exit_code != 0 or len(requests) != 5 or requests[-1]["operation"] != "CompleteMultipartUpload"
            or any(r["status"] != 200 for r in requests)):
        raise RuntimeError("Expected a successful three-part upload")
    parts = {}
    for request in requests[1:-1]:
        h = request["prepared_headers"]
        if request["operation"] != "UploadPart":
            raise RuntimeError("Unexpected multipart operation")
        trailer = scheme == "https" and algorithm is not None
        crc = f"x-amz-checksum-{algorithm.lower()}" if algorithm else None
        if (h["declared_trailer"] != (crc if trailer else None)
                or h["checksum_headers"] != ([crc] if crc and not trailer else [])
                or h["content_encoding"] != ("aws-chunked" if trailer else None)):
            raise RuntimeError("Unexpected checksum transport on UploadPart")
        parts[request["part"]] = h["decoded_content_length" if trailer else "content_length"]
    if parts != PART_SIZES:
        raise RuntimeError("Unexpected part sizes")
    return algorithm


def report(sdk, name, scheme, mode, key, payload_digest, result):
    requests, exit_code = result
    obj = {"Bucket": BUCKET, "Key": key}
    uploads = sdk.list_multipart_uploads(Bucket=BUCKET)
    matched = sum(upload["Key"] == key for upload in uploads.get("Uploads", []))
    digest_matches = None
    response = None
    if exit_code == 0:
        response = sdk.get_object(**obj, ChecksumMode="ENABLED")
        with closing(response["Body"]) as body:
            digest = hashlib.sha256()
            for chunk in body.iter_chunks(chunk_size=1024 * 1024):
                digest.update(chunk)
            digest_matches = digest.digest() == payload_digest
    print(json.dumps({
        "client": name, "transport": scheme, "mode": mode, "exit": exit_code,
        "requests": requests, "list_uploads_status": uploads["ResponseMetadata"]["HTTPStatusCode"],
        "pending_uploads": matched, "download_matches": digest_matches,
    }), flush=True)
    if uploads["ResponseMetadata"]["HTTPStatusCode"] != 200 or uploads.get("IsTruncated") is not False or matched:
        raise RuntimeError("Could not confirm absence of pending multipart uploads")
    algorithm = check_profile(name, scheme, mode, requests, exit_code)
    if not digest_matches or response is None:
        raise RuntimeError("Successful multipart upload returned different bytes")
    for metadata in (response, sdk.head_object(**obj, ChecksumMode="ENABLED")):
        actual = {k: v for k, v in metadata.items() if k.startswith("Checksum")}
        if actual != EXPECTED[algorithm]:
            raise RuntimeError("Multipart GET/HEAD returned inconsistent checksums")


def probe(binary, aws, openssl, directory):
    if (boto3.__version__, botocore.__version__, s3transfer.__version__) != ("1.36.0", "1.36.0", "0.11.3"):
        raise RuntimeError("install boto3==1.36.0, botocore==1.36.0, and s3transfer==0.11.3")
    version = subprocess.run([aws, "--version"], capture_output=True, timeout=15, check=True)
    if not version.stdout.startswith(b"aws-cli/2.23.0 "):
        raise RuntimeError("AWS CLI 2.23.0 is required")
    print(f"boto3 1.36.0 / botocore 1.36.0 / s3transfer 0.11.3 / AWS CLI 2.23.0 / {SIZE} bytes", flush=True)
    make_certificates(openssl, directory)
    ca = directory / "ca.pem"
    payload = directory / "payload"
    digest = hashlib.sha256()
    with payload.open("wb") as stream:
        for marker, size in zip((b"a", b"b", b"c"), PART_SIZES.values(), strict=True):
            chunk = marker * MIB
            for _ in range(size // MIB):
                stream.write(chunk)
                digest.update(chunk)
    payload_digest = digest.digest()
    config = directory / "config"
    config.write_text("[default]\ns3 =\n    addressing_style = path\n", encoding="ascii")
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("AWS_", "BOTO_"))}
    env.update(
        AWS_ACCESS_KEY_ID="strata-multipart-probe",
        AWS_SECRET_ACCESS_KEY=secrets.token_urlsafe(32),
        AWS_CONFIG_FILE=str(config),
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "credentials"),
        AWS_DEFAULT_REGION=REGION,
        AWS_CA_BUNDLE=str(ca),
        AWS_MAX_ATTEMPTS="1",
        AWS_EC2_METADATA_DISABLED="true",
        NO_PROXY="localhost,127.0.0.1",
        no_proxy="localhost,127.0.0.1",
    )
    for scheme in ("http", "https"):
        with socket.socket() as available:
            available.bind(("127.0.0.1", 0))
            port = available.getsockname()[1]
        endpoint = f"{scheme}://localhost:{port}"
        tls = ["--tls-cert", directory / "server.pem", "--tls-key", directory / "server.key"]
        options = tls if scheme == "https" else []
        with running_server(binary, directory / scheme, port, env, *options, stderr=subprocess.DEVNULL):
            for mode in ("when_required", "default"):
                client_env = env.copy()
                if mode == "when_required":
                    client_env.update(dict.fromkeys(CHECKSUM_SETTINGS, mode))
                config = Config(signature_version="s3v4", s3={"addressing_style": "path"},
                                proxies={}, connect_timeout=3, read_timeout=10,
                                retries={"total_max_attempts": 1})
                with patch.dict(os.environ, client_env, clear=True):
                    session = boto3.session.Session()
                    with closing(session.client("s3", endpoint_url=endpoint, verify=str(ca),
                                                config=config)) as sdk:
                        if mode == "when_required":
                            sdk.create_bucket(Bucket=BUCKET)
                        key = f"sdk-{mode}"
                        report(sdk, "boto3", scheme, mode, key, payload_digest,
                               sdk_upload(sdk, key, payload))
                        key = f"cli-{mode}"
                        report(sdk, "aws-cli", scheme, mode, key, payload_digest,
                               cli_upload(aws, endpoint, key, payload, client_env))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", required=True)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="strata-multipart-") as directory:
        try:
            probe(args.binary.resolve(), args.aws_cli, args.openssl, Path(directory))
        except ClientError as error:
            status = error.response["ResponseMetadata"]["HTTPStatusCode"]
            raise SystemExit(f"{error.operation_name} returned HTTP {status}") from None
