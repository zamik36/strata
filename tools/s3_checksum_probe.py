"""Probe CRC uploads and reads against temporary local HTTP and HTTPS Strata servers.

Requires boto3==1.36.0, botocore==1.36.0, AWS CLI 2.23.0, and OpenSSL.
Example: python tools/s3_checksum_probe.py target/debug/strata-server --aws-cli aws
"""

import argparse
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
from unittest.mock import patch

import boto3
import botocore
from botocore.config import Config
from botocore.exceptions import ClientError

from s3_smoke import check_checksum_headers, check_checksum_read, expect_error, read, running_server
from s3_tls_smoke import REGION, make_certificates


ALGORITHMS = ("crc32", "crc32c", "crc64nvme", "sha1", "sha256", "md5")
CHECKSUM_HEADERS = tuple(f"x-amz-checksum-{name}" for name in ALGORITHMS)
FIELDS = (
    "x-amz-sdk-checksum-algorithm", "x-amz-trailer", "x-amz-content-sha256",
    "transfer-encoding", "content-encoding", "x-amz-decoded-content-length",
    "content-length", "content-md5", *CHECKSUM_HEADERS,
)
MARKERS = {
    "UNSIGNED-PAYLOAD", "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
    "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
}
CHECKSUM_SETTINGS = ("AWS_REQUEST_CHECKSUM_CALCULATION", "AWS_RESPONSE_CHECKSUM_VALIDATION")
BUCKET = "checksum-probe"
PAYLOAD = b"123456789"
DEFAULT_CLIENT_CHECKSUMS = {
    "boto3": ("CRC32", "y/Q5Jg=="),
    "aws-cli": ("CRC64NVME", "rosUhgp5mIg="),
}


def describe(headers):
    headers = {
        key.lower(): value.decode("ascii") if isinstance(value, bytes) else value
        for key, value in headers.items() if key.lower() in FIELDS
    }

    def known(name, values):
        value = headers.get(name)
        return value if value is None or value in values else "other"

    def length(name):
        value = headers.get(name)
        return int(value) if value and value.isascii() and value.isdecimal() else None

    marker = known("x-amz-content-sha256", MARKERS)
    if marker == "other" and re.fullmatch(r"[a-f0-9]{64}", headers["x-amz-content-sha256"]):
        marker = "SHA256 digest"
    return {
        "checksum_headers": [name for name in (*CHECKSUM_HEADERS, "content-md5") if name in headers],
        "sdk_algorithm": known("x-amz-sdk-checksum-algorithm", {name.upper() for name in ALGORITHMS}),
        "declared_trailer": known("x-amz-trailer", CHECKSUM_HEADERS),
        "payload_marker": marker,
        "transfer_encoding": known("transfer-encoding", {"chunked", "identity"}),
        "content_encoding": known("content-encoding", {"aws-chunked", "identity"}),
        "decoded_content_length": length("x-amz-decoded-content-length"),
        "content_length": length("content-length"),
    }


def cli_put(aws, endpoint, key, upload, env, context):
    result = subprocess.run(
        [aws, "--debug", "--no-cli-pager", "--output", "json", "--endpoint-url", endpoint, "s3api",
         "put-object", "--bucket", BUCKET, "--key", key, "--body", str(upload)],
        env=env, capture_output=True, timeout=30,
    )
    # Keep debug output in memory and extract only allowlisted fields and HTTP status.
    trace = result.stderr.decode("utf-8", errors="replace")
    lines = trace.splitlines()
    prepared = [line for line in lines
                if "Sending http request: <AWSPreparedRequest" in line]
    path = re.escape(f"/{BUCKET}/{key}")
    statuses = re.findall(rf'"PUT {path} HTTP/1\.[01]" (\d{{3}})\b', trace)
    if len(prepared) != 1 or len(statuses) != 1:
        raise RuntimeError(
            f"{context} expected one prepared request and one HTTP status "
            f"(exit {result.returncode}, prepared requests {len(prepared)}, "
            f"HTTP statuses {len(statuses)})"
        )
    header_line = prepared[0].split("headers=", 1)[1]
    headers = {}
    for field in FIELDS:
        match = re.search(rf"'({field})': b?'([^']*)'", header_line, re.IGNORECASE)
        if match:
            headers[field] = match[2]
    status = int(statuses[0])
    if (result.returncode == 0) != (status == 200):
        raise RuntimeError(f"{context} exit {result.returncode} disagrees with PUT status {status}")
    response = json.loads(result.stdout) if result.stdout.strip() and status == 200 else {}
    return describe(headers), status, response


def check_put(client, scheme, mode, headers, status, response):
    print(json.dumps({"client": client, "transport": scheme, "mode": mode,
                      "prepared_headers": headers, "status": status}), flush=True)
    if status != 200:
        code = response.get("Error", {}).get("Code")
        raise RuntimeError(f"{client} {scheme} {mode} expected HTTP 200, got {status} ({code})")
    expected = {
        "checksum_headers": [],
        "sdk_algorithm": None,
        "declared_trailer": None,
        "payload_marker": "SHA256 digest",
        "transfer_encoding": None,
        "content_encoding": None,
        "decoded_content_length": None,
        "content_length": len(PAYLOAD),
    }
    if mode == "default":
        algorithm, digest = DEFAULT_CLIENT_CHECKSUMS[client]
        checksum_header = f"x-amz-checksum-{algorithm.lower()}"
        expected["sdk_algorithm"] = algorithm
        if scheme == "https":
            expected.update(declared_trailer=checksum_header,
                            payload_marker="STREAMING-UNSIGNED-PAYLOAD-TRAILER",
                            transfer_encoding="chunked", content_encoding="aws-chunked",
                            decoded_content_length=len(PAYLOAD), content_length=None)
        else:
            expected["checksum_headers"] = [checksum_header]
        if response.get(f"Checksum{algorithm}") != digest:
            raise RuntimeError(f"{client} {scheme} PUT response missing the verified {algorithm} digest")
    if headers != expected:
        raise RuntimeError(f"{client} {scheme} {mode} expected request profile {expected}")


def check_cli_reads(aws, endpoint, key, download, env):
    algorithm, digest = DEFAULT_CLIENT_CHECKSUMS["aws-cli"]
    cli = [aws, "--no-cli-pager", "--output", "json", "--endpoint-url", endpoint, "s3api"]
    target = ["--bucket", BUCKET, "--key", key]
    enabled = ["--checksum-mode", "ENABLED"]
    response_when_required = {**env, "AWS_RESPONSE_CHECKSUM_VALIDATION": "when_required"}
    operations = (
        ("get-object", [], env, PAYLOAD, digest),
        ("get-object", enabled, env, PAYLOAD, digest),
        ("head-object", enabled, env, None, digest),
        ("get-object", [], response_when_required, PAYLOAD, None),
        ("head-object", [], env, None, None),
        ("get-object", [*enabled, "--range", "bytes=0-0"], env, PAYLOAD[:1], None),
    )
    for operation, options, client_env, expected_body, expected_digest in operations:
        output = [str(download)] if expected_body is not None else []
        if output:
            download.unlink(missing_ok=True)
        result = subprocess.run(cli + [operation, *target, *options, *output],
                                env=client_env, capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError(f"aws-cli {endpoint} {operation} {options} exited {result.returncode}")
        response = json.loads(result.stdout)
        checksums = {field: value for field, value in response.items() if field.startswith("Checksum")}
        expected = ({f"Checksum{algorithm}": expected_digest, "ChecksumType": "FULL_OBJECT"}
                    if expected_digest is not None else {})
        if checksums != expected:
            raise RuntimeError(f"aws-cli {endpoint} {operation} {options} returned {checksums}, expected {expected}")
        if output and download.read_bytes() != expected_body:
            raise RuntimeError(f"aws-cli {endpoint} {operation} {options} returned unexpected bytes")


def check_header_crc(sdk):
    # CRC-32/ISO-HDLC and CRC-64/NVME catalogue check values, in network byte order.
    vectors = [("CRC32", b"", "AAAAAA=="), ("CRC64NVME", b"", "AAAAAAAAAAA=")]
    vectors.extend((algorithm, PAYLOAD, digest)
                   for algorithm, digest in DEFAULT_CLIENT_CHECKSUMS.values())
    for algorithm, payload, digest in vectors:
        field = f"Checksum{algorithm}"
        options = {"ChecksumAlgorithm": algorithm} if payload else {}
        result = sdk.put_object(Bucket=BUCKET, Key=algorithm, Body=payload,
                                **{field: digest}, **options)
        if result.get(field) != digest:
            raise RuntimeError(f"{algorithm} PUT response missing the verified digest")
        check_checksum_read(sdk, {"Bucket": BUCKET, "Key": algorithm}, payload,
                            {f"x-amz-checksum-{algorithm.lower()}": digest})
    # The noncanonical checksum decodes to the right CRC but must fail before bucket lookup.
    expect_error(
        lambda: sdk.put_object(Bucket="missing-checksum-probe", Key="CRC32",
                               Body=b"123456789", ChecksumCRC32="y/Q5Jh=="),
        {400}, "BadDigest",
    )
    for options, code in (
        ({"ChecksumCRC32": "AAAAAA=="}, "BadDigest"),
        ({"ChecksumCRC64NVME": "AAAAAAAAAAA="}, "BadDigest"),
        ({"ChecksumCRC32": "y/Q5Jh=="}, "BadDigest"),
        ({"ChecksumCRC32": "y/Q5Jg==", "ChecksumCRC64NVME": "rosUhgp5mIg="}, "InvalidRequest"),
        ({"ChecksumCRC32": "y/Q5Jg==", "ChecksumAlgorithm": "CRC64NVME"}, "InvalidRequest"),
        ({"ChecksumSHA256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "NotImplemented"),
    ):
        for key, digest in DEFAULT_CLIENT_CHECKSUMS.values():
            try:
                sdk.put_object(Bucket=BUCKET, Key=key, Body=b"replacement", **options)
            except ClientError as error:
                if error.response["Error"]["Code"] != code:
                    raise
            else:
                raise RuntimeError(f"Expected {code} for {tuple(options)}")
            obj = {"Bucket": BUCKET, "Key": key}
            response, data = read(sdk, obj, ChecksumMode="ENABLED")
            if data != PAYLOAD:
                raise RuntimeError(f"Failed PUT replaced {key}")
            check_checksum_headers(response, {f"x-amz-checksum-{key.lower()}": digest})


def probe(binary, aws, openssl, directory):
    if (boto3.__version__, botocore.__version__) != ("1.36.0", "1.36.0"):
        raise RuntimeError("install boto3==1.36.0 and botocore==1.36.0")
    version = subprocess.run([aws, "--version"], capture_output=True, timeout=15, check=True)
    if not version.stdout.startswith(b"aws-cli/2.23.0 "):
        raise RuntimeError("AWS CLI 2.23.0 is required")
    print("boto3 1.36.0 / botocore 1.36.0 / AWS CLI 2.23.0")
    make_certificates(openssl, directory)
    ca = directory / "ca.pem"
    upload = directory / "payload"
    upload.write_bytes(PAYLOAD)
    config = directory / "config"
    config.write_text("[default]\ns3 =\n    addressing_style = path\n", encoding="ascii")
    # Isolate test credentials, SDK configuration, and proxy behavior from the host.
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("AWS_", "BOTO_"))}
    env.update(
        AWS_ACCESS_KEY_ID="strata-checksum-probe",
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
                cli_env = env.copy()
                settings = {}
                if mode == "when_required":
                    cli_env.update(dict.fromkeys(CHECKSUM_SETTINGS, mode))
                    settings = dict(request_checksum_calculation=mode, response_checksum_validation=mode)
                config = Config(signature_version="s3v4", s3={"addressing_style": "path"},
                                proxies={}, connect_timeout=3, read_timeout=10,
                                retries={"total_max_attempts": 1}, **settings)
                with ExitStack() as stack:
                    stack.enter_context(patch.dict(os.environ, cli_env, clear=True))
                    session = boto3.session.Session()

                    def client(settings):
                        return stack.enter_context(closing(session.client(
                            "s3", endpoint_url=endpoint, region_name=REGION,
                            verify=str(ca), config=settings,
                        )))

                    sdk = client(config)
                    if mode == "when_required":
                        try:
                            sdk.create_bucket(Bucket=BUCKET)
                        except ClientError as error:
                            status = error.response["ResponseMetadata"]["HTTPStatusCode"]
                            raise RuntimeError(f"CreateBucket failed with HTTP {status}") from None
                        check_header_crc(sdk)
                    observed = []
                    sdk.meta.events.register("before-send.s3.PutObject", lambda request, **_:
                                             observed.append(describe(request.headers)))
                    sdk_key, cli_key = f"sdk-{mode}", f"cli-{mode}"
                    try:
                        response = sdk.put_object(Bucket=BUCKET, Key=sdk_key, Body=PAYLOAD)
                    except ClientError as error:
                        response = error.response
                    status = response["ResponseMetadata"]["HTTPStatusCode"]
                    headers, = observed
                    check_put("boto3", scheme, mode, headers, status, response)
                    result = cli_put(aws, endpoint, cli_key, upload, cli_env, f"aws-cli {scheme} {mode}")
                    check_put("aws-cli", scheme, mode, *result)
                    for name, key in (("boto3", sdk_key), ("aws-cli", cli_key)):
                        obj = {"Bucket": BUCKET, "Key": key}
                        if mode == "when_required":
                            check_checksum_read(sdk, obj, PAYLOAD, {})
                            continue
                        algorithm, digest = DEFAULT_CLIENT_CHECKSUMS[name]
                        expected = {f"x-amz-checksum-{algorithm.lower()}": digest}
                        for params in ({}, {"ChecksumMode": "ENABLED"}):
                            response, data = read(sdk, obj, **params)
                            if data != PAYLOAD:
                                raise RuntimeError(f"{key} {scheme} GET {params} differs from PUT")
                            check_checksum_headers(response, expected)
                        check_checksum_headers(sdk.head_object(**obj, ChecksumMode="ENABLED"), expected)
                    if mode == "default":
                        check_cli_reads(aws, endpoint, cli_key, directory / "download", cli_env)
        print(f"{scheme} CRC GET, HEAD and Range checks passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", required=True)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="strata-checksum-") as directory:
        probe(args.binary.resolve(), args.aws_cli, args.openssl, Path(directory))
