"""Verify local native HTTPS with a temporary CA, boto3 and optionally AWS CLI v2."""

import argparse
import base64
from contextlib import ExitStack, closing
from hashlib import sha256
from http.client import HTTPConnection, HTTPResponse, HTTPSConnection, RemoteDisconnected
import json
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from xml.etree import ElementTree
from zlib import crc32

import boto3
import botocore
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import SSLError

from s3_smoke import expect_error, read, running_server


REGION = "us-east-1"
UNSIGNED = "UNSIGNED-PAYLOAD"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def make_certificates(openssl, directory):
    def generate(*args):
        subprocess.run([openssl, *args], cwd=directory, check=True, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    for ca in ("ca", "wrong-ca"):
        generate("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-days", "1", "-subj", f"/CN=Strata test {ca}",
                 "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-keyout", f"{ca}.key", "-out", f"{ca}.pem")
    generate("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    (directory / "server.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n", encoding="ascii",
    )
    generate("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
             "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "server.ext")


def check_invalid_config(binary, directory, port, env):
    cert = directory / "server.pem"
    key = directory / "server.key"
    missing = directory / "missing.pem"
    malformed = directory / "malformed.pem"
    malformed.write_text("invalid-PEM-test-marker\n", encoding="ascii")
    malformed_chain = directory / "malformed-chain.pem"
    malformed_chain.write_bytes(cert.read_bytes() + b"-----BEGIN CERTIFICATE-----\n"
                                b"AA==\n-----END CERTIFICATE-----\n")
    duplicate_key = directory / "duplicate.key"
    duplicate_key.write_bytes(key.read_bytes() * 2)
    nested_chain = directory / "nested-chain.pem"
    nested_chain.write_bytes(b"-----BEGIN CERTIFICATE-----\n" + cert.read_bytes())
    nested_cr = directory / "nested-cr.pem"
    nested_cr.write_bytes(b"\r".join(nested_chain.read_bytes().splitlines()) + b"\r")

    root = directory / "invalid-store"
    # An occupied address checks that configuration errors take priority over bind errors.
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", port))
        occupied.listen()
        for flags, diagnostic in (
            (["--tls-cert", cert], b"must be supplied together"),
            (["--tls-key", key], b"must be supplied together"),
            (["--tls-cert", cert, "--tls-key"], b"--tls-key requires a PEM path"),
            (["--tls-cert"], b"--tls-cert requires a PEM path"),
            (["--tls-cert", missing, "--tls-key", key], b"--tls-cert must be"),
            (["--tls-cert", malformed, "--tls-key", key], b"--tls-cert must be"),
            (["--tls-cert", malformed_chain, "--tls-key", key], b"--tls-cert must be"),
            (["--tls-cert", nested_chain, "--tls-key", key], b"--tls-cert must be"),
            (["--tls-cert", nested_cr, "--tls-key", key], b"--tls-cert must be"),
            (["--tls-cert", cert, "--tls-key", missing], b"--tls-key must be"),
            (["--tls-cert", cert, "--tls-key", malformed], b"--tls-key must be"),
            (["--tls-cert", cert, "--tls-key", duplicate_key], b"--tls-key must be"),
            (["--tls-cert", cert, "--tls-key", directory / "ca.key"], b"does not match"),
        ):
            result = subprocess.run(
                [binary, "--data-dir", root, "--listen", f"127.0.0.1:{port}", *flags],
                env=env, capture_output=True, timeout=10,
            )
            assert result.returncode != 0 and diagnostic in result.stderr, result.returncode
            assert b"invalid-PEM-test-marker" not in result.stderr
            assert b"PRIVATE KEY-----" not in result.stderr
            assert not root.exists()


def expect_tls_error(call, *details):
    try:
        call()
    except SSLError as error:
        assert any(detail in str(error).lower() for detail in details), error
    else:
        raise AssertionError(f"expected a TLS error containing one of {details!r}")


def unsigned_put(endpoint, credentials, obj, headers, ca=None):
    address = urlsplit(endpoint)
    path = f"/{obj['Bucket']}/{obj['Key']}"
    request = AWSRequest(method="PUT", url=endpoint + path, headers={"Host": address.netloc})
    for name, value in headers.items():
        request.headers[name] = value
    request.context["client_config"] = Config(s3={"payload_signing_enabled": False})
    S3SigV4Auth(credentials, "s3", REGION).add_auth(request)
    assert request.headers["X-Amz-Content-SHA256"] == UNSIGNED
    if ca:
        connection = HTTPSConnection(address.hostname, address.port, timeout=10,
                                     context=ssl.create_default_context(cafile=str(ca)))
    else:
        connection = HTTPConnection(address.hostname, address.port, timeout=10)
    with closing(connection):
        connection.request("PUT", path, headers=dict(request.headers))
        with connection.getresponse() as response:
            return response.status, ElementTree.fromstring(response.read()).findtext("Code")


def trailer_put(endpoint, credentials, obj, ca, chunks, trailers, *,
                algorithm="crc32", decoded_length=None, layered=True, early_response=False,
                trailing_bytes=b"", truncate_outer=False):
    def http_chunk(data):
        return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"

    address = urlsplit(endpoint)
    path = f"/{obj['Bucket']}/{obj['Key']}"
    if decoded_length is None:
        decoded_length = sum(map(len, chunks))
    trailer_name = f"x-amz-checksum-{algorithm}"
    trailer = "\r\n".join(["0", *trailers, "", ""]).encode("ascii")
    # Split the AWS terminal chunk across outer HTTP chunks in the layered profile.
    frames = [*(http_chunk(chunk) for chunk in chunks), trailer[:2], trailer[2:]]
    if trailing_bytes:
        frames.append(trailing_bytes)
    request = AWSRequest(method="PUT", url=endpoint + path, headers={
        "Host": address.netloc,
        "Connection": "close",
        "Content-Encoding": "aws-chunked",
        "X-Amz-Decoded-Content-Length": str(decoded_length),
        "X-Amz-Trailer": trailer_name,
    })
    if layered:
        request.headers["Transfer-Encoding"] = "chunked"
    else:
        request.headers["Content-Length"] = str(sum(map(len, frames)))
    request.context["checksum"] = {"request_algorithm": {"in": "trailer"}}
    S3SigV4Auth(credentials, "s3", REGION).add_auth(request)
    headers = "\r\n".join([f"PUT {path} HTTP/1.1",
                           *(f"{name}: {value}" for name, value in request.headers.items()),
                           "", ""]).encode("ascii")
    context = ssl.create_default_context(cafile=str(ca))
    # TLS 1.2 keeps post-handshake TLS 1.3 tickets from waking select().
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(("127.0.0.1", address.port), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname=address.hostname) as conn:
            conn.sendall(headers)
            if early_response:
                # The server must reject this profile before reading body records.
                readable, _, _ = select.select([conn], [], [], 3)
                assert readable, "streaming rejection did not arrive before the body"
            for index, frame in enumerate(frames):
                conn.sendall(http_chunk(frame) if layered else frame)
                if early_response and index == 0:
                    # Give a reset from sending the first body record time to arrive.
                    time.sleep(0.025)
            if truncate_outer:
                # Preserve the TLS reader while sending EOF before the outer terminator.
                socket.socket.shutdown(conn, socket.SHUT_WR)
            elif layered:
                conn.sendall(b"0\r\n\r\n")
            with HTTPResponse(conn) as response:
                try:
                    response.begin()
                except (RemoteDisconnected, ConnectionResetError, ssl.SSLEOFError):
                    if truncate_outer:
                        return None, None
                    raise
                content = response.read(4096)
                if response.status == 200:
                    return response.status, response.getheader(trailer_name)
                return response.status, ElementTree.fromstring(content).findtext("Code")


def check_streaming_trailers(endpoint, credentials, sdk, obj, ca):
    def put(chunks, trailers, **options):
        return trailer_put(endpoint, credentials, obj, ca, chunks, trailers, **options)

    def checksum(payload):
        digest = base64.b64encode(crc32(payload).to_bytes(4, "big")).decode("ascii")
        return digest, f"x-amz-checksum-crc32:{digest}"

    multi_chunk = (b"a" * 8192, b"final chunk")
    for chunks, layered in (((), True), (multi_chunk, False), (multi_chunk, True)):
        payload = b"".join(chunks)
        digest, trailer = checksum(payload)
        result = put(chunks, [trailer], layered=layered)
        assert result == (200, digest), result
        generation, downloaded = read(sdk, obj)
        assert downloaded == payload
        assert "ContentEncoding" not in generation, generation.get("ContentEncoding")

    replacement = b"changed"
    _, trailer = checksum(replacement)
    _, wrong_crc = checksum(b"")
    for label, trailers, options in (
        ("wrong CRC", [wrong_crc], {}),
        ("shorter declared length", [trailer], {"decoded_length": len(replacement) - 1}),
        ("longer declared length", [trailer], {"decoded_length": len(replacement) + 1}),
        ("missing trailer", [], {}),
        ("extra trailer", [trailer, "x-amz-meta-extra:unexpected"], {}),
        ("bytes after AWS terminator", [trailer], {"trailing_bytes": b"unexpected"}),
        ("truncated outer HTTP body", [trailer], {"truncate_outer": True}),
    ):
        status, code = put((replacement,), trailers, **options)
        if status is not None:
            assert 400 <= status < 500, (label, status, code)
        if label == "wrong CRC":
            assert code == "BadDigest", (status, code)
        current, downloaded = read(sdk, obj)
        assert current["ETag"] == generation["ETag"] and downloaded == payload, label

    digest = base64.b64encode(sha256(replacement).digest()).decode("ascii")
    result = put((replacement,), [f"x-amz-checksum-sha256:{digest}"],
                 algorithm="sha256", early_response=True)
    assert result == (501, "NotImplemented"), result
    current, downloaded = read(sdk, obj)
    assert current["ETag"] == generation["ETag"] and downloaded == payload


def check_idle_connections(port, ca):
    context = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as idle_http:
            with ExitStack() as stack:
                # One established TLS connection and 15 pending handshakes share the pool.
                pending_handshakes = [
                    stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=10))
                    for _ in range(15)
                ]
                with socket.create_connection(("127.0.0.1", port), timeout=1) as waiting:
                    waiting.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    try:
                        waiting.recv(1)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError("an extra connection got a slot before an idle timeout")
                assert idle_http.recv(1) == b""
                for pending in pending_handshakes:
                    assert pending.recv(1) == b""


def check_cli(aws, endpoint, directory, env, sdk, obj, payload, expected_range):
    upload, downloaded = directory / "upload", directory / "download"
    upload.write_bytes(payload)
    command = [aws, "--no-cli-pager", "--output", "json", "--endpoint-url", endpoint, "s3api"]
    target = ["--bucket", obj["Bucket"], "--key", "cli"]
    for operation in (["put-object", *target, "--body", str(upload)],
                      ["get-object", *target, str(downloaded)],
                      ["get-object", *target, "--range", "bytes=262140-262155", str(downloaded)]):
        result = subprocess.run(command + operation, env=env, check=True,
                                capture_output=True, timeout=30)
        if operation[0] == "get-object":
            ranged = "--range" in operation
            assert downloaded.read_bytes() == (payload[262140:262156] if ranged else payload)
            if ranged:
                assert json.loads(result.stdout)["ContentRange"] == expected_range
    assert read(sdk, {**obj, "Key": "cli"})[1] == payload

    for url, ca in ((endpoint, directory / "wrong-ca.pem"),
                    (endpoint.replace("localhost", "127.0.0.1"), directory / "ca.pem")):
        result = subprocess.run(
            [aws, "--no-cli-pager", "--endpoint-url", url, "--ca-bundle", ca, "s3api", "list-buckets"],
            env=env, capture_output=True, timeout=30,
        )
        assert result.returncode != 0 and b"SSL validation failed" in result.stderr
    print(subprocess.check_output([aws, "--version"], text=True, timeout=10).strip())


def exercise(binary, aws, openssl, directory):
    make_certificates(openssl, directory)
    ca = directory / "ca.pem"
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    endpoint = f"https://localhost:{port}"
    credentials = Credentials("strata-tls-smoke", secrets.token_urlsafe(32))
    config_file = directory / "aws-config"
    config_file.write_text("[default]\ns3 =\n    addressing_style = path\n", encoding="ascii")
    env = os.environ.copy()
    env.update(
        AWS_ACCESS_KEY_ID=credentials.access_key,
        AWS_SECRET_ACCESS_KEY=credentials.secret_key,
        AWS_CONFIG_FILE=str(config_file),
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "credentials"),
        AWS_DEFAULT_REGION=REGION,
        AWS_CA_BUNDLE=str(ca),
        AWS_REQUEST_CHECKSUM_CALCULATION="when_required",
        AWS_RESPONSE_CHECKSUM_VALIDATION="when_required",
        AWS_MAX_ATTEMPTS="1",
        AWS_EC2_METADATA_DISABLED="true",
        NO_PROXY="127.0.0.1,localhost",
        no_proxy="127.0.0.1,localhost",
    )
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        env.pop(name, None)

    def client(url=endpoint, trust=ca, secret=credentials.secret_key, sign_payload=None,
               access_key=credentials.access_key):
        s3 = {"addressing_style": "path"}
        if sign_payload is not None:
            s3["payload_signing_enabled"] = sign_payload
        return boto3.session.Session().client(
            "s3", endpoint_url=url, region_name=REGION, verify=str(trust),
            config=Config(signature_version="s3v4", s3=s3, proxies={}, connect_timeout=3,
                          read_timeout=10, retries={"total_max_attempts": 1},
                          request_checksum_calculation="when_required",
                          response_checksum_validation="when_required"),
            aws_access_key_id=access_key, aws_secret_access_key=secret,
        )

    check_invalid_config(binary, directory, port, env)
    root = directory / "store"
    obj = {"Bucket": "tls-smoke-bucket", "Key": "sdk"}
    bucket = {"Bucket": obj["Bucket"]}
    payload = bytes(range(251)) * 3000
    expected_range = f"bytes 262140-262155/{len(payload)}"
    reader_id = "tls-reader"
    env["STRATA_TEST_TLS_READER"] = secrets.token_urlsafe(32)
    grants = directory / "bucket-keys.json"
    grants.write_text(json.dumps([{"access_key_id": reader_id, "secret_env": "STRATA_TEST_TLS_READER",
                                  "bucket": obj["Bucket"], "access": "read"}]), encoding="utf-8")
    # Exercise a full chain with the CR line separators accepted by the PEM decoder.
    chain = directory / "server-chain.pem"
    chain_lines = (directory / "server.pem").read_bytes().splitlines() + ca.read_bytes().splitlines()
    chain.write_bytes(b"\r".join(chain_lines) + b"\r")
    options = ["--tls-cert", chain, "--tls-key", directory / "server.key",
               "--bucket-keys", grants]
    with running_server(binary, root, port, env, *options), ExitStack() as stack:
        sdk = stack.enter_context(closing(client()))
        unsigned = stack.enter_context(closing(client(sign_payload=False)))
        bad_signature = stack.enter_context(closing(client(secret="wrong", sign_payload=False)))
        bad_ca = stack.enter_context(closing(client(trust=directory / "wrong-ca.pem")))
        bad_name = stack.enter_context(closing(client(url=f"https://127.0.0.1:{port}")))
        expect_tls_error(lambda: bad_ca.list_buckets(), "certificate verify failed")
        expect_tls_error(lambda: bad_name.list_buckets(), "mismatch", "doesn't match")
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            raw.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            try:
                assert raw.recv(1) in (b"", b"\x15")
            except ConnectionResetError:
                pass

        sdk.create_bucket(**bucket)
        sdk.put_object(**obj, Body=payload)
        assert read(sdk, obj)[1] == payload
        response, part = read(sdk, obj, Range="bytes=262140-262155")
        assert response["ResponseMetadata"]["HTTPStatusCode"] == 206
        assert (response["ContentRange"], part) == (expected_range, payload[262140:262156])

        # Inspect the wire headers without recording credentials or signatures.
        digests = []
        sdk.meta.events.register("before-send.s3.GetObject",
                                 lambda request, **_: digests.append(request.headers["X-Amz-Content-SHA256"]))
        unsigned.meta.events.register("before-send.s3.PutObject",
                                      lambda request, **_: digests.append(request.headers["X-Amz-Content-SHA256"]))
        unsigned.put_object(**obj, Body=payload)
        assert read(sdk, obj)[1] == payload
        assert digests == [UNSIGNED.encode(), EMPTY_SHA256.encode()], digests
        reader_credentials = Credentials(reader_id, env["STRATA_TEST_TLS_READER"])
        with closing(client(access_key=reader_id, secret=reader_credentials.secret_key)) as reader:
            assert read(reader, obj)[1] == payload
        status, code = unsigned_put(endpoint, reader_credentials, obj, {"Content-Length": "0"}, ca=ca)
        assert (status, code) == (403, "AccessDenied")
        expect_error(lambda: bad_signature.put_object(**obj, Body=b"changed"),
                     {403}, "SignatureDoesNotMatch")
        wrong_md5 = base64.b64encode(bytes(16)).decode("ascii")
        expect_error(lambda: unsigned.put_object(**obj, Body=b"changed", ContentMD5=wrong_md5),
                     {400}, "BadDigest")
        status, code = unsigned_put(endpoint, credentials, obj, {
            "Content-Length": "0", "x-amz-checksum-sha256": base64.b64encode(bytes(32)).decode("ascii"),
        }, ca=ca)
        assert (status, code) == (501, "NotImplemented")
        check_streaming_trailers(endpoint, credentials, sdk, {**obj, "Key": "streaming"}, ca)
        status, code = unsigned_put(endpoint, credentials, obj, {
            "Content-Length": str(16 * 1024 * 1024 + 1),
        }, ca=ca)
        assert status in (400, 413) and code == "EntityTooLarge", (status, code)
        assert read(sdk, obj)[1] == payload
        if aws:
            check_cli(aws, endpoint, directory, env, sdk, obj, payload, expected_range)
        check_idle_connections(port, ca)
        assert read(sdk, obj)[1] == payload

    with running_server(binary, root, port, env), closing(client()) as wrong_protocol:
        expect_tls_error(lambda: wrong_protocol.list_buckets(), "ssl")
        for proxy_headers in ({}, {"Forwarded": "proto=https", "X-Forwarded-Proto": "https"}):
            status, code = unsigned_put(f"http://localhost:{port}", credentials, obj,
                                        {"Content-Length": "0", **proxy_headers})
            assert (status, code) == (501, "NotImplemented")
        with closing(client(url=f"http://localhost:{port}")) as http:
            assert read(http, obj)[1] == payload
    print(f"boto3 {boto3.__version__} / botocore {botocore.__version__}: native TLS smoke passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", help="optional path to an AWS CLI v2 executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="strata-tls-") as directory:
        exercise(args.binary.resolve(), args.aws_cli, args.openssl, Path(directory))
