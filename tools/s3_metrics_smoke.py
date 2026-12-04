"""Verify the separate Prometheus listener with real signed S3 requests.

Install with `python -m pip install boto3==1.36.0 botocore==1.36.0`.
Run with `python tools/s3_metrics_smoke.py PATH_TO_STRATA_SERVER`.
"""

import argparse
import json
import os
import platform
import secrets
import socket
import subprocess
import tempfile
from contextlib import ExitStack, closing
from http.client import HTTPConnection, parse_headers
from itertools import product
from pathlib import Path

import boto3
import botocore.session
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials

from s3_smoke import expect_error, read, running_server


HOST = "127.0.0.1"
REGION = "us-east-1"
BUCKET = "metrics"
KEY = "private/object-for-metrics-smoke"
ADMIN = "metrics-smoke-admin"
READER = "metrics-smoke-reader"
READER_ENV = "STRATA_METRICS_READER_SECRET"
METHODS = ("GET", "HEAD", "PUT", "DELETE", "OTHER")
STATUS_CLASSES = ("1xx", "2xx", "3xx", "4xx", "5xx", "other")
SCRAPE_HOST = "metrics-smoke-host.invalid"


def reserve_ports():
    with socket.socket() as s3, socket.socket() as metrics:
        s3.bind((HOST, 0))
        metrics.bind((HOST, 0))
        return s3.getsockname()[1], metrics.getsockname()[1]


def request(port, method="GET", path="/metrics", headers=None):
    with closing(HTTPConnection(HOST, port, timeout=8)) as connection:
        connection.request(method, path, headers=headers or {})
        with connection.getresponse() as response:
            return response.status, dict(response.getheaders()), response.read()


def check_scrape(port, counts, in_flight=0, secrets_to_check=()):
    status, headers, body = request(port, headers={"Host": SCRAPE_HOST})
    assert status == 200, (status, body)
    assert headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8", headers
    assert headers["connection"].lower() == "close", headers
    assert body.endswith(b"\n"), body
    for value in (BUCKET, KEY, ADMIN, READER, SCRAPE_HOST, HOST, *secrets_to_check):
        assert value.encode("ascii") not in body, "request data exposed in scrape"
    lines = body.decode("ascii").splitlines()
    assert "# TYPE strata_s3_requests_total counter" in lines, body
    assert "# TYPE strata_s3_requests_in_flight gauge" in lines, body
    samples = [line.rsplit(" ", 1) for line in lines if not line.startswith("#")]
    expected = {
        f'strata_s3_requests_total{{method="{method}",status_class="{status_class}"}}': str(count)
        for (method, status_class), count in counts.items()
    }
    expected["strata_s3_requests_in_flight"] = str(in_flight)
    assert len(samples) == len(expected) and dict(samples) == expected, body


def check_startup_errors(binary, directory, env):
    with socket.socket() as occupied:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        occupied.bind((HOST, 0))
        occupied.listen()
        address = f"{HOST}:{occupied.getsockname()[1]}"
        for target, diagnostic in (
            ("0.0.0.0:0", b"loopback socket address"),
            ("[::]:0", b"loopback socket address"),
            (address, address.encode("ascii")),
        ):
            result = subprocess.run(
                [binary, "--data-dir", directory / "startup-store", "--listen", f"{HOST}:0",
                 "--metrics-listen", target],
                env=env, capture_output=True, timeout=15,
            )
            assert result.returncode != 0, (target, result)
            assert b"--metrics-listen" in result.stderr and diagnostic in result.stderr, result
            assert b"Strata S3 listening" not in result.stderr, result


def check_scrape_limits(port, s3_port):
    assert request(port, headers={"X-Smoke": "a" * 8192})[0] == 431
    with ExitStack() as stack:
        for _ in range(4):
            peer = stack.enter_context(socket.create_connection((HOST, port), timeout=8))
            peer.sendall(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
        waiting = stack.enter_context(closing(HTTPConnection(HOST, port, timeout=8)))
        waiting.request("GET", "/metrics")
        waiting.sock.settimeout(0.25)
        try:
            waiting.sock.recv(1, socket.MSG_PEEK)
        except TimeoutError:
            pass
        else:
            raise AssertionError("waiting scrape advanced while all four slots were occupied")
        waiting.sock.settimeout(8)
        # A saturated scrape listener still permits a request on the S3 listener.
        status, _, body = request(s3_port)
        assert status == 403 and b"<Code>AccessDenied</Code>" in body, (status, body)
        with waiting.getresponse() as response:
            assert response.status == 200, response.status
            response.read()


def put_with_held_body(s3_port, metrics_port, secret, counts, payload):
    path = f"/{BUCKET}/{KEY}"
    host = f"{HOST}:{s3_port}"
    request = AWSRequest(method="PUT", url=f"http://{host}{path}", data=payload, headers={
        "Host": host, "Content-Length": str(len(payload)), "Expect": "100-continue",
    })
    S3SigV4Auth(Credentials(ADMIN, secret), "s3", REGION).add_auth(request)
    with closing(HTTPConnection(HOST, s3_port, timeout=8)) as connection:
        connection.putrequest("PUT", path, skip_host=True, skip_accept_encoding=True)
        for name, value in request.headers.items():
            connection.putheader(name, value)
        connection.endheaders()
        with connection.sock.makefile("rb", buffering=0) as interim:
            assert interim.readline(1024).split()[:2] == [b"HTTP/1.1", b"100"]
            parse_headers(interim)
        check_scrape(metrics_port, counts, in_flight=1)
        connection.send(payload)
        with connection.getresponse() as response:
            body = response.read()
            assert response.status == 200, (response.status, body)


def s3_client(directory, port, profile):
    session = botocore.session.Session(profile=profile)
    session.set_config_variable("config_file", str(directory / "aws-config"))
    session.set_config_variable("credentials_file", str(directory / "aws-credentials"))
    return boto3.Session(botocore_session=session).client(
        "s3", endpoint_url=f"http://{HOST}:{port}", region_name=REGION,
        config=Config(
            signature_version="s3v4", s3={"addressing_style": "path", "payload_signing_enabled": True},
            request_checksum_calculation="when_required", response_checksum_validation="when_required",
            proxies={}, retries={"total_max_attempts": 1}, connect_timeout=3, read_timeout=8,
        ),
    )


def exercise(binary, directory):
    admin_secret = secrets.token_urlsafe(32)
    reader_secret = secrets.token_urlsafe(32)
    env = dict(os.environ, AWS_ACCESS_KEY_ID=ADMIN, AWS_SECRET_ACCESS_KEY=admin_secret)
    env[READER_ENV] = reader_secret
    grants = directory / "bucket-keys.json"
    grants.write_text(json.dumps([{
        "access_key_id": READER, "secret_env": READER_ENV, "bucket": BUCKET, "access": "read",
    }]), encoding="ascii")
    (directory / "aws-credentials").write_text(
        f"[admin]\naws_access_key_id = {ADMIN}\naws_secret_access_key = {admin_secret}\n"
        f"[reader]\naws_access_key_id = {READER}\naws_secret_access_key = {reader_secret}\n",
        encoding="ascii",
    )
    check_startup_errors(binary, directory, env)
    s3_port, metrics_port = reserve_ports()
    counts = dict.fromkeys(product(METHODS, STATUS_CLASSES), 0)
    bucket = {"Bucket": BUCKET}
    obj = {**bucket, "Key": KEY}
    payload = b"single-part signed upload"
    options = ["--metrics-listen", f"{HOST}:{metrics_port}", "--bucket-keys", grants]
    with running_server(binary, directory / "store", s3_port, env, *options), ExitStack() as stack:
        admin = stack.enter_context(closing(s3_client(directory, s3_port, "admin")))
        reader = stack.enter_context(closing(s3_client(directory, s3_port, "reader")))
        check_scrape(metrics_port, counts)
        assert request(metrics_port, path=f"/{KEY}")[0] == 404
        status, headers, _ = request(metrics_port, "PUT")
        assert (status, headers["allow"]) == (405, "GET")
        check_scrape_limits(metrics_port, s3_port)
        counts["GET", "4xx"] += 1
        admin.create_bucket(**bucket)
        counts["PUT", "2xx"] += 1
        put_with_held_body(s3_port, metrics_port, admin_secret, counts, payload)
        counts["PUT", "2xx"] += 1
        reader.head_bucket(**bucket)
        counts["HEAD", "2xx"] += 1
        listing = reader.list_objects_v2(**bucket)
        assert [entry["Key"] for entry in listing["Contents"]] == [KEY], listing
        assert read(reader, obj)[1] == payload
        counts["GET", "2xx"] += 2
        expect_error(lambda: reader.put_object(**obj, Body=b"denied"), {403}, "AccessDenied")
        counts["PUT", "4xx"] += 1
        assert request(s3_port, "SMOKEVERB")[0] == 403
        counts["OTHER", "4xx"] += 1
        admin.delete_object(**obj)
        counts["DELETE", "2xx"] += 1
        for _ in range(2):
            check_scrape(metrics_port, counts, secrets_to_check=(admin_secret, reader_secret))
    print(
        f"Metrics smoke passed on {platform.system()} / Python {platform.python_version()}, "
        f"boto3 {boto3.__version__} / botocore {botocore.__version__}. "
        f"S3 HTTP loopback, path-style, {REGION}, header SigV4 with signed SHA-256, "
        "checksums when_required, single-part PUT, admin and bucket-scoped reader profiles. "
        "Separate plaintext HTTP/1.1 scrape."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without Python optimization so that assertions are enabled")
    with tempfile.TemporaryDirectory(prefix="strata-metrics-smoke-") as workdir:
        exercise(args.binary.resolve(), Path(workdir))
