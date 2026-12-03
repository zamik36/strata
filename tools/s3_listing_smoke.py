"""Verify Strata listing through boto3 and AWS CLI against a fresh local server."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener
from xml.etree import ElementTree

import boto3
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from s3_smoke import running_server


def expect_error(call, code):
    try:
        call()
    except ClientError as error:
        assert error.response["Error"]["Code"] == code, error.response
    else:
        raise AssertionError(f"expected {code}")


def keys(page):
    return [item["Key"] for item in page.get("Contents", [])]


def exercise(binary, aws, directory):
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    endpoint = f"http://127.0.0.1:{port}"
    access, secret = "strata-listing-smoke", secrets.token_urlsafe(32)
    env = os.environ.copy()
    env.update(
        AWS_ACCESS_KEY_ID=access,
        AWS_SECRET_ACCESS_KEY=secret,
        AWS_CONFIG_FILE=str(directory / "config"),
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "credentials"),
        AWS_DEFAULT_REGION="us-east-1",
        AWS_REQUEST_CHECKSUM_CALCULATION="when_required",
        AWS_RESPONSE_CHECKSUM_VALIDATION="when_required",
        AWS_EC2_METADATA_DISABLED="true",
        NO_PROXY="127.0.0.1,localhost",
    )
    for var in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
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

    def client(signing_secret):
        return boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1", config=config,
            aws_access_key_id=access, aws_secret_access_key=signing_secret,
        )

    def raw(path, *, expected=200, signed=True, headers=None):
        request = AWSRequest(method="GET", url=endpoint + path, headers=headers)
        if signed:
            S3SigV4Auth(Credentials(access, secret), "s3", "us-east-1").add_auth(request)
        opener = build_opener(ProxyHandler({}))
        try:
            with opener.open(Request(request.url, headers=dict(request.headers)), timeout=10) as response:
                status, body = response.status, response.read()
        except HTTPError as error:
            status, body = error.code, error.read()
        assert status == expected, (path, status, body)
        return ElementTree.fromstring(body)

    def cli(*args):
        result = subprocess.run(
            [aws, "--no-cli-pager", "--endpoint-url", endpoint, "--output", "json", *args],
            env=env, check=True, stdout=subprocess.PIPE, timeout=30,
        )
        return json.loads(result.stdout)

    bucket = "listing-bucket"
    other = "another-bucket"
    root = directory / "store"
    sdk = client(secret)
    payload = b"listing"
    special = "space +%<&>\"'\u00ff"
    control = "control\r\x01"
    listing_keys = ["a", "a/", "a/child", "a/nested/end", "a0", special, "\u03b1", "\U0001f600"]
    cli_keys = ["cli/01", "cli/02", "cli/03"]
    with running_server(binary, root, port, env):
        assert not sdk.list_buckets().get("Buckets")
        for name in (bucket, other):
            sdk.create_bucket(Bucket=name)
        assert [item["Name"] for item in sdk.list_buckets()["Buckets"]] == [other, bucket]
        assert sdk.list_objects_v2(Bucket=other)["KeyCount"] == 0
        for key in listing_keys + cli_keys:
            sdk.put_object(Bucket=bucket, Key=key, Body=payload)

        pages = list(sdk.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, PaginationConfig={"PageSize": 1},
        ))
        assert [key for page in pages for key in keys(page)] == sorted(listing_keys + cli_keys)
        assert all(page["KeyCount"] == 1 for page in pages)
        assert all(page["IsTruncated"] for page in pages[:-1])
        assert not pages[-1]["IsTruncated"] and "NextContinuationToken" not in pages[-1]
        first = pages[0]["Contents"][0]
        assert first["Size"] == len(payload) and first["LastModified"].tzinfo
        assert first["ETag"] == '"' + hashlib.md5(payload, usedforsecurity=False).hexdigest() + '"'
        all_at_once = sdk.list_objects_v2(Bucket=bucket, MaxKeys=1000)
        assert keys(all_at_once) == sorted(listing_keys + cli_keys)
        zero = sdk.list_objects_v2(Bucket=bucket, MaxKeys=0)
        assert zero["KeyCount"] == 0 and not zero["IsTruncated"] and not keys(zero)
        assert "NextContinuationToken" not in zero

        grouped = list(sdk.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Delimiter="/", PaginationConfig={"PageSize": 1},
        ))
        assert [keys(page) or [item["Prefix"] for item in page["CommonPrefixes"]]
                for page in grouped] == [
            ["a"], ["a/"], ["a0"], ["cli/"], [special], ["α"], ["\U0001f600"],
        ]
        assert keys(sdk.list_objects_v2(Bucket=bucket, Prefix="a/", Delimiter="/")) == ["a/", "a/child"]
        assert keys(sdk.list_objects_v2(Bucket=bucket, StartAfter="a/child", Delimiter="/", MaxKeys=1)) == ["a0"]
        assert keys(sdk.list_objects_v2(Bucket=bucket, StartAfter="a/", MaxKeys=1)) == ["a/child"]

        token = grouped[1]["NextContinuationToken"]
        scope = {"Bucket": bucket, "Delimiter": "/", "MaxKeys": 1}
        assert keys(sdk.list_objects_v2(**scope, ContinuationToken=token)) == ["a0"]
        for overrides in (
            {"Bucket": other}, {"Delimiter": None}, {"MaxKeys": 2},
            {"Prefix": "a"}, {"StartAfter": "a"},
        ):
            request = {key: value for key, value in (scope | overrides).items() if value is not None}
            expect_error(lambda: sdk.list_objects_v2(**request, ContinuationToken=token), "InvalidArgument")
        # A plain XML request has a different scope from boto3's default URL encoding.
        raw(f"/{bucket}?list-type=2&delimiter=%2F&max-keys=1&continuation-token={token}", expected=400)
        tampered = token[:1] + ("A" if token[1] != "A" else "B") + token[2:]
        for invalid in ("", "q" * 1500, tampered):
            expect_error(lambda: sdk.list_objects_v2(**scope, ContinuationToken=invalid), "InvalidArgument")

        expect_error(lambda: sdk.list_objects_v2(Bucket="missing-bucket", MaxKeys=0), "NoSuchBucket")
        for invalid in (-1, 1001):
            expect_error(lambda: sdk.list_objects_v2(Bucket=bucket, MaxKeys=invalid), "InvalidArgument")
        expect_error(lambda: sdk.list_objects_v2(Bucket=bucket, FetchOwner=True), "NotImplemented")
        expect_error(lambda: sdk.list_objects_v2(Bucket=bucket, Delimiter="."), "NotImplemented")
        expect_error(lambda: sdk.list_objects_v2(Bucket=bucket, RequestPayer="requester"), "NotImplemented")
        expect_error(lambda: sdk.list_buckets(MaxBuckets=1), "NotImplemented")
        expect_error(lambda: client("wrong-secret").list_objects_v2(Bucket=bucket), "SignatureDoesNotMatch")
        expect_error(lambda: client("wrong-secret").list_buckets(), "SignatureDoesNotMatch")
        raw("/", expected=403, signed=False)
        raw(f"/{bucket}?list-type=2&unexpected=a", expected=501)
        raw(f"/{bucket}?list-type=2&prefix=a&prefix=b", expected=400)
        raw(f"/{bucket}/a?prefix=a", expected=501)

        namespace = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
        xml = raw(f"/{bucket}?list-type=2&prefix=space")
        assert xml.tag == f'{{{namespace["s3"]}}}ListBucketResult'
        assert xml.findtext("s3:Contents/s3:Key", namespaces=namespace) == special
        sdk.put_object(Bucket=bucket, Key=control, Body=b"")
        assert keys(sdk.list_objects_v2(Bucket=bucket, Prefix="control")) == [control]
        xml = raw(f"/{bucket}?list-type=2&prefix=control&encoding-type=url")
        assert xml.findtext("s3:Contents/s3:Key", namespaces=namespace) == "control%0D%01"
        raw(f"/{bucket}?list-type=2&prefix=control", expected=400)

        unicode_prefix = "\u00ff"
        longest_key = unicode_prefix + "x" * 1022
        following_key = unicode_prefix + "y"
        for key in (longest_key, following_key, "\u0100"):
            sdk.put_object(Bucket=bucket, Key=key, Body=b"")
        query = {"Bucket": bucket, "Prefix": unicode_prefix, "MaxKeys": 1}
        first_unicode = sdk.list_objects_v2(**query)
        assert keys(first_unicode) == [longest_key]
        second_unicode = sdk.list_objects_v2(**query, ContinuationToken=first_unicode["NextContinuationToken"])
        assert keys(second_unicode) == [following_key] and not second_unicode["IsTruncated"]
        expect_error(lambda: sdk.list_objects_v2(Bucket=bucket, Prefix=longest_key + "x"), "InvalidArgument")

        if aws:
            assert [item["Name"] for item in cli("s3api", "list-buckets")["Buckets"]] == [other, bucket]
            command = ("s3api", "list-objects-v2", "--bucket", bucket, "--prefix", "cli/", "--page-size", "1")
            assert keys(cli(*command)) == cli_keys
            partial = cli(*command, "--max-items", "2")
            assert keys(partial) == cli_keys[:2]
            assert keys(cli(*command, "--starting-token", partial["NextToken"])) == cli_keys[2:]
            listing = subprocess.run(
                [aws, "--no-cli-pager", "--endpoint-url", endpoint, "s3", "ls", f"s3://{bucket}/cli/",
                 "--page-size", "1"],
                env=env, check=True, stdout=subprocess.PIPE, text=True, timeout=30,
            )
            assert [line.split()[-1] for line in listing.stdout.splitlines()] == ["01", "02", "03"]

    with running_server(binary, root, port, env):
        assert keys(sdk.list_objects_v2(**scope, ContinuationToken=token)) == ["a0"]
    print("boto3: ListBuckets, ListObjectsV2, page size 1, XML and rejection checks passed")
    if aws:
        print("AWS CLI: s3api list-buckets, automatic pagination, next-token resume and s3 ls passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", help="path to the AWS CLI executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="strata-listing-") as directory:
        exercise(args.binary.resolve(), args.aws_cli, Path(directory))
