"""Verify Strata listing through boto3 and AWS CLI, including a large legacy catalog."""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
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


def bucket_names(page):
    return [item["Name"] for item in page.get("Buckets", [])]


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
        AWS_PAGER="",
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

    def client(signing_secret, signing_access=access):
        return boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1", config=config,
            aws_access_key_id=signing_access, aws_secret_access_key=signing_secret,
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
            [aws, "--endpoint-url", endpoint, "--output", "json", *args],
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
        assert bucket_names(sdk.list_buckets()) == [other, bucket]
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
        bucket_page = sdk.list_buckets(MaxBuckets=1)
        assert bucket_names(bucket_page) == [other]
        bucket_token = bucket_page["ContinuationToken"]
        final_bucket_page = sdk.list_buckets(ContinuationToken=bucket_token)
        assert bucket_names(final_bucket_page) == [bucket]
        assert "ContinuationToken" not in final_bucket_page
        assert final_bucket_page["Owner"] == bucket_page["Owner"]
        assert bucket_names(sdk.list_buckets(ContinuationToken=bucket_token)) == [bucket]
        for invalid in (-1, 0, 10001):
            error = raw(f"/?max-buckets={invalid}", expected=400)
            assert error.findtext("Code") == "InvalidArgument"
        replacement = "A" if bucket_token[4] != "A" else "B"
        for invalid in ("", "!", "q" * 1025, bucket_token[:4] + replacement + bucket_token[5:]):
            expect_error(lambda: sdk.list_buckets(ContinuationToken=invalid), "InvalidArgument")
        expect_error(lambda: sdk.list_buckets(BucketRegion="us-west-2"), "InvalidArgument")
        for key in ("bucket-like", "bucket-like-next"):
            sdk.put_object(Bucket=other, Key=key, Body=payload)
        other_objects = {"Bucket": other, "Prefix": "bucket-like", "MaxKeys": 1}
        other_token = sdk.list_objects_v2(**other_objects)["NextContinuationToken"]
        expect_error(lambda: sdk.list_buckets(ContinuationToken=other_token), "InvalidArgument")
        expect_error(
            lambda: sdk.list_objects_v2(**other_objects, ContinuationToken=bucket_token),
            "InvalidArgument",
        )
        expect_error(lambda: client("wrong-secret").list_objects_v2(Bucket=bucket), "SignatureDoesNotMatch")
        expect_error(lambda: client("wrong-secret").list_buckets(), "SignatureDoesNotMatch")
        raw("/", expected=403, signed=False)
        raw("/?max-buckets=1&x-id=ListBuckets")
        raw("/?max-buckets=1&max-buckets=2", expected=400)
        raw("/?unexpected=a", expected=501)
        raw(f"/{bucket}?list-type=2&unexpected=a", expected=501)
        raw(f"/{bucket}?list-type=2&prefix=a&prefix=b", expected=400)
        raw(f"/{bucket}/a?prefix=a", expected=501)

        namespace = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
        xml = raw(f"/{bucket}?list-type=2&prefix=space")
        assert xml.tag == f'{{{namespace["s3"]}}}ListBucketResult'
        assert xml.findtext("s3:Contents/s3:Key", namespaces=namespace) == special

        cr_prefix = "carriage\r"
        cr_key = cr_prefix + "&\r\n&#13;"
        cr_group = cr_prefix + "z\r/"
        cr_start = cr_prefix + "!"
        def find_text(xml, path):
            return xml.findtext(path, namespaces=namespace)

        sdk.put_object(Bucket=bucket, Key=cr_group + "child", Body=payload)
        xml = raw(f"/{bucket}?list-type=2&prefix=carriage&delimiter=%2F")
        assert find_text(xml, "s3:CommonPrefixes/s3:Prefix") == cr_group
        sdk.put_object(Bucket=bucket, Key=cr_key, Body=payload)
        xml = raw(f"/{bucket}?list-type=2&prefix=carriage&max-keys=1")
        assert find_text(xml, "s3:Contents/s3:Key") == cr_key
        xml = raw(f"/{bucket}?list-type=2&prefix=carriage%0D&max-keys=0")
        assert find_text(xml, "s3:Prefix") == cr_prefix
        xml = raw(f"/{bucket}?list-type=2&start-after=carriage%0D%21&max-keys=0")
        assert find_text(xml, "s3:StartAfter") == cr_start

        cr_query = (
            f"/{bucket}?list-type=2&prefix=carriage%0D&start-after=carriage%0D%21"
            "&delimiter=%2F&max-keys=1"
        )
        xml = raw(cr_query)
        assert find_text(xml, "s3:Contents/s3:Key") == cr_key
        assert find_text(xml, "s3:Prefix") == cr_prefix
        assert find_text(xml, "s3:StartAfter") == cr_start
        assert find_text(xml, "s3:IsTruncated") == "true"
        cr_token = find_text(xml, "s3:NextContinuationToken")
        xml = raw(f"{cr_query}&continuation-token={cr_token}")
        assert find_text(xml, "s3:ContinuationToken") == cr_token
        assert find_text(xml, "s3:CommonPrefixes/s3:Prefix") == cr_group
        assert find_text(xml, "s3:IsTruncated") == "false"
        xml = raw(f"{cr_query}&encoding-type=url")
        assert find_text(xml, "s3:Contents/s3:Key") == "carriage%0D%26%0D%0A%26%2313%3B"
        assert find_text(xml, "s3:Prefix") == "carriage%0D"
        assert find_text(xml, "s3:StartAfter") == "carriage%0D%21"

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
            command = ("s3api", "list-objects-v2", "--bucket", bucket, "--prefix", "cli/", "--page-size", "1")
            assert keys(cli(*command)) == cli_keys
            partial = cli(*command, "--max-items", "2")
            assert keys(partial) == cli_keys[:2]
            assert keys(cli(*command, "--starting-token", partial["NextToken"])) == cli_keys[2:]
            listing = subprocess.run(
                [aws, "--endpoint-url", endpoint, "s3", "ls", f"s3://{bucket}/cli/",
                 "--page-size", "1"],
                env=env, check=True, stdout=subprocess.PIPE, text=True, timeout=30,
            )
            assert [line.split()[-1] for line in listing.stdout.splitlines()] == ["01", "02", "03"]

    legacy_names = [f"legacy-{index:04}" for index in range(1001)]
    expected_names = sorted([bucket, other, *legacy_names])
    # Seed v1 bucket rows directly while the server is stopped.
    with closing(sqlite3.connect(root / "catalog.sqlite3")) as catalog, catalog:
        catalog.executemany("INSERT INTO buckets (name) VALUES (?)",
                            ((name.encode(),) for name in reversed(legacy_names)))

    with running_server(binary, root, port, env):
        assert keys(sdk.list_objects_v2(**scope, ContinuationToken=token)) == ["a0"]
        assert bucket_names(sdk.list_buckets(ContinuationToken=bucket_token)) == expected_names[1:1001]
        default_pages = list(sdk.get_paginator("list_buckets").paginate())
        assert [bucket_names(page) for page in default_pages] == [expected_names[:1000], expected_names[1000:]]
        assert "ContinuationToken" in default_pages[0] and "ContinuationToken" not in default_pages[1]
        assert bucket_names(sdk.list_buckets(MaxBuckets=10000)) == expected_names
        bucket_scope = {"Prefix": "legacy-", "BucketRegion": "us-east-1"}
        pages = list(sdk.get_paginator("list_buckets").paginate(
            **bucket_scope, PaginationConfig={"PageSize": 250},
        ))
        assert [len(bucket_names(page)) for page in pages] == [250, 250, 250, 250, 1]
        assert [name for page in pages for name in bucket_names(page)] == legacy_names
        assert all(page["Prefix"] == "legacy-" for page in pages)
        scoped_token = pages[0]["ContinuationToken"]
        for changed in ({"Prefix": "legacy-0", "BucketRegion": "us-east-1"}, {"Prefix": "legacy-"}):
            expect_error(lambda: sdk.list_buckets(**changed, ContinuationToken=scoped_token), "InvalidArgument")
        if aws:
            command = ("s3api", "list-buckets")
            assert bucket_names(cli(*command)) == expected_names
            paginated = (*command, "--prefix", "legacy-", "--page-size", "250")
            partial = cli(*paginated, "--max-items", "251")
            assert bucket_names(partial) == legacy_names[:251]
            assert bucket_names(cli(*paginated, "--starting-token", partial["NextToken"])) == legacy_names[251:]

    for changed_access, changed_secret in ((access + "-other", secret), (access, secrets.token_urlsafe(32))):
        changed_env = env | {"AWS_ACCESS_KEY_ID": changed_access, "AWS_SECRET_ACCESS_KEY": changed_secret}
        changed_sdk = client(changed_secret, changed_access)
        with running_server(binary, root, port, changed_env):
            assert bucket_names(changed_sdk.list_buckets(**bucket_scope, MaxBuckets=1)) == legacy_names[:1]
            expect_error(
                lambda: changed_sdk.list_buckets(**bucket_scope, ContinuationToken=scoped_token),
                "InvalidArgument",
            )

    print("boto3: legacy ListBuckets pagination, token scope, ListObjectsV2 and XML passed")
    if aws:
        print("AWS CLI: s3api list-buckets, automatic pagination, next-token resume and s3 ls passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--aws-cli", help="path to the AWS CLI executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="strata-listing-") as directory:
        exercise(args.binary.resolve(), args.aws_cli, Path(directory))
