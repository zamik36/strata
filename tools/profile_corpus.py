"""Reproduce the discovery-phase frame size measurements using the profile binary."""

import gzip
import hashlib
import random
import subprocess
import sys
from pathlib import Path


GZIP_SHA256 = "b10d37d8cf7c0684dd4c30897cd07395150ec1dfe693e266294a7a6dd9d805a4"
FRAME_BYTES = 256 * 1024


def main(binary: Path) -> None:
    events = b"".join(
        f'{{"service":"ingest","site":{i % 23},"seq":{i},"status":200}}\n'.encode()
        for i in range(65_536)
    )
    compressed = (Path(__file__).parent / "fixtures/events-4096.jsonl.gz").read_bytes()
    if hashlib.sha256(compressed).hexdigest() != GZIP_SHA256:
        sys.exit("gzip fixture digest mismatch")
    if gzip.decompress(compressed) != b"".join(events.splitlines(keepends=True)[:4096]):
        sys.exit("gzip fixture content mismatch")
    noise = random.Random(42).randbytes(len(events))
    corpora = {
        "empty": b"",
        "event": events.splitlines(keepends=True)[0],
        "events": events,
        "events-4096.gz": compressed,
        "random": noise,
        "random-full-frame": noise[:FRAME_BYTES],
        "random-full-frame-plus-one": noise[:FRAME_BYTES + 1],
    }
    for name, payload in corpora.items():
        result = subprocess.run(
            [str(binary.resolve()), "-"], input=payload, stdout=subprocess.PIPE, check=True
        )
        digest = hashlib.sha256(payload).hexdigest()
        report = result.stdout.decode("ascii").strip()
        stats = dict(field.split("=") for field in report.split())
        expected_frames = (len(payload) + FRAME_BYTES - 1) // FRAME_BYTES
        if int(stats["frames"]) != expected_frames or int(stats["logical_bytes"]) != len(payload):
            sys.exit(f"{name}: wrong input counters: {report}")
        if name.startswith("random") or name in {"empty", "event"}:
            if int(stats["frame_bytes"]) != len(payload) + 41 * expected_frames:
                sys.exit(f"{name}: wrong raw frame size: {report}")
        print(f"{name} sha256={digest} {report}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python tools/profile_corpus.py <path-to-profile-binary>")
    main(Path(sys.argv[1]))
