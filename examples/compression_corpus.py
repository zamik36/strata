"""Generate the six synthetic objects for the compression_cpu example."""

import gzip
import hashlib
import random
import shutil
import sys
from pathlib import Path


LONG_BYTES = 16 * 1024 * 1024 + 17


def event(i, suffix=""):
    return (
        f'{{"service":"ingest","site":{i % 23},"seq":{i},"status":200{suffix}}}\n'
    ).encode()


def main(output):
    output.mkdir(parents=True, exist_ok=True)
    fixture = Path(__file__).resolve().parents[1] / "tools/fixtures/events-4096.jsonl.gz"
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == (
        "b10d37d8cf7c0684dd4c30897cd07395150ec1dfe693e266294a7a6dd9d805a4"
    )
    shutil.copyfile(fixture, output / "short.gz")
    (output / "short.jsonl").write_bytes(b"".join(event(i) for i in range(300)))
    with (output / "long.jsonl").open("wb") as stream:
        i = 0
        while stream.tell() < LONG_BYTES:
            stream.write(event(i))
            i += 1

    noise = random.Random(42).randbytes(LONG_BYTES)
    (output / "long.noise").write_bytes(noise)
    (output / "short.noise").write_bytes(noise[: 16 * 1024])

    tokens = random.Random(43)
    with (output / "long.gz").open("wb") as stream:
        with gzip.GzipFile(filename="", fileobj=stream, mode="wb", compresslevel=6, mtime=0) as archive:
            for i in range(150_000):
                archive.write(event(i, f',"token":"{tokens.randbytes(128).hex()}"'))

    for path in sorted(output.iterdir()):
        print(path.name, path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    main(Path(sys.argv[1]))
