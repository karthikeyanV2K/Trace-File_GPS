"""receipt.json in, verdict out -- no network, no trust in the server.

    python3 -m tracefile verify receipt.json

Two receipt kinds are accepted: a TRAIL receipt from `send` (hash-chained
application hops) and an ATTEST receipt from `attest` (third-party digests).
"""

from __future__ import annotations

import json
import sys

from .attest import SCHEMA as ATTEST_SCHEMA
from .attest import check_attest
from .proto import verify_chain


def check(receipt: dict) -> dict:
    problems: list[str] = []
    chunks = receipt.get("chunks", [])
    route = receipt.get("route", [])

    if not chunks:
        problems.append("receipt has no chunks")

    roots: set[str] = set()
    for chunk in chunks:
        trace = chunk.get("trace", [])
        if not trace:
            problems.append(f"chunk {chunk.get('seq')}: empty trace, bytes are unattributable")
            continue
        result = verify_chain(trace)
        problems.extend(f"chunk {chunk.get('seq')}: {p}" for p in result["problems"])
        if chunk.get("root") and chunk["root"] != result["root"]:
            problems.append(f"chunk {chunk.get('seq')}: root in receipt does not match its trace")
        roots.add(result["root"])

    if receipt.get("route_valid") is False:
        problems.append("endpoint reported a route problem")
    if receipt.get("verified") is not True:
        problems.append("endpoint did not verify the whole-file digest")

    if route:
        if route[0] != "source":
            problems.append("route does not start at the source")
        if not route[-1].startswith("ingest"):
            problems.append("route does not end at an ingest endpoint")
        hops = [entry["hop"] for chunk in chunks for entry in chunk.get("trace", [])]
        if hops and route != list(dict.fromkeys(hops)):
            problems.append("route list disagrees with the per-chunk traces")

    return {
        "file": receipt.get("file"),
        "bytes": receipt.get("bytes"),
        "route": " -> ".join(route),
        "chunks": len(chunks),
        "distinct_chunk_roots": len(roots),
        "valid": not problems,
        "problems": problems,
    }


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: python3 -m tracefile verify RECEIPT.json", file=sys.stderr)
        return 2
    try:
        with open(args[0], "r", encoding="utf-8") as fh:
            receipt = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read receipt: {exc}", file=sys.stderr)
        return 2

    if receipt.get("kind") == ATTEST_SCHEMA:
        result = check_attest(receipt)
        print(f"file     : {result['file']}")
        print(f"bytes    : {result['bytes']}")
        print(f"sha256   : {result['sha256']}")
        print(f"service  : {result['service']}")
        print(f"object   : {result['url']}")
        print(f"claims   : {result['proven']}/{result['total_claims']} earned")
        print(f"verdict  : {'VALID' if result['valid'] else 'INVALID'}")
        for problem in result["problems"]:
            print(f"  ! {problem}")
        return 0 if result["valid"] else 1

    result = check(receipt)
    print(f"file     : {result['file']}")
    print(f"bytes    : {result['bytes']}")
    print(f"chunks   : {result['chunks']} ({result['distinct_chunk_roots']} distinct roots)")
    print(f"route    : {result['route']}")
    print(f"verdict  : {'VALID' if result['valid'] else 'INVALID'}")
    for problem in result["problems"]:
        print(f"  ! {problem}")
    return 0 if result["valid"] else 1