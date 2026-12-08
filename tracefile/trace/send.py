"""Sender: cut a file into chunks and push them along the route."""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
import uuid

from .proto import (
    CHUNK_SHA,
    DEFAULT_CHUNK,
    FILE_SHA,
    FINAL,
    GENESIS,
    NAME,
    SEQ,
    SESSION,
    TOTAL,
    TRACE,
    encode_trace,
    extend_chain,
    fmt_ms,
    root_of,
)


def _post(url, body, headers, timeout):
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return exc.code, {"status": "error", "error": raw[:200].decode("utf-8", "replace")}


def send_file(path: str, entry_url: str, chunk_size: int = DEFAULT_CHUNK, timeout: float = 30.0,
              stream: bytes | None = None) -> dict:
    """Send `path`, or the in-memory bytes in `stream` (labelled by `path`)."""
    if stream is None:
        with open(path, "rb") as fh:
            payload = fh.read()
    else:
        payload = stream

    digest = hashlib.sha256(payload).hexdigest()
    name = os.path.basename(path)
    session = uuid.uuid4().hex[:12]
    chunks = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)] or [b""]
    total = len(chunks)

    rows, receipt, started = [], None, time.perf_counter()
    for seq, chunk in enumerate(chunks):
        trace = extend_chain([], "source", chunk)
        headers = {
            "Content-Type": "application/octet-stream",
            SESSION: session,
            SEQ: str(seq),
            TOTAL: str(total),
            FINAL: "1" if seq == total - 1 else "0",
            NAME: name,
            FILE_SHA: digest,
            CHUNK_SHA: trace[-1]["digest"],
            TRACE: encode_trace(trace),
        }
        sent = time.perf_counter()
        code, body = _post(entry_url, chunk, headers, timeout)
        rtt = (time.perf_counter() - sent) * 1000.0
        if code >= 400:
            raise RuntimeError(f"chunk {seq} rejected by {entry_url}: {body}")
        if body.get("status") == "complete":
            receipt = body
        rows.append({"seq": seq, "bytes": len(chunk), "rtt_ms": round(rtt, 2), "code": code})

    return {
        "file": name,
        "bytes": len(payload),
        "chunks": total,
        "sha256": digest,
        "entry": entry_url,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "rows": rows,
        "receipt": receipt,
    }


def hop_latencies(receipt: dict) -> list[dict]:
    """Mean forwarding delay per hop, derived from the receipt's traces."""
    if not receipt:
        return []
    per_hop: dict[str, list[float]] = {}
    order: list[str] = []
    for chunk in receipt.get("chunks", []):
        trace = chunk.get("trace", [])
        for index, entry in enumerate(trace):
            hop = entry["hop"]
            if hop not in per_hop:
                per_hop[hop] = []
                order.append(hop)
            if index + 1 < len(trace):
                gap = trace[index + 1]["ts"] - entry["ts"]
                if gap >= 0:
                    per_hop[hop].append(fmt_ms(gap))
    return [
        {
            "hop": hop,
            "avg_ms": round(sum(per_hop[hop]) / len(per_hop[hop]), 3) if per_hop[hop] else None,
            "samples": len(per_hop[hop]),
        }
        for hop in order
    ]
