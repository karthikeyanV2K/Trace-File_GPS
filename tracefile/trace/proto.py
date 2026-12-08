"""Wire format for TRACE.

A traced stream is cut into chunks. Each chunk carries:

* identity      -- session, sequence number, total, file name
* content proof -- digest of the chunk itself, and the whole-file digest
* path proof    -- a hash-chained list of hops, where each entry includes the
                   hash of the previous entry, the hop name, its timestamp and
                   the digest of the bytes that hop forwarded.

Chain rule, per entry i::

    t_i = sha256(t_{i-1} | hop | ts | chunk_digest)[:16]

so a relayer cannot rewrite an earlier hop, reorder hops, drop one from the
middle, or replay a different chunk under the same chain -- the endpoint's root
hash covers all of it. Every hop still computes its own entry from what it
actually forwarded, so the chain is evidence, not a claim; signing it would add
who-wrote-it (see README, "Limits").
"""

from __future__ import annotations

import hashlib
import json
import time

# -- headers ---------------------------------------------------------------
SESSION = "X-Session"
SEQ = "X-Seq"
TOTAL = "X-Total"
NAME = "X-File-Name"
CHUNK_SHA = "X-Chunk-Sha256"
FILE_SHA = "X-File-Sha256"
TRACE = "X-Route-Trace"
ROOT = "X-Route-Root"
FINAL = "X-Final"

GENESIS = "0" * 16
DEFAULT_CHUNK = 4096
TRACE_SCALE = 1e9  # timestamps are sent in integer nanoseconds


def now_ns() -> int:
    return time.time_ns()


def link(prev: str, hop: str, ts_ns: int, chunk_digest: str) -> str:
    """The next chain hash, deterministically derived from what a hop saw."""
    material = f"{prev}|{hop}|{ts_ns}|{chunk_digest}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


def chunk_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def extend_chain(trace: list[dict], hop: str, data: bytes, ts_ns: int | None = None) -> list[dict]:
    """Append one link for `hop`, chained onto `trace`'s last hash."""
    ts = now_ns() if ts_ns is None else ts_ns
    prev = trace[-1]["hash"] if trace else GENESIS
    digest = chunk_digest(data)
    return [*trace, {"hop": hop, "ts": ts, "digest": digest, "hash": link(prev, hop, ts, digest)}]


def verify_chain(trace: list[dict], max_skew_s: float = 900.0) -> dict:
    """Re-derive the chain offline. Returns {valid, root, problems}.

    Checked: every link recomputes from its predecessor; the same chunk digest
    appears at every hop; timestamps do not go backwards and are not absurdly
    far in the future.
    """
    problems: list[str] = []
    prev = GENESIS
    first_digest = trace[0]["digest"] if trace else None
    last_ts = 0
    now = time.time_ns()

    for index, entry in enumerate(trace):
        expected = link(prev, entry["hop"], entry["ts"], entry["digest"])
        if expected != entry["hash"]:
            problems.append(f"hop {index} ({entry['hop']}): hash does not chain")
        if entry["digest"] != first_digest:
            problems.append(f"hop {index} ({entry['hop']}): different bytes than hop 0")
        if entry["ts"] < last_ts:
            problems.append(f"hop {index} ({entry['hop']}): timestamp moved backwards")
        if entry["ts"] - now > max_skew_s * 1e9:
            problems.append(f"hop {index} ({entry['hop']}): timestamp in the future")
        last_ts = max(last_ts, entry["ts"])
        prev = entry["hash"]

    return {"valid": not problems, "root": prev, "problems": problems}


# -- header (de)serialisation ---------------------------------------------
def encode_trace(trace: list[dict]) -> str:
    raw = json.dumps(trace, separators=(",", ":")).encode("utf-8")
    import base64

    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_trace(raw: str | None) -> list[dict]:
    import base64

    if not raw:
        return []
    pad = "=" * (-len(raw) % 4)
    try:
        value = json.loads(base64.urlsafe_b64decode(raw + pad).decode("utf-8"))
    except Exception:
        return []
    return value if isinstance(value, list) else []


def root_of(trace: list[dict]) -> str:
    return trace[-1]["hash"] if trace else GENESIS


def fmt_ms(ns: int) -> float:
    return round(ns / 1e6, 3)
