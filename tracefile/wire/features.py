"""Per-packet features.

Computed from a single packet plus its arrival gap, so the module can run
inline. Everything is normalised to 0..1 so plain logistic regression needs no
separate scaler.

Note: entropy and printable ratio only work on plaintext. Under TLS they are
constant for every packet and carry no signal -- see README "Limits".
"""

from __future__ import annotations

import math
from collections import Counter

FEATURE_NAMES = [
    "len_ratio",        # payload length / nominal chunk size
    "entropy_norm",     # Shannon entropy of payload / 8 bits
    "printable_ratio",  # fraction of printable/text bytes
    "gap_norm",         # inter-arrival gap / GAP_SCALE_MS
    "progress",         # (seq + 1) / total packets
    "checksum_ok",      # 1 when the payload matches its CRC32
]

LEN_SCALE = 1500.0
GAP_SCALE_MS = 50.0


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13)) / len(data)


def extract(payload, seq, total_packets, gap_ms, checksum_ok) -> list[float]:
    return [
        min(len(payload) / LEN_SCALE, 1.0),
        shannon_entropy(payload) / 8.0,
        printable_ratio(payload),
        min(max(gap_ms, 0.0) / GAP_SCALE_MS, 1.0),
        (seq + 1) / max(total_packets, 1),
        1.0 if checksum_ok else 0.0,
    ]


def explain(features: list[float]) -> str:
    len_ratio, ent, printable, gap, progress, ok = features
    return " ".join(
        [
            f"len={len_ratio * LEN_SCALE:.0f}B",
            f"H={ent * 8:.2f}",
            f"txt={printable:.2f}",
            f"gap={gap * GAP_SCALE_MS:.2f}ms",
            f"pos={progress:.2f}",
            "crc=ok" if ok >= 0.5 else "crc=FAIL",
        ]
    )