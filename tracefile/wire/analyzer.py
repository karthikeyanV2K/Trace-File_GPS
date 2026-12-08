"""The on-wire module.

For every DATA packet: parse the header, recompute the CRC (integrity is
deterministic and overrides the model), extract features, ask the model for
P(anomaly), then send a SIGNAL packet back to the source address.

That last step is the research hook: the sender is not a passive receiver, it
is an actuator reacting to per-packet verdicts.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections import Counter
from dataclasses import dataclass, field

from .features import explain, extract
from .model import DEFAULT_PATH, TinyModel, load_or_train
from .packet import DATA, FIN, HELLO, SIGNAL, Packet, checksum


@dataclass
class TraceRecord:
    seq: int
    total: int
    size: int
    features: list[float]
    score: float
    verdict: str
    reason: str
    gap_ms: float


@dataclass
class Analyzer:
    host: str = "127.0.0.1"
    port: int = 9999
    model_path: str = str(DEFAULT_PATH)
    threshold: float | None = None
    verbose: bool = True

    trace: list[TraceRecord] = field(default_factory=list)
    stats: Counter = field(default_factory=Counter)

    def __post_init__(self):
        self.model: TinyModel = load_or_train(self.model_path, verbose=self.verbose)
        if self.threshold is not None:
            self.model.threshold = self.threshold
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.2)
        self.host, self.port = self.sock.getsockname()
        self._last_seen: dict[bytes, int] = {}
        self._stop = threading.Event()
        self._thread = None

    @property
    def address(self):
        return self.host, self.port

    def start(self):
        self._thread = threading.Thread(target=self.serve, name="tracefile-wire", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def serve(self, duration: float | None = None):
        deadline = None if duration is None else time.monotonic() + duration
        while not self._stop.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                break
            try:
                raw, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.handle(raw, addr)

    def handle(self, raw: bytes, addr):
        try:
            pkt = Packet.unpack(raw)
        except ValueError:
            self.stats["malformed"] += 1
            return

        if pkt.msg_type == HELLO:
            self._reply(pkt, addr, {"verdict": "hello", "action": "accept", "reason": "session opened"})
            return

        if pkt.msg_type == FIN:
            self._reply(pkt, addr, {
                "verdict": "done", "action": "closed",
                "reason": "transfer complete", "stats": dict(self.stats),
            })
            return

        if pkt.msg_type != DATA:
            self.stats["ignored"] += 1
            return

        now = time.monotonic_ns()
        prev = self._last_seen.get(pkt.session, now)
        self._last_seen[pkt.session] = now
        gap_ms = (now - prev) / 1e6

        ok = checksum(pkt.payload) == pkt.crc
        feats = extract(pkt.payload, pkt.seq, pkt.total, gap_ms, ok)
        verdict, score = self.model.verdict(feats)
        reason = self._reason(feats, ok)
        if not ok:
            verdict, reason = "alert", "checksum mismatch"
        elif verdict == "alert" and reason == "nominal":
            reason = "model anomaly"

        self.stats["data"] += 1
        self.stats[verdict] += 1
        self.trace.append(TraceRecord(pkt.seq, pkt.total, len(pkt.payload), feats, score, verdict, reason, gap_ms))

        if self.verbose:
            print(
                f"[wire ] seq={pkt.seq:<3d} len={len(pkt.payload):<5d} "
                f"score={score:.3f} -> {verdict:<7s} {reason}"
            )

        self._reply(pkt, addr, {
            "seq": pkt.seq,
            "verdict": verdict,
            "score": round(score, 4),
            "reason": reason,
            "action": "forward" if verdict == "forward" else "quarantine",
        })

    @staticmethod
    def _reason(feats, checksum_ok: bool) -> str:
        len_ratio, ent, printable, gap, progress, _ = feats
        if not checksum_ok:
            return "checksum mismatch"
        if ent > 0.92 and printable < 0.35:
            return "high-entropy payload"
        if gap > 0.6:
            return "flow stall"
        if len_ratio < 0.5 and progress < 0.9:
            return "truncated payload"
        return "nominal"

    def _reply(self, pkt, addr, body):
        signal = Packet(
            SIGNAL, pkt.session, pkt.seq, pkt.total,
            json.dumps(body, separators=(",", ":")).encode(), time.monotonic_ns(),
        )
        try:
            self.sock.sendto(signal.pack(), addr)
            self.stats["signals_out"] += 1
        except OSError:
            self.stats["signal_errors"] += 1

    def table(self) -> str:
        if not self.trace:
            return "(no packets seen)"
        rows = [f"{'seq':>4} {'bytes':>6} {'entropy':>8} {'txt':>5} {'gap_ms':>7} {'score':>6}  {'verdict':<7} reason"]
        rows.append("-" * 78)
        for rec in self.trace:
            _, ent, printable, gap, _, _ok = rec.features
            rows.append(
                f"{rec.seq:>4} {rec.size:>6} {ent * 8:>8.2f} {printable:>5.2f} "
                f"{rec.gap_ms:>7.2f} {rec.score:>6.3f}  {rec.verdict:<7} {rec.reason}"
            )
        return "\n".join(rows)