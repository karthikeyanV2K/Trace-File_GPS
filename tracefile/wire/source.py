"""The source: opens a file, runs the open action, packetises, sends, then acts
on the signals the wire module sends back.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .packet import DATA, FIN, HEADER_SIZE, HELLO, SIGNAL, Packet

SECRET_EXT = {".key", ".pem", ".env", ".p12", ".pfx", ".kdbx"}
DOC_EXT = {".pdf", ".doc", ".docx", ".odt", ".rtf"}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff"}
TEXT_EXT = {".txt", ".md", ".csv", ".json", ".log", ".xml", ".yaml", ".yml", ".py", ".js", ".html"}


@dataclass
class OpenEvent:
    """What the open hook decided before a single byte went on the wire."""

    path: str
    name: str
    size: int
    sha256: str
    sensitivity: str
    action: str
    opened_at: str

    @property
    def file_id(self) -> str:
        return self.sha256[:8].upper()


def open_action(path: str | Path) -> OpenEvent:
    p = Path(path)
    data = p.read_bytes()
    ext = p.suffix.lower()
    if ext in SECRET_EXT:
        sensitivity = "secret"
    elif ext in DOC_EXT:
        sensitivity = "document"
    elif ext in IMAGE_EXT:
        sensitivity = "image"
    elif ext in TEXT_EXT:
        sensitivity = "text"
    else:
        sensitivity = "binary"

    action = "fingerprint->chunk->trace+audit" if sensitivity == "secret" else "fingerprint->chunk->trace"
    return OpenEvent(
        path=str(p),
        name=p.name,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        sensitivity=sensitivity,
        action=action,
        opened_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


@dataclass
class TransferReport:
    event: OpenEvent
    peer: tuple[str, int]
    chunk_size: int
    packets: int
    bytes_sent: int
    signals: list[dict] = field(default_factory=list)
    injected: list = field(default_factory=list)
    resent: list[int] = field(default_factory=list)
    recovered: list[int] = field(default_factory=list)
    elapsed_ms: float = 0.0

    @property
    def alerts(self) -> list[dict]:
        return [s for s in self.signals if s.get("verdict") == "alert"]

    @property
    def forwarded(self) -> int:
        return sum(1 for s in self.signals if s.get("verdict") == "forward")

    def summary(self) -> str:
        alert_seqs = sorted({s.get("seq") for s in self.alerts if "seq" in s})
        lines = [
            f"file        : {self.event.name} ({self.event.size} B, {self.event.sensitivity})",
            f"file id     : {self.event.file_id}  sha256={self.event.sha256[:16]}...",
            f"open action : {self.event.action}",
            f"peer        : {self.peer[0]}:{self.peer[1]}",
            f"transport   : {self.packets} packets x {self.chunk_size} B, {self.bytes_sent} B payload",
            f"signals     : {len(self.signals)} received ({self.forwarded} forward, {len(self.alerts)} alert)",
            f"alerted seq : {alert_seqs or 'none'}",
            f"resent      : {self.resent or 'none'}",
            f"recovered   : {self.recovered or 'none'}",
            f"elapsed     : {self.elapsed_ms:.1f} ms",
        ]
        if self.injected:
            lines.append(f"injected    : {self.injected} (test anomalies on the wire)")
        return "\n".join(f"  {line}" for line in lines)


class Source:
    def __init__(self, peer=("127.0.0.1", 9999), chunk_size=1200, delay_ms=2.0,
                 signal_timeout=3.0, resend=True, verbose=True):
        self.peer = peer
        self.chunk_size = chunk_size
        self.delay_ms = delay_ms
        self.signal_timeout = signal_timeout
        self.resend = resend
        self.verbose = verbose
        self.session = os.urandom(4)

    def _data_packet(self, seq, total, payload):
        return Packet(DATA, self.session, seq, total, payload, time.monotonic_ns())

    def _anomalous(self, pkt: Packet, kind: str) -> bytes:
        """Damage a packet in flight, to exercise the alert path.

        corrupt  : flip a payload byte, keep the old CRC -> integrity alert
        random   : high-entropy payload with a *valid* CRC -> model-only alert
        truncate : drop payload bytes, header still claims the old length -> malformed
        """
        payload = pkt.payload
        if kind == "corrupt":
            data = bytearray(payload)
            data[-1] ^= 0xFF
            return Packet(DATA, self.session, pkt.seq, pkt.total, bytes(data), pkt.sent_ns, crc=pkt.crc).pack()
        if kind == "random":
            return Packet(DATA, self.session, pkt.seq, pkt.total, os.urandom(len(payload)), pkt.sent_ns).pack()
        if kind == "truncate":
            return pkt.pack()[: HEADER_SIZE + max(1, len(payload) // 4)]
        raise ValueError(f"unknown anomaly kind: {kind}")

    def _collect(self, sock, window, until=None):
        out, seen_forward = [], set()
        deadline = time.monotonic() + window
        while time.monotonic() < deadline:
            try:
                raw, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            try:
                pkt = Packet.unpack(raw)
            except ValueError:
                continue
            if pkt.msg_type != SIGNAL:
                continue
            try:
                out.append(json.loads(pkt.payload))
            except json.JSONDecodeError:
                continue
            last = out[-1] if out else {}
            if last.get("action") == "closed":
                break
            if last.get("verdict") == "forward" and "seq" in last:
                seen_forward.add(last["seq"])
            if until and until <= seen_forward:
                break
        return out

    def send_file(self, path, anomalies=()) -> TransferReport:
        event = open_action(path)
        data = Path(path).read_bytes()
        chunks = [data[i : i + self.chunk_size] for i in range(0, len(data), self.chunk_size)] or [b""]
        total = len(chunks)
        anomaly_map = dict(anomalies)

        if self.verbose:
            print(f"[open ] {event.name} {event.size} B  id={event.file_id}  tag={event.sensitivity}")
            print(f"[open ] action: {event.action}")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.1)
        started = time.monotonic()

        hello = Packet(HELLO, self.session, 0, 1, json.dumps({
            "file_id": event.file_id, "name": event.name, "size": event.size,
            "sha256": event.sha256, "sensitivity": event.sensitivity, "chunks": total,
        }, separators=(",", ":")).encode(), time.monotonic_ns())
        sock.sendto(hello.pack(), self.peer)

        sent_payload = 0
        for seq, chunk in enumerate(chunks):
            pkt = self._data_packet(seq, total, chunk)
            raw = self._anomalous(pkt, anomaly_map[seq]) if seq in anomaly_map else pkt.pack()
            sock.sendto(raw, self.peer)
            sent_payload += len(chunk)
            if self.delay_ms:
                time.sleep(self.delay_ms / 1000.0)

        sock.sendto(Packet(FIN, self.session, total - 1, total, b"", time.monotonic_ns()).pack(), self.peer)
        signals = self._collect(sock, self.signal_timeout)

        report = TransferReport(
            event=event, peer=self.peer, chunk_size=self.chunk_size,
            packets=total, bytes_sent=sent_payload, signals=signals,
            injected=sorted(anomaly_map.items()),
        )

        alert_seqs = sorted({s.get("seq") for s in signals if s.get("verdict") == "alert" and "seq" in s})
        if self.resend and alert_seqs:
            for seq in alert_seqs:
                if seq >= total:
                    continue
                sock.sendto(self._data_packet(seq, total, chunks[seq]).pack(), self.peer)
                report.resent.append(seq)
                if self.delay_ms:
                    time.sleep(self.delay_ms / 1000.0)
            if report.resent:
                fresh = self._collect(sock, min(self.signal_timeout, 1.5), until=set(report.resent))
                report.signals.extend(fresh)
                report.recovered = sorted({
                    s.get("seq") for s in fresh
                    if s.get("verdict") == "forward" and s.get("seq") in report.resent
                })

        report.elapsed_ms = (time.monotonic() - started) * 1000.0
        sock.close()
        return report