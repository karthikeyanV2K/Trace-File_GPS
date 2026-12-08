"""Wire format for TRANSFER.

A file is opened, fingerprinted and cut into fixed-size payloads. Each packet
carries enough header for the wire module to score it *without* reassembling
the file.

Header (32 bytes): magic, version, type, session, seq, total, payload length,
send time in ns, CRC32 of the payload. The CRC travels in the header and is
never recomputed on unpack -- recomputing would hide corruption.
"""

from __future__ import annotations

import struct
import zlib

MAGIC = b"TF"
VERSION = 1

DATA = 0
SIGNAL = 1
HELLO = 2
FIN = 3

TYPE_NAMES = {DATA: "DATA", SIGNAL: "SIGNAL", HELLO: "HELLO", FIN: "FIN"}

HEADER = struct.Struct("!2sBB4sIIIQI")
HEADER_SIZE = HEADER.size
CRC_OFFSET = HEADER_SIZE - 4
MAX_PAYLOAD = 8192


def checksum(payload: bytes) -> int:
    return zlib.crc32(payload) & 0xFFFFFFFF


class Packet:
    __slots__ = ("msg_type", "session", "seq", "total", "payload", "sent_ns", "crc")

    def __init__(self, msg_type, session, seq, total, payload=b"", sent_ns=0, crc=None):
        if len(session) != 4:
            raise ValueError("session must be exactly 4 bytes")
        if len(payload) > MAX_PAYLOAD:
            raise ValueError(f"payload too large: {len(payload)} > {MAX_PAYLOAD}")
        self.msg_type = msg_type
        self.session = session
        self.seq = seq
        self.total = total
        self.payload = payload
        self.sent_ns = sent_ns
        self.crc = checksum(payload) if crc is None else crc

    @property
    def size(self) -> int:
        return HEADER_SIZE + len(self.payload)

    def pack(self) -> bytes:
        return (
            HEADER.pack(
                MAGIC, VERSION, self.msg_type, self.session, self.seq,
                self.total, len(self.payload), self.sent_ns, self.crc,
            )
            + self.payload
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "Packet":
        if len(raw) < HEADER_SIZE:
            raise ValueError("short packet")
        magic, version, msg_type, session, seq, total, plen, sent_ns, crc = HEADER.unpack_from(raw)
        if magic != MAGIC:
            raise ValueError("bad magic")
        if version != VERSION:
            raise ValueError(f"unsupported version {version}")
        if len(raw) != HEADER_SIZE + plen:
            raise ValueError("payload length mismatch")
        return cls(msg_type, session, seq, total, raw[HEADER_SIZE:], sent_ns, crc)

    def __repr__(self):
        return f"Packet({TYPE_NAMES.get(self.msg_type, self.msg_type)} seq={self.seq}/{self.total} len={len(self.payload)})"