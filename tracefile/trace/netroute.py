"""Real network route discovery without root.

UDP probes with increasing IP TTL; ICMP errors are read off the socket error
queue (IP_RECVERR), which Linux allows unprivileged. Falls back to
`ip route get` for the local next hop, plus a TCP connect to prove the endpoint
is reachable when the path filters ICMP.
"""

from __future__ import annotations

import re
import shutil
import socket
import struct
import subprocess
import time

IP_RECVERR = getattr(socket, "IP_RECVERR", 11)
MSG_ERRQUEUE = getattr(socket, "MSG_ERRQUEUE", 0x2000)
ICMP_TIME_EXCEEDED = 11
ICMP_DEST_UNREACH = 3
ICMP_PORT_UNREACH = 3

_ERR = struct.Struct("IBBBBII")


def _icmp_error(ancdata):
    for level, ctype, cdata in ancdata:
        if level == socket.IPPROTO_IP and ctype == IP_RECVERR and len(cdata) >= 16:
            errno, origin, itype, icode, _pad, info, _data = _ERR.unpack(cdata[:16])
            return {"errno": errno, "type": itype, "code": icode}
    return None


def _probe(dest: str, ttl: int, port: int, timeout: float):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        sock.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
        started = time.perf_counter()
        sock.sendto(b"tracefile-probe", (dest, port))
        deadline = started + timeout
        while time.perf_counter() < deadline:
            sock.settimeout(max(0.01, deadline - time.perf_counter()))
            try:
                _data, anc, _flags, addr = sock.recvmsg(1024, 1024, MSG_ERRQUEUE)
            except (socket.timeout, BlockingIOError, InterruptedError):
                return {"addr": None, "rtt_ms": None, "state": "timeout"}
            except OSError as exc:
                if exc.errno in (11, 35):
                    return {"addr": None, "rtt_ms": None, "state": "timeout"}
                raise
            info = _icmp_error(anc)
            if info is None:
                continue
            hop = addr[0] if addr else None
            rtt = (time.perf_counter() - started) * 1000.0
            if info["type"] == ICMP_TIME_EXCEEDED:
                return {"addr": hop, "rtt_ms": rtt, "state": "hop"}
            if info["type"] == ICMP_DEST_UNREACH:
                state = "endpoint" if info["code"] == ICMP_PORT_UNREACH else "unreachable"
                return {"addr": hop, "rtt_ms": rtt, "state": state}
    finally:
        sock.close()
    return {"addr": None, "rtt_ms": None, "state": "timeout"}


def local_route(host: str) -> dict:
    if not shutil.which("ip"):
        return {}
    try:
        out = subprocess.run(["ip", "route", "get", host], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return {}
    via = re.search(r"\bvia (\S+)", out)
    dev = re.search(r"\bdev (\S+)", out)
    src = re.search(r"\bsrc (\S+)", out)
    return {
        "next_hop": via.group(1) if via else None,
        "device": dev.group(1) if dev else None,
        "source": src.group(1) if src else None,
    }


def icmp_echo(host: str, count: int = 2, timeout: float = 2.0) -> dict:
    """ICMP echo RTT to `host`. Independent of the TTL-error path above."""
    import shutil
    if not shutil.which("ping"):
        return {"available": False}
    try:
        out = subprocess.run(
            ["ping", "-c", str(count), "-W", str(int(timeout)), host],
            capture_output=True, text=True, timeout=timeout * count + 3,
        ).stdout
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc)}
    match = re.search(r"min/avg/max/(?:mdev|stddev)\s*=\s*[\d.]+/([\d.]+)/", out)
    received = re.search(r"(\d+)\s+received", out)
    return {
        "available": True,
        "received": int(received.group(1)) if received else 0,
        "avg_ms": float(match.group(1)) if match else None,
    }


def trace(host: str, port: int = 33434, max_hops: int = 20, timeout: float = 1.0,
          probes: int = 2, patient: bool = False):
    try:
        dest = socket.gethostbyname(host)
    except OSError as exc:
        return {"host": host, "error": f"cannot resolve: {exc}", "hops": []}

    hops, silent = [], 0
    for ttl in range(1, max_hops + 1):
        results = [_probe(dest, ttl, port + ttl, timeout) for _ in range(probes)]
        reached = [r for r in results if r["addr"]]
        rtts = [r["rtt_ms"] for r in results if r["rtt_ms"] is not None]
        entry = {
            "ttl": ttl,
            "addr": reached[0]["addr"] if reached else None,
            "rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
            "state": results[0]["state"],
        }
        hops.append(entry)
        silent = silent + 1 if entry["addr"] is None else 0
        if entry["state"] in ("endpoint", "unreachable"):
            break
        # In a filtered environment the first few hops may be silent. Only give
        # up early when we have already seen at least one hop; otherwise keep
        # probing the whole range so a distant endpoint can still be reached.
        if silent >= 3 and (not patient or any(h.get("addr") for h in hops)):
            break

    return {"host": host, "dest": dest, "hops": hops, "local": local_route(dest)}


def tcp_probe(host: str, port: int = 443, timeout: float = 2.0) -> dict:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"ok": True, "rtt_ms": round((time.perf_counter() - started) * 1000.0, 2)}
    except OSError as exc:
        return {"ok": False, "error": type(exc).__name__}
