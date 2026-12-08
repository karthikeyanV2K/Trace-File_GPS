"""A relay hop.

Accepts a chunk, verifies the digest it was promised, appends its own link to
the hash chain, forwards downstream and returns whatever came back. A relay that
*changes* the bytes will produce a chain whose last digest disagrees with what
arrived -- which the endpoint reports.
"""

from __future__ import annotations

import hashlib
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .proto import CHUNK_SHA, TRACE, decode_trace, encode_trace, extend_chain, root_of

_DROP = {"host", "content-length", "connection", "accept-encoding"}


def make_handler(name: str, next_url: str, log: list, lock: threading.Lock):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def _reply(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._reply(200, {"ok": True, "role": name, "next": next_url})

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))

            promised = self.headers.get(CHUNK_SHA)
            actual = hashlib.sha256(body).hexdigest()[:16]
            if promised and promised != actual:
                with lock:
                    log.append({"hop": name, "seq": self.headers.get("X-Seq"), "error": "digest mismatch"})
                self._reply(409, {"status": "error", "hop": name, "error": "chunk digest mismatch"})
                return

            trace = extend_chain(decode_trace(self.headers.get(TRACE)), name, body)
            headers = {k: v for k, v in self.headers.items() if k.lower() not in _DROP}
            headers[TRACE] = encode_trace(trace)
            headers[CHUNK_SHA] = actual

            request = urllib.request.Request(next_url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    payload, code = response.read(), response.status
            except urllib.error.HTTPError as exc:
                payload, code = exc.read(), exc.code
            except Exception as exc:
                payload = json.dumps({"status": "error", "hop": name, "error": str(exc)}).encode()
                code = 502

            with lock:
                log.append(
                    {"hop": name, "seq": self.headers.get("X-Seq"), "bytes": len(body), "downstream": code}
                )

            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    return Handler


def start_relay(name: str, next_url: str):
    log: list[dict] = []
    lock = threading.Lock()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(name, next_url, log, lock))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/forward", log


def build_chain(hops: int, ingest_url: str):
    """relay-1..relay-N in front of the endpoint, built back to front."""
    servers, logs, next_url = [], {}, ingest_url
    for index in range(hops, 0, -1):
        name = f"relay-{index}"
        server, url, log = start_relay(name, next_url)
        servers.append(server)
        logs[name] = log
        next_url = url
    return next_url, servers, logs


def relay_route(logs: dict) -> list[str]:
    return sorted(logs, key=lambda n: int(n.split("-")[1]))
