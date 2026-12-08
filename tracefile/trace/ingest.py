"""The ingest endpoint: the end of the route.

Reassembles chunks, verifies the whole-file digest, writes the file and returns
a receipt holding every chunk's hash-chained route. Nothing is written when the
digest does not match.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .proto import (
    CHUNK_SHA,
    FILE_SHA,
    FINAL,
    NAME,
    ROOT,
    SEQ,
    SESSION,
    TOTAL,
    TRACE,
    decode_trace,
    extend_chain,
    now_ns,
    root_of,
    verify_chain,
)


class Store:
    def __init__(self, outdir: str):
        self.outdir = outdir
        os.makedirs(outdir, exist_ok=True)
        self._sessions: dict[str, dict] = {}
        self._lock = threading.Lock()

    def add(self, sid, seq, total, name, digest, data, trace) -> dict:
        with self._lock:
            session = self._sessions.setdefault(
                sid, {"total": total, "name": name, "digest": digest, "chunks": {}}
            )
            session["chunks"][seq] = (data, trace)
            if len(session["chunks"]) < session["total"]:
                return {"status": "accepted", "received": len(session["chunks"]), "total": session["total"]}

            body = b"".join(session["chunks"][i][0] for i in range(session["total"]))
            actual = hashlib.sha256(body).hexdigest()
            verified = actual == session["digest"]

            path = os.path.join(self.outdir, session["name"])
            if verified:
                with open(path, "wb") as fh:
                    fh.write(body)

            chunks, route, chain_problems = [], [], []
            chain_problems.extend(self._arrival_problems(session))
            for i in range(session["total"]):
                payload, chunk_trace = session["chunks"][i]
                check = verify_chain(chunk_trace)
                chain_problems.extend(f"chunk {i}: {p}" for p in check["problems"])
                for entry in chunk_trace:
                    if entry["hop"] not in route:
                        route.append(entry["hop"])
                chunks.append(
                    {
                        "seq": i,
                        "bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest()[:16],
                        "root": root_of(chunk_trace),
                        "trace": chunk_trace,
                    }
                )

            receipt = {
                "status": "complete",
                "file": session["name"],
                "bytes": len(body),
                "route": route,
                "chunks": chunks,
                "route_valid": not chain_problems,
                "route_problems": chain_problems,
                "sha256": actual,
                "expected_sha256": session["digest"],
                "verified": verified,
                "written_to": path if verified else None,
            }
            del self._sessions[sid]
            return receipt

    @staticmethod
    def _arrival_problems(session: dict) -> list[str]:
        """Each hop's digest must equal the bytes that actually arrived."""
        problems = []
        for seq, (payload, trace) in session["chunks"].items():
            if trace and trace[-1]["digest"] != hashlib.sha256(payload).hexdigest()[:16]:
                problems.append(f"chunk {seq}: last hop saw different bytes than arrived")
        return problems


def make_handler(store: Store, name: str = "ingest"):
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
            self._reply(200, {"ok": True, "role": name, "outdir": self.server.outdir})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(length)

            arrived = self.headers.get(CHUNK_SHA)
            if arrived and arrived != hashlib.sha256(data).hexdigest()[:16]:
                self._reply(409, {"status": "error", "error": "chunk digest mismatch on arrival"})
                return

            trace = extend_chain(decode_trace(self.headers.get(TRACE)), name, data)
            try:
                result = store.add(
                    self.headers.get(SESSION, "session"),
                    int(self.headers.get(SEQ, "0")),
                    int(self.headers.get(TOTAL, "1")),
                    os.path.basename(self.headers.get(NAME, "received.bin")),
                    self.headers.get(FILE_SHA, ""),
                    data,
                    trace,
                )
            except Exception as exc:
                self._reply(400, {"status": "error", "error": str(exc)})
                return

            if result["status"] == "complete":
                result["root"] = root_of(trace)
            self._reply(200 if result["status"] == "complete" else 202, result)

        def log_message(self, *args):
            pass

    return Handler


class IngestServer(ThreadingHTTPServer):
    def __init__(self, addr, handler, outdir):
        super().__init__(addr, handler)
        self.outdir = outdir


def start_ingest(host: str = "127.0.0.1", port: int = 0, outdir: str = "received"):
    store = Store(outdir)
    server = IngestServer((host, port), make_handler(store), os.path.abspath(outdir))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://{host}:{server.server_address[1]}/upload"


def serve_forever(host: str, port: int, outdir: str) -> None:
    store = Store(outdir)
    server = IngestServer((host, port), make_handler(store), os.path.abspath(outdir))
    print(f"tracefile ingest on http://{host}:{server.server_address[1]}/upload", flush=True)
    print(f"files land in: {os.path.abspath(outdir)}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped", flush=True)
    finally:
        server.server_close()
