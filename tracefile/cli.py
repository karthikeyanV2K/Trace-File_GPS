"""One command line for both halves.

    send     TRACE: file -> relays -> ingest, route + receipt
    serve    TRACE: run an ingest endpoint
    trace    TRACE: real network path to a host
    attest   TRACE: prove a file reached a third-party host
    verify   TRACE: check a receipt offline
    demo     TRANSFER: wire module + source in one process
    analyze  TRANSFER: run only the wire module
    wire     TRANSFER: send a file to a running wire module
    train    TRANSFER: train and save the model
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .trace import attest as attest_mod
from .trace import netroute
from .trace.ingest import serve_forever, start_ingest
from .trace.proto import DEFAULT_CHUNK
from .trace.relay import build_chain, relay_route
from .trace.send import hop_latencies, send_file
from .trace.verify import main as verify_main
from .wire.analyzer import Analyzer
from .wire.model import DEFAULT_PATH
from .wire.source import Source
from .wire.train import train_model

SAMPLE = (
    "tracefile research asset.\n"
    "This file exists to be opened, fingerprinted, packetised and traced.\n"
    "Each packet carries its own header, so the wire module can score it inline\n"
    "and signal the source back.\n"
)


def _sample_file(path: Path) -> Path:
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(SAMPLE * 40, encoding="utf-8")
    print(f"[demo ] created sample file {path} ({path.stat().st_size} B)")
    return path


def _fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n / (1024 * 1024):.2f} MiB"


# -- TRACE commands --------------------------------------------------------
def _print_route(receipt: dict, entry_url: str, endpoint_url: str) -> None:
    latencies = hop_latencies(receipt)
    if not latencies:
        print("  (no route trace returned)")
        return
    print("  " + "  ->  ".join(item["hop"] for item in latencies))
    delays = [
        f"{item['avg_ms']:.2f} ms" if item["avg_ms"] is not None else "   -   "
        for item in latencies[:-1]
    ]
    if delays:
        print("  " + "      ".join(delays))
    print(f"  entered at: {entry_url}")
    print(f"  endpoint:   {endpoint_url}")


def cmd_send(args) -> int:
    servers, logs, ingest_url = [], {}, args.ingest

    if not ingest_url:
        server, ingest_url = start_ingest("127.0.0.1", 0, args.out)
        servers.append(server)
        print(f"[setup] ingest endpoint  {ingest_url}")

    entry_url = ingest_url
    if args.hops > 0:
        entry_url, relay_servers, logs = build_chain(args.hops, ingest_url)
        servers.extend(relay_servers)
        print(f"[setup] {args.hops} relay hop(s) in front of the endpoint")
        for name in relay_route(logs):
            print(f"[setup]   {name} ready")

    if not os.path.exists(args.file):
        print(f"error: no such file: {args.file}", file=sys.stderr)
        return 2

    print(f"[send ] {args.file}  ({_fmt_bytes(os.path.getsize(args.file))})")
    report = send_file(args.file, entry_url, chunk_size=args.chunk)
    receipt = report["receipt"] or {}

    print("\nROUTE")
    _print_route(receipt, entry_url, ingest_url)

    print("\nCHUNKS")
    print(f"  {'seq':>4}  {'bytes':>7}  {'hops':>5}  {'rtt':>9}  root")
    for row in report["rows"]:
        chunk = receipt.get("chunks", [{}])[row["seq"]] if receipt else {}
        hops = len(chunk.get("trace", [])) or "-"
        print(f"  {row['seq']:>4}  {row['bytes']:>7}  {hops:>5}  {row['rtt_ms']:>7.2f} ms  {chunk.get('root', '-')}")

    print("\nENDPOINT")
    print(f"  reached in      {report['elapsed_ms']:.1f} ms")
    print(f"  sha256          {report['sha256']}")
    if not receipt:
        print("  digest          no receipt (endpoint did not confirm completion)")
        return 1

    print(f"  digest          {'verified' if receipt.get('verified') else 'MISMATCH'}")
    print(f"  route chain     {'valid' if receipt.get('route_valid') else 'INVALID'}")
    print(f"  written to      {receipt.get('written_to')}")

    if args.receipt:
        Path(args.receipt).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"  receipt         {args.receipt}  (python3 -m tracefile verify {args.receipt})")

    if logs:
        print("\nRELAY LOG")
        for name in relay_route(logs):
            print(f"  {name}: {len(logs[name])} chunk(s)")

    for server in servers:
        server.shutdown()
        server.server_close()

    return 0 if receipt.get("verified") and receipt.get("route_valid") else 1


def cmd_serve(args) -> int:
    serve_forever(args.host, args.port, args.out)
    return 0


def cmd_trace(args) -> int:
    result = netroute.trace(args.host, port=args.port, max_hops=args.max_hops)
    if result.get("error"):
        print(f"error: {result['error']}")
        return 1

    local = result.get("local") or {}
    print(f"route to {args.host} ({result['dest']})")
    if local:
        print(f"  local: src {local.get('source')} dev {local.get('device')} via {local.get('next_hop')}")
    print(f"  {'ttl':>3}  {'hop':<16}  {'rtt':>8}  state")
    for hop in result["hops"]:
        rtt = f"{hop['rtt_ms']:.2f} ms" if hop["rtt_ms"] is not None else "-"
        print(f"  {hop['ttl']:>3}  {hop['addr'] or '*':<16}  {rtt:>8}  {hop['state']}")
    if all(h["addr"] is None for h in result["hops"]):
        print("  (no replies: ICMP may be filtered here, or the path is not reachable)")

    probe = netroute.tcp_probe(result["dest"], args.tcp_port)
    if probe["ok"]:
        print(f"  tcp/{args.tcp_port}: endpoint reachable, {probe['rtt_ms']:.2f} ms")
    else:
        print(f"  tcp/{args.tcp_port}: no connect ({probe['error']})")
    return 0


def cmd_attest(args) -> int:
    receipt = attest_mod.attest(
        args.file,
        max_hops=args.max_hops,
        want_stamp=not args.no_timestamp,
        timeout=args.timeout,
    )
    print()
    print(attest_mod.render(receipt))

    if args.receipt:
        Path(args.receipt).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"\n  receipt         {args.receipt}  (python3 -m tracefile verify {args.receipt})")

    return 0 if not receipt.get("error") else 1


# -- TRANSFER commands -----------------------------------------------------
def _plan_anomalies(total: int, count: int):
    if total <= 1 or count <= 0:
        return []
    kinds = ["corrupt", "random", "corrupt", "truncate"]
    picks = []
    for i in range(min(count, total)):
        seq = 1 + int((total - 2) * (i + 1) / (count + 1)) if total > 2 else 0
        picks.append((seq, kinds[i % len(kinds)]))
    return picks


def cmd_train(args) -> int:
    print(f"[train] saved -> {train_model(verbose=True).save(args.model)}")
    return 0


def cmd_demo(args) -> int:
    path = _sample_file(Path(args.file))
    analyzer = Analyzer(port=0, model_path=args.model, verbose=not args.quiet).start()
    print(f"[demo ] wire module listening on {analyzer.host}:{analyzer.port}")

    total_chunks = max(1, -(-path.stat().st_size // args.chunk_size))
    anomalies = _plan_anomalies(total_chunks, args.inject)

    source = Source(peer=analyzer.address, chunk_size=args.chunk_size, verbose=not args.quiet)
    report = source.send_file(path, anomalies=anomalies)
    time.sleep(0.15)
    analyzer.stop()

    print("\n[wire ] packet trace")
    print(analyzer.table())
    print("\n[report] transfer summary")
    print(report.summary())
    print(
        f"\n[report] signal -> source loop: {len(report.alerts)} alert(s) sent back, "
        f"{len(report.recovered)} recovered after resend"
    )
    return 0


def cmd_analyze(args) -> int:
    analyzer = Analyzer(host=args.host, port=args.port, model_path=args.model, verbose=True)
    print(f"[wire ] listening on {analyzer.host}:{analyzer.port} (ctrl-c to stop)")
    try:
        analyzer.serve(duration=args.duration)
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[wire ] packet trace")
        print(analyzer.table())
        print(f"[wire ] stats: {dict(analyzer.stats)}")
        analyzer.close()
    return 0


def cmd_wire(args) -> int:
    path = Path(args.file)
    if not path.exists():
        print(f"error: no such file: {path}", file=sys.stderr)
        return 2
    total_chunks = max(1, -(-path.stat().st_size // args.chunk_size))
    source = Source(peer=(args.host, args.port), chunk_size=args.chunk_size)
    report = source.send_file(path, anomalies=_plan_anomalies(total_chunks, args.inject))
    print("\n[report] transfer summary")
    print(report.summary())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tracefile", description="Route-visible, wire-inspected file transfer.")
    parser.add_argument("--model", default=str(DEFAULT_PATH), help="model artifact path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    send = sub.add_parser("send", help="TRACE: send a file and print its route")
    send.add_argument("file")
    send.add_argument("--hops", type=int, default=3)
    send.add_argument("--ingest", help="existing endpoint URL; skips the local chain")
    send.add_argument("--chunk", type=int, default=DEFAULT_CHUNK)
    send.add_argument("--out", default="received")
    send.add_argument("--receipt", help="write the endpoint receipt here")
    send.set_defaults(func=cmd_send)

    serve = sub.add_parser("serve", help="TRACE: run an ingest endpoint")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--out", default="received")
    serve.set_defaults(func=cmd_serve)

    trace = sub.add_parser("trace", help="TRACE: real network path to a host")
    trace.add_argument("host")
    trace.add_argument("--port", type=int, default=33434)
    trace.add_argument("--max-hops", type=int, default=20)
    trace.add_argument("--tcp-port", type=int, default=443)
    trace.set_defaults(func=cmd_trace)

    attest = sub.add_parser("attest", help="TRACE: prove a file reached a third-party host")
    attest.add_argument("file")
    attest.add_argument("--max-hops", type=int, default=16)
    attest.add_argument("--no-timestamp", action="store_true", help="skip the RFC 3161 timestamp")
    attest.add_argument("--timeout", type=float, default=60.0)
    attest.add_argument("--receipt", help="write the attestation receipt here")
    attest.set_defaults(func=cmd_attest)

    verify = sub.add_parser("verify", help="TRACE: verify a receipt offline")
    verify.add_argument("receipt")
    verify.set_defaults(func=lambda a: verify_main([a.receipt]))

    demo = sub.add_parser("demo", help="TRANSFER: wire module + source in one process")
    demo.add_argument("--file", default="demo_asset.txt")
    demo.add_argument("--chunk-size", type=int, default=1200)
    demo.add_argument("--inject", type=int, default=2)
    demo.add_argument("--quiet", action="store_true")
    demo.set_defaults(func=cmd_demo)

    analyze = sub.add_parser("analyze", help="TRANSFER: run only the wire module")
    analyze.add_argument("--host", default="0.0.0.0")
    analyze.add_argument("--port", type=int, default=9999)
    analyze.add_argument("--duration", type=float, default=None)
    analyze.set_defaults(func=cmd_analyze)

    wire = sub.add_parser("wire", help="TRANSFER: send a file to a running wire module")
    wire.add_argument("file")
    wire.add_argument("--host", default="127.0.0.1")
    wire.add_argument("--port", type=int, default=9999)
    wire.add_argument("--chunk-size", type=int, default=1200)
    wire.add_argument("--inject", type=int, default=0)
    wire.set_defaults(func=cmd_wire)

    train = sub.add_parser("train", help="TRANSFER: train and save the model")
    train.set_defaults(func=cmd_train)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())