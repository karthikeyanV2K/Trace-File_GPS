"""Third-party attestation: prove a file reached somewhere we do not control.

The gap this closes
-------------------
`send` proves the path *when we own every hop*. Against a public server we do
not own, TLS hides the payload from every router on the way, so the old receipt
could only say "we think we uploaded it". That was the honest limit, and it is
not fixable by watching routers harder -- nothing can see inside someone else's
TLS session.

So stop trying to observe the payload and instead make the *receiver* publish
what it received. This module collects three independent third-party statements:

  1. arrival      the host computes a digest over the bytes it stored, and
                  republishes it at a stable URL anyone can fetch. We compare it
                  to the digest we computed before the file left the machine.
  2. identity     the TLS certificate of the exact IP we uploaded to is pinned by
                  fingerprint, so "the path to E" is anchored to the endpoint
                  that made statement (1), not to an unrelated host.
  3. time         a public RFC 3161 timestamp authority signs the digest, so the
                  digest provably existed at a moment the host cannot backdate.

What each statement does and does not prove is written into the receipt itself
under "claims", so the receipt cannot be read as claiming more than it earned.

    python3 -m tracefile attest FILE --receipt attest.json
    python3 -m tracefile verify attest.json
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import netroute

SCHEMA = "tracefile.attest/1"
FILEBIN = "filebin.net"
TSA_URLS = ("http://timestamp.digicert.com", "https://rfc3161.ai.moda")
UA = "tracefile/1.0 (integrity attestation; +https://github.com/karthikeyanV2K/Trace-File_GPS)"


# -- digests ---------------------------------------------------------------
def local_digests(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }


# -- DER for an RFC 3161 request ------------------------------------------
def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    width = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | width]) + n.to_bytes(width, "big") + body


def build_tsq(digest_hex: str) -> bytes:
    """TimeStampReq for a SHA-256 imprint, with a nonce and a cert request."""
    oid_sha256 = bytes.fromhex("0609608648016503040201")
    algid = _tlv(0x30, oid_sha256 + b"\x05\x00")
    imprint = _tlv(0x30, algid + _tlv(0x04, bytes.fromhex(digest_hex)))
    # DER INTEGER: no redundant leading zero, so force the top bits down.
    raw = secrets.token_bytes(4)
    nonce = _tlv(0x02, bytes([0x40 | (raw[0] & 0x3F)]) + raw[1:])
    return _tlv(0x30, _tlv(0x02, b"\x01") + imprint + nonce + b"\x01\x01\xff")


def _read_tlv(buf: bytes, index: int) -> tuple[int, bytes, int]:
    """Minimal DER element reader: (tag, body, next_index)."""
    tag = buf[index]
    index += 1
    length = buf[index]
    index += 1
    if length & 0x80:
        width = length & 0x7F
        length = int.from_bytes(buf[index : index + width], "big")
        index += width
    return tag, buf[index : index + length], index + length


def split_token(resp: bytes) -> bytes:
    """A TimeStampResp is {status, token}; openssl and verifiers want the token."""
    try:
        _tag, body, _end = _read_tlv(resp, 0)
        _t0, _status, after_status = _read_tlv(body, 0)
        _t1, _token, end = _read_tlv(body, after_status)
        return body[after_status:end]
    except Exception:  # noqa: BLE001 - not a wrapped response after all
        return resp


def _gen_time(der: bytes) -> str | None:
    """Pull the GeneralizedTime out of a signed token, or None.

    A full CMS parse is out of scope for stdlib-only; the token itself is kept
    verbatim in the receipt so a real verifier can check the signature. This
    only extracts the human-readable time for display.
    """
    match = re.search(rb"\x18[\x11\x0f\x13\x0b]([0-9]{12,14}Z?)", der)
    return match.group(1).decode("ascii") if match else None


def _openssl_verify(token: bytes, digest_hex: str) -> dict:
    """Best-effort signature check against the system trust store."""
    import shutil
    import subprocess
    import tempfile

    if not shutil.which("openssl"):
        return {"available": False}
    ca = "/etc/ssl/certs/ca-certificates.crt"
    with tempfile.TemporaryDirectory() as directory:
        token_path = os.path.join(directory, "token.der")
        with open(token_path, "wb") as fh:
            fh.write(token)
        command = ["openssl", "ts", "-verify", "-token_in", "-in", token_path,
                   "-digest", digest_hex]
        if os.path.exists(ca):
            command += ["-CAfile", ca]
        try:
            process = subprocess.run(command, capture_output=True, text=True, timeout=20)
            output = (process.stdout + process.stderr).strip()
            return {
                "available": True,
                "verified": "Verification: OK" in output,
                "output": output[:300],
            }
        except Exception as exc:  # noqa: BLE001
            return {"available": True, "verified": False, "error": str(exc)}


def timestamp(digest_hex: str, timeout: float = 25.0) -> dict:
    """Ask a public TSA to sign `digest_hex`; returns the token or an error."""
    query = build_tsq(digest_hex)
    errors = []
    for tsa in TSA_URLS:
        try:
            request = urllib.request.Request(
                tsa,
                data=query,
                method="POST",
                headers={"Content-Type": "application/timestamp-query", "User-Agent": UA},
            )
            started = time.perf_counter()
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read()
            elapsed = (time.perf_counter() - started) * 1000.0
            if not raw or raw[0] != 0x30:
                errors.append(f"{tsa}: response is not a DER SEQUENCE")
                continue
            token = split_token(raw)
            if not token or token[0] != 0x30:
                errors.append(f"{tsa}: could not extract the token")
                continue
            # imprint check: our digest must literally appear in the signed blob
            imprint_ok = bytes.fromhex(digest_hex) in token
            openssl_result = _openssl_verify(token, digest_hex)
            return {
                "authority": tsa,
                "digest": digest_hex,
                "gen_time": _gen_time(token),
                "token_der_b64": base64.b64encode(token).decode("ascii"),
                "token_bytes": len(token),
                "rtt_ms": round(elapsed, 2),
                "imprint_embedded": imprint_ok,
                "openssl": openssl_result,
            }
        except Exception as exc:  # noqa: BLE001 - one TSA failing is not fatal
            errors.append(f"{tsa}: {type(exc).__name__}: {exc}")
    return {"error": "; ".join(errors) or "no timestamp authority reachable"}


# -- the upload connection, with its socket kept for identity -------------
class _TracedHTTPS(http.client.HTTPSConnection):
    """An HTTPSConnection that records its TCP and TLS timings."""

    timings: dict = {}

    def connect(self) -> None:  # noqa: D401 - mirrors the stdlib method
        self.timings = {}
        started = time.perf_counter()
        self.sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        self.timings["connect_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        if self._tunnel_host:
            self._tunnel()
        started = time.perf_counter()
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)
        self.timings["tls_ms"] = round((time.perf_counter() - started) * 1000.0, 2)


def _endpoint_identity(conn: _TracedHTTPS) -> dict:
    sock = conn.sock
    try:
        peer_ip, peer_port = sock.getpeername()[:2]
        local_ip, local_port = sock.getsockname()[:2]
    except OSError:
        peer_ip = peer_port = local_ip = local_port = None

    der = sock.getpeercert(binary_form=True) or b""
    info = sock.getpeercert() or {}
    subject = {k: v for pair in info.get("subject", ()) for k, v in pair}
    issuer = {k: v for pair in info.get("issuer", ()) for k, v in pair}

    return {
        "ip": peer_ip,
        "port": peer_port,
        "local_ip": local_ip,
        "local_port": local_port,
        "tls_version": sock.version(),
        "cipher": (sock.cipher() or (None,))[0],
        "cert_sha256": hashlib.sha256(der).hexdigest() if der else None,
        "cert_subject": subject.get("commonName"),
        "cert_issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "cert_not_after": info.get("notAfter"),
    }


def upload(host: str, bin_id: str, filename: str, data: bytes, timeout: float = 60.0) -> dict:
    """POST the raw bytes; capture socket identity, timings and the host's digests."""
    context = ssl.create_default_context()
    started = time.perf_counter()
    conn = _TracedHTTPS(host, 443, timeout=timeout, context=context)
    result: dict = {"host": host, "bin": bin_id, "filename": filename}

    try:
        conn.connect()
        identity = _endpoint_identity(conn)
        identity["timings_ms"] = dict(conn.timings)

        sent = time.perf_counter()
        conn.request(
            "POST",
            f"/{bin_id}/{filename}",
            body=data,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(data)),
                "Accept": "application/json",
                "User-Agent": UA,
            },
        )
        response = conn.getresponse()
        body = response.read()
        identity["timings_ms"]["ttfb_ms"] = round((time.perf_counter() - sent) * 1000.0, 2)
        result["status"] = response.status
        result["endpoint"] = identity

        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            payload = {"raw": body[:400].decode("utf-8", "replace")}
        result["response"] = payload
        if response.status >= 400:
            result["error"] = f"HTTP {response.status}"
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        conn.close()

    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    return result


def published_hashes(host: str, bin_id: str, timeout: float = 20.0) -> dict:
    """Fetch the host's own digest listing -- an independent, re-checkable URL."""
    out = {"urls": {}, "hashes": {}}
    for algo in ("md5", "sha1", "sha256"):
        url = f"https://{host}/{algo}/{bin_id}"
        out["urls"][algo] = url
        try:
            request = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                text = response.read().decode("utf-8", "replace").strip()
            # sha256sum(1) format: "<hex>  <name>"
            first = text.split("\n", 1)[0].split()
            if first:
                out["hashes"][algo] = first[0].lower()
        except Exception as exc:  # noqa: BLE001
            out.setdefault("errors", []).append(f"{algo}: {type(exc).__name__}")
    return out


def download_back(host: str, bin_id: str, filename: str, timeout: float = 30.0) -> dict:
    """Fetch the object back. The first GET is a gate that sets a cookie."""
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    url = f"https://{host}/{bin_id}/{filename}"
    url = urllib.parse.quote(url, safe=":/")

    for attempt in (1, 2):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": UA})
            with opener.open(request, timeout=timeout) as response:
                body = response.read()
            content_type = response.headers.get("content-type", "")
            if "html" in content_type and attempt == 1:
                continue  # cookie gate; retry now that the jar has the token
            return {
                "url": url,
                "attempts": attempt,
                "status": response.status,
                "bytes": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
                "content_type": content_type,
            }
        except Exception as exc:  # noqa: BLE001
            if attempt == 2:
                return {"url": url, "error": f"{type(exc).__name__}: {exc}"}
    return {"url": url, "error": "download gate never released the object"}


# -- path to the endpoint we actually used --------------------------------
def path_to(endpoint: dict, max_hops: int = 16) -> dict:
    ip = endpoint.get("ip")
    if not ip:
        return {"error": "no endpoint IP was recorded"}
    port = endpoint.get("port") or 443
    route = netroute.trace(ip, max_hops=max_hops, probes=1, timeout=0.8, patient=True)
    observable = sum(1 for hop in route.get("hops", []) if hop.get("addr"))
    return {
        "probe_target": ip,
        "cert_sha256": endpoint.get("cert_sha256"),
        "props": {
            "hops": route.get("hops", []),
            "observable_hops": observable,
            "silent_hops": len(route.get("hops", [])) - observable,
            "local_route": route.get("local", {}),
            "tcp_probe": netroute.tcp_probe(ip, port),
            "icmp_echo": netroute.icmp_echo(ip),
        },
    }


# -- claims: what the evidence actually earns -----------------------------
def _claims(receipt: dict) -> list[dict]:
    local = receipt.get("local", {})
    server = receipt.get("third_party", {}).get("server", {})
    lookup = receipt.get("third_party", {}).get("lookup", {})
    back = receipt.get("third_party", {}).get("download", {})
    endpoint = receipt.get("endpoint", {})
    stamp = receipt.get("timestamp", {})
    props = receipt.get("path", {}).get("props", {})

    sha = local.get("sha256")
    agree = lambda part: bool(part) and part == sha  # noqa: E731

    claims = [
        {
            "claim": "the host stored exactly the bytes we sent",
            "proven": agree(server.get("sha256")),
            "evidence": (
                f"{FILEBIN} computed sha256 {server.get('sha256', '(none)')} over the object it stored; "
                f"we computed {sha} over the file before it left this machine"
            ),
            "caveat": "an unsigned API claim: it rules out corruption, not a host that lies",
        },
        {
            "claim": "anyone can re-check that digest without us",
            "proven": agree(lookup.get("hashes", {}).get("sha256")),
            "evidence": f"GET {lookup.get('urls', {}).get('sha256', '(none)')} returns the digest in sha256sum format",
            "caveat": "the URL is public, so the claim outlives this machine and this process",
        },
        {
            "claim": "the object still downloads back as the same bytes",
            "proven": agree(back.get("sha256")),
            "evidence": f"downloaded {back.get('bytes')} B, sha256 {back.get('sha256', '(none)')}",
            "caveat": "proves what the host serves now; a host may still delete it later",
        },
        {
            "claim": "the upload reached the endpoint identified by the pinned certificate",
            "proven": bool(endpoint.get("cert_sha256")) and bool(endpoint.get("ip")),
            "evidence": (
                f"TLS {endpoint.get('tls_version')} to {endpoint.get('ip')}, "
                f"cert sha256 {endpoint.get('cert_sha256')}, issued to {endpoint.get('cert_subject')}"
            ),
            "caveat": "pins identity; says nothing about the bytes inside the session",
        },
        {
            "claim": "a probe flow to that same IP crossed observable routers",
            "proven": props.get("observable_hops", 0) > 0,
            "evidence": (
                f"{props.get('observable_hops', 0)} hop(s) answered TTL probes, "
                f"{props.get('silent_hops', 0)} silent"
            ),
            "caveat": "probes share a destination, not a 5-tuple: they describe the path, not the payload",
        },
        {
            "claim": "the payload's own bytes were seen at those intermediate routers",
            "proven": False,
            "evidence": "no: the bytes travel inside TLS, which no client-side probe can open",
            "caveat": (
                "this is cryptographic, not a missing feature. It is why the arrival proof above "
                "is the real answer -- the receiver publishes what it got instead"
            ),
        },
    ]

    if stamp.get("gen_time"):
        claims.append(
            {
                "claim": "the digest existed no later than the stamped time",
                "proven": stamp.get("digest") == sha,
                "evidence": f"{stamp['authority']} signed {stamp.get('digest')} at {stamp['gen_time']}",
                "caveat": "signs a digest and a time; does not say who produced the file",
            }
        )
        claims.append(
            {
                "claim": "the signed token carries our exact digest inside it",
                "proven": bool(stamp.get("imprint_embedded")),
                "evidence": "the 32-byte digest appears verbatim in the signed TSTInfo",
                "caveat": "structural check: proves the token is about this file",
            }
        )
        openssl = stamp.get("openssl") or {}
        if openssl.get("available"):
            claims.append(
                {
                    "claim": "a trusted timestamp authority's signature verifies",
                    "proven": bool(openssl.get("verified")),
                    "evidence": openssl.get("output", "")[:120],
                    "caveat": "verified against the system trust store; the token is self-contained",
                }
            )
    return claims


def check_attest(receipt: dict) -> dict:
    """Offline re-derivation of an attestation receipt."""
    problems: list[str] = []
    local = receipt.get("local", {})
    third = receipt.get("third_party", {})
    sha = local.get("sha256")

    expected = hashlib.sha256(b"").hexdigest()
    if not sha or len(sha) != 64 or sha == expected:
        problems.append("receipt has no usable local sha256")

    for label, part in (
        ("host-reported digest", third.get("server", {}).get("sha256")),
        ("published digest", third.get("lookup", {}).get("hashes", {}).get("sha256")),
        ("downloaded digest", third.get("download", {}).get("sha256")),
    ):
        if not part:
            problems.append(f"{label} missing")
        elif part != sha:
            problems.append(f"{label} disagreees with the local digest ({part} != {sha})")

    if third.get("server", {}).get("bytes") not in (None, local.get("bytes")):
        problems.append("host reports a different byte count than we sent")

    endpoint = receipt.get("endpoint", {})
    if not endpoint.get("cert_sha256"):
        problems.append("no pinned certificate: the path is not anchored to an identity")

    stamp = receipt.get("timestamp") or {}
    if stamp and not stamp.get("error"):
        try:
            token = base64.b64decode(stamp.get("token_der_b64", ""))
        except Exception:  # noqa: BLE001
            token = b""
        if stamp.get("digest") != sha:
            problems.append("timestamp covers a different digest")
        if token and bytes.fromhex(sha) not in token:
            problems.append("timestamp token does not contain our digest")
        openssl = stamp.get("openssl") or {}
        if openssl.get("available") and not openssl.get("verified"):
            problems.append("timestamp signature did not verify")

    for claim in receipt.get("claims", []):
        if claim.get("proven") and not claim.get("evidence"):
            problems.append(f"proven claim has no evidence: {claim.get('claim')}")

    proven = sum(1 for c in receipt.get("claims", []) if c.get("proven"))
    return {
        "file": receipt.get("file"),
        "bytes": local.get("bytes"),
        "sha256": sha,
        "service": third.get("service"),
        "url": third.get("url"),
        "proven": proven,
        "total_claims": len(receipt.get("claims", [])),
        "valid": not problems,
        "problems": problems,
    }


# -- orchestration --------------------------------------------------------
def attest(path: str, max_hops: int = 16, want_stamp: bool = True, timeout: float = 60.0,
           verbose: bool = True) -> dict:
    with open(path, "rb") as fh:
        data = fh.read()

    name = os.path.basename(path)
    local = local_digests(data)
    bin_id = "tf" + secrets.token_hex(5)

    def say(message: str) -> None:
        if verbose:
            print(message, flush=True)

    say(f"[attest] {name}  ({local['bytes']} B)")
    say(f"[attest] local sha256  {local['sha256']}")

    say(f"[attest] uploading to {FILEBIN} (bin {bin_id}) ...")
    uploaded = upload(FILEBIN, bin_id, name, data, timeout=timeout)
    if uploaded.get("error"):
        return {
            "kind": SCHEMA,
            "file": name,
            "local": local,
            "error": uploaded["error"],
            "upload": uploaded,
            "claims": [],
        }

    server = uploaded.get("response", {}).get("file", {}) or {}
    server_sha = (server.get("sha256") or "").lower()
    say(f"[attest] host sha256   {server_sha or '(none)'}  ->"
        f" {'MATCH' if server_sha == local['sha256'] else 'MISMATCH'}")

    say(f"[attest] fetching published digests ...")
    lookup = published_hashes(FILEBIN, bin_id, timeout=timeout)

    say(f"[attest] downloading the object back ...")
    back = download_back(FILEBIN, bin_id, name, timeout=timeout)

    say(f"[attest] probing the path to the endpoint we used ...")
    path_block = path_to(uploaded.get("endpoint", {}), max_hops=max_hops)

    stamp: dict = {}
    if want_stamp:
        say(f"[attest] requesting an RFC 3161 timestamp ...")
        stamp = timestamp(local["sha256"])

    receipt = {
        "kind": SCHEMA,
        "file": name,
        "local": local,
        "endpoint": uploaded.get("endpoint", {}),
        "third_party": {
            "service": FILEBIN,
            "url": f"https://{FILEBIN}/{bin_id}/{name}",
            "bin": bin_id,
            "upload_status": uploaded.get("status"),
            "server": {
                "md5_b64": server.get("md5"),
                "md5": _md5_from_b64(server.get("md5")),
                "sha1": (server.get("sha1") or "").lower() or None,
                "sha256": server_sha or None,
                "bytes": server.get("bytes"),
                "created_at": server.get("created_at"),
            },
            "lookup": lookup,
            "download": back,
        },
        "path": path_block,
        "timestamp": stamp,
        "elapsed_ms": uploaded.get("elapsed_ms"),
    }
    receipt["agreement"] = {
        algo: {
            "server": receipt["third_party"]["server"].get(algo),
            "published": lookup.get("hashes", {}).get(algo),
            "local": local.get(algo),
            "match": bool(
                receipt["third_party"]["server"].get(algo) == local.get(algo)
                == lookup.get("hashes", {}).get(algo)
            ),
        }
        for algo in ("md5", "sha1", "sha256")
    }
    receipt["claims"] = _claims(receipt)
    return receipt


def _md5_from_b64(value: str | None) -> str | None:
    """filebin returns md5 as base64; normalise it to hex for comparison."""
    if not value:
        return None
    try:
        return base64.b64decode(value).hex()
    except Exception:  # noqa: BLE001
        return value.lower()


def render(receipt: dict) -> str:
    """Human-readable summary of an attestation receipt."""
    if receipt.get("error"):
        return f"ATTESTATION FAILED: {receipt['error']}"

    lines: list[str] = []
    local = receipt.get("local", {})
    third = receipt.get("third_party", {})
    server = third.get("server", {})
    endpoint = receipt.get("endpoint", {})
    timings = endpoint.get("timings_ms", {})
    path = receipt.get("path", {}).get("props", {})

    lines.append("THIRD PARTY")
    lines.append(f"  service         {third.get('service')}")
    lines.append(f"  object          {third.get('url')}")
    lines.append(f"  server sha256   {server.get('sha256')}")
    lines.append(f"  local  sha256   {local.get('sha256')}")
    agree = "MATCH" if server.get("sha256") == local.get("sha256") else "MISMATCH"
    lines.append(f"  agreement       {agree}")
    lookup = third.get("lookup", {}).get("hashes", {})
    if lookup:
        lines.append(f"  published       {third.get('lookup', {}).get('urls', {}).get('sha256')}")
        lines.append(f"  published hash  {lookup.get('sha256')}")
    back = third.get("download", {})
    lines.append(f"  download back   {back.get('bytes')} B  sha256 {back.get('sha256')}")

    lines.append("")
    lines.append("ENDPOINT (pinned identity)")
    lines.append(f"  reached         {endpoint.get('ip')}:{endpoint.get('port')} from "
                 f"{endpoint.get('local_ip')}:{endpoint.get('local_port')}")
    lines.append(f"  tls             {endpoint.get('tls_version')}  {endpoint.get('cipher')}")
    lines.append(f"  certificate     {endpoint.get('cert_subject')}  sha256 {endpoint.get('cert_sha256')}")
    if timings:
        lines.append(f"  timings         connect {timings.get('connect_ms')} ms  "
                     f"tls {timings.get('tls_ms')} ms  resp {timings.get('ttfb_ms')} ms")

    lines.append("")
    lines.append("PATH (probe flow, not the payload)")
    local_route = path.get("local_route", {})
    if local_route:
        lines.append(f"  local route     src {local_route.get('source')} dev "
                     f"{local_route.get('device')} via {local_route.get('next_hop')}")
    lines.append(f"  observable      {path.get('observable_hops', 0)} hop(s), "
                 f"{path.get('silent_hops', 0)} silent")
    icmp = path.get("icmp_echo", {})
    if icmp.get("available"):
        lines.append(f"  icmp echo       {icmp.get('avg_ms')} ms  ({icmp.get('received')} replies)")
    probe = path.get("tcp_probe", {})
    if probe.get("ok"):
        lines.append(f"  tcp/{endpoint.get('port')}         reachable in {probe.get('rtt_ms')} ms")

    stamp = receipt.get("timestamp", {})
    lines.append("")
    lines.append("TIME")
    if stamp.get("gen_time"):
        lines.append(f"  signed by       {stamp.get('authority')}")
        lines.append(f"  genTime         {stamp.get('gen_time')}")
        lines.append(f"  imprint         {'embedded' if stamp.get('imprint_embedded') else 'MISSING'}")
        openssl = stamp.get("openssl") or {}
        if openssl.get("available"):
            lines.append(f"  signature       {'VERIFIED' if openssl.get('verified') else 'FAILED'}  (system trust store)")
        lines.append(f"  token           {stamp.get('token_bytes')} B DER, kept in the receipt")
    else:
        lines.append(f"  no timestamp    {stamp.get('error', 'not requested')}")

    lines.append("")
    lines.append("CLAIMS")
    for claim in receipt.get("claims", []):
        mark = "PROVEN " if claim.get("proven") else "NOT PROV"
        lines.append(f"  [{mark}] {claim.get('claim')}")
        lines.append(f"            {claim.get('evidence')}")
        if claim.get("caveat"):
            lines.append(f"            caveat: {claim.get('caveat')}")

    proven = sum(1 for c in receipt.get("claims", []) if c.get("proven"))
    lines.append("")
    lines.append(f"  {proven}/{len(receipt.get('claims', []))} claims earned")
    return "\n".join(lines)
