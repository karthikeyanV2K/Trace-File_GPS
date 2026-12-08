# tracefile

A file transfer you can look inside, from two ends:

```
TRANSFER   open file ──► packets ──► [ wire module + model ] ──► SIGNAL ──► source

TRACE      source ──► relay-1 ──► relay-2 ──► relay-N ──► ingest
                       each hop writes a hash-chained link into the receipt
```

`TRANSFER` asks *what are these bytes doing?* and tells the sender so it can act.
`TRACE` asks *where did they go, and can I prove it?* and hands back a receipt.

Both are pure Python 3.10+, standard library only, no install step.

## Try it

```bash
# route + receipt for a real file, three hops
python3 -m tracefile send README.md --hops 3 --receipt receipt.json
python3 -m tracefile verify receipt.json

# send straight to an endpoint running anywhere
python3 -m tracefile serve --port 8080 --out /srv/inbox     # on the server
python3 -m tracefile send big.bin --hops 0 --ingest http://SERVER:8080/upload

# real network path to any host
python3 -m tracefile trace 1.1.1.1

# prove a file reached a third party (filebin digest + pinned TLS + RFC 3161 stamp)
python3 -m tracefile attest README.md --receipt attest.json
python3 -m tracefile verify attest.json

# the wire half: open action -> packets -> scoring -> signal -> resend
python3 -m tracefile demo
```

## TRACE: what the receipt proves

Every chunk's trace is a chain, not a list:

```
t_i = sha256(t_{i-1} | hop | timestamp | chunk_digest)[:16]
```

Each hop computes its own link from the bytes it actually forwarded, and the
ingest endpoint returns the root. `verify` re-derives every link offline — no
network, no trust in the server — so it catches:

| Tampering | Caught because |
|---|---|
| a hop rewriting an earlier entry | its hash no longer chains |
| hops reordered, or one spliced out | the chain breaks at the splice |
| a hop delivering different bytes than it stamped | last hop's digest ≠ bytes that arrived |
| timestamps moved backwards or into the future | monotonicity and skew checks |
| the endpoint claiming success it did not achieve | file digest is checked against the source's |

Offline verification is the point: an auditor can check a `receipt.json` without
running the transfer or trusting either party.

## TRANSFER: what the signal loop shows

`demo` opens a file, fingerprints it, cuts it into 1200-byte packets, and runs a
wire module on the path. For each packet the module recomputes the CRC, scores
it with a small logistic model, and sends a `SIGNAL` back to the source address.
The source re-sends whatever was alerted and confirms recovery.

Integrity is deterministic and overrides the model: a CRC mismatch always alerts,
whatever the score says. The model only adds advisory signal on packets that are
well-formed but look wrong.

Anomalies are injected deliberately (`--inject N`) so the loop is observable:
`corrupt` (bad CRC → integrity alert), `random` (valid CRC, high entropy →
model-only alert), `truncate` (malformed), and stalls.

## What is proven, and what is not

Proven by running it: file delivery with digest verification, hop-by-hop route
attribution with a verifiable chain, offline receipt validation, and a working
signal→resend loop with injected faults.

Not proven yet: that any of this beats a receiver-side check. The model half is
advisory and trained on synthetic labels; the route half measures application
hops on loopback, so its millisecond figures are process overhead, not wire RTT.
`attest` now has a third-party test on a real network (filebin.net digest plus
DigiCert timestamp), but the timestamp authority is the only signer -- the
relay chain is still unsigned, so it proves *what* was written, not *who*
wrote it. No timing-residual detector yet.

## Limits worth knowing before you trust it

- **Routers cannot report on your payload -- but the receiver can.** `trace` shows
  the kernel path with TTL probes and says nothing about which file bytes passed a
  given router; no client-side probe can open someone else's TLS session. `attest`
  closes that gap differently: the third party computes and *publishes* a digest
  of what it stored, we pin the exact TLS endpoint by certificate fingerprint,
  and a public RFC 3161 authority signs the digest. The receipt then states,
  claim by claim, what that proves (arrival, identity, time) and what it does
  not (the intermediate routers, which remain unknowable).
- **Payload features die under encryption.** Entropy and printable ratio are
  constant for TLS/QUIC traffic, so the model reduces to length and timing there.
- **No authentication.** Anyone who can reach a relay can inject chunks. The
  chain detects inconsistency, not impersonation.
- **Not for secrets.** Plain HTTP between hops; there is no encryption here.

## Layout

| Path | Role |
|---|---|
| `tracefile/trace/proto.py` | headers, hash chain, offline chain verification |
| `tracefile/trace/relay.py` | one hop: digest check, chain link, forward |
| `tracefile/trace/ingest.py` | endpoint: reassemble, verify digest, build receipt |
| `tracefile/trace/send.py` | chunker/sender, per-hop latency from the receipt |
| `tracefile/trace/netroute.py` | unprivileged TTL traceroute, local route, TCP probe |
| `tracefile/trace/attest.py` | `attest`: third-party digest + pinned TLS + RFC 3161 stamp |
| `tracefile/trace/verify.py` | `verify`: receipt in, verdict out |
| `tracefile/wire/packet.py` | 32-byte header incl. CRC32; CRC travels, never recomputed |
| `tracefile/wire/features.py` | six normalised per-packet features |
| `tracefile/wire/model.py` | logistic regression, JSON artifact |
| `tracefile/wire/train.py` | synthetic training set, four anomaly families |
| `tracefile/wire/analyzer.py` | the wire module: score, decide, signal back |
| `tracefile/wire/source.py` | open action, packetise, act on signals |
| `tracefile/cli.py` | `send serve trace verify demo analyze wire train` |

Generated files (`received/`, `artifacts/`, `demo_asset.txt`, `receipt.json`) are
ignored by git; run the commands above to recreate them.
