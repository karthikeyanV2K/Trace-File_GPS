"""Synthetic training set + training entry point.

Labels are generated, not measured: four anomaly families a transfer produces
(bit-flipped payload, high-entropy payload, truncated packet, stalled flow).
Replace `synth_dataset` with features from a real capture
(pcap -> Packet.unpack -> features.extract) to train on live traffic.
"""

from __future__ import annotations

import random

from .features import extract
from .model import DEFAULT_PATH, TinyModel

WORDS = (
    "trace gps packet file transfer source signal model header latency payload "
    "checksum delta session chunk stream integrity beacon verdict route path"
).split()


def _text_payload(rng, size):
    out = bytearray()
    while len(out) < size:
        out += rng.choice(WORDS).encode() + b" "
    return bytes(out[:size])


def synth_dataset(seed: int = 7, n: int = 1600):
    rng = random.Random(seed)
    samples = []
    for _ in range(n):
        total = rng.randint(4, 40)
        seq = rng.randrange(total)
        size = rng.choice([1024, 1200, 1200, 1200, 1400])
        anomaly = rng.random() < 0.35
        ok = True

        if not anomaly:
            payload = _text_payload(rng, size)
            gap = rng.expovariate(1 / 3.0)
        else:
            kind = rng.choice(["corrupt", "random", "truncated", "stall"])
            if kind == "corrupt":
                payload, gap, ok = _text_payload(rng, size), rng.expovariate(1 / 3.0), False
            elif kind == "random":
                payload = bytes(rng.getrandbits(8) for _ in range(size))
                gap = rng.expovariate(1 / 3.0)
            elif kind == "truncated":
                payload = _text_payload(rng, max(16, size // 8))
                gap = rng.expovariate(1 / 3.0)
            else:
                payload, gap = _text_payload(rng, size), rng.uniform(60.0, 400.0)

        samples.append((extract(payload, seq, total, gap, ok), 1 if anomaly else 0))
    return samples


def train_model(verbose: bool = True) -> TinyModel:
    samples = synth_dataset()
    cut = int(len(samples) * 0.7)
    train, held_out = samples[:cut], samples[cut:]

    model = TinyModel()
    meta = model.train(train)
    meta["accuracy"] = round(model.evaluate(held_out), 4)
    meta["accuracy_train"] = round(model.evaluate(train), 4)
    meta["trained_on"] = "synthetic (4 anomaly families)"

    if verbose:
        print(
            f"[train] {len(train)} samples, held-out acc={meta['accuracy']}, "
            f"train acc={meta['accuracy_train']}"
        )
        for name, w in zip(meta["features"], model.weights):
            print(f"[train]   w({name:15s}) = {w:+.3f}")
        print(f"[train]   bias             = {model.bias:+.3f}")
    return model


def main() -> None:
    print(f"[train] saved model artifact -> {train_model().save(DEFAULT_PATH)}")


if __name__ == "__main__":
    main()