"""A tiny dependency-free scorer.

Logistic regression over six normalised features, plain gradient descent, JSON
artifact. Swap this class for a real classifier and nothing else changes: the
module asks for a probability and signals the source.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from .features import FEATURE_NAMES

DEFAULT_PATH = Path(__file__).resolve().parent.parent.parent / "artifacts" / "model.json"


class TinyModel:
    def __init__(self, weights=None, bias: float = 0.0, threshold: float = 0.5, meta=None):
        self.weights = weights if weights is not None else [0.0] * len(FEATURE_NAMES)
        self.bias = bias
        self.threshold = threshold
        self.meta = meta or {}

    def score(self, features: list[float]) -> float:
        z = self.bias + sum(w * x for w, x in zip(self.weights, features))
        z = max(-60.0, min(60.0, z))
        return 1.0 / (1.0 + math.exp(-z))

    def verdict(self, features: list[float]) -> tuple[str, float]:
        p = self.score(features)
        return ("alert" if p >= self.threshold else "forward"), p

    def train(self, samples, epochs=220, lr=0.5, l2=1e-4) -> dict:
        w = [0.0] * len(FEATURE_NAMES)
        b = 0.0
        n = max(len(samples), 1)
        for _ in range(epochs):
            gw = [0.0] * len(w)
            gb = 0.0
            for feats, label in samples:
                z = max(-60.0, min(60.0, b + sum(wi * xi for wi, xi in zip(w, feats))))
                err = (1.0 / (1.0 + math.exp(-z))) - label
                for i, xi in enumerate(feats):
                    gw[i] += err * xi
                gb += err
            w = [wi - lr * (gwi / n + l2 * wi) for wi, gwi in zip(w, gw)]
            b -= lr * gb / n
        self.weights, self.bias = w, b
        self.meta = {"features": FEATURE_NAMES, "samples": len(samples), "model": "logistic-regression"}
        return self.meta

    def evaluate(self, samples) -> float:
        if not samples:
            return 0.0
        hits = sum(1 for feats, label in samples if (self.score(feats) >= self.threshold) == bool(label))
        return hits / len(samples)

    def save(self, path=DEFAULT_PATH) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "features": FEATURE_NAMES,
                    "weights": self.weights,
                    "bias": self.bias,
                    "threshold": self.threshold,
                    "meta": self.meta,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return path

    @classmethod
    def load(cls, path=DEFAULT_PATH) -> "TinyModel":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            weights=[float(w) for w in data["weights"]],
            bias=float(data["bias"]),
            threshold=float(data.get("threshold", 0.5)),
            meta=data.get("meta", {}),
        )


def load_or_train(path=DEFAULT_PATH, verbose: bool = False) -> TinyModel:
    path = Path(path)
    if path.exists():
        model = TinyModel.load(path)
        if verbose:
            print(f"[model] loaded {path} (acc={model.meta.get('accuracy')})")
        return model
    from .train import train_model

    model = train_model(verbose=verbose)
    model.save(path)
    return model