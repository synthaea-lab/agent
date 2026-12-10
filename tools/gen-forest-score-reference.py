#!/usr/bin/env python3
"""Regenerate crates/ml/tests/fixtures/forest_score_reference.jsonl.

The reference is what onnxruntime (the training-side runtime, Python) scores for a few
hundred inputs per fixture model. `crates/ml/tests/forest_score_parity.rs` checks that
`Forest::score` reproduces it. Rerun this when a fixture model changes (the test refuses a
reference whose recorded sha256 no longer matches the model file):

    python3 -m venv /tmp/ort-venv && /tmp/ort-venv/bin/pip install onnxruntime numpy
    /tmp/ort-venv/bin/python tools/gen-forest-score-reference.py

Each output line is one model: {"model", "sha256", "inputs": [[...]], "scores": [...]}.
A NaN input is written as null. The inputs are not drawn from a model's training range:
each value is zero, a small integer, a fraction, a large number, a negative number or NaN,
because a bad input must score the same in both engines.
"""

import hashlib
import json
import pathlib
import sys

import numpy as np
import onnxruntime as ort

FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "crates/ml/tests/fixtures"
INPUTS_PER_MODEL = 300


def draw(rng: np.random.Generator, n_features: int) -> list[float]:
    row = []
    for _ in range(n_features):
        kind = int(rng.integers(0, 8))
        unit = float(rng.random())
        if kind == 0:
            value = 0.0
        elif kind in (1, 2):
            value = float(rng.integers(0, 16))
        elif kind == 3:
            value = unit
        elif kind == 4:
            value = unit * 100.0
        elif kind == 5:
            value = unit * 1.0e6
        elif kind == 6:
            value = -unit * 10.0
        else:
            value = float("nan")
        row.append(value)
    return row


def main() -> int:
    lines = []
    for path in sorted(FIXTURES.glob("*.onnx")):
        data = path.read_bytes()
        session = ort.InferenceSession(data, providers=["CPUExecutionProvider"])
        n_features = session.get_inputs()[0].shape[1]
        rng = np.random.default_rng(int.from_bytes(hashlib.sha256(data).digest()[:8], "little"))
        inputs = [draw(rng, n_features) for _ in range(INPUTS_PER_MODEL)]
        scores = []
        for row in inputs:
            x = np.array([row], dtype=np.float32)
            scores.append(float(session.run(["scores"], {"X": x})[0].ravel()[0]))
        lines.append(
            {
                "model": path.name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "inputs": [[None if v != v else v for v in row] for row in inputs],
                "scores": scores,
            }
        )
    out = FIXTURES / "forest_score_reference.jsonl"
    out.write_text("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines))
    print(f"wrote {out} ({out.stat().st_size} bytes, {len(lines)} models)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
