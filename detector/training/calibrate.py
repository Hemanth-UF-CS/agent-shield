"""Pick the decision threshold on the validation split.

Rule: the threshold that maximises validation F1 among thresholds whose
validation false-positive rate is at most --max-fpr. The test split is not
read. The chosen value and the curve are written into the model's
agentshield.json so the choice is auditable.

Scores come from the production inference path (sliding windows), so the
calibrated threshold matches what the service computes.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from agentshield_detector.model import InjectionClassifier


def best_threshold(scores: np.ndarray, y: np.ndarray, max_fpr: float) -> tuple[float, dict, list[dict]]:
    candidates = np.unique(np.concatenate([np.linspace(0.01, 0.99, 99), scores]))
    neg = max(int((y == 0).sum()), 1)
    curve, best = [], None
    for t in candidates:
        pred = scores >= t
        tp = int((pred & (y == 1)).sum())
        fp = int((pred & (y == 0)).sum())
        fn = int((~pred & (y == 1)).sum())
        f1 = 2 * tp / max(2 * tp + fp + fn, 1)
        fpr = fp / neg
        row = {"threshold": float(t), "f1": f1, "fpr": fpr, "recall": tp / max(tp + fn, 1)}
        if abs(t * 100 - round(t * 100)) < 1e-9:
            curve.append({k: round(v, 4) for k, v in row.items()})
        # ties on F1 go to the higher threshold (fewer false positives)
        if fpr <= max_fpr and (best is None or f1 > best["f1"] + 1e-12 or
                               (abs(f1 - best["f1"]) <= 1e-12 and t > best["threshold"])):
            best = row
    assert best is not None, "no threshold satisfies the FPR constraint"
    return best["threshold"], best, curve


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="models/agentshield-minilm")
    ap.add_argument("--data", default="data/val.jsonl")
    ap.add_argument("--max-fpr", type=float, default=0.02)
    args = ap.parse_args()

    rows = [json.loads(line) for line in open(args.data)]
    clf = InjectionClassifier(args.model)
    scores = []
    for i in range(0, len(rows), 32):
        scores += [p.score for p in clf.predict_batch([r["text"] for r in rows[i:i + 32]])]
    s = np.array(scores)
    y = np.array([int(r["label"] > 0) for r in rows])
    t, best, curve = best_threshold(s, y, args.max_fpr)

    meta_path = Path(args.model) / "agentshield.json"
    meta = json.loads(meta_path.read_text())
    meta["threshold_selected_in_training"] = meta.get("threshold")
    meta["threshold"] = round(t, 6)
    meta["calibration"] = {"rule": f"max validation F1 s.t. validation FPR <= {args.max_fpr}",
                           "split": args.data, "rows": len(rows),
                           "chosen": {k: round(v, 4) for k, v in best.items()}, "curve": curve}
    meta_path.write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta["calibration"]["chosen"]))


if __name__ == "__main__":
    main()
