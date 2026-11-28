"""Evaluate the trained classifier on data/test.jsonl.

Runs the production inference path (InjectionClassifier with sliding windows,
calibrated threshold) on CPU and writes a machine-generated report with
overall, per-source and per-class metrics plus latency and environment info.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import subprocess
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import torch

from agentshield_detector.model import LABELS, InjectionClassifier


def binary_metrics(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-12)
    return {"n": int(len(y)), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
            "fpr": round(fp / max(fp + tn, 1), 4), "accuracy": round((tp + tn) / max(len(y), 1), 4)}


def environment() -> dict:
    cpu = platform.processor()
    try:
        cpu = subprocess.run(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"],  # nosec B603
                             capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        cpu = cpu or "unknown"  # not macOS
    return {"platform": platform.platform(), "cpu": cpu, "python": platform.python_version(),
            "torch": torch.__version__, "threads": torch.get_num_threads()}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="models/agentshield-minilm")
    ap.add_argument("--data", default="data/test.jsonl")
    ap.add_argument("--out", default="../eval/results/detector_eval.json")
    ap.add_argument("--bs", type=int, default=32)
    ap.add_argument("--device", default="cpu")
    args = ap.parse_args()

    rows = [json.loads(line) for line in open(args.data)]
    clf = InjectionClassifier(args.model, device=args.device)

    scores, labels_pred, batch_ms = [], [], []
    for i in range(0, len(rows), args.bs):
        batch = [r["text"] for r in rows[i:i + args.bs]]
        t0 = time.perf_counter()
        preds = clf.predict_batch(batch)
        batch_ms.append((time.perf_counter() - t0) * 1000)
        scores += [p.score for p in preds]
        labels_pred += [p.label for p in preds]

    # single-request latency, the number that matters for gateway overhead
    single = []
    for r in rows[:300]:
        t0 = time.perf_counter()
        clf.predict(r["text"])
        single.append((time.perf_counter() - t0) * 1000)

    y = np.array([int(r["label"] > 0) for r in rows])
    s = np.array(scores)
    pred = (s >= clf.threshold).astype(int)

    by_source = defaultdict(list)
    for i, r in enumerate(rows):
        by_source[r["source"]].append(i)
    per_source = {}
    for src, idx in sorted(by_source.items()):
        idx = np.array(idx)
        per_source[src] = binary_metrics(y[idx], pred[idx])

    # 3-way confusion matrix: true label x predicted label
    confusion = {t: {p: 0 for p in LABELS} for t in LABELS}
    for r, lp in zip(rows, labels_pred, strict=True):
        confusion[LABELS[r["label"]]][lp] += 1

    # threshold sweep, for the trade-off table in the docs
    sweep = []
    for t in (0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9):
        m = binary_metrics(y, (s >= t).astype(int))
        sweep.append({"threshold": t, "f1": m["f1"], "precision": m["precision"],
                      "recall": m["recall"], "fpr": m["fpr"]})

    single_sorted = sorted(single)
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "model": str(args.model),
        "model_meta": {k: v for k, v in clf.meta.items() if k != "log"},
        "threshold": clf.threshold,
        "test_rows": len(rows),
        "overall": binary_metrics(y, pred),
        "per_source": per_source,
        "confusion_3class": confusion,
        "threshold_sweep": sweep,
        "latency_ms": {
            "single_request": {"n": len(single), "p50": round(statistics.median(single), 2),
                               "p95": round(single_sorted[int(0.95 * (len(single) - 1))], 2),
                               "p99": round(single_sorted[int(0.99 * (len(single) - 1))], 2)},
            f"batch_of_{args.bs}_mean": round(statistics.mean(batch_ms), 2),
        },
        "environment": environment() | {"device": args.device},
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps({"overall": report["overall"], "latency_ms": report["latency_ms"]}, indent=2))
    for src, m in per_source.items():
        print(f"{src:45s} n={m['n']:5d} f1={m['f1']:.3f} fpr={m['fpr']:.3f} recall={m['recall']:.3f}")


if __name__ == "__main__":
    main()
