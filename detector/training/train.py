"""Fine-tune a small transformer on data/{train,val}.jsonl.

The decision threshold on p(malicious) is picked on the validation split as
the lowest value whose false-positive rate stays under --max-fpr; the test
split is never looked at here.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import DataLoader
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

from agentshield_detector.model import LABELS


def read_jsonl(path: Path) -> list[dict]:
    with open(path) as f:
        return [json.loads(line) for line in f]


def pick_device() -> torch.device:
    if torch.cuda.is_available():
        return torch.device("cuda")
    if torch.backends.mps.is_available():
        return torch.device("mps")
    return torch.device("cpu")


@torch.inference_mode()
def malicious_scores(model, tok, rows, device, max_len, bs=64) -> np.ndarray:
    model.eval()
    scores = []
    for i in range(0, len(rows), bs):
        batch = [r["text"] for r in rows[i:i + bs]]
        enc = tok(batch, truncation=True, max_length=max_len, padding=True, return_tensors="pt").to(device)
        p = torch.softmax(model(**enc).logits.float(), dim=-1)
        scores.append((1 - p[:, 0]).cpu().numpy())
    return np.concatenate(scores)


def length_bucketed_batches(rows, bs, seed, pool=50):
    """Batches of similar-length texts: shuffled pools of bs*pool rows are
    sorted by length and cut into batches, then batch order is shuffled.
    Cuts padding (and memory) a lot on mixed short/long data."""
    rng = random.Random(seed)
    idx = list(range(len(rows)))
    rng.shuffle(idx)
    batches = []
    for i in range(0, len(idx), bs * pool):
        chunk = sorted(idx[i:i + bs * pool], key=lambda j: len(rows[j]["text"]))
        batches += [chunk[k:k + bs] for k in range(0, len(chunk), bs)]
    rng.shuffle(batches)
    return batches


def threshold_for_fpr(scores: np.ndarray, y: np.ndarray, max_fpr: float) -> float:
    neg = np.sort(scores[y == 0])
    if len(neg) == 0:
        return 0.5
    k = int(math.floor(len(neg) * (1 - max_fpr)))
    k = min(max(k, 0), len(neg) - 1)
    return float(max(neg[k], 0.05)) + 1e-6


def f1_at(scores, y, t) -> tuple[float, float]:
    pred = scores >= t
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    f1 = 2 * tp / max(2 * tp + fp + fn, 1)
    fpr = fp / max(int((y == 0).sum()), 1)
    return f1, fpr


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--base", default="sentence-transformers/all-MiniLM-L6-v2")
    ap.add_argument("--base-revision", default="1110a243fdf4706b3f48f1d95db1a4f5529b4d41")
    ap.add_argument("--out", default="models/agentshield-minilm")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--bs", type=int, default=16)
    ap.add_argument("--lr", type=float, default=5e-5)
    ap.add_argument("--max-len", type=int, default=256)
    ap.add_argument("--max-fpr", type=float, default=0.02)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = pick_device()
    data = Path(args.data)
    train, val = read_jsonl(data / "train.jsonl"), read_jsonl(data / "val.jsonl")

    tok = AutoTokenizer.from_pretrained(args.base, revision=args.base_revision)  # nosec B615 - pinned
    model = AutoModelForSequenceClassification.from_pretrained(  # nosec B615 - pinned
        args.base, revision=args.base_revision, num_labels=len(LABELS),
        id2label=dict(enumerate(LABELS)), label2id={n: i for i, n in enumerate(LABELS)},
    ).to(device)

    counts = np.bincount([r["label"] for r in train], minlength=len(LABELS))
    weights = torch.tensor(np.sqrt(counts.sum() / np.maximum(counts, 1)), dtype=torch.float32, device=device)
    loss_fn = torch.nn.CrossEntropyLoss(weight=weights / weights.mean())

    def collate(rows):
        # A handful of fixed shapes instead of one per batch: the MPS
        # allocator fragments badly on ever-changing tensor sizes.
        enc = tok([r["text"] for r in rows], truncation=True, max_length=args.max_len,
                  padding=True, pad_to_multiple_of=64, return_tensors="pt")
        enc["labels"] = torch.tensor([r["label"] for r in rows])
        return enc

    loader = DataLoader(train, batch_sampler=length_bucketed_batches(train, args.bs, args.seed),
                        collate_fn=collate)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total = len(loader) * args.epochs
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * total), total)

    y_val = np.array([int(r["label"] > 0) for r in val])
    best = (-1.0, None)
    log = []
    for epoch in range(args.epochs):
        model.train()
        t0, running = time.time(), 0.0
        for step, batch in enumerate(loader):
            batch = {k: v.to(device) for k, v in batch.items()}
            labels = batch.pop("labels")
            loss = loss_fn(model(**batch).logits, labels)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            opt.zero_grad(set_to_none=True)
            running += loss.item()
            if device.type == "mps" and step % 25 == 0:
                torch.mps.empty_cache()
            if step % 100 == 0:
                print(f"epoch {epoch} step {step}/{len(loader)} loss {running / (step + 1):.4f}", flush=True)
        s = malicious_scores(model, tok, val, device, args.max_len)
        t = threshold_for_fpr(s, y_val, args.max_fpr)
        f1, fpr = f1_at(s, y_val, t)
        rec = {"epoch": epoch, "train_loss": running / len(loader), "val_f1": f1, "val_fpr": fpr,
               "threshold": t, "seconds": round(time.time() - t0, 1)}
        log.append(rec)
        print(json.dumps(rec), flush=True)
        if f1 > best[0]:
            best = (f1, t)
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            model.save_pretrained(out)
            tok.save_pretrained(out)
            meta = {"base_model": args.base, "base_revision": args.base_revision,
                    "threshold": t, "max_len": args.max_len, "labels": LABELS,
                    "selected_epoch": epoch, "max_val_fpr": args.max_fpr, "device": str(device),
                    "train_rows": len(train), "val_rows": len(val), "log": log}
            (out / "agentshield.json").write_text(json.dumps(meta, indent=2))
    print(f"best val F1 {best[0]:.4f} at threshold {best[1]:.4f}")


if __name__ == "__main__":
    main()
