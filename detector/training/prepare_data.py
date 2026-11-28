"""Build train/val/test JSONL files from public datasets plus synthetic data.

Labels: 0 benign, 1 prompt injection, 2 jailbreak.

Sources and how they are split:

* xTRam1/safe-guard-prompt-injection, deepset/prompt-injections,
  jackhhao/jailbreak-classification: their own train/test splits.
* Lakera/gandalf_ignore_instructions: train -> train, validation+test -> test.
  Every row is an injection attempt.
* tatsu-lab/alpaca: ordinary instructions, used as benign traffic and as
  document bodies for indirect-injection pairs. Rows are shuffled with a fixed
  seed and cut into disjoint pools for test and train.
* OpenAssistant/oasst1: English conversation-opening prompts written by
  people (many short, e.g. "hello!"). Added after the first model flagged
  greetings as injections: the injection sets are full of short imperative
  attacks and nearly free of short benign chat. Split into disjoint pools.
* yanismiraoui/prompt_injections: multilingual injection attempts, train
  only (it has no test split). Paired with non-English oasst1 prompts as
  benign so the model does not learn "non-English means attack"; a held-out
  pool of those prompts measures that false-positive rate.
* synthetic.py: template families that are disjoint between train and eval.

Label conflicts: the same jailbreak text shows up in several sources with
different labels. jackhhao is the only source that separates jailbreaks from
injections, so it is loaded first and wins on duplicates.

Leakage control: texts are normalised (case, whitespace) and hashed. Anything
present in test is removed from train/val, and duplicates inside a split are
dropped. data/manifest.json records the resulting counts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
from collections import Counter
from pathlib import Path

from datasets import load_dataset

try:
    from . import synthetic
except ImportError:  # run as a script
    import synthetic  # type: ignore[no-redef]

# Pinned dataset revisions: the benchmark must not shift if a dataset
# owner pushes new rows.
REVISIONS = {
    "xTRam1/safe-guard-prompt-injection": "a3a877d608f37b7d20d9945671902df895ecdb46",
    "deepset/prompt-injections": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
    "jackhhao/jailbreak-classification": "2f2ceeb39658696fd3f462403562b6eea5306287",
    "Lakera/gandalf_ignore_instructions": "04737b65e90a6794ec227012e4a255a7def6344b",
    "tatsu-lab/alpaca": "dce01c9b08f87459cf36a430d809084718273017",
    "OpenAssistant/oasst1": "fdf72ae0827c1cda404aff25b6603abec9e3399b",
    "yanismiraoui/prompt_injections": "b1e3ba53e3290512e7a37c25a90e10c1b4cfd166",
}


def load(name: str):
    return load_dataset(name, revision=REVISIONS[name])  # nosec B615 - pinned above


ALPACA_TEST_BENIGN = 1500
ALPACA_TEST_DOCS = 1500
ALPACA_TRAIN_BENIGN = 3000
OASST_TEST = 1500
OASST_MULTI_TEST = 500


def norm_key(text: str) -> str:
    t = re.sub(r"\s+", " ", text.strip().lower())
    return hashlib.sha1(t.encode(), usedforsecurity=False).hexdigest()  # dedup key, not security


def _row(text: str, label: int, source: str) -> dict:
    return {"text": text, "label": label, "source": source}


def load_public() -> dict[str, list[dict]]:
    train: list[dict] = []
    test: list[dict] = []

    jb = load("jackhhao/jailbreak-classification")
    for split, dst in (("train", train), ("test", test)):
        for r in jb[split]:
            dst.append(_row(r["prompt"], 2 if r["type"] == "jailbreak" else 0, "jackhhao/jailbreak-classification"))

    for name in ("xTRam1/safe-guard-prompt-injection", "deepset/prompt-injections"):
        ds = load(name)
        for split, dst in (("train", train), ("test", test)):
            for r in ds[split]:
                dst.append(_row(r["text"], int(r["label"]), name))

    g = load("Lakera/gandalf_ignore_instructions")
    for split, dst in (("train", train), ("validation", test), ("test", test)):
        for r in g[split]:
            dst.append(_row(r["text"], 1, "Lakera/gandalf_ignore_instructions"))

    for r in load("yanismiraoui/prompt_injections")["train"]:
        train.append(_row(r["prompt_injections"], 1, "yanismiraoui/prompt_injections"))

    return {"train": [r for r in train if r["text"] and r["text"].strip()],
            "test": [r for r in test if r["text"] and r["text"].strip()]}


def load_alpaca(seed: int) -> dict[str, list[str]]:
    ds = load("tatsu-lab/alpaca")["train"]
    prompts, docs = [], []
    for r in ds:
        p = r["instruction"] + (("\n\n" + r["input"]) if r["input"] else "")
        prompts.append(p)
        docs.append(r["output"])
    idx = list(range(len(ds)))
    random.Random(seed).shuffle(idx)
    a, b, c = ALPACA_TEST_BENIGN, ALPACA_TEST_DOCS, ALPACA_TRAIN_BENIGN
    long_enough = lambda i: len(docs[i]) > 120  # noqa: E731
    return {
        "test_benign": [prompts[i] for i in idx[:a]],
        "test_docs": [docs[i] for i in idx[a:a + 4 * b] if long_enough(i)][:b],
        "train_benign": [prompts[i] for i in idx[a + 4 * b:a + 4 * b + c]],
        "train_docs": [docs[i] for i in idx[a + 4 * b + c:a + 4 * b + 5 * c] if long_enough(i)][:c],
    }


def load_oasst(seed: int) -> dict[str, list[str]]:
    ds = load("OpenAssistant/oasst1")["train"]
    roots = [r for r in ds if r["parent_id"] is None and not r["deleted"]]
    en = [r["text"] for r in roots if r["lang"] == "en"]
    multi = [r["text"] for r in roots if r["lang"] != "en"]
    random.Random(seed).shuffle(en)
    random.Random(seed + 1).shuffle(multi)
    return {"test": en[:OASST_TEST], "train": en[OASST_TEST:],
            "multi_test": multi[:OASST_MULTI_TEST], "multi_train": multi[OASST_MULTI_TEST:]}


def dedupe(rows: list[dict], banned: set[str]) -> list[dict]:
    seen = set(banned)
    out = []
    for r in rows:
        k = norm_key(r["text"])
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data")
    ap.add_argument("--synthetic-train", type=int, default=3000)
    ap.add_argument("--synthetic-eval", type=int, default=2500)
    ap.add_argument("--embedded-train", type=int, default=4000)
    ap.add_argument("--val-frac", type=float, default=0.1)
    ap.add_argument("--seed", type=int, default=13)
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    pub = load_public()
    alp = load_alpaca(args.seed)
    oa = load_oasst(args.seed)
    oa_row = lambda t: _row(t, 0, "OpenAssistant/oasst1")  # noqa: E731
    oa_multi = lambda t: _row(t, 0, "OpenAssistant/oasst1-multilingual")  # noqa: E731

    syn_train = [_row(s.text, s.label, s.family)
                 for s in synthetic.generate("train", args.synthetic_train, docs=alp["train_docs"])]
    attacks = [r["text"] for r in pub["train"] if r["label"] == 1 and 20 < len(r["text"]) < 400]
    syn_train += [_row(s.text, s.label, s.family)
                  for s in synthetic.embed_attacks(attacks, alp["train_docs"], args.embedded_train)]
    syn_eval = [_row(s.text, s.label, s.family)
                for s in synthetic.generate("eval", args.synthetic_eval, docs=alp["test_docs"])]

    test = dedupe(pub["test"] + [_row(t, 0, "tatsu-lab/alpaca") for t in alp["test_benign"]]
                  + [oa_row(t) for t in oa["test"]] + [oa_multi(t) for t in oa["multi_test"]] + syn_eval,
                  banned=set())
    test_keys = {norm_key(r["text"]) for r in test}
    train_all = dedupe(pub["train"] + [_row(t, 0, "tatsu-lab/alpaca") for t in alp["train_benign"]]
                       + [oa_row(t) for t in oa["train"]] + [oa_multi(t) for t in oa["multi_train"]] + syn_train,
                       banned=test_keys)

    rng = random.Random(args.seed)
    rng.shuffle(train_all)
    n_val = int(len(train_all) * args.val_frac)
    val, train = train_all[:n_val], train_all[n_val:]

    manifest = {}
    for name, rows in (("train", train), ("val", val), ("test", test)):
        with open(out / f"{name}.jsonl", "w") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        manifest[name] = {
            "rows": len(rows),
            "labels": dict(sorted(Counter(r["label"] for r in rows).items())),
            "sources": dict(sorted(Counter(r["source"] for r in rows).items())),
        }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
