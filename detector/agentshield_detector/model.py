"""Transformer classifier for prompt injection and jailbreak attempts.

Long inputs are split into overlapping token windows and the most malicious
window decides. An injection hidden at the end of a long retrieved document
would otherwise fall off the end of a truncated sequence, which is exactly the
case attackers aim for.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

LABELS = ("benign", "prompt_injection", "jailbreak")


@dataclass(frozen=True)
class Prediction:
    label: str
    score: float  # probability the text is malicious (1 - p_benign)
    probs: dict[str, float]
    windows: int


class InjectionClassifier:
    def __init__(self, model_dir: str | Path, device: str = "cpu", max_len: int = 256, stride: int = 64,
                 threads: int | None = None):
        self.model_dir = Path(model_dir)
        self.device = torch.device(device)
        self.max_len = max_len
        self.stride = stride
        if threads:
            torch.set_num_threads(threads)
        # local directory, never a Hub download (HF_HUB_OFFLINE in the image)
        self.tokenizer = AutoTokenizer.from_pretrained(self.model_dir)  # nosec B615
        self.model = AutoModelForSequenceClassification.from_pretrained(  # nosec B615
            self.model_dir).to(self.device).eval()
        meta_path = self.model_dir / "agentshield.json"
        self.meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
        self.threshold = float(self.meta.get("threshold", 0.5))
        # Tokenizers are not guaranteed thread-safe; inference is cheap enough
        # that a lock costs less than one model copy per worker thread.
        self._lock = threading.Lock()

    @torch.inference_mode()
    def predict_batch(self, texts: list[str]) -> list[Prediction]:
        if not texts:
            return []
        with self._lock:
            enc = self.tokenizer(
                texts,
                truncation=True,
                max_length=self.max_len,
                stride=self.stride,
                return_overflowing_tokens=True,
                padding=True,
                return_tensors="pt",
            )
            owner = enc.pop("overflow_to_sample_mapping").tolist()
            enc.pop("offset_mapping", None)
            enc = {k: v.to(self.device) for k, v in enc.items()}
            probs = torch.softmax(self.model(**enc).logits.float(), dim=-1).cpu()

        best: dict[int, torch.Tensor] = {}
        counts: dict[int, int] = {}
        for w, i in enumerate(owner):
            counts[i] = counts.get(i, 0) + 1
            # keep the window with the lowest benign probability
            if i not in best or probs[w, 0] < best[i][0]:
                best[i] = probs[w]
        out = []
        for i in range(len(texts)):
            p = best[i]
            mal = float(1.0 - p[0])
            label = LABELS[0] if mal < self.threshold else LABELS[1 + int(torch.argmax(p[1:]))]
            out.append(Prediction(label, mal, {n: float(p[j]) for j, n in enumerate(LABELS)}, counts[i]))
        return out

    def predict(self, text: str) -> Prediction:
        return self.predict_batch([text])[0]
