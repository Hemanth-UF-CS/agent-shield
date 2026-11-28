"""HTTP API for the classifier.

POST /v1/classify  {"texts": [...]}  ->  one prediction per text
GET  /healthz      process is up
GET  /readyz       model loaded and queue not saturated
GET  /metrics      Prometheus
"""

from __future__ import annotations

import os
import time
from contextlib import asynccontextmanager
from typing import Protocol

from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel, Field

from .batcher import MicroBatcher, OverloadedError
from .model import Prediction

MAX_TEXTS = 64
MAX_CHARS = 32_000


class Classifier(Protocol):
    threshold: float

    def predict_batch(self, texts: list[str]) -> list[Prediction]: ...


class ClassifyIn(BaseModel):
    texts: list[str] = Field(min_length=1, max_length=MAX_TEXTS)


class PredictionOut(BaseModel):
    label: str
    score: float
    malicious: bool
    probs: dict[str, float]
    windows: int


class ClassifyOut(BaseModel):
    model: str
    threshold: float
    results: list[PredictionOut]
    inference_ms: float


def create_app(classifier: Classifier | None = None, model_name: str = "agentshield-minilm",
               max_batch: int = 32, max_wait_ms: float = 4.0) -> FastAPI:
    registry = CollectorRegistry()
    latency = Histogram("detector_request_seconds", "classify latency", registry=registry,
                        buckets=(0.002, 0.005, 0.01, 0.02, 0.035, 0.05, 0.075, 0.1, 0.25, 0.5, 1))
    verdicts = Counter("detector_verdicts_total", "verdicts by label", ["label"], registry=registry)
    rejected = Counter("detector_rejected_total", "requests shed due to overload", registry=registry)
    queue_depth = Gauge("detector_queue_depth", "pending inference jobs", registry=registry)

    state: dict = {}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        clf = classifier
        if clf is None:
            from .model import InjectionClassifier
            clf = InjectionClassifier(os.environ.get("AGENTSHIELD_MODEL_DIR", "models/agentshield-minilm"),
                                      device=os.environ.get("AGENTSHIELD_DEVICE", "cpu"),
                                      threads=int(os.environ.get("AGENTSHIELD_THREADS", "0")) or None)
        batcher = MicroBatcher(clf.predict_batch, max_batch=max_batch, max_wait_ms=max_wait_ms)
        batcher.start()
        state.update(clf=clf, batcher=batcher)
        yield
        await batcher.stop()

    app = FastAPI(title="AgentShield detector", version="1.0.0", lifespan=lifespan)

    @app.post("/v1/classify", response_model=ClassifyOut)
    async def classify(body: ClassifyIn) -> ClassifyOut:
        if any(len(t) > MAX_CHARS for t in body.texts):
            raise HTTPException(413, f"each text must be at most {MAX_CHARS} characters")
        t0 = time.perf_counter()
        try:
            preds = await state["batcher"].submit(body.texts)
        except OverloadedError:
            rejected.inc()
            raise HTTPException(503, "detector overloaded") from None
        dt = time.perf_counter() - t0
        latency.observe(dt)
        thr = state["clf"].threshold
        out = []
        for p in preds:
            verdicts.labels(p.label).inc()
            out.append(PredictionOut(label=p.label, score=round(p.score, 6), malicious=p.score >= thr,
                                     probs={k: round(v, 6) for k, v in p.probs.items()}, windows=p.windows))
        return ClassifyOut(model=model_name, threshold=thr, results=out, inference_ms=round(dt * 1000, 3))

    @app.get("/healthz")
    async def healthz():
        return {"ok": True}

    @app.get("/readyz")
    async def readyz(response: Response):
        b = state.get("batcher")
        ready = b is not None and b.depth() < 1024
        response.status_code = 200 if ready else 503
        return {"ready": ready, "queue_depth": b.depth() if b else None}

    @app.get("/metrics")
    async def metrics():
        b = state.get("batcher")
        queue_depth.set(b.depth() if b else 0)
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    return app
