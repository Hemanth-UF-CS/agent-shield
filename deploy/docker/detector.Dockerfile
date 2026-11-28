# syntax=docker/dockerfile:1
# Build context: repository root. Needs detector/models/agentshield-minilm
# (run `make model` first: downloads the release artifact or trains locally).
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 \
    AGENTSHIELD_MODEL_DIR=/srv/model AGENTSHIELD_THREADS=4
RUN useradd --uid 10001 --create-home detector
WORKDIR /srv
# CPU-only torch wheels keep the image well under 1 GB
RUN pip install --index-url https://download.pytorch.org/whl/cpu "torch>=2.4,<3"
COPY detector/requirements.txt .
RUN pip install -r requirements.txt
COPY detector/agentshield_detector ./agentshield_detector
COPY detector/models/agentshield-minilm ./model
USER detector
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/readyz').status==200 else 1)"
CMD ["uvicorn", "agentshield_detector.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
