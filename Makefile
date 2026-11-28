SHELL := /bin/bash
PY    := .venv/bin/python
MODEL := detector/models/agentshield-minilm
MODEL_URL := https://github.com/Hemanth-UF-CS/agent-shield/releases/download/model-v1/agentshield-minilm.tar.gz

.PHONY: help setup model data train calibrate eval test test-go test-py test-ui lint up down kind-up bench demo clean

help: ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

setup: ## python venv + dashboard deps
	python3 -m venv .venv && $(PY) -m pip install -q -r detector/requirements-dev.txt
	cd dashboard && npm ci

model: ## download the trained detector (or run `make train`)
	@if [ -f $(MODEL)/config.json ]; then echo "model present"; else \
	  mkdir -p detector/models && curl -fsSL $(MODEL_URL) | tar xz -C detector/models; fi

data: ## build train/val/test splits from pinned public datasets
	cd detector && ../$(PY) -m training.prepare_data --out data

train: data ## fine-tune, calibrate on validation, evaluate on test
	cd detector && PYTHONPATH=. ../$(PY) -m training.train
	$(MAKE) calibrate eval

calibrate:
	cd detector && PYTHONPATH=. ../$(PY) -m training.calibrate

eval: ## model-only and full-pipeline evaluation (pipeline needs `make detector` running)
	cd detector && PYTHONPATH=. ../$(PY) -m training.evaluate
	cd gateway && go run ./cmd/evalgw

test: test-go test-py test-ui ## all test suites

test-go:
	cd gateway && go test -race ./...

test-py:
	cd detector && ../$(PY) -m pytest -q

test-ui:
	cd dashboard && npm test

lint:
	cd gateway && go vet ./... && golangci-lint run ./...
	cd detector && ../.venv/bin/ruff check . && ../.venv/bin/bandit -q -r agentshield_detector training -ll
	cd dashboard && npm run lint

up: model ## full stack in Docker Compose
	docker compose -f deploy/docker-compose.yml up --build -d
	@echo "dashboard: http://localhost:8080/dashboard/   grafana: http://localhost:3000"

down:
	docker compose -f deploy/docker-compose.yml down -v

kind-up: model ## local Kubernetes cluster with the kind overlay
	kind create cluster --name agentshield || true
	docker build -t agentshield/gateway:local -f deploy/docker/gateway.Dockerfile .
	docker build -t agentshield/fakeupstream:local --build-arg TARGET=fakeupstream -f deploy/docker/gateway.Dockerfile .
	docker build -t agentshield/detector:local -f deploy/docker/detector.Dockerfile .
	kind load docker-image agentshield/gateway:local agentshield/fakeupstream:local agentshield/detector:local --name agentshield
	kubectl apply -k deploy/k8s/overlays/kind --load-restrictor LoadRestrictionsNone 2>/dev/null || \
	  kubectl kustomize deploy/k8s/overlays/kind --load-restrictor LoadRestrictionsNone | kubectl apply -f -
	kubectl -n agentshield rollout status deploy/gateway --timeout=180s

bench: ## latency benchmark against a running local stack
	source deploy/demo-keys.env && cd gateway && go run ./cmd/loadgen -key $$AGENTSHIELD_DEMO_APP_KEY

demo: ## send mixed demo traffic through a running gateway
	source deploy/demo-keys.env && cd gateway && go run ./cmd/demotraffic -n 400 -rps 15

clean:
	rm -rf bin dashboard/dist gateway/coverage.out detector/.coverage
