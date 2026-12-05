IMAGE ?= voiceguard:1.0.0
OUT ?= $(CURDIR)/out
VENV ?= .venv
LOCAL = PYTHONPATH=src OMP_NUM_THREADS=1 $(VENV)/bin/python
# No network at run time; files are written as the calling user.
RUN = docker run --rm --network none --user "$$(id -u):$$(id -g)" -v "$(OUT)":/app/out

.PHONY: run build test audit bench setup run-local test-local bench-local lint

run: build
	@mkdir -p "$(OUT)"
	$(RUN) $(IMAGE)

build:
	docker build --target runtime -t $(IMAGE) .

test:
	docker build --target test -t $(IMAGE)-test .
	docker run --rm --network none $(IMAGE)-test

audit: build
	@test -f "$(INPUT)" || { echo "usage: make audit INPUT=calls.jsonl"; exit 2; }
	@mkdir -p "$(OUT)"
	$(RUN) -v "$(abspath $(INPUT))":/data/input.jsonl:ro $(IMAGE) audit --input /data/input.jsonl --out out/external

bench: build
	@mkdir -p "$(OUT)"
	$(RUN) $(IMAGE) bench

setup:
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install --require-hashes -r requirements-dev.lock

run-local:
	$(LOCAL) -m voiceguard demo

test-local:
	$(LOCAL) -m pytest -p no:cacheprovider

bench-local:
	$(LOCAL) -m voiceguard bench

lint:
	$(VENV)/bin/ruff check src tests
	$(VENV)/bin/ruff format --check src tests
