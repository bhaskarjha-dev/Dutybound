export PYTHONUNBUFFERED := 1

.PHONY: setup migrate seed data test check demo eval evidence

SUITE ?= tasks
LIVE ?= 0
EPOCHS ?= 1

setup:
	uv sync --locked

migrate:
	uv run --no-sync dutybound migrate

seed:
	uv run --no-sync dutybound seed

data:
	uv run --no-sync python -m dutybound.data.seed

test:
	uv run --no-sync pytest tests/

check:
	uv run --no-sync ruff check src tests evals mcp_audit infra
	uv run --no-sync ruff format --check src tests evals mcp_audit infra
	uv run --no-sync pyrefly check
	uv run --no-sync dutybound check-hygiene
	uv run --no-sync pytest tests/

demo:
	uv run --no-sync dutybound demo

eval:
	uv run --no-sync python -m evals.runner --suite $(SUITE) --live $(LIVE) --epochs $(EPOCHS)

evidence:
	uv run --no-sync python -m dutybound.evidence
