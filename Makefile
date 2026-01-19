export PYTHONUNBUFFERED := 1

.PHONY: setup migrate seed data test check demo

setup:
	uv sync

migrate:
	uv run --no-sync dutybound migrate

seed:
	uv run --no-sync dutybound seed

data:
	uv run --no-sync python -m dutybound.data.seed

test:
	uv run --no-sync pytest tests/

check:
	uv run --no-sync ruff check src tests evals
	uv run --no-sync ruff format --check src tests evals
	uv run --no-sync pyrefly check
	uv run --no-sync pytest tests/

demo:
	uv run --no-sync dutybound demo
