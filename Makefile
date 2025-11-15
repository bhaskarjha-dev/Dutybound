export PYTHONUNBUFFERED := 1

.PHONY: setup migrate test check

setup:
	uv sync

migrate:
	uv run --no-sync dutybound migrate

test:
	uv run --no-sync pytest tests/

check:
	uv run --no-sync ruff check src tests
	uv run --no-sync ruff format --check src tests
	uv run --no-sync pyrefly check
	uv run --no-sync pytest tests/
