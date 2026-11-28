FROM python:3.13-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-install-project

COPY src/ src/
COPY infra/ infra/
COPY configs/ configs/
COPY contracts/ contracts/
COPY db/ db/
COPY skills/ skills/
RUN uv sync --locked --no-dev

FROM python:3.13-slim AS runtime

RUN groupadd --system dutybound && useradd --system --gid dutybound --create-home dutybound

WORKDIR /app
COPY --from=builder /app /app

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app" \
    PORT=8000 \
    PYTHONUNBUFFERED=1

USER dutybound
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/healthz', timeout=3)"

CMD ["sh", "-c", "exec uvicorn dutybound.api:create_app --factory --host 0.0.0.0 --port ${PORT:-8000}"]
