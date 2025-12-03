"""Pytest configuration ensuring WindowsSelectorEventLoopPolicy for psycopg 3 async."""

from __future__ import annotations

import asyncio
import sys

import pytest

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"
