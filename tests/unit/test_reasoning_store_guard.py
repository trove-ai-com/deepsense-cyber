"""Unit tests for the reasoning-lane store-call timeout guard (finding 1):
a hung Valkey call must degrade instead of stalling the pipeline."""
from __future__ import annotations

import asyncio

import pytest

from cyber_exposure.reasoning.store_guard import store_call


@pytest.mark.asyncio
async def test_returns_result_when_coro_completes_in_time(monkeypatch):
    monkeypatch.setenv("DEEPSENSE_REASONING_STORE_TIMEOUT_SECONDS", "1")

    async def fast() -> dict:
        return {"ok": True}

    assert await store_call(fast(), {}) == {"ok": True}


@pytest.mark.asyncio
async def test_returns_on_timeout_value_when_coro_hangs(monkeypatch):
    monkeypatch.setenv("DEEPSENSE_REASONING_STORE_TIMEOUT_SECONDS", "0.01")

    async def hangs() -> dict:
        await asyncio.sleep(10)
        return {"ok": True}  # pragma: no cover

    assert await store_call(hangs(), {}) == {}


@pytest.mark.asyncio
async def test_other_exceptions_propagate_unchanged(monkeypatch):
    monkeypatch.setenv("DEEPSENSE_REASONING_STORE_TIMEOUT_SECONDS", "1")

    async def broken() -> dict:
        raise ConnectionError("valkey down")

    with pytest.raises(ConnectionError):
        await store_call(broken(), {})


def test_store_timeout_seconds_falls_back_on_bad_env(monkeypatch):
    from cyber_exposure.reasoning.store_guard import (
        DEFAULT_STORE_TIMEOUT_SECONDS,
        store_timeout_seconds,
    )

    monkeypatch.setenv("DEEPSENSE_REASONING_STORE_TIMEOUT_SECONDS", "not-a-number")
    assert store_timeout_seconds() == DEFAULT_STORE_TIMEOUT_SECONDS
