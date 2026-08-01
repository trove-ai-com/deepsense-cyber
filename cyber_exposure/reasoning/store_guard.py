"""Bounded-latency wrapper for reasoning-lane storage calls.

Every Valkey call in gather/memory/watch is already isolated in its own
try/except (fail-soft on an unreachable store), but none of those wrappers
fire on a HANG — a connection that accepts the call and never returns. This
applies a hard timeout so a stalled store degrades the answer instead of
stalling the whole pipeline mid-demo. The shared storage client itself
(src/storage/valkey/client.py) is never touched; this lives entirely in the
reasoning lane and wraps individual call sites.
"""
from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable
from typing import TypeVar

STORE_TIMEOUT_ENV = "DEEPSENSE_REASONING_STORE_TIMEOUT_SECONDS"
DEFAULT_STORE_TIMEOUT_SECONDS = 2.0

T = TypeVar("T")


def store_timeout_seconds() -> float:
    try:
        return float(os.getenv(STORE_TIMEOUT_ENV, str(DEFAULT_STORE_TIMEOUT_SECONDS)))
    except ValueError:
        return DEFAULT_STORE_TIMEOUT_SECONDS


async def store_call(coro: Awaitable[T], on_timeout: T) -> T:
    """Await ``coro`` with a hard timeout; on timeout, return ``on_timeout``
    so the caller's existing degraded/empty path takes over instead of the
    pipeline hanging. Any other exception propagates unchanged to the
    caller's own try/except (this only guards against hangs, not failures)."""
    try:
        return await asyncio.wait_for(coro, timeout=store_timeout_seconds())
    except asyncio.TimeoutError:
        return on_timeout
