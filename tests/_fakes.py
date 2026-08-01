"""Shared in-memory fakes for reasoning unit tests.

FakeValkeyClient is a fake, not a mock-of-behavior — it implements the same
read/write/query shape as the real ValkeyClient (src/storage/valkey) well
enough for pure business-logic unit tests. Persistence-boundary *correctness*
is covered by tests/integration/, which uses a real Valkey testcontainer.

Copied from deepsense-core-engine tests/unit/_fakes.py (FakeValkeyClient
only). Drift against core surfaces exactly when the core pin is bumped —
which is when it should.
"""
from __future__ import annotations

from typing import Any


class FakeValkeyClient:
    def __init__(self) -> None:
        self._store: dict[str, dict[str, Any]] = {}

    async def read(self, key: str, key_dict: dict[str, Any] | None = None) -> dict[str, Any] | None:
        return self._store.get(key)

    async def write(self, key: str, record: dict[str, Any]) -> None:
        self._store.setdefault(key, {}).update(record)

    async def query(
        self, pattern: str, filters: dict[str, Any], limit: int = 50
    ) -> list[dict[str, Any]]:
        """Mirrors ValkeyClient.query: glob key match + stringified equality
        on every filter key."""
        import fnmatch

        results: list[dict[str, Any]] = []
        for key, data in self._store.items():
            if not fnmatch.fnmatch(key, pattern):
                continue
            if all(str(data.get(k)) == str(v) for k, v in filters.items()):
                results.append(data)
                if len(results) >= limit:
                    break
        return results

    async def set_entity_baseline(self, entity_id: str, baseline: dict[str, Any]) -> None:
        await self.write(f"entity:baseline:{entity_id}", baseline)

    async def get_entity_baseline(self, entity_id: str) -> dict[str, Any] | None:
        return await self.read(f"entity:baseline:{entity_id}")
