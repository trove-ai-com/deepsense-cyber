"""Shared fixtures for the video-entity-tracking test suite.

Only the fixtures the reasoning/simulation tests actually use are defined here
(the full platform conftest lives in deepsense-core-engine): the hermeticity
autouse fixture and the session-scoped Valkey testcontainer. The suite runs
with no ANTHROPIC_API_KEY by design — tests must stay hermetic.
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from src.storage.valkey.client import ValkeyClient
from testcontainers.core.container import DockerContainer
from testcontainers.core.waiting_utils import wait_for_logs


@pytest.fixture(autouse=True)
def _no_agent_authorship(monkeypatch):
    """Keep the suite hermetic: agent authorship (T182/T183) reaches a real
    LLM backend, so it is off by default. Tests that exercise the agent path
    re-enable it and mock create_deepsense_agent. The Claude OAuth backend is
    also forced off so backend-selection tests see the API-key paths
    regardless of whether a `claude` CLI is installed on the machine."""
    monkeypatch.setenv("DEEPSENSE_AGENT_AUTHORSHIP", "0")
    monkeypatch.setattr(
        "src.agents.base.agent.claude_oauth_available", lambda: False
    )
    monkeypatch.setattr(
        "src.agents.base.agent.codex_cli_available", lambda: False
    )


@pytest.fixture(scope="session")
def valkey_container():
    container = DockerContainer("valkey/valkey:7.2").with_exposed_ports(6379)
    container.start()
    wait_for_logs(container, r"Ready to accept connections")
    yield container
    container.stop()


@pytest_asyncio.fixture
async def valkey_client(valkey_container: DockerContainer):
    host = valkey_container.get_container_host_ip()
    port = int(valkey_container.get_exposed_port(6379))
    client = ValkeyClient(host=host, port=port)
    await client.connect()
    yield client
    await client.close()
