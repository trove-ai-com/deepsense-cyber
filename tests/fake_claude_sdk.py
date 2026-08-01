"""House fake for the claude_agent_sdk module.

Copied from deepsense-core-engine tests/unit/test_base_agent.py (the fake
claude_agent_sdk block). The LLM boundary may be faked — the constitution
prohibits mocking only at persistence boundaries. Drift against core surfaces
exactly when the core pin is bumped — which is when it should.
"""
from __future__ import annotations

import sys
import types


class FakeResultMessage:
    def __init__(self, result: str):
        self.result = result


class FakeOptions:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class FakeTextBlock:
    def __init__(self, text: str):
        self.text = text


class FakeThinkingBlock:
    def __init__(self, thinking: str):
        self.thinking = thinking


class FakeToolUseBlock:
    def __init__(self, id: str, name: str, input: dict):
        self.id = id
        self.name = name
        self.input = input


class FakeToolResultBlock:
    def __init__(self, tool_use_id: str, content=None):
        self.tool_use_id = tool_use_id
        self.content = content


class FakeAssistantMessage:
    def __init__(self, content: list):
        self.content = content


class FakeUserMessage:
    def __init__(self, content):
        self.content = content


def install_fake_sdk(monkeypatch, results: list[str] | None, capture: dict | None = None):
    """Install a fake claude_agent_sdk whose query() yields the given results."""
    fake = types.ModuleType("claude_agent_sdk")
    fake.ClaudeAgentOptions = FakeOptions
    fake.ResultMessage = FakeResultMessage
    fake.TextBlock = FakeTextBlock
    fake.ThinkingBlock = FakeThinkingBlock
    fake.ToolUseBlock = FakeToolUseBlock
    fake.ToolResultBlock = FakeToolResultBlock
    fake.AssistantMessage = FakeAssistantMessage
    fake.UserMessage = FakeUserMessage

    async def query(prompt: str, options: FakeOptions):
        if capture is not None:
            capture["prompt"] = prompt
            capture["options"] = options
        for r in results or []:
            yield FakeResultMessage(r)

    fake.query = query

    def create_sdk_mcp_server(name, version, tools=None):
        if capture is not None:
            capture["mcp_tools"] = tools
        return {"name": name, "tools": tools}

    def sdk_tool(name, description, schema):
        def deco(handler):
            handler.tool_name = name
            handler.schema = schema
            return handler
        return deco

    fake.create_sdk_mcp_server = create_sdk_mcp_server
    fake.tool = sdk_tool
    monkeypatch.setitem(sys.modules, "claude_agent_sdk", fake)
    return fake
