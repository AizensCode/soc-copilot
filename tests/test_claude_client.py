"""The Anthropic client's retry-wait cap (no API, no network, no key).

The cap overrides a private SDK method, so these tests drive the SDK's real
retry loop: a mock transport answers the first request with a 429 that
carries a Retry-After header and the second with a message, and the SDK's
sleep is replaced so each wait is recorded without being sat through. If an
SDK update renames or reshapes the overridden method, the wait comes back
uncapped and the first test fails.

    uv run pytest tests/test_claude_client.py -v
"""
import ast
import asyncio
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import anthropic
import anyio
import httpx2
import pytest

import soc_copilot.copilot as copilot_module
import soc_copilot.digest as digest_module
import soc_copilot.followup as followup_module
from soc_copilot import claude_client
from soc_copilot.claude_client import (
    MAX_RETRY_WAIT_SECONDS,
    CappedRetryAnthropic,
    make_client,
)
from soc_copilot.copilot import SOCCopilot
from soc_copilot.digest import write_briefing
from soc_copilot.followup import FollowUpSession
from soc_copilot.history import AlertHistoryStore

_MESSAGE = {
    "id": "msg_test",
    "type": "message",
    "role": "assistant",
    "model": "claude-sonnet-5",
    "content": [{"type": "text", "text": "ok"}],
    "stop_reason": "end_turn",
    "stop_sequence": None,
    "usage": {"input_tokens": 1, "output_tokens": 1},
}

_RATE_LIMITED = {
    "type": "error",
    "error": {"type": "rate_limit_error", "message": "rate limited"},
}


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    """Fail any request that would leave the machine.

    config.py loads .env, so a regression that built a real client here
    would carry a real key. The SDK's default client sends through
    AsyncHTTPTransport; the mock transport below is a different class.
    """

    async def refuse(self, request):
        raise AssertionError(f"a test tried to reach {request.url}")

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", refuse)


async def _waits_before_success(monkeypatch, retry_headers: dict) -> list[float]:
    """Send one request through the capped client and return each retry wait."""
    requests = []

    def answer(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx2.Response(429, headers=retry_headers, json=_RATE_LIMITED)
        return httpx2.Response(200, json=_MESSAGE)

    waits = []

    async def record_wait(seconds):
        waits.append(seconds)

    # The SDK waits between retries with anyio.sleep. If it ever waits some
    # other way, the timeout below fails the test within seconds instead of
    # letting it sleep for real.
    monkeypatch.setattr(anyio, "sleep", record_wait)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(answer)) as http:
        # An explicit key keeps the SDK from looking for credentials anywhere.
        client = CappedRetryAnthropic(api_key="test-key", http_client=http)
        async with asyncio.timeout(10):
            message = await client.messages.create(
                model="claude-sonnet-5",
                max_tokens=16,
                messages=[{"role": "user", "content": "hi"}],
            )
    assert message.content[0].text == "ok"
    assert len(requests) == 2  # one 429, then the retry that succeeded
    return waits


async def test_a_long_retry_after_waits_only_the_cap(monkeypatch):
    waits = await _waits_before_success(monkeypatch, {"retry-after": "3600"})
    assert waits == [MAX_RETRY_WAIT_SECONDS]


async def test_a_long_retry_after_ms_waits_only_the_cap(monkeypatch):
    # The SDK reads retry-after-ms before retry-after, so it needs its own test.
    waits = await _waits_before_success(monkeypatch, {"retry-after-ms": "3600000"})
    assert waits == [MAX_RETRY_WAIT_SECONDS]


async def test_a_short_retry_after_is_waited_as_sent(monkeypatch):
    # A wait under the cap is the server's to set, so it passes through as sent.
    waits = await _waits_before_success(monkeypatch, {"retry-after": "2"})
    assert waits == [2.0]


def test_make_client_reads_the_key_when_called(monkeypatch):
    keyed = replace(claude_client.settings, ANTHROPIC_KEY="key-at-call-time")
    monkeypatch.setattr(claude_client, "settings", keyed)
    client = make_client()
    assert isinstance(client, CappedRetryAnthropic)
    assert client.api_key == "key-at-call-time"


def _record_make_client(monkeypatch, module, client) -> list[None]:
    calls = []

    def fake_make_client():
        calls.append(None)
        return client

    monkeypatch.setattr(module, "make_client", fake_make_client)
    return calls


def test_the_copilot_builds_its_client_through_make_client(monkeypatch, tmp_path):
    sentinel = object()
    calls = _record_make_client(monkeypatch, copilot_module, sentinel)
    copilot = SOCCopilot(history_store=AlertHistoryStore(tmp_path / "h.jsonl"))
    assert copilot.client is sentinel
    assert len(calls) == 1


def test_a_follow_up_without_a_client_builds_one_through_make_client(
    monkeypatch, tmp_path
):
    calls = _record_make_client(monkeypatch, followup_module, object())
    # The client is built before the grounding lookup, which then fails on
    # the empty store. That order is enough to see which builder ran.
    with pytest.raises(KeyError):
        FollowUpSession("no-such-alert", history_store=AlertHistoryStore(tmp_path / "h.jsonl"))
    assert len(calls) == 1


async def test_a_briefing_without_a_client_builds_one_through_make_client(monkeypatch):
    class _Messages:
        async def create(self, **kwargs):
            return SimpleNamespace(content=[SimpleNamespace(type="text", text="Briefing.")])

    calls = _record_make_client(
        monkeypatch, digest_module, SimpleNamespace(messages=_Messages())
    )
    assert await write_briefing({"window_hours": 24}) == "Briefing."
    assert len(calls) == 1


def _sdk_client_names() -> frozenset[str]:
    """Every client class the SDK exports, under each name it exports.

    Each one computes its own retry waits, so building any of them outside
    claude_client.py would skip the cap. The list includes the platform
    clients and the generic Client and AsyncClient names.
    """
    return frozenset(
        name
        for name in dir(anthropic)
        if isinstance(getattr(anthropic, name), type)
        and hasattr(getattr(anthropic, name), "_calculate_retry_timeout")
    )


def _client_calls(source: str, client_names: frozenset[str]) -> list[int]:
    """Lines in one module that build an SDK client, aliases included."""
    tree = ast.parse(source)
    bound = {}  # local name -> the anthropic name it was imported as
    roots = set()  # local names for the anthropic package or its modules
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "anthropic":
            for alias in node.names:
                bound[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "anthropic":
                    roots.add(alias.asname or "anthropic")
    roots |= set(bound)
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and bound.get(func.id) in client_names:
            lines.append(node.lineno)
        elif isinstance(func, ast.Attribute) and func.attr in client_names:
            root = func.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in roots:
                lines.append(node.lineno)
    return sorted(lines)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("from anthropic import AsyncAnthropic\nAsyncAnthropic()", [2]),
        ("from anthropic import AsyncAnthropic as Claude\nClaude()", [2]),
        ("from anthropic import AsyncClient\nAsyncClient()", [2]),
        ("import anthropic\nanthropic.Anthropic()", [2]),
        ("import anthropic as sdk\nsdk.AsyncAnthropicBedrock()", [2]),
        ("from anthropic import AnthropicError\nraise AnthropicError('x')", []),
        ("from anthropic import AsyncAnthropic\nc: AsyncAnthropic | None = None", []),
    ],
)
def test_the_client_guard_sees_through_aliases(source, expected):
    # The guard below is only as good as this detector, so it gets its own test.
    assert _client_calls(source, _sdk_client_names()) == expected


def test_no_module_builds_an_anthropic_client_around_the_cap():
    """Every client comes from claude_client, so none can skip the cap."""
    client_names = _sdk_client_names()
    assert {"Anthropic", "AsyncAnthropic"} <= client_names
    package = Path(claude_client.__file__).parent
    offenders = []
    for path in sorted(package.rglob("*.py")):
        if path == package / "claude_client.py":
            continue
        for line in _client_calls(path.read_text(encoding="utf-8"), client_names):
            offenders.append(f"{path.relative_to(package)}:{line}")
    assert offenders == []
