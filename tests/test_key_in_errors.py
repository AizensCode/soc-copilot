"""A key or setting that no HTTP header can carry stays out of every message
(no API, no sleep).

The keys are made up, and every connection goes to a port on this machine
(127.0.0.1) or is refused before any lookup. httpx checks a header only when it is about to write it to a connection, so
a MockTransport would let a newline and a space through and these tests
would pass for the wrong reason. The refusals are provoked against a port
that takes connections and never answers.

    uv run pytest tests/test_key_in_errors.py -v
"""
import copy
import dataclasses
import json
import socket
import traceback
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest

from soc_copilot import claude_client, config, httpio
from soc_copilot.casemgmt import TheHiveClient
from soc_copilot.claude_client import make_client
from soc_copilot.copilot import SOCCopilot
from soc_copilot.elastic import ElasticAlertSource
from soc_copilot.history import AlertHistoryStore
from soc_copilot.lease import LeaseError, LeaseIndex
from soc_copilot.memory import ElasticLog
from soc_copilot.models import Alert, Investigation
from soc_copilot.rules import KibanaRuleSource
from soc_copilot.tools import (
    abuseipdb,
    logsearch,
    urlscan,
    virustotal,
    vt_behavior,
)
from soc_copilot.tools.abuseipdb import AbuseIPDBTool
from soc_copilot.tools.logsearch import SearchLogsTool
from soc_copilot.tools.registry import ToolRegistry
from soc_copilot.tools.urlscan import URLScanTool
from soc_copilot.tools.urlscan_submit import URLScanSubmitTool
from soc_copilot.tools.virustotal import VirusTotalTool
from soc_copilot.tools.vt_behavior import VTBehaviorTool
from tests.fake_lease import FakeLeaseIndex

NAME = FakeLeaseIndex.NAME
# Built at run time: a traceback prints the source line of each frame, and a
# literal on the line of a call would then read as a leak.
ACCENT_KEY = "MADEUPKEY" + chr(0xC9)
ACCENT_ORG = "S" + chr(0xE9) + "curit" + chr(0xE9)
UNUSABLE = ["MADEUPKEY\n", "MADEUPKEY ", ACCENT_KEY]
unusable_keys = pytest.mark.parametrize(
    "key", UNUSABLE, ids=["newline", "space", "accent"],
)


def leaked(text: str) -> bool:
    return "MADEUPKEY" in text or "É" in text or "\\xc9" in text


def shown(error: BaseException) -> str:
    return "".join(traceback.format_exception(error))


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


@pytest.fixture
def listener():
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield server


def _url(listener) -> str:
    return f"http://127.0.0.1:{listener.getsockname()[1]}"


def _heard(listener) -> bytes:
    """What its connections brought. The client has closed them all by now."""
    listener.setblocking(False)
    heard = b""
    while True:
        try:
            connection, _ = listener.accept()
        except BlockingIOError:                         # that was the last one
            return heard
        with connection:
            heard += connection.recv(4096)


class _ToListener(httpx.AsyncBaseTransport):
    """Sends every request, headers untouched, to the listener over the real
    transport. Only the URL changes, because the tools' URLs are fixed."""

    def __init__(self, port: int) -> None:
        self._port = port
        self._real = httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request):
        request.url = httpx.URL(
            f"http://127.0.0.1:{self._port}{request.url.raw_path.decode()}"
        )
        return await self._real.handle_async_request(request)

    async def aclose(self) -> None:
        await self._real.aclose()


def _async_client(listener) -> httpx.AsyncClient:
    port = listener.getsockname()[1]
    return httpx.AsyncClient(
        transport=_ToListener(port), timeout=1, trust_env=False,
    )


# --- the rule -----------------------------------------------------------------


@pytest.mark.parametrize("value", [
    "", "abc", "a b", "a\tb", " a", "a ", "\ta", "a\t", "a\n", "a\r", "a\r\n",
    "a\nb", "a\x00b", "a\x01b", "a\x1cb", "a\x7fb", "a\x0bb", "a\x0cb",
    "aÉb", "a\udcffb",
])
def test_header_problem_matches_what_httpx_sends(listener, value):
    refused = False
    with httpx.Client(timeout=0.3, trust_env=False) as client:
        try:
            client.get(_url(listener), headers={"X-Probe": value})
        except (httpx.LocalProtocolError, UnicodeError):
            refused = True
        except httpx.TimeoutException:
            pass                                # written, and never answered
    heard = _heard(listener)
    assert refused == (heard == b"")
    assert (httpio.header_problem(value) is None) == (not refused)


def test_header_problem_words():
    assert httpio.header_problem("aÉ") == "has a character outside ASCII"
    assert httpio.header_problem("a\n") == (
        "starts or ends with a space, tab or line break"
    )
    assert httpio.header_problem("a\x00b") == "has a control character in it"
    assert httpio.header_problem(None) is None
    assert httpio.unsendable("X_KEY", "a ") == (
        "X_KEY starts or ends with a space, tab or line break, "
        "which no HTTP header can carry, so nothing was sent"
    )
    assert httpio.unsendable("X_KEY", "fine") is None


# --- the services -------------------------------------------------------------


async def _elastic(listener, key):
    async with _async_client(listener) as client:
        await ElasticAlertSource(
            url=_url(listener), api_key=key, client=client
        ).fetch_alert_hits()


async def _kibana(listener, key):
    async with _async_client(listener) as client:
        await KibanaRuleSource(
            url=_url(listener), api_key=key, client=client
        ).fetch()


async def _thehive(listener, key):
    async with _async_client(listener) as client:
        await TheHiveClient(
            url=_url(listener), api_key=key, organisation="", client=client
        ).fetch_dispositions({}, set())


async def _memory(listener, key):
    with httpx.Client(timeout=1, trust_env=False) as client:
        ElasticLog(
            base_url=_url(listener), api_key=key, index="mem",
            ledger="ledger", writer="writer", client=client,
        ).records()


def _thehive_client(listener, key, client, organisation=""):
    return TheHiveClient(
        url=_url(listener), api_key=key, organisation=organisation,
        client=client,
    )


async def _thehive_create(listener, key):
    investigation = Investigation(
        alert_id="A1", verdict="false_positive", confidence="high",
        hypothesis="h", escalation_recommended=False,
    )
    async with _async_client(listener) as client:
        await _thehive_client(listener, key, client).create_alert(
            _alert(), investigation
        )


async def _thehive_case(listener, key):
    async with _async_client(listener) as client:
        await _thehive_client(listener, key, client)._get_case("c1")


SERVICES = {
    "elastic": (_elastic, "ELASTIC_API_KEY"),
    "thehive_create_alert": (_thehive_create, "THEHIVE_API_KEY"),
    "thehive_get_case": (_thehive_case, "THEHIVE_API_KEY"),
    "kibana": (_kibana, "ELASTIC_API_KEY"),
    "thehive": (_thehive, "THEHIVE_API_KEY"),
    "memory": (_memory, "ELASTIC_API_KEY"),
}


@unusable_keys
@pytest.mark.parametrize("service", list(SERVICES))
async def test_a_service_names_the_key_and_keeps_it_out(listener, key, service):
    call, variable = SERVICES[service]
    with pytest.raises(RuntimeError) as caught:
        await call(listener, key)
    error = caught.value
    assert variable in str(error)
    assert not leaked(str(error))
    assert not leaked(shown(error))
    assert _heard(listener) == b""


async def test_thehive_names_the_organisation(listener):
    with pytest.raises(RuntimeError) as caught:
        async with _async_client(listener) as client:
            organisation = ACCENT_ORG
            await _thehive_client(
                listener, "made-up", client, organisation
            ).fetch_dispositions({}, set())
    error = caught.value
    assert "THEHIVE_ORGANISATION" in str(error)
    assert "THEHIVE_API_KEY" not in str(error)
    assert "é" not in str(error) and "é" not in shown(error)
    assert "\\xe9" not in str(error) and "\\xe9" not in shown(error)
    assert _heard(listener) == b""


async def test_thehive_names_the_key_before_the_organisation(listener):
    with pytest.raises(RuntimeError) as caught:
        async with _async_client(listener) as client:
            await _thehive_client(
                listener, "MADEUPKEY\n", client, ACCENT_ORG
            ).fetch_dispositions({}, set())
    error = caught.value
    assert "THEHIVE_API_KEY" in str(error)
    assert "THEHIVE_ORGANISATION" not in str(error)
    assert not leaked(shown(error)) and "é" not in shown(error)
    assert _heard(listener) == b""


async def test_a_refused_host_is_a_runtime_error_naming_the_url():
    host = "http://es..test:9200"
    with httpx.Client(timeout=1, trust_env=False) as client:
        with pytest.raises(RuntimeError) as caught:
            ElasticLog(
                base_url=host, api_key="made-up", index="mem",
                ledger="ledger", writer="writer", client=client,
            ).records()
    assert "ELASTIC_URL" in str(caught.value)
    assert "ELASTIC_API_KEY" not in str(caught.value)
    # httpx refuses a punycode part that does not decode while it builds the
    # request, so this makes no lookup at all.
    refused = "http://xn--zz.test:9200"
    async with httpx.AsyncClient(timeout=1, trust_env=False) as aclient:
        with pytest.raises(RuntimeError) as caught:
            await ElasticAlertSource(
                refused, "made-up", client=aclient
            ).fetch_alert_hits()
    assert "ELASTIC_URL" in str(caught.value)
    assert "ELASTIC_API_KEY" not in str(caught.value)
    assert "made-up" not in shown(caught.value)


async def test_kibana_and_thehive_name_their_url_when_the_host_is_refused():
    refused = "http://xn--zz.test"
    async with httpx.AsyncClient(timeout=1, trust_env=False) as client:
        with pytest.raises(RuntimeError) as kibana:
            await KibanaRuleSource(
                url=refused, api_key="made-up", client=client
            ).fetch()
        with pytest.raises(RuntimeError) as thehive:
            await TheHiveClient(
                url=refused, api_key="made-up", organisation="", client=client
            ).fetch_dispositions({}, set())
    assert "KIBANA_URL" in str(kibana.value)
    assert "ELASTIC_API_KEY" not in str(kibana.value)
    assert "THEHIVE_URL" in str(thehive.value)
    assert "THEHIVE_API_KEY" not in str(thehive.value)


# --- the tools ----------------------------------------------------------------

HASH = "a" * 64


def _use_keys(monkeypatch, **keys):
    """Settings are frozen: swap in a copy, in every module that read it."""
    swapped = dataclasses.replace(config.settings, **keys)
    for module in (config, abuseipdb, virustotal, vt_behavior, urlscan, logsearch):
        monkeypatch.setattr(module, "settings", swapped)


def _tool(name, client, tmp_path):
    if name == "abuseipdb":
        return AbuseIPDBTool(client=client), {"ip": "8.8.8.8"}
    if name == "virustotal":
        return VirusTotalTool(client=client), {"file_hash": HASH}
    if name == "vt_behavior":
        return VTBehaviorTool(client=client), {"file_hash": HASH}
    if name == "urlscan":
        return URLScanTool(client=client), {"domain": "evil.example"}
    if name == "urlscan_submit":
        return (
            URLScanSubmitTool(client=client, inventory_path=tmp_path / "none.json"),
            {"url": "https://evil.example/x"},
        )
    raise AssertionError(name)


TOOLS = {
    "abuseipdb": ("ABUSEIPDB_API_KEY", {"ABUSEIPDB_KEY": None}),
    "virustotal": ("VIRUSTOTAL_API_KEY", {"VIRUSTOTAL_KEY": None}),
    "vt_behavior": ("VIRUSTOTAL_API_KEY", {"VIRUSTOTAL_KEY": None}),
    "urlscan": ("URLSCAN_API_KEY", {"URLSCAN_KEY": None}),
    "urlscan_submit": ("URLSCAN_API_KEY", {"URLSCAN_KEY": None}),
    "logsearch": ("ELASTIC_API_KEY", {}),
}


async def _run_tool(monkeypatch, listener, tmp_path, name, key):
    variable, setting = TOOLS[name]
    _use_keys(monkeypatch, **{k: key for k in setting})
    async with _async_client(listener) as client:
        if name == "logsearch":
            tool = SearchLogsTool(
                url=_url(listener), api_key=key, index="events", client=client,
            )
            args = {"filters": [{"field": "user.name", "value": "root"}]}
        else:
            tool, args = _tool(name, client, tmp_path)
        return variable, await tool.execute(**args)


@unusable_keys
@pytest.mark.parametrize("name", list(TOOLS))
async def test_a_tool_names_its_variable_and_keeps_the_key_out(
    monkeypatch, listener, tmp_path, key, name
):
    variable, result = await _run_tool(monkeypatch, listener, tmp_path, name, key)
    assert result.success is False
    assert result.model_error is False
    assert variable in result.error
    assert not leaked(result.error)
    assert _heard(listener) == b""
    # The claim the pipeline builds from it, and the one the agentic loop does.
    copilot = SOCCopilot(history_store=AlertHistoryStore(tmp_path / "h.jsonl"))
    claims = [copilot._tool_result_to_evidence(result)]
    if name == "abuseipdb":
        claims.append(copilot._ip_result_to_evidence(result, "8.8.8.8"))
    elif name == "virustotal":
        claims.append(copilot._hash_result_to_evidence(result, HASH))
    elif name == "urlscan":
        claims.append(copilot._domain_result_to_evidence(result, "evil.example"))
    elif name == "vt_behavior":
        claims.append(copilot._behavior_result_to_evidence(result, HASH, _alert()))
    for evidence in claims:
        assert not leaked(evidence.claim)
        assert not leaked(json.dumps(evidence.raw_data))


# --- the model ----------------------------------------------------------------


def _alert() -> Alert:
    return Alert(
        alert_id="A1", timestamp=datetime(2026, 6, 1, tzinfo=timezone.utc),
        source="siem", severity="medium", title="t", raw_log={}, indicators={},
    )


class _Scripted:
    """Replays a tool call and then a report, keeping what the model was sent."""

    def __init__(self, turns):
        self._turns = list(turns)
        self.sent = []

    async def create(self, **kwargs):
        self.sent.append(copy.deepcopy(kwargs["messages"]))
        return self._turns[min(len(self.sent) - 1, len(self._turns) - 1)]


@unusable_keys
async def test_the_model_never_sees_the_key(monkeypatch, listener, tmp_path, key):
    _use_keys(monkeypatch, ABUSEIPDB_KEY=key)
    report = json.dumps({
        "alert_id": "A1", "verdict": "false_positive", "confidence": "high",
        "hypothesis": "h", "attack_techniques": [],
        "escalation_recommended": False,
    })
    usage = SimpleNamespace(input_tokens=1, output_tokens=1)
    scripted = _Scripted([
        SimpleNamespace(
            content=[SimpleNamespace(
                type="tool_use", id="tu-1", name="check_ip_reputation",
                input={"ip": "8.8.8.8"},
            )],
            stop_reason="tool_use", usage=usage,
        ),
        SimpleNamespace(
            content=[SimpleNamespace(type="text", text=report)],
            stop_reason="end_turn", usage=usage,
        ),
    ])
    async with _async_client(listener) as client:
        copilot = SOCCopilot(
            history_store=AlertHistoryStore(tmp_path / "h.jsonl"),
            tools=ToolRegistry([AbuseIPDBTool(client=client)]),
        )
        copilot.client = SimpleNamespace(messages=scripted)
        inv = await copilot.investigate_agentic(_alert())
    results = [
        block["content"]
        for message in scripted.sent[-1]
        if isinstance(message["content"], list)
        for block in message["content"]
        if isinstance(block, dict) and block.get("type") == "tool_result"
    ]
    assert len(results) == 1
    assert "ABUSEIPDB_API_KEY" in results[0]
    assert not leaked(results[0])
    assert not leaked(inv.model_dump_json())
    assert _heard(listener) == b""


# --- the model's own client ---------------------------------------------------


@unusable_keys
def test_make_client_refuses_an_unusable_key(monkeypatch, key):
    monkeypatch.setattr(
        claude_client, "settings",
        dataclasses.replace(claude_client.settings, ANTHROPIC_KEY=key),
    )
    with pytest.raises(RuntimeError) as caught:
        make_client()
    assert "ANTHROPIC_API_KEY" in str(caught.value)
    assert not leaked(str(caught.value))
    assert not leaked(shown(caught.value))


def test_make_client_still_builds_with_no_key(monkeypatch):
    monkeypatch.setattr(
        claude_client, "settings",
        dataclasses.replace(claude_client.settings, ANTHROPIC_KEY=None),
    )
    assert make_client() is not None


# --- the lease ----------------------------------------------------------------


def test_lease_names_the_key_when_the_host_is_refused_too():
    with httpx.Client(timeout=1, trust_env=False) as client:
        with pytest.raises(LeaseError) as caught:
            LeaseIndex(
                "http://es..test:9200", ACCENT_KEY, NAME, client=client,
            ).read("x")
    error = caught.value
    assert error.brief == "unusable ELASTIC_API_KEY"
    assert error.outage is False
    assert not leaked(str(error))
    assert not leaked(shown(error))


# --- the guard ----------------------------------------------------------------


async def _guard_elastic(client):
    await ElasticAlertSource(
        url="http://es.test:9200", api_key="made-up", client=client,
    ).fetch_alert_hits()


async def _guard_thehive_query(client):
    await _thehive_guard_client(client).fetch_dispositions({}, set())


async def _guard_thehive_create(client):
    investigation = Investigation(
        alert_id="A1", verdict="false_positive", confidence="high",
        hypothesis="h", escalation_recommended=False,
    )
    await _thehive_guard_client(client).create_alert(_alert(), investigation)


def _thehive_guard_client(client):
    return TheHiveClient(
        url="http://hive.test:9000", api_key="made-up", organisation="",
        client=client,
    )


@pytest.mark.parametrize("call", [
    _guard_elastic, _guard_thehive_query, _guard_thehive_create,
], ids=["elastic", "thehive_query", "thehive_create_alert"])
async def test_an_answer_that_is_not_utf8_is_not_called_unsent(call):
    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'{"hits": "\xff"}')

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        with pytest.raises(UnicodeDecodeError) as caught:
            await call(client)
    assert "nothing was sent" not in str(caught.value)
