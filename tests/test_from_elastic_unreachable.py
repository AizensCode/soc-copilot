"""--from-elastic ends with one line, and no traceback, when Elasticsearch
cannot be reached or httpx refuses the URL (no API, no Claude call, and no
network beyond a loopback port that refuses).

ELASTIC_URL may hold a user name and password, and httpx's errors can quote
part of it, so the line names ELASTIC_URL, and the error's class unless it is
an InvalidURL, and quotes neither. A RuntimeError, such as an HTTP error
status or a client that cannot be built, still reaches cli()'s one line, and
a ValueError from parsing the answer (resp.json()) still goes out as it is.
The keys, the URL's user name and password, and the stand-in httpx errors
hold the marker MADEUPKEY.

    uv run pytest tests/test_from_elastic_unreachable.py -v
"""
import asyncio
import dataclasses
import json
import logging
import os
import socket

import httpx
import pytest

from soc_copilot import config as config_mod
from soc_copilot import elastic as elastic_mod
from soc_copilot import httpio
from soc_copilot import main as main_mod
from soc_copilot.models import Alert, Investigation

PROXY_VARIABLES = {"no_proxy", "http_proxy", "https_proxy", "all_proxy"}
ACCENTED = "b\u00fccher.example"

# What the command prints. Written out here, not built by the code under test.
FETCHING = "Fetching up to 1 open detection alerts from Elastic..."
FETCH_FAILED = "Could not fetch alerts from Elasticsearch"
PUSH_FAILED = "Pushing the investigation of ALRT-PUSH-1 to Elasticsearch failed"
ASK = "Is it running, and is ELASTIC_URL right?"
NOTHING_SENT = (
    "nothing was sent. Is the host name in ELASTIC_URL or in a proxy variable "
    "such as HTTPS_PROXY one Python refuses, such as a name with two dots in a row?"
)
NO_PROXY_LINE = (
    "Configuration error: no_proxy lists 'b\u00fccher.example', a name with a "
    "letter outside ASCII, which the HTTP client cannot read, so the request "
    "was not sent. Remove that entry from no_proxy where soc-copilot runs."
)
FETCH_STATUS = (
    "Elastic returned HTTP 401 for /.alerts-security.alerts-default/_search: "
    "unauthorized"
)
PUSH_STATUS = "Elastic returned HTTP 403 for /soc-copilot-investigations/_doc: forbidden"


def leaked(text: str) -> bool:
    """Whether the whole marker MADEUPKEY shows, in upper or lower case or a
    mix of both, since httpx lowers the case of some of what it quotes, such
    as a scheme it does not know. A piece of the marker on its own, such as
    MADEUP, is not looked for."""
    return "madeupkey" in text.lower()


def _closed_port() -> int:
    """A loopback port that was free a moment ago, with nothing listening."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(autouse=True)
def _environment(monkeypatch, tmp_path):
    """The same start on any machine: no proxy variable from the runner, a
    real Settings with made-up keys, so neither the environment nor a .env
    file changes what the test sees, and an ELASTIC_URL with a made-up user
    name and password whose port refuses. A request that httpio retries does
    so at once."""
    for name in list(os.environ):
        if name.lower() in PROXY_VARIABLES:
            monkeypatch.delenv(name)
    settings = config_mod.Settings(
        ANTHROPIC_KEY="MADEUPKEY-anthropic",
        ABUSEIPDB_KEY="MADEUPKEY-abuseipdb",
        VIRUSTOTAL_KEY="MADEUPKEY-virustotal",
        URLSCAN_KEY="MADEUPKEY-urlscan",
        ELASTIC_URL=f"http://MADEUPKEYUSER:MADEUPKEYPASS@127.0.0.1:{_closed_port()}",
        ELASTIC_API_KEY="MADEUPKEY-elastic",
        HISTORY_PATH=str(tmp_path / "investigations.jsonl"),
        LOG_FORMAT="text",
        LOG_LEVEL="INFO",
    )
    for module in (config_mod, elastic_mod):
        monkeypatch.setattr(module, "settings", settings)
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


def _run(monkeypatch, capsys, *argv):
    """Run `soc-copilot <argv>` through cli(); its SystemExit, stdout and
    stderr."""
    logger = logging.getLogger("soc_copilot")
    saved_handlers, saved_level = list(logger.handlers), logger.level
    monkeypatch.setattr(main_mod.sys, "argv", ["soc-copilot", *argv])
    try:
        with pytest.raises(SystemExit) as exited:
            main_mod.cli()
    finally:
        logger.handlers = saved_handlers
        logger.setLevel(saved_level)
    printed = capsys.readouterr()
    return exited.value, printed.out, printed.err


def _assert_one_line(exited, out, err, line):
    """The fetch printed `line` and nothing else after the fetching line, and
    the command exited 1 with no exception behind the exit, whose context
    would hold the httpx error."""
    assert exited.code == 1
    assert err.splitlines() == [FETCHING, line]
    assert out == ""
    assert "Traceback" not in out + err
    assert not leaked(out + err)
    assert exited.__context__ is None and exited.__cause__ is None


def _fetch_raises(monkeypatch, error: BaseException) -> None:
    async def fetch(self, limit=3, status="open"):
        raise error

    monkeypatch.setattr(elastic_mod.ElasticAlertSource, "fetch_alerts", fetch)


# --- the fetch ----------------------------------------------------------------


def test_an_elasticsearch_that_does_not_answer_ends_the_fetch_in_one_line(
    monkeypatch, capsys
):
    """No stand-in: the port refuses, and httpio tries it twice."""
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", "1")
    _assert_one_line(exited, out, err, f"{FETCH_FAILED} (ConnectError). {ASK}")


@pytest.mark.parametrize("url, line", [
    ("http://MADEUPKEYUSER:MADEUPKEYPASS@127.0.0.1:MADEUPKEYPORT",
     f"{FETCH_FAILED}: {NOTHING_SENT}"),
    ("MADEUPKEY://127.0.0.1:9",
     f"{FETCH_FAILED} (UnsupportedProtocol). {ASK}"),
    ("MADEUPKEYUSER:MADEUPKEYPASS@127.0.0.1:9",
     f"{FETCH_FAILED} (UnsupportedProtocol). {ASK}"),
], ids=["port-httpx-refuses", "unknown-scheme", "no-scheme"])
def test_an_elastic_url_httpx_refuses_ends_the_fetch_in_one_line(
    monkeypatch, capsys, url, line
):
    """No stand-in. httpx's InvalidURL quotes the port, and its error for a
    scheme it does not know quotes the scheme in lower case; both hold the
    marker. A URL with a user name and no http:// is refused as missing one."""
    monkeypatch.setattr(
        elastic_mod, "settings",
        dataclasses.replace(elastic_mod.settings, ELASTIC_URL=url),
    )
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", "1")
    _assert_one_line(exited, out, err, line)


@pytest.mark.parametrize("error, line", [
    (httpx.InvalidURL("Invalid port: 'MADEUPKEY'"), f"{FETCH_FAILED}: {NOTHING_SENT}"),
    (httpx.ReadTimeout("MADEUPKEY"), f"{FETCH_FAILED} (ReadTimeout). {ASK}"),
    (httpx.RemoteProtocolError("MADEUPKEY"), f"{FETCH_FAILED} (RemoteProtocolError). {ASK}"),
    (httpx.DecodingError("MADEUPKEY"), f"{FETCH_FAILED} (DecodingError). {ASK}"),
], ids=["invalid-url", "read-timeout", "protocol-error", "decoding-error"])
def test_a_fetch_httpx_stops_gives_one_line_and_not_the_errors_text(
    monkeypatch, capsys, error, line
):
    """The line comes from the error's class. A DecodingError is an HTTPError
    that is not a transport error."""
    _fetch_raises(monkeypatch, error)
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", "1")
    _assert_one_line(exited, out, err, line)


def test_a_no_proxy_entry_the_client_cannot_read_still_gives_the_no_proxy_line(
    monkeypatch, capsys
):
    """No stand-in: the client for the fetch is built for real and refuses the
    entry, and httpio's RuntimeError for it reaches cli() as before."""
    monkeypatch.setenv("no_proxy", ACCENTED)
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", "1")
    assert exited.code == 1
    assert err.splitlines() == [FETCHING, NO_PROXY_LINE]
    assert out == ""
    assert not leaked(out + err)


# --- the push -----------------------------------------------------------------

ALERTS = [
    Alert(
        alert_id=f"ALRT-PUSH-{n}", timestamp="2026-12-23T03:00:00Z",
        source="siem", severity="low", title=f"stand-in {n}", raw_log={},
    )
    for n in (1, 2)
]


class _Copilot:
    """Stands in for SOCCopilot, which would build a Claude client and open
    the history store. The investigation is stubbed as well."""

    history = None


def _fetch_and_investigate(monkeypatch, count: int) -> list[str]:
    """The fetch returns the first `count` alerts, and each investigation is a
    canned one with no Claude call. Returns the ids investigated, in order."""
    investigated: list[str] = []

    async def fetch(self, limit=3, status="open"):
        return ALERTS[:count]

    async def investigate(copilot, alert, agentic, tiered=False, attempt_id=None):
        investigated.append(alert.alert_id)
        return Investigation(
            alert_id=alert.alert_id, verdict="false_positive", confidence="high",
            hypothesis="stand-in", escalation_recommended=False,
        )

    monkeypatch.setattr(elastic_mod.ElasticAlertSource, "fetch_alerts", fetch)
    monkeypatch.setattr(main_mod, "SOCCopilot", _Copilot)
    monkeypatch.setattr(main_mod, "_investigate", investigate)
    return investigated


def _push_raises(monkeypatch, error: BaseException) -> None:
    async def push(self, alert, investigation, auto_closed=False, closure_reason=None):
        raise error

    monkeypatch.setattr(elastic_mod.ElasticAlertSource, "push_investigation", push)


def _assert_push_line(exited, out, err, line):
    """The push failure is the last line, the only one that names
    Elasticsearch, and the command exited 1 with no exception behind the
    exit."""
    assert exited.code == 1
    lines = err.splitlines()
    assert lines[-1] == line
    assert [text for text in lines if "Elasticsearch" in text] == [line]
    assert "Traceback" not in out + err
    assert not leaked(out + err)
    assert exited.__context__ is None and exited.__cause__ is None


@pytest.mark.parametrize("count", [1, 2])
def test_a_push_elasticsearch_does_not_answer_ends_the_run_in_one_line(
    monkeypatch, capsys, count
):
    """No stand-in for the push: the port refuses. With two alerts the second
    is never investigated, as with the traceback before: it would cost an
    investigation whose push would fail too."""
    investigated = _fetch_and_investigate(monkeypatch, count)
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", str(count), "--push")
    _assert_push_line(exited, out, err, f"{PUSH_FAILED} (ConnectError). {ASK}")
    assert investigated == ["ALRT-PUSH-1"]


@pytest.mark.parametrize("error, line", [
    (httpx.ConnectError("MADEUPKEY"), f"{PUSH_FAILED} (ConnectError). {ASK}"),
    (httpx.ReadTimeout("MADEUPKEY"), f"{PUSH_FAILED} (ReadTimeout). {ASK}"),
    (httpx.InvalidURL("MADEUPKEY"), f"{PUSH_FAILED}: {NOTHING_SENT}"),
], ids=["connect-error", "read-timeout", "invalid-url"])
def test_a_push_httpx_stops_gives_one_line_and_not_the_errors_text(
    monkeypatch, capsys, error, line
):
    """A push that timed out may still have landed, so its line says only
    that it failed."""
    _fetch_and_investigate(monkeypatch, 1)
    _push_raises(monkeypatch, error)
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", "1", "--push")
    _assert_push_line(exited, out, err, line)


def test_a_line_break_in_the_alert_id_stays_on_the_push_line(monkeypatch, capsys):
    """The push line shows the alert id through httpio.printable, so a line
    break in the id shows as \\n and the failure stays one line, the last."""
    _fetch_and_investigate(monkeypatch, 1)
    alert = ALERTS[0].model_copy(update={"alert_id": "ALRT-PUSH-1\nINFO forged line"})

    async def fetch(self, limit=3, status="open"):
        return [alert]

    monkeypatch.setattr(elastic_mod.ElasticAlertSource, "fetch_alerts", fetch)
    _push_raises(monkeypatch, httpx.ConnectError("MADEUPKEY"))
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", "1", "--push")
    _assert_push_line(
        exited, out, err,
        "Pushing the investigation of ALRT-PUSH-1\\nINFO forged line to "
        f"Elasticsearch failed (ConnectError). {ASK}",
    )


def test_an_alert_whose_push_failed_gets_no_case(monkeypatch, capsys):
    """With --case, a push that fails ends the run before the case of that
    alert is opened, as the traceback did."""
    _fetch_and_investigate(monkeypatch, 1)
    _push_raises(monkeypatch, httpx.ConnectError("MADEUPKEY"))
    cases = []

    async def record(alert, investigation, case, store=None):
        cases.append(alert.alert_id)

    monkeypatch.setattr(main_mod, "_maybe_open_case", record)
    exited, out, err = _run(monkeypatch, capsys, "--from-elastic", "1", "--push", "--case")
    _assert_push_line(exited, out, err, f"{PUSH_FAILED} (ConnectError). {ASK}")
    assert cases == []


# --- the level ----------------------------------------------------------------


@pytest.mark.parametrize("push", [False, True], ids=["fetch", "push"])
def test_the_line_is_one_json_object_at_level_error(monkeypatch, capsys, push):
    """With LOG_FORMAT=json every line stays one object, and the failure is the
    only one above INFO, at ERROR, which the RUNBOOK's problems-only views
    show. No stand-in: the port refuses."""
    monkeypatch.setattr(
        config_mod, "settings",
        dataclasses.replace(config_mod.settings, LOG_FORMAT="json"),
    )
    argv, line = ["--from-elastic", "1"], f"{FETCH_FAILED} (ConnectError). {ASK}"
    if push:
        _fetch_and_investigate(monkeypatch, 1)
        argv, line = [*argv, "--push"], f"{PUSH_FAILED} (ConnectError). {ASK}"
    exited, out, err = _run(monkeypatch, capsys, *argv)
    records = [json.loads(text) for text in err.splitlines()]
    assert exited.code == 1
    assert records[-1]["msg"] == line
    assert [(r["level"], r["msg"]) for r in records if r["level"] != "INFO"] == [
        ("ERROR", line)
    ]
    assert not leaked(out + err)


# --- what goes out as before --------------------------------------------------


def _call_raises(monkeypatch, call: str, error: BaseException) -> list[str]:
    """The fetch, or the push of the one alert fetched, raises `error`. Returns
    the arguments of the command."""
    if call == "fetch":
        _fetch_raises(monkeypatch, error)
        return ["--from-elastic", "1"]
    _fetch_and_investigate(monkeypatch, 1)
    _push_raises(monkeypatch, error)
    return ["--from-elastic", "1", "--push"]


@pytest.mark.parametrize("call, text", [
    ("fetch", FETCH_STATUS), ("push", PUSH_STATUS),
], ids=["fetch", "push"])
def test_a_runtime_error_still_reaches_cli(monkeypatch, capsys, call, text):
    """Such as _post's line for an HTTP error status, which cli() prints as a
    configuration error, as before. For the push that is a key that may read
    the alerts but not write the results."""
    argv = _call_raises(monkeypatch, call, RuntimeError(text))
    exited, out, err = _run(monkeypatch, capsys, *argv)
    assert exited.code == 1
    lines = err.splitlines()
    assert lines[-1] == f"Configuration error: {text}"
    assert not [line for line in lines if "Elasticsearch" in line]
    assert out == ""


@pytest.mark.parametrize("call", ["fetch", "push"])
@pytest.mark.parametrize("error", [
    UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
    ValueError("Expecting value: line 1 column 1 (char 0)"),
], ids=["answer-not-utf8", "answer-not-json"])
async def test_an_error_from_parsing_the_answer_goes_out_as_it_is(
    monkeypatch, call, error
):
    """resp.json() is outside _post's try, so these come from an answer that
    did arrive, and the one line, which asks whether Elasticsearch is running,
    would mislead. A RemoteProtocolError or a DecodingError, which httpx
    raises while it reads the answer, is an HTTPError and gets the one line
    instead, as the fetch's protocol-error and decoding-error rows above
    show."""
    _, args = main_mod._parse_args(_call_raises(monkeypatch, call, error))
    with pytest.raises(type(error)) as caught:
        await main_mod._run_elastic(args)
    assert caught.value is error


@pytest.mark.parametrize("call", ["fetch", "push"])
@pytest.mark.parametrize("error_class", [
    KeyboardInterrupt, asyncio.CancelledError,
], ids=["KeyboardInterrupt", "CancelledError"])
async def test_an_interrupt_goes_out_as_it_is(monkeypatch, call, error_class):
    """Only an httpx.HTTPError or an httpx.InvalidURL from the fetch or the
    push becomes the one line. Ctrl+C reaches the coroutine as a
    CancelledError, and it and a KeyboardInterrupt go out as they are, so an
    interrupted run is never blamed on Elasticsearch."""
    error = error_class()
    _, args = main_mod._parse_args(_call_raises(monkeypatch, call, error))
    with pytest.raises(error_class) as caught:
        await main_mod._run_elastic(args)
    assert caught.value is error


@pytest.mark.parametrize("where, error", [
    ("_investigate", httpx.ConnectError("MADEUPKEY")),
    ("_maybe_open_case", httpx.InvalidURL("MADEUPKEY")),
], ids=["investigation", "case"])
async def test_an_httpx_error_outside_the_two_calls_goes_out_as_it_is(
    monkeypatch, where, error
):
    """Only the fetch and the push are wrapped, so an error from the
    investigation or from the case, which talk to other services, is never
    blamed on Elasticsearch. The push's stand-in succeeds, so the case row
    gets as far as the case."""
    _fetch_and_investigate(monkeypatch, 1)

    async def push(self, alert, investigation, auto_closed=False, closure_reason=None):
        return "doc-1"

    async def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(elastic_mod.ElasticAlertSource, "push_investigation", push)
    monkeypatch.setattr(main_mod, where, fail)
    _, args = main_mod._parse_args(["--from-elastic", "1", "--push", "--case"])
    with pytest.raises(type(error)) as caught:
        await main_mod._run_elastic(args)
    assert caught.value is error
