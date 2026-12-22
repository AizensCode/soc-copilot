"""A no_proxy entry the Claude client cannot read is named in one line
(no API, no network).

anthropic 2.20.0 turns every no_proxy host into a pattern and hands it to
httpx2 2.18.1, which refuses a punycode name (one with xn--) or a name with a
letter outside ASCII while the client is being built. Building a client opens
no connection, the keys are made up, and the stand-in errors quote the key
and the proxy URL, so a message that passed one on would show them.

    uv run pytest tests/test_no_proxy_guard.py -v
"""
import dataclasses
import json
import logging
import os
import traceback

import httpx
import idna
import pytest

from soc_copilot import claude_client, httpio
from soc_copilot import config as config_mod
from soc_copilot import elastic as elastic_mod
from soc_copilot import main as main_mod
from soc_copilot.claude_client import make_client

# Each on a line of its own: a traceback prints the source line of each
# frame, and a literal on the line of a call would then read as a leak.
KEY = "MADEUPKEY-anthropic"
PROXY = "http://user:MADEUPKEY-proxy@proxy.example:3128"
PUNY = "xn--bcher-kva.example"
ACCENTED = "b" + chr(0xFC) + "cher.example"
PUNY_KIND = "a punycode name (one with xn--)"
ACCENTED_KIND = "a name with a letter outside ASCII"
PROXY_VARIABLES = {"no_proxy", "http_proxy", "https_proxy", "all_proxy"}


def shown(error: BaseException) -> str:
    return "".join(traceback.format_exception(error))


def sentence(variable: str, entry: str, kind: str) -> str:
    return (
        f"{variable} lists '{entry}', {kind}, which the Anthropic client "
        "cannot read, so the Claude client could not be built. Remove that "
        f"entry from {variable} where soc-copilot runs."
    )


@pytest.fixture(autouse=True)
def _environment(monkeypatch, tmp_path):
    """The same start on any machine: no proxy variable from the runner, an
    empty HOME, no profile or base URL for the SDK, and a made-up key."""
    for name in list(os.environ):
        if name.lower() in PROXY_VARIABLES:
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("ANTHROPIC_PROFILE", "ANTHROPIC_CONFIG_DIR", "ANTHROPIC_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        claude_client, "settings",
        dataclasses.replace(claude_client.settings, ANTHROPIC_KEY=KEY),
    )


# --- the helper ---------------------------------------------------------------


@pytest.mark.parametrize("variable, value, entry", [
    ("no_proxy", PUNY, PUNY),
    ("NO_PROXY", PUNY, PUNY),
    ("No_Proxy", PUNY, PUNY),
    ("no_proxy", "." + PUNY, "." + PUNY),
    ("no_proxy", PUNY + ":8080", PUNY + ":8080"),
    ("no_proxy", PUNY.upper(), PUNY.upper()),
    ("no_proxy", "localhost, " + PUNY, PUNY),
    ("NO_PROXY", "localhost," + ACCENTED, ACCENTED),
], ids=[
    "no_proxy", "NO_PROXY", "No_Proxy", "leading-dot", "port", "upper-case",
    "after-a-good-entry", "outside-ascii",
])
def test_the_helper_finds_the_entry_and_its_variable(
    monkeypatch, variable, value, entry
):
    monkeypatch.setenv(variable, value)
    assert httpio.no_proxy_entry(punycode=True) == (variable, entry)


def test_without_punycode_only_a_letter_outside_ascii_counts(monkeypatch):
    """Plain httpx builds with a punycode entry, so Task 2's caller asks only
    about the other kind."""
    monkeypatch.setenv("no_proxy", PUNY)
    assert httpio.no_proxy_entry(punycode=False) is None
    monkeypatch.setenv("no_proxy", f"{PUNY},{ACCENTED}")
    assert httpio.no_proxy_entry(punycode=False) == ("no_proxy", ACCENTED)
    assert httpio.no_proxy_entry(punycode=True) == ("no_proxy", PUNY)


@pytest.mark.parametrize("punycode", [True, False])
def test_a_clean_list_gives_none(monkeypatch, punycode):
    monkeypatch.setenv("no_proxy", "localhost,127.0.0.1,.example.com")
    assert httpio.no_proxy_entry(punycode=punycode) is None


@pytest.mark.parametrize("punycode", [True, False])
def test_no_variable_gives_none(punycode):
    assert httpio.no_proxy_entry(punycode=punycode) is None


def test_the_helper_names_the_spelling_httpx_reads(monkeypatch):
    """getproxies() takes the lower-case name over NO_PROXY."""
    monkeypatch.setenv("no_proxy", PUNY)
    monkeypatch.setenv("NO_PROXY", "localhost")
    assert httpio.no_proxy_entry(punycode=True) == ("no_proxy", PUNY)


def test_the_helper_ignores_a_spelling_httpx_does_not_read(monkeypatch):
    monkeypatch.setenv("no_proxy", "localhost")
    monkeypatch.setenv("NO_PROXY", PUNY)
    assert httpio.no_proxy_entry(punycode=True) is None


def test_the_helper_names_a_later_spelling_whose_value_httpx_reads(monkeypatch):
    """A name that ends in a lower-case _proxy and comes later in the
    environment wins over no_proxy, so the name follows the value."""
    monkeypatch.setenv("no_proxy", "localhost")
    monkeypatch.setenv("NO_proxy", PUNY)
    assert httpio.no_proxy_entry(punycode=True) == ("NO_proxy", PUNY)


# --- the guard in make_client -------------------------------------------------


def _invalid_codepoint(text: str) -> Exception:
    return idna.core.InvalidCodepoint(text)


def _vendored_invalid_url(text: str) -> Exception:
    httpx2 = pytest.importorskip("httpx2")
    return httpx2.InvalidURL(text)


def _httpx_invalid_url(text: str) -> Exception:
    return httpx.InvalidURL(text)


REFUSALS = {
    "idna": _invalid_codepoint,
    "httpx2": _vendored_invalid_url,
    "httpx": _httpx_invalid_url,
}


def _refuse(monkeypatch, refusal) -> list[Exception]:
    """Building the client raises refusal's error, worded to quote the key and
    the proxy URL. Returns the list that will hold that error."""
    raised: list[Exception] = []

    def build(**kwargs):
        text = f"refused {kwargs.get('api_key')} via {os.environ.get('HTTPS_PROXY')}"
        raised.append(refusal(text))
        raise raised[-1]

    monkeypatch.setattr(claude_client, "CappedRetryAnthropic", build)
    return raised


@pytest.mark.parametrize("refusal", list(REFUSALS))
@pytest.mark.parametrize("variable, entry, kind", [
    ("no_proxy", PUNY, PUNY_KIND),
    ("NO_PROXY", ACCENTED, ACCENTED_KIND),
], ids=["punycode", "outside-ascii"])
def test_make_client_names_the_variable_and_the_entry(
    monkeypatch, refusal, variable, entry, kind
):
    monkeypatch.setenv(variable, f"localhost,{entry}")
    _refuse(monkeypatch, REFUSALS[refusal])
    with pytest.raises(RuntimeError) as caught:
        make_client()
    error = caught.value
    assert str(error) == sentence(variable, entry, kind)
    assert error.__cause__ is None and error.__suppress_context__
    assert "MADEUPKEY" not in shown(error)


@pytest.mark.parametrize("refusal", list(REFUSALS))
def test_make_client_never_quotes_a_proxy_url(monkeypatch, refusal):
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    monkeypatch.setenv("no_proxy", PUNY)
    _refuse(monkeypatch, REFUSALS[refusal])
    with pytest.raises(RuntimeError) as caught:
        make_client()
    assert str(caught.value) == sentence("no_proxy", PUNY, PUNY_KIND)
    assert "MADEUPKEY-proxy" not in shown(caught.value)


@pytest.mark.parametrize("refusal", list(REFUSALS))
@pytest.mark.parametrize("no_proxy", [
    None, "localhost,127.0.0.1,.example.com",
], ids=["unset", "clean"])
def test_make_client_lets_the_error_out_unchanged_without_a_suspect_entry(
    monkeypatch, refusal, no_proxy
):
    if no_proxy is not None:
        monkeypatch.setenv("no_proxy", no_proxy)
    raised = _refuse(monkeypatch, REFUSALS[refusal])
    with pytest.raises(Exception) as caught:
        make_client()
    assert caught.value is raised[0]


def test_make_client_lets_another_value_error_out(monkeypatch):
    """A ValueError that is not a UnicodeError stands in for an error such as
    anthropic's CredentialsError, which no no_proxy entry explains."""
    monkeypatch.setenv("no_proxy", PUNY)
    raised = _refuse(monkeypatch, ValueError)
    with pytest.raises(ValueError) as caught:
        make_client()
    assert caught.value is raised[0]


def test_the_real_client_builds_or_names_no_proxy(monkeypatch):
    """No stand-in. Today the build fails and the guard names the variable; an
    anthropic or httpx2 that reads the entry builds the client instead, and
    this stays green then. Any other outcome fails."""
    monkeypatch.setenv("no_proxy", PUNY)
    try:
        client = make_client()
    except RuntimeError as error:
        assert str(error).startswith(f"no_proxy lists '{PUNY}', ")
    else:
        assert isinstance(client, claude_client.CappedRetryAnthropic)


# --- through the CLI ----------------------------------------------------------

ALERT = {
    "alert_id": "ALRT-NOPROXY-1",
    "timestamp": "2026-12-22T20:00:00Z",
    "source": "siem",
    "severity": "low",
    "title": "stand-in",
    "raw_log": {},
}


def _settings_for_a_start(monkeypatch, tmp_path):
    """A real Settings with every value a start reads set here, so neither the
    environment nor a .env file changes what the test sees. Each module that
    holds its own reference gets it."""
    settings = dataclasses.replace(
        config_mod.Settings(),
        ANTHROPIC_KEY=KEY,
        ABUSEIPDB_KEY="MADEUPKEY-abuseipdb",
        VIRUSTOTAL_KEY="MADEUPKEY-virustotal",
        URLSCAN_KEY="MADEUPKEY-urlscan",
        ELASTIC_URL="http://127.0.0.1:9",
        ELASTIC_API_KEY="MADEUPKEY-elastic",
        WEBHOOK_URL=None,
        HISTORY_PATH=str(tmp_path / "investigations.jsonl"),
        LOG_FORMAT="text",
        LOG_LEVEL="INFO",
    )
    for module in (config_mod, elastic_mod, claude_client):
        monkeypatch.setattr(module, "settings", settings)


def _start(monkeypatch, capsys, argv):
    """Run `soc-copilot <argv>` through cli(); its exit code and all it printed."""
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
    return exited.value.code, printed.out + printed.err


@pytest.mark.parametrize("command", ["ask", "watch", "one-shot"])
def test_a_start_prints_one_configuration_line(
    monkeypatch, capsys, tmp_path, command
):
    _settings_for_a_start(monkeypatch, tmp_path)
    monkeypatch.setenv("no_proxy", f"localhost,{PUNY}")
    _refuse(monkeypatch, _invalid_codepoint)
    alert = tmp_path / "alert.json"
    alert.write_text(json.dumps(ALERT))
    argv = {
        "ask": ["--ask", ALERT["alert_id"]],
        "watch": ["--watch"],
        "one-shot": [str(alert)],
    }[command]
    code, printed = _start(monkeypatch, capsys, argv)
    assert code == 1
    lines = [line for line in printed.splitlines() if "Configuration error" in line]
    assert len(lines) == 1
    assert f"no_proxy lists '{PUNY}'" in lines[0]
    assert "Traceback" not in printed
    assert "MADEUPKEY" not in printed
