"""A no_proxy entry the Claude client cannot read is named in one line
(no API, no network).

anthropic 2.20.0 turns each no_proxy host name into a pattern and hands it to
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


CLEAN = (
    "localhost,127.0.0.1,::1,10.0.0.0/8,.example.com,*.example.com,"
    "example.com:8080,http://example.com"
)


@pytest.mark.parametrize("value", [CLEAN + ",*", CLEAN], ids=["with-star", "without-star"])
@pytest.mark.parametrize("punycode", [True, False])
def test_a_clean_list_gives_none(monkeypatch, value, punycode):
    """The list without the "*" is there because a "*" hides every entry,
    one the helper flagged by mistake included."""
    monkeypatch.setenv("no_proxy", value)
    assert httpio.no_proxy_entry(punycode=punycode) is None


@pytest.mark.parametrize("value", [
    f"*,{PUNY}", f"{ACCENTED},*", f"localhost, * ,{PUNY}", f"{ACCENTED},\t*",
], ids=["star-first", "star-last", "star-in-spaces", "star-after-a-tab"])
@pytest.mark.parametrize("punycode", [True, False])
def test_a_star_anywhere_gives_none(monkeypatch, value, punycode):
    """Both readers strip each entry and ignore the whole list when one of
    them is "*", so the client reads none of them."""
    monkeypatch.setenv("no_proxy", value)
    assert httpio.no_proxy_entry(punycode=punycode) is None


@pytest.mark.parametrize("value, with_punycode, without_punycode", [
    ("http://" + PUNY, None, None),
    ("http://" + ACCENTED, None, None),
    ("http://" + PUNY + "/*", None, None),
    ("http://*." + PUNY, "http://*." + PUNY, None),
    ("http://*." + ACCENTED, "http://*." + ACCENTED, "http://*." + ACCENTED),
    (f"http://{PUNY},{ACCENTED}", ACCENTED, ACCENTED),
    ("socks5://" + PUNY, None, None),
], ids=[
    "punycode", "outside-ascii", "star-in-path", "star-in-host",
    "outside-ascii-star-in-host", "url-then-name", "another-scheme",
])
def test_a_url_entry_counts_only_with_a_star_between_its_scheme_and_the_next_slash(
    monkeypatch, value, with_punycode, without_punycode
):
    """Both readers use an entry with :// in it as it is, without the "*"
    they put in front of a host name. The helper names such an entry, of
    any scheme, only when the part between :// and the next / holds a "*"."""
    monkeypatch.setenv("no_proxy", value)
    for punycode, entry in ((True, with_punycode), (False, without_punycode)):
        expected = None if entry is None else ("no_proxy", entry)
        assert httpio.no_proxy_entry(punycode=punycode) == expected, f"punycode={punycode}"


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


# --- how an entry is shown ----------------------------------------------------


@pytest.mark.parametrize("text, shown_as", [
    (PUNY + "\nINFO forged line", PUNY + "\\nINFO forged line"),
    (PUNY + "\x1b[2J", PUNY + "\\x1b[2J"),
    ("corp\u200b.example", "corp\\u200b.example"),
    ("\ufefflocalhost", "\\ufefflocalhost"),
    ("\udcff" + PUNY, "\\udcff" + PUNY),
    ("local\xa0host", "local\\xa0host"),
    ("local\thost", "local\\thost"),
], ids=["newline", "escape", "zero-width-space", "bom", "surrogate", "nbsp", "tab"])
def test_printable_escapes_what_cannot_be_printed(text, shown_as):
    assert httpio.printable(text) == shown_as


@pytest.mark.parametrize("text", [
    ACCENTED, PUNY, PUNY.upper() + ":8080", "." + PUNY, "o'neil.example",
    "back\\slash.example", "",
], ids=[
    "outside-ascii", "punycode", "upper-case-port", "leading-dot", "quote",
    "backslash", "empty",
])
def test_printable_keeps_what_can_be_printed(text):
    assert httpio.printable(text) == text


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


@pytest.mark.parametrize("variable, entry, shown_as, kind", [
    ("no_proxy", PUNY + "\nINFO forged line", PUNY + "\\nINFO forged line", PUNY_KIND),
    ("NO_PROXY", "corp\u200b.example", "corp\\u200b.example", ACCENTED_KIND),
    ("no_proxy", "xn--o'neil.example", "xn--o'neil.example", PUNY_KIND),
], ids=["newline", "zero-width-space", "quote"])
def test_make_client_shows_the_entry_escaped(
    monkeypatch, variable, entry, shown_as, kind
):
    """The kind comes from the entry itself, and only its display is escaped:
    a zero-width space is a character outside ASCII even when it is shown as
    \\u200b."""
    monkeypatch.setenv(variable, f"localhost,{entry}")
    _refuse(monkeypatch, _invalid_codepoint)
    with pytest.raises(RuntimeError) as caught:
        make_client()
    assert str(caught.value) == sentence(variable, shown_as, kind)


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


@pytest.mark.parametrize("value, entry", [
    (PUNY, PUNY),
    (ACCENTED, ACCENTED),
    (f"http://{PUNY},{ACCENTED}", ACCENTED),
], ids=["punycode", "outside-ascii", "url-then-name"])
def test_the_real_client_builds_or_names_no_proxy(monkeypatch, value, entry):
    """No stand-in. Today the build fails and the guard names the entry; an
    anthropic or httpx2 that reads the entry builds the client instead, and
    this stays green then. Any other outcome fails."""
    monkeypatch.setenv("no_proxy", value)
    try:
        client = make_client()
    except RuntimeError as error:
        assert str(error).startswith(f"no_proxy lists '{entry}', ")
    else:
        assert isinstance(client, claude_client.CappedRetryAnthropic)


def test_a_bad_base_url_is_not_blamed_on_a_list_holding_a_star(monkeypatch):
    """No stand-in. The client reads no entry of a list that holds "*", so the
    error ANTHROPIC_BASE_URL causes comes out as it was."""
    httpx2 = pytest.importorskip("httpx2")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:notaport")
    monkeypatch.setenv("no_proxy", f"*,{PUNY}")
    with pytest.raises(httpx2.InvalidURL):
        make_client()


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
    """Run `soc-copilot <argv>` through cli(); its exit code, stdout and stderr."""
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
    return exited.value.code, printed.out, printed.err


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
    code, out, err = _start(monkeypatch, capsys, argv)
    printed = out + err
    assert code == 1
    lines = [line for line in printed.splitlines() if "Configuration error" in line]
    assert len(lines) == 1
    assert f"no_proxy lists '{PUNY}'" in lines[0]
    assert "Traceback" not in printed
    assert "MADEUPKEY" not in printed


def test_a_line_break_in_the_entry_stays_on_one_line(monkeypatch, capsys, tmp_path):
    """In text mode a raw line break would end the line and start one that
    reads like a log line of its own."""
    _settings_for_a_start(monkeypatch, tmp_path)
    monkeypatch.setenv("no_proxy", f"localhost,{PUNY}\nINFO forged line")
    _refuse(monkeypatch, _invalid_codepoint)
    code, out, err = _start(monkeypatch, capsys, ["--watch"])
    assert code == 1
    assert err.splitlines() == [
        "Configuration error: "
        + sentence("no_proxy", PUNY + "\\nINFO forged line", PUNY_KIND)
    ]
    assert "Traceback" not in out + err
