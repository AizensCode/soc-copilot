"""A client that cannot be built because of a no_proxy entry or a proxy value
gives one line that names the setting and no part of any value but the
no_proxy entry it names, escaped (no API, and no network beyond a loopback
port that refuses).

anthropic 2.20.0 turns each no_proxy host name into a pattern and hands it to
httpx2 2.18.1, which refuses a punycode name (one with xn--) or a name with a
letter outside ASCII while the client is being built. Building a client opens
no connection, the keys are made up, and the stand-in errors that reach a
guard quote the key, a proxy URL or the marker, so a message that passed one
on would show it.

That client, and the plain httpx client httpio builds for a request, refuse
other values while they are built too, such as a raw "/" in a proxy password
or a proxy scheme they do not know, and their errors can quote part of the
value. The keys and passwords in the settings here hold the marker MADEUPKEY,
and so do some user names and hosts.

    uv run pytest tests/test_no_proxy_guard.py -v
"""
import asyncio
import contextlib
import dataclasses
import json
import logging
import os
import socket
import traceback

import anthropic
import httpx
import idna
import pytest

from soc_copilot import claude_client, httpio, lease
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


# What the lines say when they name the settings, or describe an entry
# instead of quoting it. Written out here, not built by the code under test.
ALL_NINE = (
    "ANTHROPIC_BASE_URL, HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy, "
    "ALL_PROXY, all_proxy, NO_PROXY and no_proxy"
)
ALL_EIGHT = (
    "HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy, ALL_PROXY, all_proxy, "
    "NO_PROXY and no_proxy"
)
ALL_SIX = "HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy, ALL_PROXY and all_proxy"
WITH_A_USER = "an entry written as a URL with an @ in it"
BARE_WITH_A_USER = "an entry with an @ in it"


def unread(error_class: str, names: str) -> str:
    """The line make_client gives when no entry is named."""
    return (
        "A setting the Anthropic client reads holds a value it cannot read "
        f"({error_class}), so the Claude client could not be built. Check "
        f"{names} where soc-copilot runs."
    )


def unread_request(error_class: str, names: str) -> str:
    """The same line from httpio, whose client reads no ANTHROPIC_BASE_URL."""
    return (
        "A setting the HTTP client reads holds a value it cannot read "
        f"({error_class}), so the request was not sent. Check {names} where "
        "soc-copilot runs."
    )


def described(variable: str, what: str) -> str:
    """The no_proxy line for an entry it describes instead of quoting."""
    return (
        f"{variable} lists {what}, which the Anthropic client cannot read, so "
        "the Claude client could not be built. Remove that entry from "
        f"{variable} where soc-copilot runs."
    )


def request_sentence(variable: str, what: str) -> str:
    """The no_proxy line from httpio, where the request was not sent."""
    return (
        f"{variable} lists {what}, which the HTTP client cannot read, so the "
        "request was not sent. Remove that entry from "
        f"{variable} where soc-copilot runs."
    )


@pytest.fixture(autouse=True)
def _environment(monkeypatch, tmp_path):
    """The same start on any machine: no proxy variable from the runner, an
    empty HOME, no profile or base URL for the SDK, and a made-up key. A
    request that httpio retries does so at once."""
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
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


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
    """Plain httpx builds with a punycode entry, so build_client's guard asks
    only about the other kind."""
    monkeypatch.setenv("no_proxy", PUNY)
    assert httpio.no_proxy_entry(punycode=False) is None
    monkeypatch.setenv("no_proxy", f"{PUNY},{ACCENTED}")
    assert httpio.no_proxy_entry(punycode=False) == ("no_proxy", ACCENTED)
    assert httpio.no_proxy_entry(punycode=True) == ("no_proxy", PUNY)


# fixn-up.example is no punycode name, though it holds "xn-".
CLEAN = (
    "localhost,127.0.0.1,::1,10.0.0.0/8,.example.com,*.example.com,"
    "example.com:8080,fixn-up.example,http://example.com"
)


@pytest.mark.parametrize("value", [CLEAN + ",*", CLEAN], ids=["with-star", "without-star"])
@pytest.mark.parametrize("punycode", [True, False])
def test_a_clean_list_gives_none(monkeypatch, value, punycode):
    """The list without the "*" is there because a "*" hides every entry,
    one the helper flagged by mistake included."""
    monkeypatch.setenv("no_proxy", value)
    assert httpio.no_proxy_entry(punycode=punycode) is None


@pytest.mark.parametrize("value", [
    f"*,{PUNY},{ACCENTED}", f"{ACCENTED},*", f"localhost, * ,{PUNY},{ACCENTED}",
    f"{ACCENTED},\t*",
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


def _httpx2_invalid_url(text: str) -> Exception:
    httpx2 = pytest.importorskip("httpx2")
    return httpx2.InvalidURL(text)


def _httpx_invalid_url(text: str) -> Exception:
    return httpx.InvalidURL(text)


REFUSALS = {
    "idna": _invalid_codepoint,
    "httpx2": _httpx2_invalid_url,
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
    assert error.__context__ is None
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


REFUSAL_CLASSES = {"idna": "InvalidCodepoint", "httpx2": "InvalidURL", "httpx": "InvalidURL"}


@pytest.mark.parametrize("refusal", list(REFUSALS))
@pytest.mark.parametrize("no_proxy, names", [
    (None, ALL_NINE), ("localhost,127.0.0.1,.example.com", "no_proxy"),
], ids=["unset", "clean"])
def test_make_client_blames_no_entry_without_a_suspect_one(
    monkeypatch, refusal, no_proxy, names
):
    """With no entry to name, the line names none: it gives the error's class
    and the settings that are set, or all of them when none is. The error
    quoted the key, and nothing of it is shown."""
    if no_proxy is not None:
        monkeypatch.setenv("no_proxy", no_proxy)
    _refuse(monkeypatch, REFUSALS[refusal])
    with pytest.raises(RuntimeError) as caught:
        make_client()
    error = caught.value
    assert str(error) == unread(REFUSAL_CLASSES[refusal], names)
    assert error.__cause__ is None and error.__suppress_context__
    assert error.__context__ is None
    assert "MADEUPKEY" not in shown(error)


# Set in the reverse of the order a line names them, and one of them to "".
OUT_OF_ORDER = [
    ("no_proxy", "MADEUPKEY.example"),
    ("ALL_PROXY", PROXY),
    ("HTTP_PROXY", ""),
    ("http_proxy", PROXY),
    ("HTTPS_PROXY", PROXY),
    ("ANTHROPIC_BASE_URL", "http://MADEUPKEY.example"),
]


def test_make_client_names_the_settings_that_are_set_in_a_fixed_order(monkeypatch):
    for variable, value in OUT_OF_ORDER:
        monkeypatch.setenv(variable, value)
    _refuse(monkeypatch, _httpx_invalid_url)
    with pytest.raises(RuntimeError) as caught:
        make_client()
    assert str(caught.value) == unread(
        "InvalidURL", "ANTHROPIC_BASE_URL, HTTPS_PROXY, http_proxy, ALL_PROXY and no_proxy"
    )
    assert "MADEUPKEY" not in shown(caught.value)


def test_make_client_lets_another_value_error_out(monkeypatch):
    """A ValueError that is not a UnicodeError, in other words than those for
    an unknown proxy scheme, says nothing of a setting's value."""
    monkeypatch.setenv("no_proxy", PUNY)
    raised = _refuse(monkeypatch, ValueError)
    with pytest.raises(ValueError) as caught:
        make_client()
    assert caught.value is raised[0]


def test_make_client_takes_the_scheme_words_only_at_the_start(monkeypatch):
    raised = _refuse(monkeypatch, lambda text: ValueError(f"{text}: Unknown scheme for proxy URL"))
    with pytest.raises(ValueError) as caught:
        make_client()
    assert caught.value is raised[0]


def test_make_client_lets_a_credentials_error_out(monkeypatch):
    monkeypatch.setenv("no_proxy", PUNY)
    raised = _refuse(monkeypatch, anthropic.CredentialsError)
    with pytest.raises(anthropic.CredentialsError) as caught:
        make_client()
    assert caught.value is raised[0]


# None of these says that a setting holds a value the client cannot read, so
# a guard lets each one out as it is.
OTHER_ERRORS = {
    "KeyboardInterrupt": KeyboardInterrupt,
    "CancelledError": asyncio.CancelledError,
    "RuntimeError": RuntimeError,
    "OSError": OSError,
}


@pytest.mark.parametrize("other", list(OTHER_ERRORS))
def test_make_client_lets_other_errors_out(monkeypatch, other):
    """The guard turns only the errors for a value the client cannot read into
    the line: a UnicodeError, an InvalidURL of httpx or httpx2, or the
    ValueError for a proxy scheme it does not know. Anything else goes out
    unchanged, even beside an entry the helper names."""
    monkeypatch.setenv("no_proxy", PUNY)
    raised = _refuse(monkeypatch, OTHER_ERRORS[other])
    with pytest.raises(OTHER_ERRORS[other]) as caught:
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
    error ANTHROPIC_BASE_URL causes gets the line that names the settings,
    with no entry and nothing of the URL."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:notaport")
    monkeypatch.setenv("no_proxy", f"*,{PUNY}")
    with pytest.raises(RuntimeError) as caught:
        make_client()
    error = caught.value
    assert str(error) == unread("InvalidURL", "ANTHROPIC_BASE_URL and no_proxy")
    assert error.__cause__ is None and error.__suppress_context__
    assert error.__context__ is None
    assert "notaport" not in shown(error)


# --- the real clients and values they cannot read -----------------------------

# A raw "/" in a password ends the URL's authority there, so both clients read
# the password's head as a port and quote it. Both halves hold the marker.
SLASHED_PROXY = "http://MADEUPKEYUSER:MADEUPKEYHEAD/MADEUPKEYTAIL@127.0.0.1:9"
# A scheme neither client knows. Their ValueError quotes the user name.
FTP_PROXY = "ftp://MADEUPKEYUSER:MADEUPKEYPASS@127.0.0.1:9"
# An entry both clients read, set beside the one they refuse, so a line that
# quoted the whole list would show the marker.
READ = "MADEUPKEY.example"
# URL entries with a user name and a "*" between :// and the next "/". The
# Anthropic client refuses both and plain httpx only the second.
USER_URL_PUNY = "http://MADEUPKEYUSER:MADEUPKEYPASS@*.xn--bcher-kva.example"
USER_URL_ACCENTED = "http://MADEUPKEYUSER:MADEUPKEYPASS@*.b\u00fccher.example"
# The same user part with no scheme. Both clients build with it, so it is
# named only when another setting makes the build fail first.
USER_BARE_PUNY = "MADEUPKEYUSER:MADEUPKEYPASS@xn--bcher-kva.example"
USER_BARE_ACCENTED = "MADEUPKEYUSER:MADEUPKEYPASS@b\u00fccher.example"


@pytest.mark.parametrize("environment, line", [
    ([("no_proxy", READ), ("HTTPS_PROXY", SLASHED_PROXY)],
     unread("InvalidURL", "HTTPS_PROXY and no_proxy")),
    ([("no_proxy", f"{READ},fd00::/8")], unread("InvalidURL", "no_proxy")),
    ([("NO_PROXY", f"{READ},[::1]")], unread("InvalidURL", "NO_PROXY")),
    ([("no_proxy", f"{READ},10.0.0.1/33")], unread("InvalidURL", "no_proxy")),
    ([("https_proxy", FTP_PROXY)], unread("ValueError", "https_proxy")),
    ([("no_proxy", f"{READ},http://corp\u200b.example")], unread("InvalidURL", "no_proxy")),
    ([("no_proxy", f"{READ},http://1.2.3.4/xn--")], unread("InvalidURL", "no_proxy")),
    ([("no_proxy", USER_URL_PUNY)], described("no_proxy", WITH_A_USER)),
    ([("No_Proxy", USER_URL_ACCENTED)], described("No_Proxy", WITH_A_USER)),
    ([("no_proxy", USER_BARE_PUNY), ("HTTPS_PROXY", SLASHED_PROXY)],
     described("no_proxy", BARE_WITH_A_USER)),
], ids=[
    "slash-in-a-proxy-password", "ipv6-range", "ipv6-in-brackets", "ipv4-prefix-33",
    "ftp-proxy", "url-with-a-zero-width-space", "url-of-an-ip-with-xn-path",
    "url-with-a-user-punycode", "url-with-a-user-outside-ascii", "user-without-a-scheme",
])
def test_the_real_client_gives_one_line_and_no_value(monkeypatch, environment, line):
    """No stand-in. The line names the error's class and the settings that are
    set, in a fixed order, or the no_proxy entry; an entry with an @ in it is
    described and never quoted. The error's own text quoted the password's
    head, the user name or the entry."""
    for variable, value in environment:
        monkeypatch.setenv(variable, value)
    with pytest.raises(RuntimeError) as caught:
        make_client()
    error = caught.value
    assert str(error) == line
    assert error.__cause__ is None and error.__suppress_context__
    assert error.__context__ is None
    assert "MADEUPKEY" not in shown(error)


def test_the_real_client_builds_with_a_url_entry_only_plain_httpx_refuses(monkeypatch):
    monkeypatch.setenv("no_proxy", f"{READ},http://xn--x.example")
    assert isinstance(make_client(), claude_client.CappedRetryAnthropic)


# --- httpio's own clients -----------------------------------------------------

TRANSPORTS = ["sync", "async"]


async def _send(transport: str, url: str = "http://127.0.0.1:9/", **kwargs) -> httpx.Response:
    """One GET through httpio's sync or async transport."""
    if transport == "sync":
        return httpio.request_sync("GET", url, timeout=2.0, **kwargs)
    return await httpio.request("GET", url, timeout=2.0, **kwargs)


@pytest.fixture
def refused():
    """A loopback URL whose port is bound and never listened on, so a
    connection to it is refused at once."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        yield f"http://127.0.0.1:{sock.getsockname()[1]}/"


def _refuse_builds(monkeypatch, error: Exception) -> None:
    """Building a plain httpx client, sync or async, raises `error`."""
    def build(**kwargs):
        raise error

    monkeypatch.setattr(httpx, "Client", build)
    monkeypatch.setattr(httpx, "AsyncClient", build)


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("environment, line", [
    ([("no_proxy", READ), ("HTTPS_PROXY", SLASHED_PROXY)],
     unread_request("InvalidURL", "HTTPS_PROXY and no_proxy")),
    ([("no_proxy", f"{READ},fd00::/8")], unread_request("InvalidURL", "no_proxy")),
    ([("NO_PROXY", f"{READ},[::1]")], unread_request("InvalidURL", "NO_PROXY")),
    ([("https_proxy", FTP_PROXY)], unread_request("ValueError", "https_proxy")),
    ([("no_proxy", f"{READ},http://corp\u200b.example")],
     unread_request("InvalidURL", "no_proxy")),
    ([("no_proxy", f"{READ},http://xn--x.example")], unread_request("IDNAError", "no_proxy")),
    ([("no_proxy", f"{PUNY},fd00::/8")], unread_request("InvalidURL", "no_proxy")),
    ([("ANTHROPIC_BASE_URL", "http://MADEUPKEY.example"), ("no_proxy", f"{READ},[::1]")],
     unread_request("InvalidURL", "no_proxy")),
    ([("no_proxy", f"{READ},{ACCENTED}")],
     request_sentence("no_proxy", f"'{ACCENTED}', {ACCENTED_KIND}")),
    ([("NO_PROXY", f"{READ},corp\u200b.example")],
     request_sentence("NO_PROXY", f"'corp\\u200b.example', {ACCENTED_KIND}")),
    ([("no_proxy", USER_URL_ACCENTED)], request_sentence("no_proxy", WITH_A_USER)),
    ([("no_proxy", USER_BARE_ACCENTED), ("HTTPS_PROXY", SLASHED_PROXY)],
     request_sentence("no_proxy", BARE_WITH_A_USER)),
], ids=[
    "slash-in-a-proxy-password", "ipv6-range", "ipv6-in-brackets", "ftp-proxy",
    "url-with-a-zero-width-space", "url-with-a-bad-a-label", "punycode-beside-a-range",
    "base-url-not-named", "outside-ascii", "zero-width-space", "url-with-a-user",
    "user-without-a-scheme",
])
async def test_a_request_gives_one_line_and_no_value(
    monkeypatch, transport, environment, line
):
    """No stand-in. Plain httpx reads punycode entries, so only an entry with
    a letter outside ASCII is named, and it reads no ANTHROPIC_BASE_URL. The
    error's own text quoted the password's head, the user name or the entry."""
    for variable, value in environment:
        monkeypatch.setenv(variable, value)
    with pytest.raises(RuntimeError) as caught:
        await _send(transport)
    error = caught.value
    assert str(error) == line
    assert error.__cause__ is None and error.__suppress_context__
    assert error.__context__ is None
    assert "MADEUPKEY" not in shown(error)


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("entry", [
    PUNY, "10.0.0.1/33", "http://1.2.3.4/xn--",
], ids=["punycode", "ipv4-prefix-33", "url-of-an-ip-with-xn-path"])
async def test_a_request_goes_out_with_an_entry_plain_httpx_reads(
    monkeypatch, refused, transport, entry
):
    """The Anthropic client refuses these and plain httpx builds with them:
    the request goes out, and the closed loopback port refuses it."""
    monkeypatch.setenv("no_proxy", f"{READ},{entry}")
    with pytest.raises(httpx.ConnectError):
        await _send(transport, refused)


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_a_request_names_the_settings_that_are_set_in_a_fixed_order(
    monkeypatch, transport
):
    for variable, value in OUT_OF_ORDER:
        monkeypatch.setenv(variable, value)
    _refuse_builds(monkeypatch, httpx.InvalidURL(PROXY))
    with pytest.raises(RuntimeError) as caught:
        await _send(transport)
    assert str(caught.value) == unread_request(
        "InvalidURL", "HTTPS_PROXY, http_proxy, ALL_PROXY and no_proxy"
    )
    assert "MADEUPKEY" not in shown(caught.value)


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_a_request_names_all_its_settings_when_none_of_them_is_set(
    monkeypatch, transport
):
    """ANTHROPIC_BASE_URL is set, but this client does not read it."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://MADEUPKEY.example")
    _refuse_builds(monkeypatch, UnicodeError(PROXY))
    with pytest.raises(RuntimeError) as caught:
        await _send(transport)
    assert str(caught.value) == unread_request("UnicodeError", ALL_EIGHT)
    assert "MADEUPKEY" not in shown(caught.value)


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("words", [
    "MADEUPKEY", "MADEUPKEY: Unknown scheme for proxy URL",
], ids=["other-words", "the-scheme-words-later"])
async def test_a_request_lets_another_value_error_out(monkeypatch, transport, words):
    monkeypatch.setenv("no_proxy", ACCENTED)
    error = ValueError(words)
    _refuse_builds(monkeypatch, error)
    with pytest.raises(ValueError) as caught:
        await _send(transport)
    assert caught.value is error


def _answer(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ok": True})


@contextlib.asynccontextmanager
async def _injected(transport: str, handler):
    """A client its owner built on a mock transport, closed afterwards."""
    if transport == "sync":
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            yield client
    else:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            yield client


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_an_injected_client_is_used_as_it_is(monkeypatch, transport):
    """Its owner built it, before the setting went bad here: the request builds
    no client of its own and reads no setting."""
    async with _injected(transport, _answer) as client:
        monkeypatch.setenv("HTTPS_PROXY", SLASHED_PROXY)
        _refuse_builds(monkeypatch, httpx.InvalidURL("a client was built"))
        response = await _send(transport, client=client)
    assert response.json() == {"ok": True}


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("error_class", [UnicodeError, httpx.InvalidURL])
async def test_an_error_from_an_injected_client_comes_out_as_it_is(
    monkeypatch, transport, error_class
):
    monkeypatch.setenv("no_proxy", ACCENTED)
    error = error_class("MADEUPKEY")

    def refuse(request):
        raise error

    async with _injected(transport, refuse) as client:
        with pytest.raises(error_class) as caught:
            await _send(transport, client=client)
    assert caught.value is error


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("url, headers, error_class", [
    ("http://127.0.0.1:notaport/", {}, httpx.InvalidURL),
    ("http://127.0.0.1:9/", {"Authorization": "ApiKey b\u00fccher"}, UnicodeEncodeError),
], ids=["url-httpx-refuses", "header-outside-ascii"])
async def test_an_error_after_the_build_comes_out_as_it_is(
    transport, url, headers, error_class
):
    """Only the build is guarded. httpx refuses these while it makes the
    request, before anything is sent, and the callers that turn such an error
    into their own words (a key outside ASCII names ELASTIC_API_KEY) still
    get it."""
    with pytest.raises(error_class):
        await _send(transport, url, headers=headers)


async def test_the_client_a_request_builds_gets_its_timeout(monkeypatch):
    """Each transport builds its own client with the timeout it was given,
    not httpx's default."""
    seen = []
    clients = {"sync": httpx.Client, "async": httpx.AsyncClient}

    def stand_in(kind):
        def build(**kwargs):
            seen.append((kind, kwargs.get("timeout")))
            return clients[kind](transport=httpx.MockTransport(_answer), **kwargs)

        return build

    monkeypatch.setattr(httpx, "Client", stand_in("sync"))
    monkeypatch.setattr(httpx, "AsyncClient", stand_in("async"))
    httpio.request_sync("GET", "http://127.0.0.1:9/", timeout=7.0)
    await httpio.request("GET", "http://127.0.0.1:9/", timeout=7.0)
    assert seen == [("sync", 7.0), ("async", 7.0)]


# --- a proxy scheme the clients do not know -----------------------------------

# The error for it says a proxy URL is the cause, so the line names only the
# proxy URL settings and never blames an entry of no_proxy.
SITES = ["make_client", *TRANSPORTS]


async def _build_at(site: str) -> None:
    """Build the client at `site`: make_client's, or the one httpio's sync or
    async request builds."""
    if site == "make_client":
        make_client()
    else:
        await _send(site)


def _line_at(site: str, error_class: str, names: str) -> str:
    """The line `site` gives when it names settings."""
    if site == "make_client":
        return unread(error_class, names)
    return unread_request(error_class, names)


def _refuse_at(monkeypatch, site: str, error: Exception) -> None:
    """Building the client at `site` raises `error`."""
    if site == "make_client":
        _refuse(monkeypatch, lambda text: error)
    else:
        _refuse_builds(monkeypatch, error)


def _scheme_error() -> ValueError:
    """A stand-in for the error both clients raise for a proxy scheme they do
    not know. It quotes the whole proxy URL, password included, which is more
    than they do."""
    return ValueError(f"Unknown scheme for proxy URL {PROXY!r}")


@pytest.mark.parametrize("site", SITES)
async def test_an_unknown_proxy_scheme_is_not_blamed_on_a_no_proxy_entry(monkeypatch, site):
    """No stand-in. Both clients build their proxies before they parse
    no_proxy's entries, so the scheme error comes first, beside an entry the
    helper names for both. The line names the proxy setting that is set, and
    neither no_proxy nor an entry of it. The error's own text quoted the user
    name."""
    monkeypatch.setenv("HTTPS_PROXY", FTP_PROXY)
    monkeypatch.setenv("no_proxy", f"{READ},{ACCENTED}")
    with pytest.raises(RuntimeError) as caught:
        await _build_at(site)
    error = caught.value
    assert str(error) == _line_at(site, "ValueError", "HTTPS_PROXY")
    assert error.__cause__ is None and error.__suppress_context__
    assert error.__context__ is None
    assert "MADEUPKEY" not in shown(error)


@pytest.mark.parametrize("site", SITES)
async def test_an_unknown_proxy_scheme_names_the_proxy_urls_that_are_set(monkeypatch, site):
    """In a fixed order, and neither ANTHROPIC_BASE_URL nor no_proxy, though
    both are set."""
    for variable, value in OUT_OF_ORDER:
        monkeypatch.setenv(variable, value)
    _refuse_at(monkeypatch, site, _scheme_error())
    with pytest.raises(RuntimeError) as caught:
        await _build_at(site)
    assert str(caught.value) == _line_at(
        site, "ValueError", "HTTPS_PROXY, http_proxy and ALL_PROXY"
    )
    assert "MADEUPKEY" not in shown(caught.value)


@pytest.mark.parametrize("site", SITES)
async def test_an_unknown_proxy_scheme_names_all_six_proxy_urls_when_none_is_set(
    monkeypatch, site
):
    """ANTHROPIC_BASE_URL and both spellings of no_proxy are set, each list
    with an entry the helper names, and the line names none of them."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://MADEUPKEY.example")
    monkeypatch.setenv("NO_PROXY", ACCENTED)
    monkeypatch.setenv("no_proxy", ACCENTED)
    _refuse_at(monkeypatch, site, _scheme_error())
    with pytest.raises(RuntimeError) as caught:
        await _build_at(site)
    assert str(caught.value) == _line_at(site, "ValueError", ALL_SIX)
    assert "MADEUPKEY" not in shown(caught.value)


# --- the lease's client -------------------------------------------------------

# A URL entry with no "*", so the helper judges none of it. Its "xn--x" is no
# valid punycode: plain httpx refuses it, and the Anthropic client builds with it.
BAD_A_LABEL = "http://xn--x.example"


@pytest.mark.parametrize("environment, line", [
    ([("no_proxy", f"{READ},{BAD_A_LABEL}")], unread_request("IDNAError", "no_proxy")),
    ([("no_proxy", f"{READ},{ACCENTED}")],
     request_sentence("no_proxy", f"'{ACCENTED}', {ACCENTED_KIND}")),
    ([("HTTPS_PROXY", SLASHED_PROXY)], unread_request("InvalidURL", "HTTPS_PROXY")),
    ([("https_proxy", FTP_PROXY), ("no_proxy", f"{READ},{ACCENTED}")],
     unread_request("ValueError", "https_proxy")),
], ids=[
    "url-with-a-bad-a-label", "outside-ascii", "slash-in-a-proxy-password",
    "ftp-proxy-beside-an-entry",
])
def test_the_lease_client_gives_one_line_and_no_value(monkeypatch, environment, line):
    """No stand-in. --watch --lease builds this client once the Claude client
    is built, and the Claude client builds with the first of these values.
    The line is the one a request gives."""
    for variable, value in environment:
        monkeypatch.setenv(variable, value)
    with pytest.raises(RuntimeError) as caught:
        lease.http_client()
    error = caught.value
    assert str(error) == line
    assert error.__cause__ is None and error.__suppress_context__
    assert error.__context__ is None
    assert "MADEUPKEY" not in shown(error)


@pytest.mark.parametrize("words", [
    "MADEUPKEY", "MADEUPKEY: Unknown scheme for proxy URL",
], ids=["other-words", "the-scheme-words-later"])
def test_the_lease_client_lets_another_value_error_out(monkeypatch, words):
    monkeypatch.setenv("no_proxy", ACCENTED)
    error = ValueError(words)
    _refuse_builds(monkeypatch, error)
    with pytest.raises(ValueError) as caught:
        lease.http_client()
    assert caught.value is error


@pytest.mark.parametrize("site", [*TRANSPORTS, "lease"])
@pytest.mark.parametrize("other", list(OTHER_ERRORS))
async def test_a_client_httpio_builds_lets_other_errors_out(monkeypatch, site, other):
    """The same rule where build_client builds the client: for a request of
    either transport and for the lease."""
    monkeypatch.setenv("no_proxy", ACCENTED)
    error = OTHER_ERRORS[other](PROXY)
    _refuse_builds(monkeypatch, error)
    with pytest.raises(OTHER_ERRORS[other]) as caught:
        if site == "lease":
            lease.http_client()
        else:
            await _send(site)
    assert caught.value is error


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
    environment nor a .env file changes what the test sees. config, elastic
    and claude_client get it; a start these tests drive fails before any
    other module uses its own."""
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


@pytest.mark.parametrize("command", ["ask", "watch", "watch-lease", "one-shot"])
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
        "watch-lease": ["--watch", "--lease"],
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


def test_a_proxy_password_with_a_raw_slash_stops_a_watch_with_one_configuration_line(
    monkeypatch, capsys, tmp_path
):
    """The real client and the real parser: --watch builds the Claude client
    before it sends anything. A real process may also print anthropic's
    __del__ block, which holds no value."""
    _settings_for_a_start(monkeypatch, tmp_path)
    monkeypatch.setenv("HTTPS_PROXY", SLASHED_PROXY)
    code, out, err = _start(monkeypatch, capsys, ["--watch"])
    assert code == 1
    assert err.splitlines() == [
        "Configuration error: " + unread("InvalidURL", "HTTPS_PROXY")
    ]
    assert "Traceback" not in out + err
    assert "MADEUPKEY" not in out + err


@pytest.mark.parametrize("argv", [
    ["--memory-status"], ["--ask", ALERT["alert_id"]], ["--digest"],
], ids=["memory-status", "ask", "digest"])
def test_shared_memory_with_an_entry_httpx_refuses_stops_in_one_line(
    monkeypatch, capsys, tmp_path, argv
):
    """These commands open the shared memory before any Claude client is
    built, so httpio's own client is the first to read no_proxy."""
    _settings_for_a_start(monkeypatch, tmp_path)
    monkeypatch.setattr(config_mod, "settings", dataclasses.replace(
        config_mod.settings, HISTORY_BACKEND="elastic",
    ))
    monkeypatch.setenv("no_proxy", f"{READ},{ACCENTED}")
    code, out, err = _start(monkeypatch, capsys, argv)
    assert code == 1
    assert err.splitlines() == [
        "Configuration error: "
        + request_sentence("no_proxy", f"'{ACCENTED}', {ACCENTED_KIND}")
    ]
    assert "Traceback" not in out + err
    assert "MADEUPKEY" not in out + err


def test_a_lease_client_httpx_cannot_build_stops_a_watch_in_one_line(
    monkeypatch, capsys, tmp_path
):
    """The real clients and the real parser. The Claude client builds with a
    URL entry that holds no "*", and --lease then builds its own client,
    which refuses that entry."""
    _settings_for_a_start(monkeypatch, tmp_path)
    monkeypatch.setenv("no_proxy", f"{READ},{BAD_A_LABEL}")
    code, out, err = _start(monkeypatch, capsys, ["--watch", "--lease"])
    assert code == 1
    assert err.splitlines() == [
        "Configuration error: " + unread_request("IDNAError", "no_proxy")
    ]
    assert "Traceback" not in out + err
    assert "MADEUPKEY" not in out + err
