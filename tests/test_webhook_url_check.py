"""The startup check on WEBHOOK_URL names the variable and never its value.

A webhook URL carries its own secret, so a stray newline at the end of one
used to put the whole token in the journal through the error line's %r.
These tests drive the real _run_watch up to that check, with a real Settings
(no .env value can reach it) and nothing sent anywhere: the check runs
before any request.
"""
import dataclasses
import json
import logging

import pytest

import soc_copilot.config as config_mod
import soc_copilot.elastic as elastic_mod
from soc_copilot import main as main_mod
from soc_copilot.logsetup import configure_logging

TOKEN_PARTS = ("MADEUPKEY", "SECRET")


class _Reached(Exception):
    """Raised by the step after the check, to prove the check let it by."""


def _drive(monkeypatch, webhook_url):
    # A REAL Settings with every field the path reads set here, so neither
    # the environment nor a .env file can change what the test sees. Both
    # modules that hold their own `settings` reference are patched.
    s = dataclasses.replace(
        config_mod.Settings(),
        ANTHROPIC_KEY="MADEUPKEY-anthropic",
        ABUSEIPDB_KEY="MADEUPKEY-abuseipdb",
        VIRUSTOTAL_KEY="MADEUPKEY-virustotal",
        URLSCAN_KEY="MADEUPKEY-urlscan",
        ELASTIC_URL="http://127.0.0.1:9",
        ELASTIC_API_KEY="MADEUPKEY-elastic",
        WEBHOOK_URL=webhook_url,
    )
    monkeypatch.setattr(config_mod, "settings", s)
    monkeypatch.setattr(elastic_mod, "settings", s)

    def _next_step(*a, **k):
        raise _Reached

    monkeypatch.setattr(main_mod, "SOCCopilot", _next_step)
    command, args = main_mod._parse_args(["--watch"])
    assert command == "watch"
    return main_mod._run_watch(args)


def _assert_refused_without_token(caplog, exc):
    assert exc.value.code == 1
    text = caplog.text
    assert "WEBHOOK_URL is not a usable URL" in text
    for part in TOKEN_PARTS:
        assert part not in text


async def test_a_webhook_url_with_a_stray_newline_is_refused_without_its_value(
    monkeypatch, caplog
):
    caplog.set_level(logging.DEBUG)
    url = "https://hooks.example.invalid/services/T0/B0/MADEUPKEYSECRET\n"
    with pytest.raises(SystemExit) as exc:
        await _drive(monkeypatch, url)
    _assert_refused_without_token(caplog, exc)
    assert "at position" in caplog.text


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.example.invalid/services/MADEUP\tKEYSECRET",
        "https://hooks.example.invalid:notaport/services/MADEUPKEYSECRET",
        "https://[::zz]/services/MADEUPKEYSECRET",
        "https://hooks.example.invalid/services/MADEUPKEYSECRET" + "a" * 70000,
    ],
    ids=["tab-in-path", "non-numeric-port", "bad-ipv6-host", "too-long"],
)
async def test_a_tab_port_ipv6_and_length_refusal_keep_the_token_out(
    monkeypatch, caplog, url
):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit) as exc:
        await _drive(monkeypatch, url)
    _assert_refused_without_token(caplog, exc)


async def test_a_usable_webhook_url_passes_the_check(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(_Reached):
        await _drive(
            monkeypatch, "https://hooks.example.invalid/services/T0/B0/MADEUP"
        )
    assert "WEBHOOK_URL is not a usable URL" not in caplog.text


M = "MADEUPKEY"
NBSP = "\u00a0"

# Each value puts the secret where httpx quotes it in its reason: a raw '/',
# '?' or '#' in a user name or password ends the authority early, so the user
# name is read as the host and the head of the password as the port.
SECRET_SHAPES = {
    "password-with-slash":
        (f"https://hookuser:{M}PASS/x@hooks.example.invalid/services/T0",
         [M, "PASS"]),
    "password-with-qmark":
        (f"https://hookuser:{M}PASS?x@hooks.example.invalid/services/T0",
         [M, "PASS"]),
    "password-with-hash":
        (f"https://hookuser:{M}PASS#x@hooks.example.invalid/services/T0",
         [M, "PASS"]),
    "user-fails-idna":
        (f"https://{M}USER\u2603\u0301/x@hooks.example.invalid/services/T0",
         [M, "USER"]),
    "host-only-nbsp":
        (f"https://eo1{M.lower()}abc.m.pipedream.example{NBSP}",
         [M.lower(), "abc"]),
    "backslash-nbsp":
        ("https://hooks.example.invalid\\services\\T0\\B0\\"
         f"{M}SECRET{NBSP}", [M, "SECRET"]),
    "ipv4-like-user":
        (f"https://1.2.3.999:{M}PASS/x@hooks.example.invalid/hook",
         ["1.2.3.999", M, "PASS"]),
    "ipv6-like-user":
        (f"https://[::zz{M}]/x@hooks.example.invalid/hook", [M, "zz"]),
}


@pytest.mark.parametrize("shape", list(SECRET_SHAPES))
async def test_no_httpx_reason_quotes_the_secret_from_any_shape(
    monkeypatch, caplog, shape
):
    url, markers = SECRET_SHAPES[shape]
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit) as exc:
        await _drive(monkeypatch, url)
    assert exc.value.code == 1
    assert "WEBHOOK_URL is not a usable URL" in caplog.text
    seen = caplog.text + repr(exc.value)
    for marker in markers:
        assert marker not in seen


async def test_the_percent_encoding_hint_shows_only_for_a_value_with_an_at_sign(
    monkeypatch, caplog
):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit):
        await _drive(monkeypatch, SECRET_SHAPES["password-with-slash"][0])
    assert "percent-encode any '/', '?' or '#'" in caplog.text
    assert "Invalid port" in caplog.text

    caplog.clear()
    with pytest.raises(SystemExit):
        await _drive(
            monkeypatch, "https://hooks.example.invalid:notaport/services/T0"
        )
    assert "Invalid port" in caplog.text
    assert "percent-encode" not in caplog.text


FIXED_PHRASE = "httpx refused it for a reason that is not shown"


@pytest.mark.parametrize(
    ("url", "name"),
    [
        ("https://1.2.3.999/x", "Invalid IPv4 address"),
        ("https://[::zz]/x", "Invalid IPv6 address"),
        ("https://hooks.example.invalid\u00a0/x", "Invalid IDNA hostname"),
    ],
    ids=["ipv4", "ipv6", "idna"],
)
async def test_a_host_refusal_shows_the_reasons_name_not_the_fixed_phrase(
    monkeypatch, caplog, url, name
):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit):
        await _drive(monkeypatch, url)
    assert f"({name})" in caplog.text
    assert FIXED_PHRASE not in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        "URL too long",
        "For absolute URLs, path must be empty or begin with '/'",
        "Relative URLs cannot have a path starting with '//'",
        "Relative URLs cannot have a path starting with ':'",
    ],
)
def test_the_constant_httpx_messages_show_whole(text):
    import httpx

    assert main_mod._webhook_url_reason(httpx.InvalidURL(text), "x") == (
        text, ""
    )


async def test_the_too_long_message_shows_whole_through_the_check(
    monkeypatch, caplog
):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit):
        await _drive(monkeypatch, "https://hooks.example.invalid/" + "a" * 70000)
    assert "(URL too long)" in caplog.text


@pytest.mark.parametrize(
    ("url", "message"),
    [
        (f"////{M}PATH", "Relative URLs cannot have a path starting with '//'"),
        (f"::{M}PATH", "Relative URLs cannot have a path starting with ':'"),
    ],
    ids=["double-slash", "colon"],
)
async def test_a_relative_url_message_shows_whole_through_the_check(
    monkeypatch, caplog, url, message
):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit) as exc:
        await _drive(monkeypatch, url)
    assert f"({message})" in caplog.text
    assert M not in caplog.text + repr(exc.value)


async def test_the_hint_shows_only_for_a_host_or_port_reason(
    monkeypatch, caplog
):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit):
        await _drive(monkeypatch, "https://u:p@hooks.example.invalid/x\n")
    assert "at position" in caplog.text
    assert "percent-encode" not in caplog.text


async def test_an_unknown_reason_gets_the_fixed_phrase_itself(
    monkeypatch, caplog
):
    import httpx

    def _refuse(value):
        raise httpx.InvalidURL(f"A reason from the future: {value!r}")

    monkeypatch.setattr(httpx, "URL", _refuse)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit):
        await _drive(monkeypatch, f"https://hooks.example.invalid/{M}SECRET")
    assert f"({FIXED_PHRASE})" in caplog.text
    assert "future" not in caplog.text
    assert M not in caplog.text


async def test_the_exit_carries_no_chain_that_quotes_the_value(monkeypatch):
    with pytest.raises(SystemExit) as exc:
        await _drive(monkeypatch, SECRET_SHAPES["password-with-slash"][0])
    assert exc.value.__context__ is None
    assert exc.value.__cause__ is None


async def test_the_control_character_line_has_no_double_period(
    monkeypatch, caplog
):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit):
        await _drive(monkeypatch, "https://hooks.example.invalid/x\n")
    assert ".)" not in caplog.text
    assert "at position 31)." in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        "URL too long: 'MADEUPKEY'",
        "For absolute URLs, path must be empty or begin with '/': 'MADEUPKEY'",
        "Relative URLs cannot have a path starting with '//': 'MADEUPKEY'",
        "Relative URLs cannot have a path starting with ':': 'MADEUPKEY'",
        "Invalid non-printable ASCII character in URL, '\\n' at position 3."
        " 'MADEUPKEY'",
        "Invalid non-printable ASCII character in URL, 'MADEUPKEY' at "
        "position 3.",
    ],
)
def test_a_known_message_with_a_value_appended_gets_the_fixed_phrase(text):
    import httpx

    reason, hint = main_mod._webhook_url_reason(httpx.InvalidURL(text), "x")
    assert reason == FIXED_PHRASE
    assert hint == ""


# A raw 0xFF byte in the environment reaches Python as this lone surrogate,
# and in a path or a password httpx then fails with a UnicodeEncodeError,
# which is no InvalidURL.
BYTE = "\udcff"


def _hook(port="", password=f"{M}PASS", path=f"{M}PATH"):
    """A made-up webhook URL with the marker in its user name, password,
    path and query."""
    return (
        f"https://{M}USER:{password}@hooks.example.invalid{port}"
        f"/services/{path}?sig={M}QUERY"
    )


def _refusal(reason):
    """The whole line the check logs for a reason that has no hint."""
    return (
        f"WEBHOOK_URL is not a usable URL ({reason}). Its value is not "
        "shown, because a webhook URL holds its own secret."
    )


@pytest.mark.parametrize("log_format", ["text", "json"])
@pytest.mark.parametrize(
    "url",
    [_hook(path=f"{M}PATH{BYTE}"), _hook(password=f"{M}PASS{BYTE}")],
    ids=["byte-in-path", "byte-in-password"],
)
async def test_a_byte_that_is_not_utf8_is_refused_in_one_line(
    monkeypatch, capsys, url, log_format
):
    logger = logging.getLogger("soc_copilot")
    saved_handlers, saved_level = list(logger.handlers), logger.level
    configure_logging(log_format, "INFO")
    try:
        with pytest.raises(SystemExit) as exc:
            await _drive(monkeypatch, url)
    finally:
        logger.handlers = saved_handlers
        logger.setLevel(saved_level)

    assert exc.value.code == 1
    assert exc.value.__context__ is None
    assert exc.value.__cause__ is None
    err = capsys.readouterr().err
    lines = [ln for ln in err.splitlines() if ln]
    if log_format == "json":
        lines = [json.loads(ln)["msg"] for ln in lines]
    assert [ln for ln in lines if "WEBHOOK_URL" in ln] == [
        _refusal("it holds a byte that is not valid UTF-8")
    ]
    assert M not in err
    assert "Traceback" not in err


@pytest.mark.parametrize("port", [":70000", ":65536", ":-1"])
async def test_a_port_outside_0_to_65535_is_refused(monkeypatch, caplog, port):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(SystemExit) as exc:
        await _drive(monkeypatch, _hook(port=port))
    assert exc.value.code == 1
    assert [
        r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR
    ] == [_refusal("its port is outside 0 to 65535")]
    assert M not in caplog.text + repr(exc.value)


@pytest.mark.parametrize(
    "port", [":65535", ":443", "", ":0"], ids=["65535", "443", "none", "0"]
)
async def test_a_port_from_0_to_65535_or_none_passes(monkeypatch, caplog, port):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(_Reached):
        await _drive(monkeypatch, _hook(port=port))
    assert "WEBHOOK_URL is not a usable URL" not in caplog.text


# The keys urlparse validates (httpx/_urlparse.py:140-149): the only names
# httpx 0.29.0 can put in a component slot.
COMPONENT_NAMES = (
    "scheme", "authority", "path", "query", "fragment", "userinfo", "host",
    "port",
)
COMPONENT_SHAPES = {
    "too-long": "URL component '{}' too long",
    "invalid": "Invalid URL component '{}'",
    "control": "Invalid non-printable ASCII character in URL {} component,"
               " '\\t' at position 3.",
}


@pytest.mark.parametrize("shape", list(COMPONENT_SHAPES))
@pytest.mark.parametrize("name", COMPONENT_NAMES)
def test_each_name_httpx_can_put_in_a_component_slot_shows_whole(name, shape):
    import httpx

    text = COMPONENT_SHAPES[shape].format(name)
    # The control-character line drops httpx's full stop, as it does for
    # the shape that names no component.
    shown = text[:-1] if shape == "control" else text
    assert main_mod._webhook_url_reason(httpx.InvalidURL(text), "x") == (
        shown, ""
    )


@pytest.mark.parametrize("shape", list(COMPONENT_SHAPES))
@pytest.mark.parametrize("name", ["secret", "netloc"])
def test_a_name_httpx_cannot_put_in_a_component_slot_gets_the_fixed_phrase(
    name, shape
):
    import httpx

    text = COMPONENT_SHAPES[shape].format(name)
    assert main_mod._webhook_url_reason(httpx.InvalidURL(text), "x") == (
        FIXED_PHRASE, ""
    )
