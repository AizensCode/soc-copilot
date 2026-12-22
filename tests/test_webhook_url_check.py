"""The startup check on WEBHOOK_URL names the variable and never its value.

A webhook URL carries its own secret, so a stray newline at the end of one
used to put the whole token in the journal through the error line's %r.
These tests drive the real _run_watch up to that check, with a real Settings
(no .env value can reach it) and nothing sent anywhere: the check runs
before any request.
"""
import dataclasses
import logging

import pytest

import soc_copilot.config as config_mod
import soc_copilot.elastic as elastic_mod
from soc_copilot import main as main_mod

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
async def test_every_invalid_url_reason_keeps_the_token_out(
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
