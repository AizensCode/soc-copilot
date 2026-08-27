"""Live URL submission — the policy that decides what leaves the building,
the tool's flow, and the opt-in that keeps it out of the model's reach.

    uv run pytest tests/test_urlscan_submit.py -v
"""
import base64
import json
from pathlib import Path

import httpx
import pytest

from soc_copilot import config
from soc_copilot.config import Settings
from soc_copilot.sandbox import Refusal, submission_policy
from soc_copilot.tools.registry import DEFAULT_REGISTRY, default_registry
from soc_copilot.tools.urlscan_submit import URLScanSubmitTool

_INVENTORY = {
    "hosts": {"vpn.example-corp.com": {"role": "VPN portal"}},
    "ips": {"93.184.216.34": {"host": "vpn.example-corp.com"}},
    "mail_senders": {
        "corp-payroll.example": {"authorized_domains": ["mail.sg-relay.example"]},
    },
}


def _rule(url: str, inventory=None) -> str | None:
    refusal = submission_policy(url, inventory)
    return refusal.rule if isinstance(refusal, Refusal) else None


# --- the policy -----------------------------------------------------------


@pytest.mark.parametrize("url", [
    "https://login-verify.example/x?id=abc123",
    "http://45.83.220.19/dl/a.exe",
    "https://evil.example/?session=8f3a9c2b1d4e",      # opaque token: the documented gap
    "https://xn--pple-43d.example/signin",
])
def test_an_ordinary_external_url_may_be_scanned(url):
    assert submission_policy(url, _INVENTORY) is None


@pytest.mark.parametrize("url,rule", [
    ("ftp://files.example/x", "scheme"),
    ("javascript:alert(1)", "scheme"),
    ("file:///etc/passwd", "scheme"),
    ("evil.example/login", "scheme"),
    ("https://user:pw@evil.example/", "userinfo"),
    ("https://m.dubois@corp.example@evil.example/", "userinfo"),
    ("https://intranet/", "internal"),
    ("https://wiki.corp.internal/page", "internal"),
    ("https://fileshare.corp/x", "internal"),
    ("https://printer.local/", "internal"),
    ("http://10.0.0.5/admin", "internal"),
    ("http://127.0.0.1:8080/", "internal"),
    ("http://[::1]/", "internal"),
    ("http://169.254.169.254/latest/meta-data/", "internal"),
    ("https://vpn.example-corp.com/login", "inventoried"),
    ("https://sso.vpn.example-corp.com/", "inventoried"),
    ("https://93.184.216.34/", "inventoried"),
    ("https://portal.corp-payroll.example/payslip?e=1", "inventoried"),
    ("https://click.mail.sg-relay.example/t/abc", "inventoried"),
    ("https://evil.example/login#m.dubois@corp.example", "recipient_token"),
    ("https://evil.example/?e=m.dubois%40corp.example", "recipient_token"),
    ("https://evil.example/m.dubois@corp.example/verify", "recipient_token"),
    ("https://evil.example/" + "a" * 2100, "too_long"),
    ("", "malformed"),
    ("https://", "malformed"),
])
def test_what_never_leaves_the_building(url, rule):
    assert _rule(url, _INVENTORY) == rule


@pytest.mark.parametrize("encoder", [base64.b64encode, base64.urlsafe_b64encode])
def test_a_base64_wrapped_recipient_is_still_a_recipient(encoder):
    token = encoder(b"m.dubois@corp.example").decode().rstrip("=")
    assert _rule(f"https://evil.example/?t={token}") == "recipient_token"
    assert _rule(f"https://evil.example/verify#{token}") == "recipient_token"


def test_the_policy_reads_the_inventory_it_is_given_not_the_world():
    assert _rule("https://vpn.example-corp.com/login") is None
    assert _rule("https://vpn.example-corp.com/login", _INVENTORY) == "inventoried"
    assert _rule("https://vpn.example-corp.com/login", {"hosts": "junk"}) is None


def test_non_string_input_is_malformed_not_a_crash():
    assert _rule(None) == "malformed"
    assert _rule(12) == "malformed"


# --- the tool ---------------------------------------------------------------


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _tool(handler, *, clock=None, deadline=60.0, tmp_path=None):
    clock = clock or _Clock()
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock.now += seconds

    tool = URLScanSubmitTool(
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        sleep=sleep, clock=clock, first_wait_seconds=6.0, poll_seconds=3.0,
        deadline_seconds=deadline,
        inventory_path=(tmp_path / "none.json") if tmp_path else "/nonexistent/inventory.json",
    )
    return tool, slept


def _submitted(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={
        "message": "Submission successful", "uuid": "u-1",
        "result": "https://urlscan.io/result/u-1/",
        "api": "https://urlscan.io/api/v1/result/u-1/", "visibility": "unlisted",
    })


_RESULT = {
    "page": {"url": "https://final.evil.example/login", "ip": "203.0.113.7",
             "title": "Sign in"},
    "task": {"time": "2026-08-26T09:00:00Z", "reportURL": "https://urlscan.io/result/u-1/"},
    "verdicts": {"overall": {"malicious": True, "score": 100, "brands": [{"name": "Microsoft"}]}},
    "lists": {"domains": ["final.evil.example"], "ips": ["203.0.113.7"]},
}


async def test_a_refused_url_never_touches_the_network():
    def handler(request):
        raise AssertionError(f"network touched: {request.method} {request.url}")

    tool, slept = _tool(handler)
    result = await tool.execute(url="https://wiki.corp.internal/page")
    assert result.success is True                     # the policy answered
    assert result.data["submitted"] is False and result.data["rule"] == "internal"
    assert slept == []


async def test_a_submission_is_polled_until_the_result_and_digested(monkeypatch):
    monkeypatch.setattr(config, "settings", Settings(URLSCAN_KEY="k", URLSCAN_VISIBILITY="private"))
    calls: list[tuple[str, str]] = []
    polls = {"n": 0}

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.method == "POST":
            assert json.loads(request.content) == {
                "url": "https://start.evil.example/r", "visibility": "private",
            }
            assert request.headers["API-Key"] == "k"
            return _submitted(request)
        polls["n"] += 1
        if polls["n"] < 3:
            return httpx.Response(404, json={"message": "Scan is not finished yet"})
        return httpx.Response(200, json=_RESULT)

    tool, slept = _tool(handler)
    result = await tool.execute(url="https://start.evil.example/r")
    assert result.success and result.data["submitted"] and result.data["completed"]
    assert result.data["visibility"] == "private" and result.data["uuid"] == "u-1"
    assert result.data["final_host"] == "final.evil.example" and result.data["redirected"]
    assert result.data["malicious"] is True and result.data["brands"] == ["Microsoft"]
    assert result.data["report_url"] == "https://urlscan.io/result/u-1/"
    assert calls == [("POST", "/api/v1/scan/")] + [("GET", "/api/v1/result/u-1/")] * 3
    assert slept == [6.0, 3.0, 3.0]                    # wait first, then poll


async def test_a_scan_that_outlives_the_deadline_is_unanswered_not_failed_or_cleared():
    """A scan still running at the deadline has no verdict. It is
    success=False — an UNANSWERED lookup the closure gate treats as a blind
    spot, never a page the desk cleared — but it carries the report URL and
    tells the model not to resubmit (a second fetch, a second quota unit)."""
    def handler(request):
        if request.method == "POST":
            return _submitted(request)
        return httpx.Response(404, json={"message": "not finished"})

    tool, slept = _tool(handler, deadline=10.0)
    result = await tool.execute(url="https://slow.evil.example/")
    assert result.success is False                     # no verdict = not answered
    assert result.data["submitted"] and result.data["completed"] is False
    assert result.data["report_url"] == "https://urlscan.io/result/u-1/"
    assert "no verdict" in result.error and "Do not resubmit" in result.error
    assert slept == [6.0, 3.0, 3.0]                    # 12s >= the 10s deadline: stop, no extra sleep


async def test_an_unresolvable_host_is_an_answer_about_the_url():
    def handler(request):
        return httpx.Response(400, json={
            "message": "DNS Error - Could not resolve domain", "status": 400,
        })

    tool, _ = _tool(handler)
    result = await tool.execute(url="https://gone.evil.example/")
    assert result.success and result.data["submitted"] is False
    assert result.data["rule"] == "dns_error"


async def test_quota_and_other_upstream_errors_are_failed_lookups():
    tool, _ = _tool(lambda r: httpx.Response(429, text="quota exceeded"))
    result = await tool.execute(url="https://evil.example/")
    assert result.success is False and "429" in result.error
    tool, _ = _tool(lambda r: httpx.Response(400, json={"message": "Invalid URL"}))
    result = await tool.execute(url="https://evil.example/")
    assert result.success is False and "400" in result.error


async def test_a_poll_error_after_submission_is_a_failed_lookup():
    def handler(request):
        if request.method == "POST":
            return _submitted(request)
        return httpx.Response(500, text="boom")

    tool, _ = _tool(handler)
    result = await tool.execute(url="https://evil.example/")
    assert result.success is False and "500" in result.error


async def test_the_tool_reads_the_repos_inventory_by_default(tmp_path):
    """The default inventory path is the operator's asset file: a URL on
    an inventoried host is refused without anyone passing the file in."""
    inventory = tmp_path / "asset_context.json"
    inventory.write_text(json.dumps({"hosts": {"vpn.example-corp.com": {}}}))
    tool = URLScanSubmitTool(inventory_path=inventory)
    result = await tool.execute(url="https://vpn.example-corp.com/x")
    assert result.data == {
        "submitted": False, "url": "https://vpn.example-corp.com/x",
        "refused": result.data["refused"], "rule": "inventoried",
    }


# --- the opt-in -------------------------------------------------------------


def test_live_submission_is_absent_from_the_registry_unless_opted_in(monkeypatch):
    monkeypatch.setattr(config, "settings", Settings(URLSCAN_SUBMIT=False))
    assert "scan_url_live" not in [t.name for t in default_registry().all()]
    monkeypatch.setattr(config, "settings", Settings(URLSCAN_SUBMIT=True))
    names = [t.name for t in default_registry().all()]
    assert names[-1] == "scan_url_live" and names[:-1] == [t.name for t in DEFAULT_REGISTRY.all()]
    # the constant itself is never mutated by opting in
    assert "scan_url_live" not in [t.name for t in DEFAULT_REGISTRY.all()]


def test_the_flag_is_validated_loudly(monkeypatch):
    monkeypatch.setenv("URLSCAN_SUBMIT", "maybe")
    with pytest.raises(RuntimeError, match="URLSCAN_SUBMIT"):
        Settings.from_env()
    monkeypatch.setenv("URLSCAN_SUBMIT", "true")
    assert Settings.from_env().URLSCAN_SUBMIT is True
    monkeypatch.setenv("URLSCAN_SUBMIT", "off")
    assert Settings.from_env().URLSCAN_SUBMIT is False
    monkeypatch.setenv("URLSCAN_VISIBILITY", "secret")
    with pytest.raises(RuntimeError, match="URLSCAN_VISIBILITY"):
        Settings.from_env()
    monkeypatch.setenv("URLSCAN_VISIBILITY", "private")
    assert Settings.from_env().URLSCAN_VISIBILITY == "private"


def test_the_digest_reads_the_recorded_wire_shape():
    """A real result, recorded through the tool from a live unlisted scan
    of example.com (tests/recorded/), so the parser is pinned to URLScan's
    actual response shape rather than to a fake that agrees with itself."""
    from soc_copilot.sandbox import summarize_scan
    recorded = json.loads(
        (Path(__file__).parent / "recorded" / "urlscan_example_com.json").read_text()
    )
    digest = summarize_scan(recorded, "https://example.com/")
    assert digest["final_host"] == "example.com" and digest["redirected"] is False
    assert digest["page_title"] == "Example Domain" and digest["page_server"] == "cloudflare"
    assert digest["malicious"] is False and digest["score"] == 0
    assert digest["report_url"].startswith("https://urlscan.io/result/")
    assert digest["screenshot_url"].endswith(".png")


def test_defaults_are_off_and_unlisted():
    assert Settings().URLSCAN_SUBMIT is False and Settings().URLSCAN_VISIBILITY == "unlisted"


# ======================================================================
# Regressions for the review of the live-submission increment.
# ======================================================================


@pytest.mark.parametrize("url,rule", [
    ("http://0x7f.0.0.1/", "internal"),           # hex
    ("http://2130706433/", "internal"),           # decimal
    ("http://0177.0.0.1/", "internal"),           # octal
    ("http://127.1/", "internal"),                # short form
    ("http://017700000001/", "internal"),         # full octal
    ("http://0xa9fea9fe/", "internal"),           # 169.254.169.254 (metadata) in hex
])
def test_legacy_ip_notations_do_not_defeat_the_internal_refusal(url, rule):
    """Finding: octal/hex/decimal/short IPv4 forms parsed as domains, so
    an internal or cloud-metadata address slipped past the refusal."""
    assert _rule(url) == rule


def test_a_legacy_form_of_an_inventoried_address_is_still_refused():
    inv = {"ips": {"93.184.216.34": {"host": "x"}}}
    assert _rule("http://93.184.216.34/", inv) == "inventoried"
    assert _rule("http://0x5db8d822/", inv) == "inventoried"   # same address, hex


def test_double_encoded_and_base32_recipients_are_still_caught():
    """Finding: unquote ran once, so %2540 (double-encoded @) slipped
    through; a base32-wrapped address slipped through too."""
    import base64 as _b64
    assert _rule("https://evil.example/?e=m.dubois%2540corp.example") == "recipient_token"
    token = _b64.b32encode(b"m.dubois@corp.example").decode()
    assert _rule(f"https://evil.example/verify/{token}") == "recipient_token"


async def test_a_malformed_hash_is_refused_before_any_request():
    """A file_hash carrying a slash would build a different VirusTotal path
    (and, in replay, key a different recording). Both hash tools refuse it
    before a request rather than issue it."""
    from soc_copilot.tools.virustotal import VirusTotalTool
    from soc_copilot.tools.vt_behavior import VTBehaviorTool

    def boom(request):
        raise AssertionError(f"a request was issued for a bad hash: {request.url}")

    for tool_cls in (VirusTotalTool, VTBehaviorTool):
        tool = tool_cls(client=httpx.AsyncClient(transport=httpx.MockTransport(boom)))
        result = await tool.execute(file_hash="abc/behaviour_summary")
        assert result.success is False and result.model_error is True
        assert "not an MD5/SHA1/SHA256" in result.error


def test_the_eval_harness_never_keeps_a_live_url_submitter(monkeypatch):
    """Finding: with URLSCAN_SUBMIT=true in the developer's .env, the eval
    harness inherited a live scan_url_live the cassette cannot model."""
    from soc_copilot import config
    from soc_copilot.config import Settings
    from soc_copilot.history import AlertHistoryStore
    from tests.cassette import ReputationCassette
    from tests.harness import make_copilot

    monkeypatch.setattr(config, "settings", Settings(URLSCAN_SUBMIT=True))
    copilot = make_copilot(
        store=AlertHistoryStore(Path("/tmp/nonexistent-harness-test.jsonl")),
        cassette=ReputationCassette.load(),
    )
    assert "scan_url_live" not in {t.name for t in copilot.tools.all()}
