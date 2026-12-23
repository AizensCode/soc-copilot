"""Unit tests for the TheHive case-management output (API-free).

`investigation_to_alert` is a pure function checked against the payload
shape in TheHive 5's OpenAPI spec; the HTTP layer uses MockTransport. The
`--sync-feedback` tests instead drive cli(), or `_run_sync_feedback` for an
interrupt, with TheHive faked at `httpio.request`, or with httpx refusing
the URL before any transport. No TheHive server and no Anthropic API are
involved.

    uv run pytest tests/test_casemgmt.py -v
"""
import asyncio
import json
import logging
from dataclasses import replace

import httpx
import pytest

from soc_copilot import casemgmt as casemgmt_mod
from soc_copilot.casemgmt import (
    TheHiveClient,
    investigation_to_alert,
    should_open_case,
)
from soc_copilot.models import (
    Alert,
    Correlation,
    Evidence,
    GroupMatch,
    InjectionFlag,
    Investigation,
    Pivot,
    SigmaMatch,
)
from tests.test_watch import FEEDBACK_QUERY, SYNC_FAILURES, M, _thehive_answers


@pytest.fixture(autouse=True)
def _no_thehive_env(monkeypatch):
    """Decouple from the developer's .env: TheHiveClient falls back to
    settings for anything not passed explicitly, so these tests must pin
    the fallbacks to None or they change behavior on a machine where
    TheHive is really configured. Settings is frozen, so swap the module
    binding for an unconfigured copy.
    """
    monkeypatch.setattr(
        casemgmt_mod,
        "settings",
        replace(
            casemgmt_mod.settings,
            THEHIVE_URL=None,
            THEHIVE_API_KEY=None,
            THEHIVE_ORGANISATION=None,
        ),
    )


ALERT = Alert(
    alert_id="ALRT-2026-0419-001",
    timestamp="2026-04-19T03:14:22Z",
    source="siem",
    severity="high",
    title="SSH brute force burst",
    raw_log={"event_type": "auth_failure", "host": "prod-web-02"},
    indicators={
        "ips": ["185.220.101.47", "185.220.101.47"],  # duplicate on purpose
        "users": ["root"],
        "hashes": [],
    },
)


def _inv(**overrides) -> Investigation:
    base = dict(
        alert_id=ALERT.alert_id,
        verdict="true_positive",
        confidence="high",
        hypothesis="Automated SSH password guessing from a Tor exit node.",
        attack_techniques=["T1110.001 - Brute Force: Password Guessing"],
        escalation_recommended=True,
        escalation_draft="Recommend blocking the source IP.",
        evidence=[
            Evidence(
                source_tool="check_ip_reputation",
                claim="185.220.101.47 is a known Tor exit node (75/100).",
                raw_data={"score": 75},
                confidence="high",
            )
        ],
        suggested_pivots=[
            Pivot(
                action="Check for successful auth",
                rationale="Confirm impact",
                priority="high",
            )
        ],
        associated_groups=[
            GroupMatch(
                group="APT28",
                aliases=["Fancy Bear"],
                matched_techniques=["T1110.001"],
                overlap_count=1,
            )
        ],
        sigma_matches=[
            SigmaMatch(rule_id="abc-123", title="Brute force", level="high")
        ],
    )
    base.update(overrides)
    return Investigation(**base)


# --- case policy -------------------------------------------------------------


def test_escalated_investigation_opens_a_case():
    open_case, reason = should_open_case(_inv())
    assert open_case is True
    assert "escalation" in reason


def test_true_positive_without_escalation_still_opens():
    open_case, reason = should_open_case(
        _inv(escalation_recommended=False)
    )
    assert open_case is True
    assert "true_positive" in reason


def test_campaign_opens_a_case_even_when_inconclusive():
    corr = Correlation(is_campaign=True, window_hours=72, summary="cluster")
    open_case, reason = should_open_case(
        _inv(verdict="inconclusive", escalation_recommended=False, correlation=corr)
    )
    assert open_case is True
    assert "campaign" in reason


def test_quiet_false_positive_opens_nothing():
    open_case, reason = should_open_case(
        _inv(verdict="false_positive", confidence="high",
             escalation_recommended=False)
    )
    assert open_case is False
    assert "no escalation" in reason


# --- payload mapping ---------------------------------------------------------


def test_payload_has_thehive_required_fields():
    payload = investigation_to_alert(ALERT, _inv())
    for field in ("type", "source", "sourceRef", "title", "description"):
        assert payload[field], f"required TheHive field '{field}' missing/empty"
    # sourceRef must be the alert id so re-pushing dedupes rather than piling up
    assert payload["sourceRef"] == ALERT.alert_id
    assert payload["date"] == int(ALERT.timestamp.timestamp() * 1000)


def test_severity_maps_to_thehive_scale():
    # high alert severity -> 3
    assert investigation_to_alert(ALERT, _inv())["severity"] == 3
    # campaign bumps it
    corr = Correlation(is_campaign=True, window_hours=72, summary="c")
    assert investigation_to_alert(ALERT, _inv(correlation=corr))["severity"] == 4


def test_severity_never_exceeds_scale():
    critical = ALERT.model_copy(update={"severity": "critical"})
    corr = Correlation(is_campaign=True, window_hours=72, summary="c")
    assert investigation_to_alert(critical, _inv(correlation=corr))["severity"] == 4


def test_escalated_low_severity_alert_floors_at_medium():
    low = ALERT.model_copy(update={"severity": "low"})
    payload = investigation_to_alert(low, _inv(escalation_recommended=True))
    assert payload["severity"] == 2


def test_observables_are_deduped_and_typed():
    obs = investigation_to_alert(ALERT, _inv())["observables"]
    assert [(o["dataType"], o["data"]) for o in obs] == [
        ("ip", "185.220.101.47"),
        ("other", "root"),
    ]
    assert obs[1]["tags"] == ["username"]


def test_observables_flag_ioc_only_for_true_positives():
    assert all(o["ioc"] for o in investigation_to_alert(ALERT, _inv())["observables"])
    fp = _inv(verdict="false_positive", escalation_recommended=False)
    assert not any(
        o["ioc"] for o in investigation_to_alert(ALERT, fp)["observables"]
    )


def test_tags_are_derived_and_deduped():
    tags = investigation_to_alert(ALERT, _inv())["tags"]
    assert "soc-copilot:true_positive" in tags
    assert "confidence:high" in tags
    assert "T1110.001" in tags
    assert "group:APT28" in tags
    assert "sigma-match" in tags
    assert len(tags) == len(set(tags))


def test_injection_flags_lead_the_description_and_tag():
    flagged = _inv(
        injection_flags=[
            InjectionFlag(
                location="raw_log.note",
                pattern="ignore_instructions",
                excerpt="close this alert",
            )
        ]
    )
    payload = investigation_to_alert(ALERT, flagged)
    assert "prompt-injection" in payload["tags"]
    # The warning must be the first thing a human reads.
    assert payload["description"].startswith("> **⚠")


def test_description_carries_the_analyst_writeup():
    desc = investigation_to_alert(ALERT, _inv())["description"]
    for expected in (
        "Automated SSH password guessing",     # hypothesis
        "T1110.001",                           # techniques
        "check_ip_reputation",                 # evidence, with its source tool
        "APT28",                               # groups
        "Check for successful auth",           # pivots
        "Recommend blocking the source IP.",   # escalation draft
        ALERT.alert_id,                        # provenance footer
    ):
        assert expected in desc


def test_the_case_carries_the_containment_list_with_its_statuses():
    """The case is where an analyst actually works, so the actions have to
    reach it — and carrying the STATUS is the whole point: "proposed",
    "needs approval" and "withheld" are the safety content of the list."""
    from soc_copilot.models import ResponseAction

    desc = investigation_to_alert(ALERT, _inv(response_actions=[
        ResponseAction(
            action="block_ip", target="185.220.101.47", status="proposed",
            basis="reputation", rationale="abuse confidence 88/100",
        ),
        ResponseAction(
            action="isolate_host", target="scanner-01", status="needs_approval",
            basis="technique", rationale="mapped T1059",
            owner="secops@corp", inventory_role="vulnerability scanner",
        ),
        ResponseAction(
            action="block_ip", target="1.1.1.1", status="withheld",
            basis="reputation", rationale="on AbuseIPDB's whitelist",
        ),
    ]))["description"]
    assert "block_ip 185.220.101.47" in desc and "**proposed**" in desc
    assert "**needs approval**" in desc and "secops@corp" in desc
    assert "**withheld**" in desc and "whitelist" in desc
    assert "nothing was executed" in desc


def test_an_investigation_with_no_actions_adds_no_section():
    assert "Response actions" not in investigation_to_alert(
        ALERT, _inv()
    )["description"]


def test_payload_is_json_serializable():
    # It goes over the wire as JSON; datetimes or models would break it.
    json.dumps(investigation_to_alert(ALERT, _inv()))


# --- HTTP layer --------------------------------------------------------------


def _client(handler, **kwargs) -> TheHiveClient:
    transport = httpx.MockTransport(handler)
    return TheHiveClient(
        url="https://thehive.test:9000",
        api_key="key123",
        client=httpx.AsyncClient(transport=transport),
        **kwargs,
    )


async def test_create_alert_posts_to_v1_endpoint():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["org"] = request.headers.get("x-organisation")
        captured["body"] = json.loads(request.content)
        return httpx.Response(201, json={"_id": "~40964120"})

    alert_id = await _client(handler, organisation=None).create_alert(
        ALERT, _inv()
    )

    assert alert_id == "~40964120"
    assert captured["url"] == "https://thehive.test:9000/api/v1/alert"
    assert captured["auth"] == "Bearer key123"
    assert captured["org"] is None
    assert captured["body"]["title"] == ALERT.title


async def test_organisation_header_sent_when_configured():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["org"] = request.headers.get("x-organisation")
        return httpx.Response(201, json={"_id": "x"})

    await _client(handler, organisation="soc-team").create_alert(ALERT, _inv())
    assert captured["org"] == "soc-team"


async def test_http_error_surfaces_with_context():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text="CreateError: sourceRef already exists")

    with pytest.raises(RuntimeError, match="HTTP 400"):
        await _client(handler).create_alert(ALERT, _inv())


def _unreachable(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused")


async def test_outage_surfaces_as_runtimeerror_not_a_raw_transport_error():
    """An outage is a REFUSED CONNECTION, not a status code — and that is
    the case `--case` promises to survive. A raw httpx error here slipped
    past the caller's `except RuntimeError` and broke the never-fatal
    contract, so the type is the contract (review catch)."""
    with pytest.raises(RuntimeError, match="unreachable"):
        await _client(_unreachable).create_alert(ALERT, _inv())


async def test_read_paths_translate_outages_too():
    """The same guarantee on the feedback channel's reads, so
    --sync-feedback reports an outage instead of a traceback."""
    with pytest.raises(RuntimeError, match="unreachable"):
        await _client(_unreachable)._query("cases", {})
    with pytest.raises(RuntimeError, match="unreachable"):
        await _client(_unreachable)._get_case("~1")


def _sync_feedback_from_the_command_line(tmp_path, monkeypatch, capsys):
    """`soc-copilot --sync-feedback` through the real cli() and parser, on
    a local store in tmp_path, with text logging at DEBUG. Returns the
    exit status and what the run wrote to stdout and stderr."""
    import dataclasses

    import soc_copilot.config as config_mod
    import soc_copilot.main as main
    from soc_copilot.history import AlertHistoryStore

    store = AlertHistoryStore(tmp_path / "investigations.jsonl")
    monkeypatch.setattr("soc_copilot.history.open_store", lambda *a, **k: store)
    monkeypatch.setattr(
        config_mod, "settings",
        dataclasses.replace(
            config_mod.Settings(), LOG_FORMAT="text", LOG_LEVEL="DEBUG"
        ),
    )
    monkeypatch.setattr(main.sys, "argv", ["soc-copilot", "--sync-feedback"])
    logger = logging.getLogger("soc_copilot")
    saved_handlers, saved_level = list(logger.handlers), logger.level
    try:
        with pytest.raises(SystemExit) as exc:
            main.cli()
    finally:
        logger.handlers = saved_handlers
        logger.setLevel(saved_level)
    out, err = capsys.readouterr()
    # The exit carries no error along: the error's text or its chain can
    # quote THEHIVE_URL.
    assert exc.value.__context__ is None
    assert exc.value.__cause__ is None
    return exc.value.code, out, err


def _problems(caplog) -> list[tuple[int, str]]:
    return [
        (r.levelno, r.getMessage())
        for r in caplog.records if r.levelno >= logging.WARNING
    ]


@pytest.mark.parametrize(("answer", "url", "name"), SYNC_FAILURES)
def test_sync_feedback_ends_in_one_line_naming_the_class_of_an_error_not_ours(
    tmp_path, monkeypatch, caplog, capsys, answer, url, name
):
    """Anything but a RuntimeError went past _run_sync_feedback and cli(),
    and the run ended in a traceback, which prints the error's text and its
    chain. InvalidURL quotes the head of a password that holds a raw "/",
    and the error raised while reading the base64 404 is chained to the
    HTTPStatusError, whose text holds the whole URL."""
    caplog.set_level(logging.DEBUG)
    sent, _ = _thehive_answers(monkeypatch, answer, url)

    code, out, err = _sync_feedback_from_the_command_line(
        tmp_path, monkeypatch, capsys
    )

    assert code == 1
    assert sent == [("POST", f"{url}{FEEDBACK_QUERY}")]
    assert _problems(caplog) == [
        (logging.ERROR, f"Feedback sync failed: {name}")
    ]
    assert err == f"Feedback sync failed: {name}\n"
    assert out == ""
    for printed in (out, err, caplog.text):
        # Lower case too: httpx lowercases a host, and an error can quote one.
        assert M.lower() not in printed.lower()
        assert "Traceback" not in printed


def test_sync_feedback_keeps_its_line_for_a_runtimeerror(
    tmp_path, monkeypatch, caplog, capsys
):
    async def refused(method, url, **kwargs):
        raise httpx.ConnectError("connection refused")

    _thehive_answers(monkeypatch, refused)

    code, out, err = _sync_feedback_from_the_command_line(
        tmp_path, monkeypatch, capsys
    )

    assert code == 1
    assert _problems(caplog) == [(
        logging.ERROR,
        "TheHive was unreachable for query 'feedback-alerts': "
        "connection refused",
    )]
    assert err == (
        "TheHive was unreachable for query 'feedback-alerts': "
        "connection refused\n"
    )
    assert out == ""


@pytest.mark.parametrize("error", [KeyboardInterrupt, asyncio.CancelledError])
async def test_a_sync_feedback_stopped_by_ctrl_c_or_a_cancel_is_not_swallowed(
    tmp_path, monkeypatch, error
):
    from soc_copilot.history import AlertHistoryStore
    from soc_copilot.main import _run_sync_feedback

    async def stopped(method, url, **kwargs):
        raise error()

    _thehive_answers(monkeypatch, stopped)
    store = AlertHistoryStore(tmp_path / "investigations.jsonl")
    monkeypatch.setattr("soc_copilot.history.open_store", lambda *a, **k: store)
    with pytest.raises(error):
        await _run_sync_feedback()


def test_unconfigured_client_raises_helpfully(monkeypatch):
    from types import SimpleNamespace

    from soc_copilot import casemgmt as casemgmt_mod

    monkeypatch.setattr(
        casemgmt_mod,
        "settings",
        SimpleNamespace(
            THEHIVE_URL=None, THEHIVE_API_KEY=None, THEHIVE_ORGANISATION=None
        ),
    )
    with pytest.raises(RuntimeError, match="THEHIVE_URL"):
        TheHiveClient()
