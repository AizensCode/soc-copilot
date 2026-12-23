"""Unit tests for the watch loop's seam (no API, no network, no sleep).

Until this file existed, --watch was only exercised live: the ordering
contract that keeps the closure log honest (push -> status -> record,
never record-then-fail) rested on review-verified reading of _run_watch.
These tests pin it against fakes — _work_alert and _watch_once are the
loop's entire behavior; the shell that remains untested is construction,
the infinite loop, and a sleep.

    uv run pytest tests/test_watch.py -v
"""
import asyncio
import json
import logging
import os
from datetime import datetime, timezone

import httpx
import pytest

import soc_copilot.main as main
from soc_copilot.history import AlertHistoryStore
from soc_copilot.main import _watch_once, _work_alert
from soc_copilot.models import Alert, Investigation

_T = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def _alert(alert_id: str, ip: str = "9.9.9.9") -> Alert:
    return Alert(
        alert_id=alert_id, timestamp=_T, source="edr", severity="high",
        title=f"alert {alert_id}", raw_log={}, indicators={"ips": [ip]},
    )


def _closing_inv(alert_id: str) -> Investigation:
    """Passes every should_auto_close gate — the REAL policy runs in
    these tests; only the model call and Elastic are faked."""
    return Investigation(
        alert_id=alert_id, verdict="false_positive", confidence="high",
        hypothesis="benign, clearly", escalation_recommended=False,
    )


def _escalating_inv(alert_id: str) -> Investigation:
    return Investigation(
        alert_id=alert_id, verdict="true_positive", confidence="high",
        hypothesis="bad, clearly", escalation_recommended=True,
    )


class _FakeSource:
    """Records every Elastic side effect, in order, and fails on demand."""

    def __init__(self, hits=None):
        self.hits = hits or []
        self.calls: list[tuple] = []
        self.fail_push_for: set[str] = set()
        self.fail_status_for: set[str] = set()
        self.status: dict[str, str] = {}
        # Whether the interrupted run had already indexed a results doc
        # before it died — the one thing a resume cannot know locally.
        self.already_indexed: set[str] = set()
        self.fail_has_investigation_for: set[str] = set()

    async def fetch_alert_hits(self, limit=10, status="open"):
        self.calls.append(("fetch", status))
        # The real source filters on kibana.alert.workflow_status, which is
        # WHY acknowledgement rather than the seen-set is what keeps a
        # worked alert out of the next cycle. An earlier version of this
        # fake returned every hit regardless of `status`, which made the
        # acknowledgement invisible and led a reviewer to conclude the loop
        # reworked alerts it does not — a fake that hides the semantic it
        # exists to model is worse than no fake.
        return [
            (doc_id, alert)
            for doc_id, alert in self.hits
            if self.status.get(doc_id, "open") == status
        ][:limit]

    async def push_investigation(
        self, alert, investigation, auto_closed=False, closure_reason=None
    ):
        if alert.alert_id in self.fail_push_for:
            raise RuntimeError("Elastic push blew up")
        self.calls.append(
            ("push", alert.alert_id, auto_closed, closure_reason)
        )
        return f"doc-{alert.alert_id}"

    async def has_investigation(self, alert_id, since):
        # `since` is what makes the answer mean "THIS run already pushed"
        # rather than "some earlier run did"; the fake records it so a
        # caller that drops the bound is visible.
        self.calls.append(("has_investigation", alert_id, since))
        if alert_id in self.fail_has_investigation_for:
            raise RuntimeError("Elastic results search blew up")
        return alert_id in self.already_indexed

    async def set_alert_status(self, doc_id, status):
        if doc_id in self.fail_status_for:
            raise RuntimeError("Elastic status write blew up")
        self.status[doc_id] = status
        self.calls.append(("status", doc_id, status))


class _FakeCopilot:
    """A real history store; a canned verdict instead of a model call.

    investigate() WRITES the history record before returning, exactly as
    the real SOCCopilot.investigate does (copilot.py records inside the
    call, before _work_alert's first Elastic write). That detail is the
    whole premise of the resume path, and while this fake omitted it a
    mutant deleting the ledger's "completed" write survived the entire
    suite: without a record, a re-fetched alert fell out of the resume
    path on a different gate and the test read green for the wrong
    reason (mutation catch — the same class of hole as the fake that
    once hid acknowledgement-is-the-dedupe)."""

    def __init__(self, tmp_path, invs: dict[str, Investigation]):
        self.history = AlertHistoryStore(tmp_path / "investigations.jsonl")
        self._invs = invs
        self.investigated: list[str] = []

    async def investigate(self, alert, attempt_id=None):
        self.investigated.append(alert.alert_id)
        inv = self._invs[alert.alert_id]
        self.history.record(alert, inv, attempt_id=attempt_id)
        return inv


async def _unreached(*a, **k):
    raise AssertionError("case/notify must not run: the alert never got past step 1")


def _work(copilot, source, doc_id, alert, seen, **overrides):
    defaults = dict(
        agentic=False, tiered=False, auto_close=True,
        notify=False, case=False, dedup_window=None,
    )
    defaults.update(overrides)
    return _work_alert(copilot, source, doc_id, alert, seen, **defaults)


# --- the ordering contract -------------------------------------------------

async def test_auto_close_records_only_after_both_elastic_writes(tmp_path):
    """The happy path, in the pinned order: push -> status(closed) ->
    record_closure -> seen. The closure lands in the store with the
    policy's reason."""
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()
    seen: set[str] = set()

    await _work(copilot, source, "d1", _alert("A1"), seen)

    assert [c[0] for c in source.calls] == ["push", "status"]
    assert source.calls[0][2] is True                  # pushed as auto-closed
    assert source.calls[1][2] == "closed"
    closures = copilot.history.closures()
    assert "A1" in closures
    assert "high-confidence false positive" in closures["A1"]["reason"]
    assert seen == {"d1"}


async def test_push_failure_leaves_no_phantom_closure(tmp_path):
    """The review catch this seam exists to pin: a failed push must leave
    NO closure record, no status write, and the alert unmarked — so the
    next cycle retries it."""
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()
    source.fail_push_for.add("A1")
    seen: set[str] = set()

    with pytest.raises(RuntimeError):
        await _work(copilot, source, "d1", _alert("A1"), seen)

    assert source.calls == []                          # nothing reached Elastic
    assert copilot.history.closures() == {}            # no phantom closure
    assert seen == set()                               # retried next cycle


async def test_status_failure_undercounts_never_overcounts(tmp_path):
    """A crash between the status write and the record drops the closure
    record — automation is undercounted, the safe direction. It must
    never be recorded first."""
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()
    source.fail_status_for.add("d1")
    seen: set[str] = set()

    with pytest.raises(RuntimeError):
        await _work(copilot, source, "d1", _alert("A1"), seen)

    assert [c[0] for c in source.calls] == ["push"]    # push happened
    assert copilot.history.closures() == {}            # record did NOT
    assert seen == set()


# --- disposition routing ---------------------------------------------------

async def test_without_auto_close_everything_is_acknowledged(tmp_path):
    """The same closing-qualified verdict without --auto-close: the
    policy is never consulted, the alert is acknowledged, and no closure
    is recorded."""
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()

    await _work(copilot, source, "d1", _alert("A1"), set(), auto_close=False)

    assert ("status", "d1", "acknowledged") in source.calls
    assert copilot.history.closures() == {}


async def test_auto_closed_alert_generates_no_case_and_no_page(
    tmp_path, monkeypatch
):
    """An auto-closed alert needs no human owner — the case and notify
    policies must never even be offered it. An acknowledged alert IS
    offered to both, and the page carries the case id."""
    offered = []

    async def fake_case(alert, investigation, case, store=None):
        offered.append(("case", alert.alert_id))
        return "~thehive-1"

    async def fake_notify(alert, investigation, notify, case_id=None):
        offered.append(("notify", alert.alert_id, case_id))

    monkeypatch.setattr(main, "_maybe_open_case", fake_case)
    monkeypatch.setattr(main, "_maybe_notify", fake_notify)

    copilot = _FakeCopilot(
        tmp_path, {"A1": _closing_inv("A1"), "A2": _escalating_inv("A2")}
    )
    source = _FakeSource()

    await _work(copilot, source, "d1", _alert("A1"), set())
    assert offered == []                               # closed: no noise

    await _work(copilot, source, "d2", _alert("A2", ip="8.8.8.8"), set())
    assert offered == [("case", "A2"), ("notify", "A2", "~thehive-1")]


async def test_suppressed_duplicate_spends_no_model_call(
    tmp_path, monkeypatch
):
    """When dedup suppresses, the borrowed conclusion is pushed and the
    model is never called."""
    borrowed = _closing_inv("A1")

    def fake_suppress(store, alert, window):
        return borrowed, "near-duplicate of ANCHOR-1"

    monkeypatch.setattr(
        "soc_copilot.dedup.try_suppress", fake_suppress
    )
    copilot = _FakeCopilot(tmp_path, {})               # investigate would KeyError
    source = _FakeSource()

    await _work(copilot, source, "d1", _alert("A1"), set(), dedup_window=24)

    assert copilot.investigated == []                  # no model call spent
    [push] = [c for c in source.calls if c[0] == "push"]
    assert push[1] == "A1"
    assert push[2] is True                             # borrowed FP auto-closes


# --- the cycle -------------------------------------------------------------

async def test_one_failing_alert_does_not_kill_the_cycle(tmp_path, caplog):
    """Alert one's push fails; alert two must still be worked, and only
    alert two is marked seen."""
    copilot = _FakeCopilot(
        tmp_path,
        {"A1": _closing_inv("A1"), "A2": _closing_inv("A2")},
    )
    source = _FakeSource(
        hits=[("d1", _alert("A1")), ("d2", _alert("A2", ip="8.8.8.8"))]
    )
    source.fail_push_for.add("A1")
    seen: set[str] = set()

    await _watch_once(
        copilot, source, seen,
        agentic=False, tiered=False, auto_close=True,
        notify=False, case=False, dedup_window=None,
    )

    assert seen == {"d2"}
    assert "FAILED (will retry next cycle)" in caplog.text
    # A failed alert is ERROR — the level contract journalctl -p filters
    # on (review catch: no test pinned any main.py record's level).
    import logging

    [rec] = [r for r in caplog.records if "FAILED" in r.getMessage()]
    assert rec.levelno == logging.ERROR
    assert ("push", "A2", True,
            "high-confidence false positive with no escalation, injection, "
            "or campaign signals") in source.calls


async def test_thehive_outage_neither_aborts_the_alert_nor_eats_the_page(
    tmp_path, monkeypatch, caplog
):
    """--case is documented as never fatal, and an outage is a REFUSED
    CONNECTION, not a status code. Untranslated it escaped _maybe_open_case
    and aborted _work_alert at step 5 — after the alert was acknowledged
    and marked seen, so it could never come back — taking the escalation
    page down with it under a log line promising a retry (review catch).

    The whole real chain runs here: TheHiveClient.create_alert, its
    translation, and both never-fatal wrappers."""
    from types import SimpleNamespace

    from soc_copilot import casemgmt as casemgmt_mod

    monkeypatch.setattr(
        casemgmt_mod,
        "settings",
        SimpleNamespace(
            THEHIVE_URL="https://thehive.test:9000",
            THEHIVE_API_KEY="key123",
            THEHIVE_ORGANISATION=None,
        ),
    )

    async def dead_request(method, url, **kwargs):
        raise httpx.ConnectError("connection refused")

    paged: list[dict] = []

    class _FakeWebhook:
        def __init__(self, *a, **k):
            pass

        async def post(self, payload):
            paged.append(payload)

    monkeypatch.setattr("soc_copilot.httpio.request", dead_request)
    monkeypatch.setattr("soc_copilot.notify.WebhookClient", _FakeWebhook)

    copilot = _FakeCopilot(tmp_path, {"A1": _escalating_inv("A1")})
    source = _FakeSource()
    seen: set[str] = set()

    await _work(
        copilot, source, "d1", _alert("A1"), seen, case=True, notify=True
    )

    assert "Case creation failed" in caplog.text    # warned, not raised
    assert "unreachable" in caplog.text             # and says what happened
    assert _warnings(caplog) == [(                  # in today's words, exactly
        logging.WARNING,
        "Case creation failed: TheHive was unreachable creating an alert "
        "for A1: connection refused",
    )]
    assert len(paged) == 1                          # the page still went out
    assert seen == {"d1"}                           # the alert completed


M = "MADEUPKEY"


def _page_raises(monkeypatch, error: BaseException) -> None:
    """The real _maybe_notify and WebhookClient, a made-up WEBHOOK_URL with
    the marker in its user name, password, path and query, and a post()
    that raises `error`."""
    from types import SimpleNamespace

    from soc_copilot import notify as notify_mod

    url = f"https://{M}USER:{M}PASS@hooks.example.invalid/services/{M}PATH?sig={M}QUERY"
    monkeypatch.setattr(notify_mod, "settings", SimpleNamespace(WEBHOOK_URL=url))

    async def post(self, payload):
        raise error

    monkeypatch.setattr(notify_mod.WebhookClient, "post", post)


def _warnings(caplog) -> list[tuple[int, str]]:
    return [
        (r.levelno, r.getMessage())
        for r in caplog.records if r.levelno >= logging.WARNING
    ]


@pytest.mark.parametrize(
    ("error", "name"),
    [
        (OverflowError("connect(): port must be 0-65535."), "OverflowError"),
        (ExceptionGroup("unhandled errors in a TaskGroup",
                        [OverflowError("connect(): port must be 0-65535.")]),
         "ExceptionGroup"),
        (ValueError(f"no hook at {M}SECRET"), "ValueError"),
    ],
    ids=["overflow", "exception-group", "value-error-with-marker"],
)
async def test_a_page_failure_that_is_no_runtimeerror_names_only_its_class(
    monkeypatch, caplog, error, name
):
    caplog.set_level(logging.DEBUG)
    _page_raises(monkeypatch, error)

    await main._maybe_notify(_alert("A1"), _escalating_inv("A1"), True)

    assert _warnings(caplog) == [
        (logging.WARNING, f"Webhook notification failed: {name}")
    ]
    assert M not in caplog.text
    assert "Traceback" not in caplog.text


async def test_a_runtimeerror_page_failure_keeps_its_line(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _page_raises(
        monkeypatch, RuntimeError("Webhook returned HTTP 500: upstream boom")
    )

    await main._maybe_notify(_alert("A1"), _escalating_inv("A1"), True)

    assert _warnings(caplog) == [(
        logging.WARNING,
        "Webhook notification failed: Webhook returned HTTP 500: upstream boom",
    )]


@pytest.mark.parametrize("error", [KeyboardInterrupt, asyncio.CancelledError])
async def test_a_page_stopped_by_ctrl_c_or_a_cancel_is_not_swallowed(
    monkeypatch, error
):
    _page_raises(monkeypatch, error())
    with pytest.raises(error):
        await main._maybe_notify(_alert("A1"), _escalating_inv("A1"), True)


async def test_a_page_that_raises_does_not_fail_its_acknowledged_alert(
    tmp_path, monkeypatch, caplog
):
    """By the page, the alert is acknowledged, in `seen` and recorded as
    completed, so it will not come back: a FAILED line would promise a
    retry that never happens, and a cycle whose every alert pages would
    count as sick (docs/design/autonomy.md: a webhook outage leaves the
    investigation and its acknowledgement untouched)."""
    caplog.set_level(logging.DEBUG)
    _page_raises(monkeypatch, OverflowError("connect(): port must be 0-65535."))
    copilot = _FakeCopilot(tmp_path, {"A1": _escalating_inv("A1")})
    source = _FakeSource(hits=[("d1", _alert("A1"))])
    seen: set[str] = set()

    report = await _watch_once(
        copilot, source, seen,
        agentic=False, tiered=False, auto_close=True,
        notify=True, case=False, dedup_window=None,
    )

    assert source.status == {"d1": "acknowledged"}
    assert seen == {"d1"}
    assert copilot.history.watch_progress("A1")["phase"] == "completed"
    assert (report.worked, report.failed, report.failed_ids) == (1, 0, set())
    assert report.sick is False
    assert "FAILED" not in caplog.text
    assert "Webhook notification failed: OverflowError" in caplog.text


def _no_proxy_settings(monkeypatch) -> None:
    """Remove every variable that changes where httpx sends a request, as
    test_lease does, so a real transport goes only where its URL says."""
    for name in list(os.environ):
        if name.lower().endswith("_proxy") or name == "REQUEST_METHOD":
            monkeypatch.delenv(name)


async def _html_sign_in_page(method, url, **kwargs):
    """A 200 that is not JSON, such as a sign-in page in front of TheHive."""
    return httpx.Response(
        200, text=f"<html><body>Sign in to {M}PORTAL</body></html>",
        request=httpx.Request(method, url),
    )


async def _not_found_in_base64(method, url, **kwargs):
    """A 404 labelled with a codec that turns bytes into bytes, so reading
    its text raises inside TheHiveClient's handler for HTTP errors
    (create_alert's in the case step, `_query`'s in the feedback sync)."""
    response = httpx.Response(
        404, headers={"content-type": "text/plain; charset=base64"},
        content=f"no such route {M}BODY".encode(),
        request=httpx.Request(method, url),
    )
    response.raise_for_status()


async def _port_out_of_range(method, url, **kwargs):
    """What the real connect raises for a THEHIVE_URL port above 65535."""
    raise ExceptionGroup(
        "unhandled errors in a TaskGroup",
        [OverflowError("connect(): port must be 0-65535.")],
    )


async def _json_list_200(method, url, **kwargs):
    """A 200 whose JSON is a list where create_alert reads an object."""
    return httpx.Response(200, json=[], request=httpx.Request(method, url))


async def _json_object_200(method, url, **kwargs):
    """A 200 whose JSON is an object where the feedback sync reads a list."""
    return httpx.Response(200, json={"x": 1}, request=httpx.Request(method, url))


def _thehive_answers(monkeypatch, answer, url="https://thehive.test:9000"):
    """TheHive configured with made-up values, each request to it recorded
    and answered by `answer` (None keeps the real transport), and a webhook
    that records each page instead of sending it. Returns both records.

    The fakes hold no assert: an AssertionError raised in one would be
    caught by the code under test and pass for the base64 case's own
    class."""
    from types import SimpleNamespace

    from soc_copilot import casemgmt as casemgmt_mod
    from soc_copilot import httpio

    _no_proxy_settings(monkeypatch)
    monkeypatch.setattr(
        casemgmt_mod,
        "settings",
        SimpleNamespace(
            THEHIVE_URL=url,
            THEHIVE_API_KEY=f"{M}THEHIVEKEY",
            THEHIVE_ORGANISATION=None,
        ),
    )
    answer = answer or httpio.request
    sent: list[tuple[str, str]] = []

    async def request(method, target, **kwargs):
        sent.append((method, target))
        return await answer(method, target, **kwargs)

    paged: list[dict] = []

    class _FakeWebhook:
        def __init__(self, *a, **k):
            pass

        async def post(self, payload):
            paged.append(payload)

    monkeypatch.setattr(httpio, "request", request)
    monkeypatch.setattr("soc_copilot.notify.WebhookClient", _FakeWebhook)
    return sent, paged


@pytest.mark.parametrize(
    ("answer", "url", "name"),
    [
        (_html_sign_in_page, "https://thehive.test:9000", "JSONDecodeError"),
        (_not_found_in_base64, "https://thehive.test:9000", "AssertionError"),
        (_port_out_of_range, "https://thehive.test:9000", "ExceptionGroup"),
        (None, "https://127.0.0.1:70000", "ExceptionGroup"),
        (None, f"https://thehive.test:{M}PORT", "InvalidURL"),
        (_json_list_200, "https://thehive.test:9000", "AttributeError"),
    ],
    ids=[
        "html-200", "base64-404", "connect-exception-group",
        "real-transport-port-70000", "real-transport-port-text",
        "json-list-200",
    ],
)
async def test_a_case_failure_that_is_no_runtimeerror_does_not_fail_its_acknowledged_alert(
    tmp_path, monkeypatch, caplog, answer, url, name
):
    """create_alert turns HTTP errors into RuntimeError, and these get past
    it. By the case step the alert is acknowledged, in `seen` and recorded
    as completed, so an error that escaped would be logged FAILED with a
    retry that never comes, take the page after it down, and count the
    cycle as sick (docs/design/autonomy.md: --case is never fatal).

    The two real-transport cases send nothing. 127.0.0.1 needs no lookup,
    and the socket call refuses port 70000 while it reads the address,
    before any connect. httpx refuses the port text while it reads the URL,
    before any transport, with the marker in its error's text. With the
    proxy variables removed, nothing leaves loopback.
    """
    caplog.set_level(logging.DEBUG)
    sent, paged = _thehive_answers(monkeypatch, answer, url)
    copilot = _FakeCopilot(tmp_path, {"A1": _escalating_inv("A1")})
    source = _FakeSource(hits=[("d1", _alert("A1"))])
    seen: set[str] = set()

    report = await _watch_once(
        copilot, source, seen,
        agentic=False, tiered=False, auto_close=True,
        notify=True, case=True, dedup_window=None,
    )

    assert sent == [("POST", f"{url}/api/v1/alert")]
    assert source.status == {"d1": "acknowledged"}
    assert seen == {"d1"}
    assert copilot.history.watch_progress("A1")["phase"] == "completed"
    assert (report.worked, report.failed) == (1, 0)
    assert report.sick is False
    assert len(paged) == 1
    assert "FAILED" not in caplog.text
    assert _warnings(caplog) == [
        (logging.WARNING, f"Case creation failed: {name}")
    ]
    # Lower case too: httpx lowercases a host, and an error can quote one.
    assert M.lower() not in caplog.text.lower()
    assert "Traceback" not in caplog.text


@pytest.mark.parametrize("error", [KeyboardInterrupt, asyncio.CancelledError])
async def test_a_case_stopped_by_ctrl_c_or_a_cancel_is_not_swallowed(
    monkeypatch, error
):
    async def stopped(method, url, **kwargs):
        raise error()

    _thehive_answers(monkeypatch, stopped)
    with pytest.raises(error):
        await main._maybe_open_case(_alert("A1"), _escalating_inv("A1"), True)


async def test_a_case_failure_that_is_no_runtimeerror_gives_no_case_id(
    monkeypatch,
):
    """The page links whatever id the case step returns, so any id here
    would send a link to a case that does not exist."""
    _thehive_answers(monkeypatch, _html_sign_in_page)
    assert await main._maybe_open_case(
        _alert("A1"), _escalating_inv("A1"), True
    ) is None


async def test_acknowledgement_not_the_seen_set_ends_the_work(tmp_path):
    """Acknowledgement IS the dedupe: an alert worked in cycle one is gone
    from cycle two's fetch even with a FRESH seen-set each cycle, because
    the source filters on workflow_status. The seen-set is only the second
    guard for the window where a status write hasn't taken effect."""
    copilot = _FakeCopilot(tmp_path, {"A1": _escalating_inv("A1")})
    source = _FakeSource(hits=[("d1", _alert("A1"))])
    cycle = dict(
        agentic=False, tiered=False, auto_close=True,
        notify=False, case=False, dedup_window=None,
    )

    await _watch_once(copilot, source, set(), **cycle)
    await _watch_once(copilot, source, set(), **cycle)

    assert copilot.investigated == ["A1"]           # worked exactly once
    assert source.status == {"d1": "acknowledged"}


async def test_seen_alerts_are_not_reworked(tmp_path):
    """The second guard beside acknowledgement: a doc id already in
    `seen` is filtered before prioritization, so a status write whose
    effect lags a poll can't trigger a paid re-investigation."""
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource(hits=[("d1", _alert("A1"))])
    seen = {"d1"}

    await _watch_once(
        copilot, source, seen,
        agentic=False, tiered=False, auto_close=True,
        notify=False, case=False, dedup_window=None,
    )

    assert copilot.investigated == []
    assert [c[0] for c in source.calls] == ["fetch"]


# --- the correlation id, wired end to end -----------------------------------


async def test_narration_carries_the_alert_id_end_to_end(tmp_path, capsys):
    """The headline claim — 'everything logged while one alert is being
    worked carries that alert's id' — through the REAL pipeline:
    _watch_once's alert_context binding, the handler's filter, the JSON
    formatter. A mutant deleting the with-block in _watch_once survived
    the whole suite before this test (review catch): every other
    correlation test exercises alert_context directly, never the CLI
    wiring."""
    import json
    import logging

    from soc_copilot.logsetup import configure_logging

    logger = logging.getLogger("soc_copilot")
    saved_handlers, saved_level = list(logger.handlers), logger.level
    configure_logging("json", "INFO")
    try:
        copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
        source = _FakeSource(hits=[("d1", _alert("A1"))])
        source.fail_push_for.add("A1")
        await _watch_once(
            copilot, source, set(),
            agentic=False, tiered=False, auto_close=True,
            notify=False, case=False, dedup_window=None,
        )
    finally:
        logger.handlers = saved_handlers
        logger.setLevel(saved_level)

    lines = [
        json.loads(ln)
        for ln in capsys.readouterr().err.splitlines() if ln
    ]
    failed = [d for d in lines if "FAILED" in d["msg"]]
    assert failed and failed[0]["alert_id"] == "A1"
    header = [d for d in lines if "priority:" in d["msg"]]
    assert header and header[0]["alert_id"] == "A1"


# --- graceful shutdown: the drain -------------------------------------------


async def test_drain_finishes_the_inflight_alert_and_leaves_the_rest(
    tmp_path, caplog
):
    """SIGTERM mid-alert: the alert being worked FINISHES (its model
    call is already paid for, and the write ordering completes it
    honestly — push, status, seen), everything queued behind it is left
    unstarted for the next start, and a drained cycle is a healthy one."""
    import asyncio

    copilot = _FakeCopilot(tmp_path, {
        "A1": _closing_inv("A1"), "A2": _closing_inv("A2"),
        "A3": _closing_inv("A3"),
    })
    source = _FakeSource(hits=[
        ("d1", _alert("A1")), ("d2", _alert("A2", ip="8.8.8.8")),
        ("d3", _alert("A3", ip="9.9.9.8")),
    ])
    stop = asyncio.Event()
    orig = copilot.investigate

    async def investigate_and_signal(alert, **kwargs):
        stop.set()                          # the signal lands MID-alert
        return await orig(alert, **kwargs)

    copilot.investigate = investigate_and_signal
    seen: set[str] = set()

    report = await _watch_once(
        copilot, source, seen,
        agentic=False, tiered=False, auto_close=True,
        notify=False, case=False, dedup_window=None, stop=stop,
    )

    assert seen == {"d1"}                   # the in-flight alert completed
    assert [c[0] for c in source.calls if c[0] != "fetch"] == [
        "push", "status",
    ]
    assert (report.worked, report.failed) == (1, 0)
    assert report.sick is False             # a drained cycle is healthy
    # Announced ONCE, with the true remaining count — a drain that fell
    # through the queue instead of breaking would repeat the line with a
    # different number each time (mutation catch).
    drain_lines = [
        r.getMessage() for r in caplog.records
        if "Draining for shutdown" in r.getMessage()
    ]
    assert len(drain_lines) == 1
    assert "2 fresh alert(s)" in drain_lines[0]


async def test_a_stop_before_the_cycle_touches_elastic_at_all(
    tmp_path, caplog
):
    """A stop that landed before the cycle (during the sleep or the
    feedback sync) must not even FETCH: that call can burn ~41s of the
    supervisor's grace — a 20s timeout plus a replayable retry — to
    build a queue about to be abandoned (review catch)."""
    import asyncio

    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource(hits=[("d1", _alert("A1"))])
    stop = asyncio.Event()
    stop.set()

    report = await _watch_once(
        copilot, source, set(),
        agentic=False, tiered=False, auto_close=True,
        notify=False, case=False, dedup_window=None, stop=stop,
    )

    assert copilot.investigated == []
    assert source.calls == []                    # not even the fetch
    assert (report.worked, report.failed) == (0, 0)
    assert "skipping this poll cycle" in caplog.text


async def test_stop_handler_drains_first_then_dies_by_the_second_signal(
    monkeypatch, caplog
):
    """First signal: set the event, keep running (the drain). Second:
    die BY the signal — WIFSIGNALED, which a supervisor reads as a clean
    stop, where an exit CODE of 143 is a failure to systemd.

    The safety scaffolding is the point (review catch: the previous
    version claimed 'a bug can never kill the test runner' and was
    false). Everything fatal is neutralized BEFORE the first signal —
    the death seam is patched, and SIGUSR1 gets a benign disposition so
    a handler that never installs cannot terminate pytest either — so a
    branch-swap or missing-install mutant fails as an assertion, not as
    a dead runner."""
    import asyncio
    import signal

    import soc_copilot.main as main

    deaths: list[tuple] = []
    monkeypatch.setattr(
        main, "_die_by_signal", lambda loop, sig: deaths.append(("die", sig))
    )
    # A signal that would otherwise TERMINATE this process by default.
    previous = signal.signal(signal.SIGUSR1, lambda *a: None)

    stop = asyncio.Event()
    main._install_stop_handler(stop, sig=signal.SIGUSR1)
    try:
        signal.raise_signal(signal.SIGUSR1)
        await asyncio.wait_for(stop.wait(), timeout=2)
        assert deaths == []                  # the FIRST signal drains
        assert "finishing the alert in flight" in caplog.text

        signal.raise_signal(signal.SIGUSR1)
        for _ in range(200):                 # let the loop run the callback
            if deaths:
                break
            await asyncio.sleep(0.01)
        assert deaths == [("die", signal.SIGUSR1)]
        assert "Second stop signal" in caplog.text
    finally:
        try:
            asyncio.get_running_loop().remove_signal_handler(signal.SIGUSR1)
        finally:
            signal.signal(signal.SIGUSR1, previous)


def test_die_by_signal_restores_the_default_then_reraises(monkeypatch):
    """The death seam itself: the handler must be REMOVED before the
    re-raise (otherwise asyncio catches it again and the process never
    dies), and the process must be signalled, not exited."""
    import signal
    from types import SimpleNamespace

    import soc_copilot.main as main

    order: list[str] = []
    loop = SimpleNamespace(
        remove_signal_handler=lambda s: order.append(f"remove:{s}")
    )
    monkeypatch.setattr(
        main.os, "kill", lambda pid, s: order.append(f"kill:{s}")
    )
    main._die_by_signal(loop, signal.SIGTERM)
    assert order == [f"remove:{signal.SIGTERM}", f"kill:{signal.SIGTERM}"]


async def test_sleep_or_stop_is_a_real_sleep_until_the_signal():
    import asyncio
    import time

    from soc_copilot.main import _sleep_or_stop

    quiet = asyncio.Event()
    assert await _sleep_or_stop(quiet, 0.01) is True       # keep looping

    stopped = asyncio.Event()
    stopped.set()
    t0 = time.monotonic()
    assert await _sleep_or_stop(stopped, 60) is False      # no waiting-out
    assert time.monotonic() - t0 < 1

    mid = asyncio.Event()
    asyncio.get_running_loop().call_later(0.02, mid.set)
    t0 = time.monotonic()
    assert await _sleep_or_stop(mid, 60) is False          # woken mid-sleep
    assert time.monotonic() - t0 < 5


def test_should_sync_feedback_never_starts_a_sync_after_a_stop():
    """A full TheHive sync started after the stop signal spends the
    supervisor's grace on work nobody is waiting for. The clause lived
    inline in the loop shell, where no test executed it (review
    catch) — it is a predicate now, and this is the pin."""
    import asyncio

    from soc_copilot.main import FEEDBACK_SYNC_INTERVAL, _should_sync_feedback

    quiet = asyncio.Event()
    due = FEEDBACK_SYNC_INTERVAL + 1
    assert _should_sync_feedback(True, quiet, 0.0, due) is True
    assert _should_sync_feedback(True, quiet, 0.0, 1.0) is False   # not due
    assert _should_sync_feedback(False, quiet, 0.0, due) is False  # no TheHive

    stopping = asyncio.Event()
    stopping.set()
    assert _should_sync_feedback(True, stopping, 0.0, due) is False


# The marker sits where a URL can hold a secret, for the answers whose
# error could quote the URL or be chained to one that does.
MARKED_THEHIVE_URL = f"https://{M}USER:{M}PASS@thehive.test:9000/{M}PATH"
FEEDBACK_QUERY = "/api/v1/query?name=feedback-alerts"

# What the feedback sync can raise past TheHiveClient, from its first read or
# from fetch_dispositions reading what that read returned, and the class each
# one is. The last two fail while httpx reads THEHIVE_URL, before any
# transport. A raw "/" in a password ends the authority early, so httpx
# reads the password's head as the port, and its error quotes that head. A
# port that is text is quoted as it stands.
SYNC_FAILURES = [
    pytest.param(
        _html_sign_in_page, MARKED_THEHIVE_URL, "JSONDecodeError",
        id="html-200",
    ),
    pytest.param(
        _not_found_in_base64, MARKED_THEHIVE_URL, "AssertionError",
        id="base64-404",
    ),
    pytest.param(
        _json_object_200, MARKED_THEHIVE_URL, "AttributeError",
        id="json-object-200",
    ),
    pytest.param(
        None, f"https://u:{M}PASS/x@thehive.test", "InvalidURL",
        id="raw-slash-in-password",
    ),
    pytest.param(
        None, f"https://thehive.test:{M}PORT", "InvalidURL", id="port-text",
    ),
]


async def _one_pass_of_the_watch_loop(tmp_path, monkeypatch) -> list[str]:
    """The real _work_queue, without a lease, with the feedback sync due.
    Its cycle is recorded instead of run, and the pause after it reports a
    stop, so the loop ends after one pass. Returns the cycles it reached."""
    from types import SimpleNamespace

    from soc_copilot.watchdog import Watchdog

    cycles: list[str] = []

    async def cycle(*a, **k):
        cycles.append("cycle")

    async def stopped(stop, seconds):
        return False

    monkeypatch.setattr(main, "_run_watch_cycle", cycle)
    monkeypatch.setattr(main, "_sleep_or_stop", stopped)
    await main._work_queue(
        _FakeCopilot(tmp_path, {}), _FakeSource(), set(), Watchdog(),
        SimpleNamespace(interval=60), asyncio.Event(), feedback=True,
    )
    return cycles


@pytest.mark.parametrize(("answer", "url", "name"), SYNC_FAILURES)
async def test_a_feedback_sync_failure_that_is_no_runtimeerror_names_only_its_class(
    tmp_path, monkeypatch, caplog, answer, url, name
):
    """The sync runs in every --watch with TheHive configured, and its line
    comes back at every sync. Only our own RuntimeError's text may show in
    it: the text of any other error may quote THEHIVE_URL, as InvalidURL
    does with the head of a password that holds a raw "/"."""
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="soc_copilot")
    sent, _ = _thehive_answers(monkeypatch, answer, url)

    cycles = await _one_pass_of_the_watch_loop(tmp_path, monkeypatch)

    assert sent == [("POST", f"{url}{FEEDBACK_QUERY}")]
    assert cycles == ["cycle"]                      # the loop went on
    assert _warnings(caplog) == [
        (logging.WARNING, f"Feedback sync failed (will retry): {name}")
    ]
    # Lower case too: httpx lowercases a host, and an error can quote one.
    assert M.lower() not in caplog.text.lower()
    assert "Traceback" not in caplog.text


async def test_a_runtimeerror_feedback_sync_failure_keeps_its_line(
    tmp_path, monkeypatch, caplog
):
    async def refused(method, url, **kwargs):
        raise httpx.ConnectError("connection refused")

    _thehive_answers(monkeypatch, refused)

    cycles = await _one_pass_of_the_watch_loop(tmp_path, monkeypatch)

    assert cycles == ["cycle"]
    assert _warnings(caplog) == [(
        logging.WARNING,
        "Feedback sync failed (will retry): TheHive was unreachable for "
        "query 'feedback-alerts': connection refused",
    )]


@pytest.mark.parametrize("error", [KeyboardInterrupt, asyncio.CancelledError])
async def test_a_feedback_sync_stopped_by_ctrl_c_or_a_cancel_is_not_swallowed(
    tmp_path, monkeypatch, error
):
    async def stopped(method, url, **kwargs):
        raise error()

    _thehive_answers(monkeypatch, stopped)
    with pytest.raises(error):
        await _one_pass_of_the_watch_loop(tmp_path, monkeypatch)


def test_the_shipped_grace_periods_cover_the_drain():
    """The drain's operational half: both supervisors must give the
    in-flight alert real time. A revert to the old 10s (a plausible
    copy-paste) would silently reinstate SIGKILL-mid-alert with every
    test green — the same drift risk the watchdog thresholds are pinned
    against."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    unit = (root / "deploy" / "soc-copilot-watch.service").read_text()
    compose = (root / "docker-compose.yml").read_text()

    [systemd_secs] = re.findall(r"TimeoutStopSec=(\d+)", unit)
    [docker_secs] = re.findall(r"stop_grace_period:\s*(\d+)s", compose)
    assert int(systemd_secs) >= 120
    assert int(docker_secs) == int(systemd_secs)      # one promise, two files


async def test_a_loop_without_signal_support_says_so_plainly(monkeypatch):
    """NotImplementedError subclasses RuntimeError, so cli()'s
    configuration-error handler caught it and printed a bare
    'Configuration error:' with no message — blaming a config that was
    fine (review catch). The failure must name the real reason."""
    import asyncio
    import signal

    import soc_copilot.main as main

    loop = asyncio.get_running_loop()

    def unsupported(sig, handler):
        raise NotImplementedError

    monkeypatch.setattr(loop, "add_signal_handler", unsupported)
    with pytest.raises(RuntimeError, match="Unix event loop"):
        main._install_stop_handler(asyncio.Event(), sig=signal.SIGUSR1)


async def test_annotation_stops_chaining_writes_once_draining(
    monkeypatch, caplog
):
    """A stop landing mid-sync must not chain another ruling's write:
    each is a 20s-timeout call with a retry, so a long ruling list could
    outlast the supervisor's grace and turn the drain into a SIGKILL
    (review catch). The rulings are already safe in the history store."""
    import asyncio

    stamped: list[str] = []
    stop = asyncio.Event()

    class _FakeElastic:
        def __init__(self, *a, **k):
            pass

        async def annotate_disposition(self, alert_id, verdict, summary):
            stamped.append(alert_id)
            stop.set()                       # the operator stops mid-sync
            return 1

    monkeypatch.setattr("soc_copilot.elastic.ElasticAlertSource", _FakeElastic)
    changed = [
        {"alert_id": f"A{i}", "human_verdict": "true_positive", "summary": ""}
        for i in range(4)
    ]

    await main._annotate_elastic(changed, stop=stop)

    assert stamped == ["A0"]                 # the rest deferred, not chained
    assert "3 Elastic annotation(s) deferred" in caplog.text


def test_the_unit_start_limit_lives_where_systemd_reads_it():
    """systemd parses StartLimitIntervalSec only in [Unit] and silently
    ignores it in [Service] — where this unit had it. Ignored, the
    interval fell back to the 10s default, and with RestartSec=60 ten
    starts in ten seconds is impossible, so the documented 'ten failures
    in an hour stops the unit' protection could never trigger and a
    hard-broken config would flap forever (`systemd-analyze verify`
    catch)."""
    import configparser
    from pathlib import Path

    unit = Path(__file__).resolve().parent.parent / "deploy" / (
        "soc-copilot-watch.service"
    )
    cfg = configparser.ConfigParser(strict=False)
    cfg.read(unit)
    assert cfg["Unit"]["StartLimitIntervalSec"] == "3600"
    assert cfg["Unit"]["StartLimitBurst"] == "10"
    assert "StartLimitIntervalSec" not in cfg["Service"]


# --- cross-restart resume (soc_copilot/resume.py) --------------------------

def _interrupted(tmp_path, alert, inv=None):
    """The state a crash leaves behind: the verdict recorded on disk (the
    history write happens inside the investigate call, BEFORE any Elastic
    write), and the alert still open in Elastic. The fake copilot is given
    NO canned verdict, so any attempt to investigate afresh raises a
    KeyError instead of silently passing."""
    copilot = _FakeCopilot(tmp_path, {})
    # The watch loop claimed the alert, investigated it, and died before
    # the Elastic writes: a "started" with no "completed", and a record
    # carrying that same attempt's id. A bare history record is NOT this
    # state (that is what a one-shot --from-elastic leaves) and is
    # deliberately not resumable.
    copilot.history.record_watch_progress(
        alert.alert_id, "d1", "started", attempt_id="att-1"
    )
    copilot.history.record(
        alert, inv or _closing_inv(alert.alert_id), attempt_id="att-1"
    )
    return copilot


async def test_a_resumed_alert_is_finished_without_a_second_model_call(
    tmp_path, caplog
):
    """The increment's whole point: a crash between the model call and
    the acknowledgement used to cost a second full investigation. Now the
    conclusion already on disk is delivered instead."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    source = _FakeSource()

    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30
    )

    assert outcome == "resumed"
    assert copilot.investigated == []                  # no model call
    assert source.status == {"d1": "closed"}           # the alert left the queue
    assert "resume" in caplog.text
    # WARNING, not INFO: acknowledging an alert with a verdict this
    # process never computed is the line an operator must be able to find.
    assert any(
        r.levelname == "WARNING" and "resume" in r.message
        for r in caplog.records
    )


async def test_a_resume_interrupted_again_is_still_resumed(tmp_path):
    """A resume claims the alert under the interrupted attempt's own id.
    Under a fresh id instead, a crash DURING the resume would leave a
    claim that no record matches, and the next cycle would pay for the
    very investigation the resume was saving."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    source = _FakeSource()
    source.fail_status_for.add("d1")

    with pytest.raises(RuntimeError):                  # dies mid-resume
        await _work(copilot, source, "d1", alert, set(), resume_window=30)

    source.fail_status_for.clear()
    # A fresh look would now succeed, so only the assertion can fail.
    copilot._invs = {"A1": _closing_inv("A1")}
    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30
    )

    assert outcome == "resumed"
    assert copilot.investigated == []                  # still no model call


async def test_a_resume_writes_no_second_history_record(tmp_path):
    """The record already exists — the interrupted run wrote it. Appending
    another would double-count that investigation's cost and duration in
    the digest, the scorecard, and every eval that reads the store."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    before = copilot.history.path.read_text()

    await _work(copilot, source := _FakeSource(), "d1", alert, set(),
                resume_window=30)

    assert copilot.history.path.read_text() == before
    assert source.status == {"d1": "closed"}


async def test_a_resume_skips_the_push_when_the_run_already_indexed(tmp_path):
    """/_doc mints a new id per call, so re-pushing would index a SECOND
    row for one investigation and double its cost in every dashboard
    aggregation. The status write still happens — that is the write the
    interrupted run never reached."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    source = _FakeSource()
    source.already_indexed = {"A1"}

    await _work(copilot, source, "d1", alert, set(), resume_window=30)

    kinds = [c[0] for c in source.calls]
    assert "push" not in kinds
    assert kinds == ["has_investigation", "status"]
    # Scoped to results indexed since THIS run's investigation: an older
    # row for the same alert must not answer for it (review catch).
    assert source.calls[0][2] is not None


async def test_a_resume_pushes_when_the_run_died_before_indexing(tmp_path):
    """The other half of the same ambiguity: nothing was indexed, so the
    result must still reach Elastic — with the closure decision the
    current flags produce."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    source = _FakeSource()

    await _work(copilot, source, "d1", alert, set(), resume_window=30)

    assert [c[0] for c in source.calls] == [
        "has_investigation", "push", "status",
    ]
    assert source.calls[1][1] == "A1"
    assert source.calls[1][2] is True                   # auto-closed


async def test_the_normal_path_never_asks_elastic_about_prior_pushes(
    tmp_path, caplog
):
    """The existence search is a resume-only cost. Running it per alert
    would add a round trip to every investigation to answer a question
    only an interrupted run can raise — and would silently dedupe genuine
    re-investigations, which are SUPPOSED to produce several rows."""
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()

    await _work(copilot, source, "d1", _alert("A1"), set(), resume_window=30)

    assert "has_investigation" not in [c[0] for c in source.calls]
    assert copilot.investigated == ["A1"]
    # ...and no degraded-probe warning either. Without this line the
    # mutant that drops the `outcome == "resumed"` guard survives: the
    # probe is then attempted on every alert, fails on the absent
    # timestamp, and _already_indexed swallows it into a warning while
    # still pushing — behaviourally identical, operationally noise
    # (mutation catch).
    assert "Could not check whether" not in caplog.text


async def test_a_resume_is_preferred_over_a_dedup_borrow(tmp_path):
    """This alert's OWN paid-for conclusion beats borrowing a neighbour's:
    it is about exactly this alert, and the borrow would additionally
    append a suppressed record the interrupted run never meant to write."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    called = []

    def _never(*a, **k):
        called.append(a)
        return None

    import soc_copilot.dedup as dedup_mod
    original, dedup_mod.try_suppress = dedup_mod.try_suppress, _never
    try:
        outcome = await _work(
            copilot, _FakeSource(), "d1", alert, set(),
            resume_window=30, dedup_window=24,
        )
    finally:
        dedup_mod.try_suppress = original

    assert outcome == "resumed"
    assert called == []                       # dedup never consulted


async def test_a_resumed_closure_still_records_after_both_elastic_writes(
    tmp_path
):
    """The ordering contract is the resume path's too: record_closure and
    seen.add land only after the alert is really closed in Elastic."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    source = _FakeSource()
    source.fail_status_for = {"d1"}
    seen: set[str] = set()

    with pytest.raises(RuntimeError):
        await _work(copilot, source, "d1", alert, seen, resume_window=30)

    assert copilot.history.closures() == {}    # no phantom closure
    assert seen == set()                       # retried next cycle


async def test_a_stale_record_is_reinvestigated_not_resumed(tmp_path):
    """Past the window the alert is treated as a genuine re-open, which
    is the behavior an analyst re-opening an alert is entitled to."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    copilot._invs = {"A1": _escalating_inv("A1")}
    source = _FakeSource()

    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=0
    )

    assert outcome == "worked"
    assert copilot.investigated == ["A1"]
    assert "has_investigation" not in [c[0] for c in source.calls]


async def test_watch_once_counts_a_resume_apart_from_real_work(tmp_path):
    """A resume proves the Elastic writes work and says nothing about the
    model pipeline — so it must not land in `worked`, which is the
    watchdog's evidence that investigations still complete. Resumes
    cluster in exactly the first cycle after a crash-restart, which is
    the worst possible moment to fake health."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    source = _FakeSource(hits=[("d1", alert)])

    report = await _watch_once(
        copilot, source, set(),
        agentic=False, tiered=False, auto_close=True,
        notify=False, case=False, dedup_window=None, resume_window=30,
    )

    assert (report.worked, report.resumed, report.borrowed) == (0, 1, 0)
    assert report.sick is False


async def test_a_resumed_investigation_still_faces_the_closure_policy(tmp_path):
    """The resumed object is the ORIGINAL Investigation, not a summary of
    it — so every closure gate still runs on the evidence that produced
    it. Pinned with the blind-lookup gate specifically: `success=False`
    survives the JSONL round trip, so an investigation that could not
    reach its enrichment is no more closable after a crash than before
    one. A lossy round trip here would have silently re-enabled the
    exact blind-fire closure the closure increment removed."""
    from soc_copilot.models import Evidence

    alert = _alert("A1")
    blind = Investigation(
        alert_id="A1", verdict="false_positive", confidence="high",
        hypothesis="benign, probably", escalation_recommended=False,
        evidence=[Evidence(
            claim="Failed to retrieve reputation: HTTP 429",
            source_tool="abuseipdb", raw_data={}, confidence="low",
            success=False,
        )],
    )
    copilot = _interrupted(tmp_path, alert, blind)
    source = _FakeSource()

    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30
    )

    assert outcome == "resumed"
    assert source.status == {"d1": "acknowledged"}      # NOT closed
    assert copilot.history.closures() == {}
    assert source.calls[1][2] is False                  # pushed as not-closed


async def test_a_resumed_escalation_is_acknowledged_and_reaches_a_human(
    tmp_path, monkeypatch
):
    """A crash does not downgrade an escalation. The resumed verdict goes
    through the same disposition routing as a fresh one, so the alert is
    acknowledged (never auto-closed) and the case/notify channels are
    offered it — the interrupted run owed a human this alert and, by the
    progress ledger, never reached step 5, so nobody has been told yet.
    (The docstring here originally justified that with "steps 3-5
    provably never ran because the alert would not be in the queue" — a
    false premise three review lenses broke; the ledger is what makes it
    true now.)"""
    cases, pages = [], []

    async def fake_case(alert, investigation, case, store=None):
        cases.append(alert.alert_id)
        return "case-1"

    async def fake_notify(alert, investigation, notify, case_id=None):
        pages.append((alert.alert_id, case_id))

    monkeypatch.setattr(main, "_maybe_open_case", fake_case)
    monkeypatch.setattr(main, "_maybe_notify", fake_notify)
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert, _escalating_inv("A1"))
    source = _FakeSource()

    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30,
        case=True, notify=True,
    )

    assert outcome == "resumed"
    assert source.status == {"d1": "acknowledged"}
    assert cases == ["A1"] and pages == [("A1", "case-1")]


class _CannedModel:
    """Stands in for the Anthropic client's `messages`: every call ends
    the turn with one valid Investigation JSON, so the real SOCCopilot
    runs its whole path offline, phase one and agentic alike."""

    async def create(self, **kwargs):
        from types import SimpleNamespace

        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps({
                "alert_id": "A1", "verdict": "false_positive",
                "confidence": "high", "hypothesis": "h",
                "attack_techniques": [], "suggested_pivots": [],
                "escalation_recommended": False, "escalation_draft": None,
                "reasoning_transcript": "r",
            }))],
            stop_reason="end_turn",
            usage=SimpleNamespace(input_tokens=10, output_tokens=5),
        )


class _CrashingSource:
    """The crash: die the instant the FIRST Elastic write is attempted."""

    async def push_investigation(self, *a, **k):
        raise RuntimeError("SIGKILL-equivalent: nothing reached Elastic")


def _real_copilot(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from soc_copilot.copilot import SOCCopilot

    copilot = SOCCopilot(
        history_store=AlertHistoryStore(tmp_path / "investigations.jsonl")
    )
    copilot.client = SimpleNamespace(messages=_CannedModel())
    monkeypatch.setattr(main, "_maybe_open_case", _unreached)
    monkeypatch.setattr(main, "_maybe_notify", _unreached)
    return copilot


def _quiet_alert(alert_id: str = "A1") -> Alert:
    """No indicators, so the real copilot's enrichment has nothing to
    look up and sends no request anywhere."""
    return Alert(
        alert_id=alert_id, timestamp=_T, source="edr", severity="high",
        title=f"alert {alert_id}", raw_log={}, indicators={},
    )


async def test_the_real_investigate_records_before_anything_reaches_elastic(
    tmp_path, monkeypatch
):
    """The PREMISE the whole resume path rests on, pinned against the real
    SOCCopilot rather than a fake: history.record() happens inside
    investigate(), so by the time _work_alert makes its first Elastic
    call the verdict is already durable. That is exactly why a crash in
    the push/status window leaves a paid-for conclusion on disk with the
    alert still open — the state resume exists to finish.

    _FakeCopilot cannot show this: its investigate() writes no record, so
    every other test in this file would stay green even if the real one
    recorded LAST, which would make the resume path unreachable in
    production while looking perfectly tested."""
    copilot = _real_copilot(tmp_path, monkeypatch)
    alert = _alert("A1")

    with pytest.raises(RuntimeError):
        await _work(copilot, _CrashingSource(), "d1", alert, set())

    # The verdict survived the crash, on disk, un-acknowledged in Elastic.
    from soc_copilot.resume import find_resumable

    found = find_resumable(copilot.history, alert)
    assert found is not None
    assert found[0].verdict == "false_positive"


async def test_an_interrupted_agentic_run_stays_resumable(
    tmp_path, monkeypatch
):
    """The agentic loop writes its record from its own code path
    (copilot.py), so the attempt id has to reach it as much as it reaches
    phase one. If it did not, the record would carry no id while the
    claim carries one, and a crash in the push/status window would cost
    a second full agentic investigation instead of a resume."""
    copilot = _real_copilot(tmp_path, monkeypatch)
    alert = _quiet_alert("A1")

    with pytest.raises(RuntimeError):
        await _work(copilot, _CrashingSource(), "d1", alert, set(),
                    agentic=True)

    from soc_copilot.resume import find_resumable

    found = find_resumable(copilot.history, alert)
    assert found is not None
    assert found.investigation.verdict == "false_positive"


@pytest.mark.parametrize("verdict, passes", [
    ("false_positive", 1),     # clean and confident: the cheap pass finalizes
    ("true_positive", 2),      # anything else is promoted to the strong model
])
async def test_an_interrupted_tiered_run_stays_resumable(
    tmp_path, monkeypatch, verdict, passes
):
    """Tiered routing records exactly once, from one of two places: the
    cheap pass's result when it finalizes, or the strong pass's when it
    is promoted (copilot.investigate_tiered). Both records have to carry
    the attempt id, so both branches run here. The passes themselves are
    canned, because only the orchestrator writes the record."""
    from soc_copilot.models import Telemetry

    copilot = _real_copilot(tmp_path, monkeypatch)
    models_asked: list[str] = []

    async def canned_pass(alert, model=None, record=True, evidence=None):
        assert record is False     # the tiers never record for themselves
        models_asked.append(model)
        return Investigation(
            alert_id=alert.alert_id, verdict=verdict, confidence="high",
            hypothesis="h", escalation_recommended=False,
            telemetry=Telemetry(model=model, cost_usd=0.01,
                                duration_seconds=1.0),
        )

    monkeypatch.setattr(copilot, "investigate", canned_pass)
    alert = _quiet_alert("A1")

    with pytest.raises(RuntimeError):
        await _work(copilot, _CrashingSource(), "d1", alert, set(),
                    tiered=True)

    assert len(models_asked) == passes        # the intended branch ran
    from soc_copilot.resume import find_resumable

    found = find_resumable(copilot.history, alert)
    assert found is not None
    assert found.investigation.verdict == verdict


async def test_a_failed_existence_check_still_completes_the_alert(tmp_path, caplog):
    """Every gate in resume.py fails toward a fresh investigation; this
    one lives outside it and used to be the exception. A results index
    that does not exist yet (404 — /_doc auto-creates it, so a desk whose
    first pushes all failed has never created it) or a least-privilege
    key with write but not read (403) raised straight out of _work_alert,
    failing the alert INSTEAD of completing it. That failure was self-
    perpetuating: the state that triggers a resume is exactly the state a
    failed resume preserves, so every resumable alert failed on every
    cycle for the whole window — worked==0 with failures, which the
    watchdog scores as sick, pages at 3 cycles and exits(2) at 30 (review
    catch, two lenses). It now degrades to "assume not indexed"."""
    alert = _alert("A1")
    copilot = _interrupted(tmp_path, alert)
    source = _FakeSource()
    source.fail_has_investigation_for = {"A1"}

    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30
    )

    assert outcome == "resumed"
    assert [c[0] for c in source.calls] == [
        "has_investigation", "push", "status",
    ]
    assert source.status == {"d1": "closed"}       # the alert MOVED
    assert "pushing the result rather than risking losing it" in caplog.text


async def test_a_completed_alert_that_reopens_gets_a_fresh_look(tmp_path):
    """The review's sharpest catch, end to end. An alert is worked to
    completion; an analyst re-opens it in Elastic to demand a second
    look; the process restarts so `seen` is empty. The alert must be
    INVESTIGATED again — not silently re-acknowledged with the verdict
    the analyst just rejected, which is what the earlier premise ("if
    step 2 completed the alert cannot be in the queue") produced."""
    alert = _alert("A1")
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()

    await _work(copilot, source, "d1", alert, set(), resume_window=30)
    assert copilot.investigated == ["A1"]

    # The analyst re-opens it; a restart empties `seen`.
    source.status.clear()
    source.calls.clear()
    copilot._invs = {"A1": _escalating_inv("A1")}

    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30
    )

    assert outcome == "worked"                       # not "resumed"
    assert copilot.investigated == ["A1", "A1"]      # really looked again
    assert "has_investigation" not in [c[0] for c in source.calls]
    assert source.status == {"d1": "acknowledged"}   # the new verdict routed


async def test_a_reopened_alert_whose_fresh_look_failed_is_not_resumed(
    tmp_path
):
    """The re-open case again, with one more step. The fresh look claims
    the alert ("started") and then fails before recording anything, as a
    model call that errors would. The latest ledger entry is that
    attempt's "started", while the latest record is still the ORIGINAL
    run's. Resuming from it would answer the analyst's re-open with the
    verdict they just rejected and close the alert again, which is what
    deploy/RUNBOOK.md promises never happens. The next cycle must look
    afresh, because the record did not come from the attempt that was
    interrupted."""
    alert = _alert("A1")
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()
    await _work(copilot, source, "d1", alert, set(), resume_window=30)

    # The analyst re-opens it. The fresh look dies before any record:
    # with no canned verdict, the fake's investigate raises.
    source.status.clear()
    source.calls.clear()
    copilot._invs = {}
    with pytest.raises(KeyError):
        await _work(copilot, source, "d1", alert, set(), resume_window=30)

    copilot._invs = {"A1": _escalating_inv("A1")}
    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30
    )

    assert outcome == "worked"                       # not "resumed"
    assert copilot.investigated == ["A1", "A1", "A1"]
    assert source.status == {"d1": "acknowledged"}   # not closed again


async def test_a_dry_run_record_is_not_resumed_by_the_watch_loop(tmp_path):
    """A one-shot `--from-elastic` run records a verdict and leaves the
    alert open. The watch loop then claims the alert and fails before
    recording anything. Its "started" is now the latest ledger entry and
    the dry run's record the latest record, and resuming would commit
    the dry run's verdict, which deploy/RUNBOOK.md says the watch service
    never does. The record has to come from the interrupted attempt
    itself."""
    alert = _alert("A1")
    copilot = _FakeCopilot(tmp_path, {})
    source = _FakeSource()
    copilot.history.record(alert, _closing_inv("A1"))      # the dry run

    with pytest.raises(KeyError):                          # no canned verdict
        await _work(copilot, source, "d1", alert, set(), resume_window=30)

    copilot._invs = {"A1": _escalating_inv("A1")}
    outcome = await _work(
        copilot, source, "d1", alert, set(), resume_window=30
    )

    assert outcome == "worked"                       # not "resumed"
    assert copilot.investigated == ["A1", "A1"]
    assert source.status == {"d1": "acknowledged"}   # not closed on the dry run


async def test_a_completed_alert_is_marked_completed_in_the_ledger(tmp_path):
    """Step 4's durable half. Without this line an alert that is ever
    re-opened looks interrupted forever, and the resume path answers a
    human's re-open with the stale verdict — the review's sharpest
    finding, whose fix is only as good as this write."""
    alert = _alert("A1")
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})

    await _work(copilot, _FakeSource(), "d1", alert, set(), resume_window=30)

    progress = copilot.history.watch_progress("A1")
    assert progress["phase"] == "completed"
    assert progress["doc_id"] == "d1"


async def test_an_interrupted_alert_is_left_marked_started(tmp_path):
    """The other half: a run that dies before step 4 leaves `started`,
    which is exactly what makes it resumable."""
    alert = _alert("A1")
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource()
    source.fail_push_for.add("A1")

    with pytest.raises(RuntimeError):
        await _work(copilot, source, "d1", alert, set(), resume_window=30)

    assert copilot.history.watch_progress("A1")["phase"] == "started"
