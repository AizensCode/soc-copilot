"""The watch loop under a lease: checks, fences, roles, startup, two watchers (no API, no network, no sleep).

    uv run pytest tests/test_watch_lease.py -v
"""
import asyncio

import pytest

import soc_copilot.main as main
from soc_copilot import httpio
from soc_copilot.watchdog import CycleReport, Watchdog
from tests.fake_lease import Clock, FakeLeaseIndex, manager
from tests.test_watch import (
    _alert,
    _closing_inv,
    _escalating_inv,
    _FakeCopilot,
    _FakeSource,
    _interrupted,
    _unreached,
    _work,
)
from tests.test_watchdog import _CapturingWebhook, _configure_webhook, _cycle_args

NAME = FakeLeaseIndex.NAME
CYCLE = dict(agentic=False, tiered=False, auto_close=True, notify=False, case=False, dedup_window=None)


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


def _levels(caplog, level):
    return [r.getMessage() for r in caplog.records if r.levelname == level]


class _Copilot(_FakeCopilot):
    """Calls `during` while the model call is in flight."""

    async def during(self, alert):
        pass

    async def investigate(self, alert, attempt_id=None):
        inv = await super().investigate(alert, attempt_id=attempt_id)
        await self.during(alert)
        return inv


def _bench(tmp_path, *alert_ids, inv=_closing_inv):
    """A queue, a copilot and a held lease on a hand-moved clock."""
    fake, clock = FakeLeaseIndex(), Clock()
    lease = manager(fake, clock=clock)
    lease.create()
    copilot = _Copilot(tmp_path, {a: inv(a) for a in alert_ids})
    source = _FakeSource(hits=[(f"d{a[1:]}", _alert(a, ip=f"9.9.9.{a[1:]}")) for a in alert_ids])
    return fake, clock, lease, copilot, source


def _steal(fake):
    fake.plant(fake.lease() | {"holder": "host-b", "token": "b"})


def _after(source, name, action):
    """Run `action` right after the source's `name` call has landed."""
    real = getattr(source, name)

    async def call(*a, **k):
        answer = await real(*a, **k)
        action()
        return answer

    setattr(source, name, call)


# --- checks and fences -------------------------------------------------------


async def test_each_fence_sits_right_before_what_it_guards(tmp_path, monkeypatch):
    source = _FakeSource()

    async def fence(delivered):
        source.calls.append(("fence", delivered))

    alert = _alert("A1")
    await _work(_FakeCopilot(tmp_path / "fresh", {"A1": _closing_inv("A1")}), source, "d1", alert, set(), fence=fence)
    assert [c[0] for c in source.calls] == ["fence", "push", "fence", "status"]

    source.calls.clear()
    await _work(_interrupted(tmp_path / "resumed", alert), source, "d1", alert, set(), fence=fence, resume_window=30)
    assert [c[0] for c in source.calls] == ["fence", "has_investigation", "push", "fence", "status"]

    source.calls.clear()
    monkeypatch.setattr("soc_copilot.dedup.try_suppress", lambda *a: (_closing_inv("A1"), "a duplicate"))
    await _work(_FakeCopilot(tmp_path / "borrowed", {}), source, "d1", alert, set(), fence=fence, dedup_window=24)
    assert [c[0] for c in source.calls] == ["fence", "push", "fence", "status"]


async def test_a_cycle_confirms_the_lease_before_each_step(tmp_path, monkeypatch):
    """Through _run_watch_cycle, so dropping any link of the wiring shows."""
    _configure_webhook(monkeypatch)
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")
    at = []
    for name in ("fetch_alert_hits", "push_investigation", "set_alert_status"):
        _after(source, name, lambda name=name: at.append((name, len(fake.writes()) - 1)))
    await main._run_watch_cycle(copilot, source, set(), Watchdog(), _cycle_args(), lease=lease)
    assert at == [("fetch_alert_hits", 1), ("push_investigation", 3), ("set_alert_status", 4)]


async def test_a_lease_lost_before_the_fetch_ends_the_cycle(tmp_path, caplog):
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")
    _steal(fake)
    report = await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)
    assert source.calls == [] and report == CycleReport()
    assert "host-b" in _levels(caplog, "WARNING")[0]


async def test_a_lease_lost_between_alerts_starts_no_further_alert(tmp_path):
    fake, _, lease, copilot, source = _bench(tmp_path, "A1", "A2")
    _after(source, "set_alert_status", lambda: _steal(fake))
    report = await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)
    assert copilot.investigated == ["A1"] and report.worked == 1
    assert copilot.history.watch_progress("A2") is None


@pytest.mark.parametrize("lost_after, calls, said", [
    (None, ["fetch"], "nothing of this alert"),
    ("push_investigation", ["fetch", "push"], "results row"),
])
async def test_a_lease_lost_mid_alert_delivers_nothing_more(tmp_path, monkeypatch, caplog, lost_after, calls, said):
    monkeypatch.setattr(main, "_maybe_open_case", _unreached)
    monkeypatch.setattr(main, "_maybe_notify", _unreached)
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")

    async def steal(alert):
        _steal(fake)

    if lost_after:
        _after(source, lost_after, lambda: _steal(fake))
    else:
        copilot.during = steal
    seen = set()
    report = await main._watch_once(copilot, source, seen, lease=lease, **CYCLE)
    assert [c[0] for c in source.calls] == calls
    assert (report.worked, report.failed, report.failed_ids, report.crashed) == (0, 0, set(), False)
    assert seen == set() and copilot.history.closures() == {}
    assert copilot.history.watch_progress("A1")["phase"] == "started"
    [line] = _levels(caplog, "WARNING")
    assert "host-b" in line and said in line and _levels(caplog, "ERROR") == []


async def test_a_lease_lost_after_the_status_write_still_sends_the_case_and_the_page(tmp_path, monkeypatch):
    """Only open alerts are fetched, so nobody else would ever send them."""
    sent = []
    for name in ("_maybe_open_case", "_maybe_notify"):
        async def send(*a, name=name):
            sent.append(name)
        monkeypatch.setattr(main, name, send)
    fake, _, lease, copilot, source = _bench(tmp_path, "A1", inv=_escalating_inv)
    _after(source, "set_alert_status", lambda: _steal(fake))
    report = await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)
    assert sent == ["_maybe_open_case", "_maybe_notify"] and report.worked == 1
    assert copilot.history.watch_progress("A1")["phase"] == "completed"


async def test_a_stop_asks_nothing_more_of_the_lease(tmp_path):
    """The supervisor's grace is short, and a check against a silent cluster can take forty seconds."""
    fake, _, lease, copilot, source = _bench(tmp_path, "A1", "A2")
    stop, written = asyncio.Event(), []
    _after(source, "set_alert_status", lambda: (stop.set(), written.append(len(fake.writes()))))
    for _ in range(2):                                  # the rest of this cycle, and one that begins after the stop
        await main._watch_once(copilot, source, set(), stop=stop, lease=lease, **CYCLE)
    assert copilot.investigated == ["A1"] and [len(fake.writes())] == written


@pytest.mark.parametrize("confirmed, calls", [
    (0, []), (1, ["fetch"]), (2, ["fetch"]), (3, ["fetch", "push"]),
])
async def test_an_unconfirmed_lease_ends_the_cycle_and_blames_no_alert(tmp_path, caplog, confirmed, calls):
    fake, _, lease, copilot, source = _bench(tmp_path, "A1", "A2")
    fake.fail(503, writes_only=True, after=confirmed, times=2)      # one renewal and its retry, then all is well
    report = await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)
    assert [c[0] for c in source.calls] == calls
    assert copilot.investigated == (["A1"] if confirmed >= 2 else [])
    assert report.crashed and (report.failed, report.failed_ids) == (0, set())
    assert report.causes == (f"confirming the lease in {NAME} (HTTP 503)",)
    assert len(_levels(caplog, "ERROR")) == 1 and NAME in _levels(caplog, "ERROR")[0]
    assert lease.held                                   # unconfirmed is not lost


@pytest.mark.parametrize("outcome, crashed", [("worked", False), ("borrowed", True), ("resumed", True)])
async def test_only_real_work_excuses_a_lease_error(tmp_path, monkeypatch, outcome, crashed):
    fake, _, lease, copilot, source = _bench(tmp_path, "A1", "A2")

    async def work(*a, **k):
        fake.fail(503, writes_only=True)
        return outcome

    monkeypatch.setattr(main, "_work_alert", work)
    report = await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)
    assert report.crashed is crashed and report.failed_ids == set()


async def test_a_cycle_that_lost_the_lease_is_not_shown_to_the_watchdog(tmp_path, monkeypatch):
    _configure_webhook(monkeypatch)
    fake, _, lease, copilot, source = _bench(tmp_path)
    dog = Watchdog(page_after=9)
    for _ in range(2):
        await main._judge(dog, CycleReport(crashed=True))
    _steal(fake)
    await main._run_watch_cycle(copilot, source, set(), dog, _cycle_args(), lease=lease)
    assert dog.consecutive_sick == 2                    # neither a third sick cycle nor a recovery


async def test_three_unconfirmed_cycles_page_and_thirty_exit(tmp_path, monkeypatch):
    _configure_webhook(monkeypatch)
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")
    fake.fail(503, writes_only=True)
    dog, pages = Watchdog(), []
    with pytest.raises(main.WatchdogExit):
        for _ in range(31):
            await main._run_watch_cycle(copilot, source, set(), dog, _cycle_args(), lease=lease)
            pages.append(len(_CapturingWebhook.posted))
    assert pages == [0, 0] + [1] * 27                   # cycles 1 to 29 returned, the thirtieth exits
    assert [NAME in p["text"] for p in _CapturingWebhook.posted] == [True, True]


async def test_finishing_an_alert_is_progress_even_when_it_failed(tmp_path):
    fake, clock, lease, copilot, source = _bench(tmp_path, "A1")

    async def slow_failure(*a, **k):
        clock.advance(200)
        raise RuntimeError("Elastic push blew up")

    source.push_investigation = slow_failure
    report = await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)
    assert report.failed_ids == {"A1"}                  # an ordinary failure is still the alert's own
    assert lease.tenure.progress == clock() and lease.held
