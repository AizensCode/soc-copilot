"""The watch loop under a lease: checks, fences, roles, startup, two watchers (no API, no network, no sleep).

    uv run pytest tests/test_watch_lease.py -v
"""
import asyncio
import contextlib
import dataclasses
import threading
from time import monotonic

import pytest

import soc_copilot.config as config_mod
import soc_copilot.main as main
from soc_copilot import httpio
from soc_copilot.history import AlertHistoryStore
from soc_copilot.lease import lease_id
from soc_copilot.standby import Takeover
from soc_copilot.watchdog import CycleReport, Watchdog
from tests.fake_lease import ALERTS, URL, Clock, FakeLeaseIndex, manager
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
from tests.virtual_time import VirtualTime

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


@pytest.mark.parametrize("trouble, level", [
    (_steal, "WARNING"), (lambda fake: fake.fail(503, writes_only=True), "ERROR"),
])
async def test_a_fences_lease_line_carries_the_id_of_the_alert_it_stopped(tmp_path, caplog, trouble, level):
    """The line is said outside the alert's own block, and still has to grep out with that alert."""
    from soc_copilot.logsetup import _AlertIdFilter

    caplog.handler.addFilter(_AlertIdFilter())
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")

    async def strike(alert):
        trouble(fake)

    copilot.during = strike                             # the lease goes during the model call, so the first fence finds out
    await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)
    [record] = [r for r in caplog.records if r.levelname == level]
    assert record.alert_id == "A1"
    caplog.clear()
    await main._watch_once(copilot, source, set(), lease=lease, **CYCLE)    # now the check before the fetch finds out
    [record] = [r for r in caplog.records if r.levelname == level]
    assert record.alert_id is None                      # no alert was in flight, so the line names none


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


def _stop_while_the_next_check_is_out(fake, stop):
    # The signal handler runs on the event loop, so the stop is queued there
    # while the check's request is out, as SIGTERM would be.
    loop = asyncio.get_running_loop()
    fake.before("PUT", lambda: loop.call_soon_threadsafe(stop.set))


async def test_a_stop_during_the_check_before_an_alert_starts_nothing_new(tmp_path):
    """A hold check can take forty seconds, and a stop that lands then is still a drain. An alert
    started after it spends a model call nobody asked for and can outlast the supervisor's grace."""
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")
    stop = asyncio.Event()
    _after(source, "fetch_alert_hits", lambda: _stop_while_the_next_check_is_out(fake, stop))
    await main._watch_once(copilot, source, set(), stop=stop, lease=lease, **CYCLE)
    assert copilot.investigated == [] and copilot.history.watch_progress("A1") is None
    assert [c[0] for c in source.calls] == ["fetch"]
    assert len(fake.writes()) == 3                      # the create and the two checks, and no fence


async def test_a_stop_during_the_check_before_the_fetch_fetches_nothing(tmp_path):
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")
    stop = asyncio.Event()
    _stop_while_the_next_check_is_out(fake, stop)
    await main._watch_once(copilot, source, set(), stop=stop, lease=lease, **CYCLE)
    assert source.calls == [] and copilot.investigated == []
    assert len(fake.writes()) == 2                      # the create and the check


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


# --- the two roles, startup and the shell -------------------------------------


def _raise(error):
    def call(*a, **k):
        raise error
    return call


def test_the_lease_flag_is_off_unless_asked():
    assert main._parse_args(["--watch"])[1].lease is False
    assert main._parse_args(["--watch", "60", "--lease"])[1].lease is True
    assert "[--lease]" in main.USAGE


@pytest.mark.parametrize("interval, slept", [(3600, [10] * 2), (25, [10, 10, 5])])
async def test_a_lost_lease_ends_the_sleep_within_ten_seconds(tmp_path, monkeypatch, interval, slept):
    fake, _, lease, _, _ = _bench(tmp_path)
    naps = []

    async def nap(stop, seconds):
        naps.append(seconds)
        if interval == 3600 and len(naps) == 2:
            _steal(fake)
            lease.renewer_pass(lease.tenure)
        return True

    monkeypatch.setattr(main, "_sleep_or_stop", nap)
    assert await main._pause(asyncio.Event(), interval, lease) is True
    assert naps == slept


async def test_without_a_lease_the_sleep_is_one_piece(monkeypatch):
    naps = []

    async def nap(stop, seconds):
        naps.append(seconds)
        return True

    monkeypatch.setattr(main, "_sleep_or_stop", nap)
    assert await main._pause(asyncio.Event(), 3600) is True and naps == [3600]


async def test_every_tenure_begins_with_a_feedback_sync_and_the_sync_is_progress(tmp_path, monkeypatch):
    fake, clock, lease, copilot, source = _bench(tmp_path)
    progress, synced = lambda: clock() - lease.tenure.progress, []

    async def sync(client, history):
        synced.append(progress())
        clock.advance(700)
        return [], [], []

    async def cycle(*a, **k):
        synced.append(progress())

    async def stopped(stop, seconds):
        return False

    monkeypatch.setattr("soc_copilot.casemgmt.sync_dispositions", sync)
    monkeypatch.setattr("soc_copilot.casemgmt.TheHiveClient", lambda: None)
    monkeypatch.setattr(main, "_run_watch_cycle", cycle)
    monkeypatch.setattr(main, "_sleep_or_stop", stopped)
    clock.advance(50)
    for _ in range(2):                                  # two tenures, moments apart
        await main._work_queue(copilot, source, set(), Watchdog(), _cycle_args(), asyncio.Event(), feedback=True, lease=lease)
    assert synced == [0, 0, 0, 0]                       # stamped before and after each sync


@pytest.mark.parametrize("leased", [True, False])
async def test_failed_polls_add_up_and_cost_no_lease(tmp_path, monkeypatch, leased):
    """A watcher that polls in vain pages and exits by the watchdog's rules. It does not hand the queue over."""
    _configure_webhook(monkeypatch)
    _, _, lease, copilot, source = _bench(tmp_path)
    source.fetch_alert_hits = _raise(RuntimeError("Elastic is down"))
    dog, streak = Watchdog(), []

    async def pause(*a):
        streak.append(dog.consecutive_sick)
        return len(streak) < 3

    monkeypatch.setattr(main, "_pause", pause)
    await main._work_queue(copilot, source, set(), dog, _cycle_args(), asyncio.Event(), lease=lease if leased else None)
    assert streak == [1, 2, 3]


@pytest.mark.parametrize("trouble", [_steal, lambda fake: fake.cut()])
async def test_no_lease_trouble_escapes_the_loop(tmp_path, monkeypatch, trouble):
    """Out of _run_watch it would end the process as a configuration error."""
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")

    async def sync(client, history):
        return [], [], []

    async def stopped(stop, seconds):
        return False

    monkeypatch.setattr("soc_copilot.casemgmt.sync_dispositions", sync)
    monkeypatch.setattr("soc_copilot.casemgmt.TheHiveClient", lambda: None)
    monkeypatch.setattr(main, "_sleep_or_stop", stopped)
    trouble(fake)
    await main._work_queue(copilot, source, set(), Watchdog(), _cycle_args(), asyncio.Event(), feedback=True, lease=lease)
    assert source.calls == []


def _waiting(tmp_path, monkeypatch, who="host-b"):
    """A standby's parts on virtual time."""
    _configure_webhook(monkeypatch)
    time, fake = VirtualTime(), FakeLeaseIndex()
    monkeypatch.setattr(main, "_sleep_or_stop", time.sleep_or_stop)
    history = AlertHistoryStore(tmp_path / who / "investigations.jsonl", writer=who)
    return time, fake, manager(fake, who, clock=time), history, asyncio.Event()


async def test_a_standby_that_could_not_take_over_pages_after_three_intervals(tmp_path, monkeypatch):
    time, fake, lease, history, stop = _waiting(tmp_path, monkeypatch)
    fake.cut()
    pages = []

    async def script():
        for _ in range(4):
            await time.sleep(60.5)
            pages.append(len(_CapturingWebhook.posted))
        stop.set()

    ends = await time.run(b=main._stand_by(lease, history, Watchdog(), stop, 60), script=script())
    assert pages == [0, 0, 1, 1] and ends["b"] is None
    text = _CapturingWebhook.posted[0]["text"]
    assert "standby" in text and f"reading the lease in {NAME} (no answer)" in text


async def test_a_standby_exits_2_after_thirty_intervals(tmp_path, monkeypatch):
    time, fake, lease, history, stop = _waiting(tmp_path, monkeypatch)
    fake.fail(403)

    async def script():
        await time.sleep(1811)
        stop.set()

    ends = await time.run(b=main._stand_by(lease, history, Watchdog(), stop, 60), script=script())
    assert isinstance(ends["b"], main.WatchdogExit) and ends["b"].code == 2


async def test_a_standby_asked_to_stop_neither_pages_nor_exits_2(tmp_path, monkeypatch):
    time, fake, lease, history, stop = _waiting(tmp_path, monkeypatch)
    fake.fail(503)
    fake.before("GET", lambda: time() >= 1060 and stop.set(), times=99)     # during the read that ends the interval
    ends = await time.run(b=main._stand_by(lease, history, Watchdog(page_after=1, exit_after=1), stop, 60))
    assert time() == 1060 and ends["b"] is None and _CapturingWebhook.posted == []


async def test_taking_the_lease_ends_a_sick_streak(tmp_path, monkeypatch, caplog):
    time, fake, lease, history, stop = _waiting(tmp_path, monkeypatch)
    fake.cut()
    dog = Watchdog()

    async def script():
        await time.sleep(175)                           # two sick intervals and most of a third
        fake.heal()

    ends = await time.run(b=main._stand_by(lease, history, dog, stop, 60), script=script())
    assert ends["b"].how == "created" and dog.consecutive_sick == 0
    assert time() == 1180 and _CapturingWebhook.posted == []        # an interval that ends in a takeover is quiet
    assert any("recovered" in line and "standby" in line for line in _levels(caplog, "WARNING"))


async def test_a_short_poll_interval_is_also_the_read_interval(tmp_path, monkeypatch):
    time, fake, lease, history, stop = _waiting(tmp_path, monkeypatch)
    manager(fake, clock=time).create()

    async def script():
        await time.sleep(19)
        stop.set()

    await time.run(b=main._stand_by(lease, history, Watchdog(), stop, 4), script=script())
    assert len([r for r in fake.requests if r[0] == "host-b"]) == 5


CREATED = Takeover("created", None, None, None)


@pytest.mark.parametrize("ending, reason", [
    (None, "stop"), (main.WatchdogExit(2), "watchdog"), (SystemExit(2), "error"),
    (RuntimeError("a bug"), "error"), (asyncio.CancelledError(), "error"),
])
async def test_every_way_out_of_a_tenure_releases_the_lease(tmp_path, ending, reason):
    fake, clock, lease, _, _ = _bench(tmp_path)
    clock.advance(5)

    async def work():
        assert lease.tenure.thread.is_alive() and lease.tenure.progress == clock()
        if ending:
            raise ending

    with pytest.raises(type(ending)) if ending else contextlib.nullcontext():
        await main._hold_tenure(lease, CREATED, work)
    assert (fake.lease()["released"], fake.lease()["released_reason"]) == (True, reason)


async def test_a_dead_renewer_releases_the_lease_and_exits_2(tmp_path, monkeypatch, caplog):
    _configure_webhook(monkeypatch)
    fake, _, lease, copilot, source = _bench(tmp_path, "A1")
    lease.run_renewer = lambda tenure: None             # ends at once, with its tenure still open

    async def work():
        lease.tenure.thread.join(5)
        await main._run_watch_cycle(copilot, source, set(), Watchdog(), _cycle_args(), lease=lease)

    with pytest.raises(SystemExit) as caught:
        await main._hold_tenure(lease, CREATED, work)
    assert caught.value.code == 2 and source.calls == []
    assert len(_levels(caplog, "ERROR")) == 1
    assert fake.lease()["released_reason"] == "error"


@pytest.mark.parametrize("reason, pages", [("stall", 1), ("stop", 0), ("watchdog", 0), ("error", 0)])
async def test_only_a_takeover_after_a_stall_pages(tmp_path, monkeypatch, caplog, reason, pages):
    _configure_webhook(monkeypatch)
    _, _, lease, _, _ = _bench(tmp_path)

    async def work():
        assert lease.held and len(_CapturingWebhook.posted) == pages        # before any work

    await main._hold_tenure(lease, Takeover("released", "host-z", reason, None), work)
    assert all("host-z" in p["text"] for p in _CapturingWebhook.posted)
    assert any("host-z" in line and reason in line for line in _levels(caplog, "WARNING"))


async def test_a_lease_won_just_before_a_crash_is_still_released(tmp_path, monkeypatch):
    time, fake, lease, history, stop = _waiting(tmp_path, monkeypatch)
    monkeypatch.setattr(main, "_hold_tenure", _raise(RuntimeError("a bug")))
    with pytest.raises(RuntimeError):
        await main._take_turns(lease, history, _unreached, stop, 60)
    assert fake.lease()["released_reason"] == "error"


async def test_a_sick_streak_outlives_a_short_spell_standing_by_and_not_a_long_one(tmp_path, monkeypatch, caplog):
    caplog.set_level("INFO", logger="soc_copilot")
    time, fake, lease, history, stop = _waiting(tmp_path, monkeypatch)
    streaks, rival = [], manager(fake, "host-z", clock=time)

    async def work(dog):
        if not streaks:
            await time.sleep(700)                       # the time away counts from a tenure's end, however long it was
        for _ in range(2):                              # two sick cycles in every tenure
            await main._judge(dog, CycleReport(crashed=True))
        streaks.append(dog.consecutive_sick)
        if len(streaks) == 3:
            stop.set()
            return
        rival.take_over(rival.read())                   # lost it: stand by until the rival lets go
        lease.renewer_pass(lease.tenure)

    async def script():
        await time.sleep(700 + 500)                     # under two TTLs of 300
        await rival.end_tenure("stop")
        await time.sleep(700)                           # over two TTLs
        rival.renewer_pass(rival.tenure)
        await rival.end_tenure("stop")

    async def keep_renewing():
        for _ in range(19):
            await time.sleep(100)
            if rival.tenure:
                rival.renewer_pass(rival.tenure)

    await time.run(b=main._take_turns(lease, history, work, stop, 60), script=script(), renewer=keep_renewing())
    assert streaks == [2, 4, 2] and len(_CapturingWebhook.posted) == 1
    assert len([line for line in _levels(caplog, "INFO") if "host-z" in line]) == 2     # each spell says whom it waits for


def _configure(monkeypatch, **over):
    monkeypatch.setattr(config_mod, "settings", dataclasses.replace(config_mod.Settings(), **over))


def _elastic(fake, monkeypatch, hits=(), url=URL):
    monkeypatch.setattr("soc_copilot.lease.http_client", lambda: fake.client("host-a"))
    source = _FakeSource(hits=list(hits))
    source.url, source.api_key, source.alerts_index = url, "key", ALERTS
    return source


@pytest.mark.parametrize("trouble", [
    lambda fake: fake.cut(), lambda fake: fake.fail(503), lambda fake: fake.fail(429),
])
async def test_an_unreachable_cluster_at_startup_means_standing_by(monkeypatch, caplog, trouble):
    _configure(monkeypatch)
    fake = FakeLeaseIndex()
    trouble(fake)
    lease = await main._open_lease(_elastic(fake, monkeypatch), "host-a")
    assert not lease.held and len(_levels(caplog, "WARNING")) == 1


async def test_the_lease_is_opened_with_the_operators_settings(monkeypatch):
    _configure(monkeypatch, LEASE_TTL_SECONDS=150, LEASE_STALL_SECONDS=7200, ELASTIC_LEASE_INDEX="desk-leases")
    fake = FakeLeaseIndex()
    lease = await main._open_lease(_elastic(fake, monkeypatch), "host-a")
    assert (lease.holder, lease.alerts_index, lease.ttl, lease.stall) == ("host-a", ALERTS, 150, 7200)
    assert list(fake.mappings) == ["desk-leases"] and lease.clock is monotonic


@pytest.mark.parametrize("trouble", [
    lambda fake: fake.fail(401), lambda fake: fake.fail(403),
    lambda fake: fake.fail(403, writes_only=True, after=1),             # may create the index, may not write to it
    lambda fake: setattr(fake, "may_create", False),
])
async def test_a_key_that_may_not_use_the_lease_index_exits_1(monkeypatch, caplog, trouble):
    _configure(monkeypatch)
    fake = FakeLeaseIndex()
    trouble(fake)
    with pytest.raises(SystemExit) as caught:
        await main._open_lease(_elastic(fake, monkeypatch), "host-a")
    assert caught.value.code == 1
    [line] = _levels(caplog, "ERROR")
    assert NAME in line and "view_index_metadata" in line and "create_index" in line


@pytest.mark.parametrize("url", ["es.test:9200", "ftp://es.test", "http://es.test:port"])
async def test_a_mistyped_elastic_url_exits_1_with_one_line(monkeypatch, caplog, url):
    _configure(monkeypatch)
    source = _FakeSource()
    source.url, source.api_key, source.alerts_index = url, "key", ALERTS
    with pytest.raises(SystemExit) as caught:
        await main._open_lease(source, "host-a")
    assert caught.value.code == 1
    [line] = _levels(caplog, "ERROR")
    assert "ELASTIC_URL" in line and "view_index_metadata" not in line      # nothing is wrong with the key


def _shell(monkeypatch, copilot, source, argv, naps=1, slept=None, **settings):
    """_run_watch with every outside edge faked; the operator stops it during sleep number `naps`."""
    _configure(monkeypatch, **settings)
    slept = [] if slept is None else slept

    async def nap(stop, seconds):
        slept.append(seconds)
        assert len(slept) <= naps, "it went on after the stop"
        if len(slept) == naps:
            stop.set()
        return not stop.is_set()

    monkeypatch.setattr(main, "_sleep_or_stop", nap)
    monkeypatch.setattr(main, "_install_stop_handler", lambda stop: None)
    monkeypatch.setattr(main, "_require_investigation_keys", lambda: None)
    monkeypatch.setattr(main, "SOCCopilot", lambda: copilot)
    monkeypatch.setattr("soc_copilot.elastic.ElasticAlertSource", lambda: source)
    return main._run_watch(main._parse_args(argv)[1])


async def test_the_shell_works_the_queue_under_the_lease_and_lets_go(tmp_path, monkeypatch, caplog):
    caplog.set_level("INFO", logger="soc_copilot")
    fake, copilot = FakeLeaseIndex(), _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    copilot.history.writer = "host-a"
    source = _elastic(fake, monkeypatch, hits=[("d1", _alert("A1"))])
    shell, asked = _shell(monkeypatch, copilot, source, ["--watch", "60", "--lease", "--auto-close"]), []
    monkeypatch.setattr(main, "_install_stop_handler", lambda stop: asked.append(len(fake.requests)))
    await shell
    assert asked == [0]                                 # a stop during the startup check drains like any other
    assert copilot.investigated == ["A1"] and source.status == {"d1": "closed"}
    assert (fake.lease()["holder"], fake.lease()["released_reason"]) == ("host-a", "stop")
    assert [w["released"] for w in fake.writes()] == [False] * 5 + [True]   # taken, two checks, two fences, let go
    [startup] = [line for line in _levels(caplog, "INFO") if line.startswith("Watching")]
    for part in (ALERTS, NAME, lease_id(ALERTS)[:8], "300", "3600", "host-a", fake.lease()["token"][:8]):
        assert part in startup                          # what an operator compares between watchers
    assert "Stopped cleanly" in _levels(caplog, "INFO")[-1]
    assert threading.get_ident() not in fake.threads


async def test_an_outage_at_startup_never_escapes_the_shell(tmp_path, monkeypatch, caplog):
    fake, copilot, slept = FakeLeaseIndex(), _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")}), []
    source = _elastic(fake, monkeypatch, hits=[("d1", _alert("A1"))])
    fake.cut()
    await _shell(monkeypatch, copilot, source, ["--watch", "7", "--lease"], naps=3, slept=slept)
    assert source.calls == [] and copilot.investigated == [] and slept == [7, 7, 7]
    _, standby = _levels(caplog, "WARNING")             # the shell's own line, then the lease's through the shell's voice
    assert NAME in standby


async def test_the_shell_without_the_flag_never_touches_the_lease_index(tmp_path, monkeypatch, caplog):
    caplog.set_level("INFO", logger="soc_copilot")
    fake, copilot, slept = FakeLeaseIndex(), _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")}), []
    source = _elastic(fake, monkeypatch, hits=[("d1", _alert("A1"))])
    await _shell(monkeypatch, copilot, source, ["--watch", "45"], naps=2, slept=slept, LEASE_TTL_SECONDS=1)
    assert copilot.investigated == ["A1"] and fake.requests == [] and slept == [45, 45]
    assert [c[0] for c in source.calls] == ["fetch", "push", "status", "fetch"]
    assert "Stopped cleanly" in _levels(caplog, "INFO")[-1]


@pytest.mark.parametrize("flags, naps", [([], 2), (["--lease"], 4)])      # the stop comes in the second cycle's sleep
async def test_the_shell_still_syncs_feedback_when_it_is_due(tmp_path, monkeypatch, flags, naps):
    calls = []

    async def sync(client, history):
        calls.append("sync")
        return ["a ruling"], [], ["a refused ruling"]

    async def annotate(changed, *, stop):
        calls.append(("annotate", changed))

    monkeypatch.setattr("soc_copilot.casemgmt.sync_dispositions", sync)
    monkeypatch.setattr("soc_copilot.casemgmt.TheHiveClient", lambda: None)
    monkeypatch.setattr(main, "_print_rejected_rulings", lambda refused: calls.append(("refused", refused)))
    monkeypatch.setattr(main, "_print_rulings", lambda changed, known: calls.append(("rulings", changed, known)))
    monkeypatch.setattr(main, "_annotate_elastic", annotate)
    fake, copilot = FakeLeaseIndex(), _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _elastic(fake, monkeypatch, hits=[("d1", _alert("A1"))])
    await _shell(monkeypatch, copilot, source, ["--watch", "25", *flags], naps=naps,
                 THEHIVE_URL="http://hive.test", THEHIVE_API_KEY="key")
    assert [c[0] for c in source.calls].count("fetch") == 2
    assert calls == ["sync", ("refused", ["a refused ruling"]), ("rulings", ["a ruling"], set()), ("annotate", ["a ruling"])]


@pytest.mark.parametrize("interval, over, names", [
    ("60", {"LEASE_TTL_SECONDS": 10}, "LEASE_TTL_SECONDS"), ("1801", {}, "LEASE_STALL_SECONDS"),
])
async def test_bad_lease_settings_exit_before_anything_is_built(monkeypatch, caplog, interval, over, names):
    source = _elastic(FakeLeaseIndex(), monkeypatch)
    shell = _shell(monkeypatch, None, source, ["--watch", interval, "--lease"], **over)
    monkeypatch.setattr(main, "SOCCopilot", _raise(AssertionError("built before the settings were checked")))
    with pytest.raises(SystemExit) as caught:
        await shell
    assert caught.value.code == 1
    assert len(_levels(caplog, "ERROR")) == 1 and names in _levels(caplog, "ERROR")[0]


# --- two watchers on one clock -----------------------------------------------


class _Desk:
    """One queue, one lease index and one clock, shared by every watcher."""

    # Whether run holds every loop to the end its test declared. Every test in this
    # file does, through the fixture below. A caller that plays long random histories,
    # in which a watcher may rightly exit 2 through its watchdog, keeps the old check,
    # which fails only a loop that raised an Exception.
    strict = False

    def __init__(self, monkeypatch, tmp_path, *alert_ids):
        _configure_webhook(monkeypatch)
        self.time, self.fake, self.folder = VirtualTime(), FakeLeaseIndex(), tmp_path
        self.hits = [(f"d{a[1:]}", _alert(a, ip=f"9.9.9.{a[1:]}")) for a in alert_ids]
        self.status, self.handed_on, self._watchers = {}, [], []

        async def case(alert, *a, **k):
            self.handed_on.append(("case", alert.alert_id))

        async def page(alert, *a, **k):
            self.handed_on.append(("page", alert.alert_id))

        monkeypatch.setattr(main, "_sleep_or_stop", self.time.sleep_or_stop)
        monkeypatch.setattr(main, "_maybe_open_case", case)
        monkeypatch.setattr(main, "_maybe_notify", page)

    def watcher(self, who, *, start=0, takes=0, inv=_closing_inv):
        self._watchers.append(_Watcher(self, f"{who} #{len(self._watchers)}", who, start, takes, inv))
        return self._watchers[-1]

    async def run(self, script):
        """Run the script beside every watcher; its end is the operator stopping them all."""
        async def scripted():
            await script()
            for w in self._watchers:
                w.stop.set()

        loops = {"script": scripted()}
        for w in self._watchers:
            loops[w.name], loops[f"{w.name} renewer"] = w.run(), w.renew()
        self.ends = await self.time.run(**loops)
        if not self.strict:
            assert [e for e in self.ends.values() if isinstance(e, Exception)] == []
            return
        # Every loop ends the way its test set up: a killed watcher cancelled, one told to
        # exit with its exit code, and every other one, like each renewer and the script,
        # by returning. VirtualTime hands a SystemExit back as a value, so an exit 2
        # nobody asked for would otherwise look like a watcher that stood by to the end.
        expected = {w.name: w.ends for w in self._watchers}
        odd = {name: end for name, end in self.ends.items() if not _ended_as(end, expected.get(name))}
        assert odd == {}

    async def kill(self, watcher):
        """The process is gone: nothing it tries on its way out reaches the cluster."""
        self.fake.cut(watcher.who)
        watcher.ends = asyncio.CancelledError
        await self.time.kill(watcher.name)
        self.fake.heal()

    def pages(self):
        return [p["text"] for p in _CapturingWebhook.posted]

    def rows(self):
        return sorted(c[1] for w in self._watchers for c in w.source.calls if c[0] == "push")

    def statuses(self):
        return sorted(c[1] for w in self._watchers for c in w.source.calls if c[0] == "status")


@pytest.fixture(autouse=True)
def _every_loop_ends_as_declared(monkeypatch):
    """In this file a desk's run fails any loop that ends otherwise than its test declared."""
    monkeypatch.setattr(_Desk, "strict", True)


def _ended_as(end, expected):
    """Whether a loop ended as expected: None for a return, a class for a kill, an int for an exit code."""
    if expected is None:
        return end is None
    if isinstance(expected, int):
        return isinstance(end, SystemExit) and end.code == expected
    return isinstance(end, expected)


class _Watcher:
    """One process: its own ledger folder, lease manager, stop event and seen set."""

    def __init__(self, desk, name, who, start, takes, inv):
        self.desk, self.name, self.who, self.start, self.takes = desk, name, who, start, takes
        self.copilot = _Copilot(desk.folder / who, {a.alert_id: inv(a.alert_id) for _, a in desk.hits})
        self.copilot.history.writer, self.copilot.during = who, self._think
        self.source = _FakeSource(desk.hits)
        self.source.status = desk.status
        self.lease = manager(desk.fake, who, clock=desk.time)
        self.stop, self.seen, self.over, self.began = asyncio.Event(), set(), False, []
        self.ends = None                                # how its loop is expected to end: by returning

    async def _think(self, alert):
        self.began.append(self.desk.time())
        await self.desk.time.sleep(self.takes)

    async def run(self):
        def work(dog):
            return main._work_queue(self.copilot, self.source, self.seen, dog, _cycle_args(), self.stop, lease=self.lease)

        try:
            await self.desk.time.sleep(self.start)
            await main._take_turns(self.lease, self.copilot.history, work, self.stop, 60)
        finally:
            self.over = True

    async def renew(self):
        """The renewer's passes on the shared clock; its real thread only waits for the tenure's end."""
        while not self.over:
            tenure = self.lease.tenure
            seconds = None if tenure is None else self.lease.renewer_pass(tenure)
            await self.desk.time.sleep(5 if seconds is None else seconds)


async def test_a_loop_killed_as_it_falls_asleep_does_not_stop_the_clock():
    """The shared clock itself: the dead loop's wake-up must not count as somebody awake."""
    time = VirtualTime()

    async def victim():
        await time.sleep(1)
        await time.sleep(50)

    async def script():
        await time.sleep(10)
        await time.kill("victim")
        await time.sleep(100)

    await time.run(victim=victim(), script=script())
    assert time() == 1110


async def test_one_watcher_works_the_queue_and_the_other_stays_idle(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1", "A2")
    a, b = desk.watcher("host-a", takes=30, inv=_escalating_inv), desk.watcher("host-b", inv=_escalating_inv)
    await desk.run(lambda: desk.time.sleep(900))
    assert sorted(a.copilot.investigated) == desk.rows() == ["A1", "A2"] and desk.statuses() == ["d1", "d2"]
    assert sorted(desk.handed_on) == [("case", "A1"), ("case", "A2"), ("page", "A1"), ("page", "A2")]
    assert b.source.calls == [] and b.copilot.investigated == [] and desk.fake.writes("host-b") == []
    assert desk.pages() == []                           # nothing is wrong, so nobody is paged about the desk


async def test_a_crash_hands_the_alert_over_after_a_ttl(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1")
    a, b = desk.watcher("host-a", takes=500), desk.watcher("host-b")
    b.copilot.history.record_watch_progress("A9", "d9", "started", attempt_id="old")
    at_its_first_write = []

    async def script():
        await desk.time.sleep(150)                      # host-a last renewed 100 s in
        desk.fake.before("PUT", lambda: at_its_first_write.append(b.copilot.history.watch_progress("A9")["phase"]))
        await desk.kill(a)
        await desk.time.sleep(600)

    await desk.run(script)
    assert at_its_first_write == ["lost"]
    assert a.source.calls == [("fetch", "open")] and b.copilot.investigated == ["A1"]
    assert desk.rows() == ["A1"] and desk.statuses() == ["d1"]
    assert 300 <= b.began[0] - 1100 <= 310


async def test_a_clean_stop_hands_over_within_ten_seconds(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1", "A2")
    a, b = desk.watcher("host-a", takes=30), desk.watcher("host-b")

    async def script():
        await desk.time.sleep(15)
        a.stop.set()                                    # halfway through its first alert
        await desk.time.sleep(300)

    await desk.run(script)
    assert len(a.copilot.investigated) == len(b.copilot.investigated) == 1
    assert desk.rows() == ["A1", "A2"] and 1030 <= b.began[0] <= 1040 and desk.pages() == []
    assert [w["released_reason"] for w in desk.fake.writes("host-a") if w["released"]] == ["stop"]


async def test_a_sick_watcher_restarted_at_once_leaves_the_queue_to_the_standby(tmp_path, monkeypatch):
    """Its watchdog exit releases the lease, and that is how the queue reaches a healthy standby.
    The supervisor restarts it two seconds later under the same instance id, as sick as before."""
    desk = _Desk(monkeypatch, tmp_path, "A1")
    a, b = desk.watcher("host-a"), desk.watcher("host-b", start=5)
    again = desk.watcher("host-a", start=1742)          # host-a's thirtieth sick cycle exits at 2740
    for sick in (a, again):
        sick.source.fetch_alert_hits = _raise(RuntimeError("the model key on host-a expired"))
    a.ends = 2
    await desk.run(lambda: desk.time.sleep(1900))
    assert b.copilot.investigated == ["A1"] and b.began == [2745]       # at its first read after the exit
    assert desk.rows() == ["A1"] and desk.statuses() == ["d1"]
    assert again.copilot.investigated == [] and desk.fake.lease()["holder"] == "host-b"


async def test_a_restart_under_its_own_name_finishes_its_interrupted_run(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1")
    a, again = desk.watcher("host-a", takes=100), desk.watcher("host-a", start=60)

    async def script():
        await desk.time.sleep(50)                       # the verdict is recorded, nothing is delivered
        await desk.kill(a)
        await desk.time.sleep(500)

    await desk.run(script)
    assert again.copilot.investigated == [] and desk.rows() == ["A1"] and desk.status == {"d1": "closed"}
    assert again.copilot.history.watch_progress("A1")["phase"] == "completed"


async def test_a_reopened_alert_gets_a_fresh_look_after_there_and_back(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1")
    a, b = desk.watcher("host-a", takes=100), desk.watcher("host-b")
    again = desk.watcher("host-a", start=700)

    async def script():
        await desk.time.sleep(50)
        await desk.kill(a)                              # its record has an attempt id and no delivery
        await desk.time.sleep(600)                      # host-b takes over and completes the alert
        desk.status.pop("d1")                           # an analyst re-opens it
        await desk.time.sleep(100)
        b.stop.set()
        await desk.time.sleep(300)

    await desk.run(script)
    assert b.copilot.investigated == ["A1"] and again.copilot.investigated == ["A1"]


async def test_dying_right_after_a_takeover_never_revives_a_stale_run(tmp_path, monkeypatch):
    """The review's sequence: the rule must run before the write."""
    desk = _Desk(monkeypatch, tmp_path, "A1")
    a, b = desk.watcher("host-a", takes=100), desk.watcher("host-b")
    dies, again = desk.watcher("host-a", start=700), desk.watcher("host-a", start=900)
    take_over = dies.lease.take_over

    def then_die(seen):
        take_over(seen)
        desk.fake.cut("host-a")
        raise SystemExit(9)

    dies.lease.take_over, dies.ends = then_die, 9

    async def script():
        await desk.time.sleep(50)
        await desk.kill(a)
        await desk.time.sleep(600)
        desk.status.pop("d1")
        await desk.time.sleep(100)
        b.stop.set()
        await desk.time.sleep(100)
        assert desk.fake.lease()["holder"] == "host-a" and dies.over
        desk.fake.heal()
        await desk.time.sleep(500)

    await desk.run(script)
    assert again.copilot.investigated == ["A1"]


async def test_a_hung_loop_hands_over_pages_once_and_delivers_nothing_later(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1")
    a, b = desk.watcher("host-a", takes=5000), desk.watcher("host-b")
    await desk.run(lambda: desk.time.sleep(6000))
    assert a.source.calls == [("fetch", "open")] and desk.rows() == ["A1"]
    assert 4600 <= b.began[0] <= 4610
    [page] = desk.pages()
    assert "host-a" in page and "stopped making progress" in page


async def test_a_stall_release_that_cannot_land_ends_in_a_lapse_without_a_page(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1")
    a, b = desk.watcher("host-a", takes=9000), desk.watcher("host-b")
    counts, sent = [], []

    async def script():
        await desk.time.sleep(3550)                     # 50 s after a renewal and 50 s before the stall limit
        counts.append(len(desk.fake.writes("host-a")))
        sent.append(len(desk.fake.requests))
        desk.fake.fail(403, writes_only=True, who="host-a")
        await desk.time.sleep(1000)
        desk.fake.heal()
        await desk.time.sleep(5000)
        counts.append(len(desk.fake.writes("host-a")))

    await desk.run(script)
    assert counts[0] == counts[1]                       # nothing of host-a's landed after that
    tries = [body["released"] for who, method, _, body in desk.fake.requests[sent[0]:] if (who, method) == ("host-a", "PUT")]
    assert len(tries) > 2 and all(tries)                # given up: the release is tried again, and no renewal ever follows
    assert a.source.calls == [("fetch", "open")] and desk.rows() == ["A1"] and desk.pages() == []
    assert 4800 <= b.began[0] <= 4810                   # 300 s after its last renewal, 3500 s in


async def test_a_watcher_cut_off_from_the_cluster_is_replaced_and_stands_by(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1", "A2")
    a, _ = desk.watcher("host-a", takes=90), desk.watcher("host-b", takes=90)

    async def script():
        await desk.time.sleep(80)
        desk.fake.cut("host-a")
        await desk.time.sleep(700)
        desk.fake.heal()
        await desk.time.sleep(600)

    await desk.run(script)
    assert desk.rows() == ["A1", "A2"] and desk.statuses() == ["d1", "d2"]
    assert not a.lease.held and desk.fake.lease()["holder"] == "host-b"
    assert [c[0] for c in a.source.calls] == ["fetch"]
    [page] = desk.pages()
    assert "completed no work" in page and NAME in page


async def test_an_outage_longer_than_a_ttl_moves_the_lease_to_nobody(tmp_path, monkeypatch):
    desk = _Desk(monkeypatch, tmp_path, "A1", "A2")
    desk.status["d2"] = "not here yet"
    a, b = desk.watcher("host-a"), desk.watcher("host-b", start=3)

    async def script():
        await desk.time.sleep(95)
        desk.fake.cut()
        await desk.time.sleep(906)                      # back 1001 s in: host-b reads at 1003, host-a renews at 1005
        desk.fake.heal()
        await desk.time.sleep(400)
        desk.status.pop("d2")                           # a new alert arrives
        await desk.time.sleep(120)

    await desk.run(script)
    assert a.copilot.investigated == ["A1", "A2"] and b.copilot.investigated == []
    assert desk.fake.writes("host-b") == []
