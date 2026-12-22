"""Standing by, taking over, and the tenure rule (no API, no network, no sleep).

    uv run pytest tests/test_standby.py -v
"""
import asyncio
import threading

import pytest

from soc_copilot import httpio
from soc_copilot.history import AlertHistoryStore
from soc_copilot.lease import LeaseDoc, Version
from soc_copilot.standby import READ_SECONDS, Expiry, Standby, mark_interrupted_lost
from tests.fake_lease import ALERTS, Clock, FakeLeaseIndex, manager

# --- the tenure rule ---------------------------------------------------------


def _claim(history, alert_id="A1"):
    """An interrupted run: claimed, never finished."""
    history.record_watch_progress(alert_id, f"doc-{alert_id}", "started", attempt_id=f"try-{alert_id}")


def test_every_interrupted_run_is_marked_lost_once(tmp_path):
    history = AlertHistoryStore(tmp_path / "investigations.jsonl")
    for alert_id in ("A1", "A2", "A3"):
        _claim(history, alert_id)
    history.record_watch_progress("A2", "doc-A2", "completed")
    assert mark_interrupted_lost(history) == 2
    entry = history.watch_progress("A1")
    assert (entry["phase"], entry["doc_id"], entry["attempt_id"]) == ("lost", "doc-A1", "try-A1")
    assert history.watch_progress("A2")["phase"] == "completed"
    assert mark_interrupted_lost(history) == 0


# --- standing by -------------------------------------------------------------

NAME = FakeLeaseIndex.NAME


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


def _levels(caplog, level):
    return [r.getMessage() for r in caplog.records if r.levelname == level]


def _raise(error):
    def call(*a, **k):
        raise error
    return call


def test_a_pair_ages_only_while_reads_work():
    clock = Clock()
    expiry, doc = Expiry(clock), LeaseDoc(Version(5, 1), "host-a", "t", False, None)
    assert expiry.saw(doc) == 0
    clock.advance(100)
    assert expiry.saw(doc) == 100
    for _ in range(2):                                  # two reads that fail 41 s after they were sent
        sent = clock()
        clock.advance(41)
        expiry.read_failed(sent)
        clock.advance(10)
    assert expiry.saw(doc) == 100                       # 102 s of outage, none of it counted
    clock.advance(10)
    assert expiry.saw(doc) == 110
    expiry.read_failed(clock())                         # a second outage adds to the first
    clock.advance(50)
    assert expiry.saw(doc) == 110
    assert expiry.saw(doc._replace(version=Version(6, 1))) == 0
    clock.advance(10)
    assert expiry.saw(doc._replace(version=Version(6, 1), token="u")) == 0
    assert expiry.saw(None) == 0


def _standby(fake, clock, tmp_path, who="host-b"):
    history = AlertHistoryStore(tmp_path / who / "investigations.jsonl", writer=who)
    return Standby(manager(fake, who, clock=clock), history, asyncio.Event())


def _held_by(fake, clock, who="host-a"):
    lease = manager(fake, who, clock=clock)
    assert lease.create()
    return lease


async def test_a_missing_lease_is_created_in_a_strict_index(tmp_path, caplog):
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    took = await b.check()
    assert took.how == "created" and b.lease.held
    assert fake.mappings[NAME]["dynamic"] == "strict"
    assert b.report().crashed is False and _levels(caplog, "WARNING") == []     # nothing was interrupted


@pytest.mark.parametrize("who", ["host-a", "host-b"])   # host-b: a twin that shares this instance's id
async def test_a_holder_that_renews_is_never_taken_over(tmp_path, who):
    fake, clock = FakeLeaseIndex(), Clock()
    a, b = _held_by(fake, clock, who), _standby(fake, clock, tmp_path)
    for tick in range(100):
        assert await b.check() is None
        clock.advance(10)
        if tick % 10 == 9:                              # every third of the TTL
            a.renewer_pass(a.tenure)
    assert fake.lease()["token"] == a.token
    assert b.report().crashed is False


async def test_a_silent_holder_is_taken_over_after_a_full_ttl(tmp_path):
    fake, clock = FakeLeaseIndex(), Clock()
    _held_by(fake, clock)
    b = _standby(fake, clock, tmp_path)
    for _ in range(30):
        assert await b.check() is None
        clock.advance(10)
    took = await b.check()
    assert (took.how, took.previous, took.unrenewed) == ("lapsed", "host-a", 300)
    assert "host-a" in took.describe() and "300" in took.describe()
    assert fake.lease()["holder"] == "host-b"


@pytest.mark.parametrize("reason", ["stop", "watchdog", "stall", "error"])
async def test_a_released_lease_is_taken_at_once(tmp_path, reason):
    fake, clock = FakeLeaseIndex(), Clock()
    a, b = _held_by(fake, clock), _standby(fake, clock, tmp_path)
    await a.end_tenure(reason)
    took = await b.check()
    assert (took.how, took.previous, took.reason) == ("released", "host-a", reason)


@pytest.mark.parametrize("reason", ["stop", "stall"])
async def test_its_own_released_lease_is_taken_like_any_other(tmp_path, reason):
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    b.lease.create()
    await b.lease.end_tenure(reason)
    took = await b.check()
    assert (took.how, took.previous, took.reason) == ("released", "host-b", reason)
    assert b.lease.held and fake.lease()["released"] is False


@pytest.mark.parametrize("reason", ["watchdog", "error"])
async def test_a_watcher_restarted_after_a_sick_exit_lets_the_standby_go_first(tmp_path, reason):
    """A sick active watcher exits 2 and releases, and that release is how the queue reaches a
    healthy standby. A supervisor that restarts at once has the new process read the lease a few
    seconds later under the same instance id. Taken back then, the queue would go back to the
    watcher that was sick, while the standby, which reads every READ_SECONDS, waited its turn."""
    fake, clock = FakeLeaseIndex(), Clock()
    a = manager(fake, "host-a", clock=clock)
    assert a.create()
    b = _standby(fake, clock, tmp_path, "host-b")
    assert await b.check() is None                      # the healthy standby's read, with host-a alive
    clock.advance(1)
    await a.end_tenure(reason)                          # the sick watcher exits 2 and releases
    assert fake.lease()["released"] and fake.lease()["released_reason"] == reason
    clock.advance(2)                                    # the supervisor's restart: a new process, a new token
    again = _standby(fake, clock, tmp_path, "host-a")
    assert again.lease.token != a.token
    took = await again.check()
    assert took is None, f"the restarted watcher took its own lease back: {took}"
    clock.advance(READ_SECONDS - 3)                     # the standby's next read, 10 s after its last
    took = await b.check()
    assert took is not None and (took.how, took.previous, took.reason) == ("released", "host-a", reason)
    assert fake.lease()["token"] == b.lease.token


@pytest.mark.parametrize("reason", ["watchdog", "error"])
async def test_a_lone_watcher_takes_its_own_sick_release_back_two_reads_later(tmp_path, caplog, reason):
    """With nobody else to take it, the wait costs a lone watcher twenty seconds, and it says why once."""
    caplog.set_level("INFO", logger="soc_copilot")
    fake, clock = FakeLeaseIndex(), Clock()
    await _held_by(fake, clock, "host-b").end_tenure(reason)    # its predecessor, before the restart
    b = _standby(fake, clock, tmp_path)
    for _ in range(2):
        assert await b.check() is None
        clock.advance(READ_SECONDS)
    took = await b.check()
    assert (took.how, took.previous, took.reason) == ("released", "host-b", reason)
    [line] = _levels(caplog, "INFO")
    assert "host-b" in line and reason in line and "another watcher for 20s" in line


async def test_its_own_unreleased_lease_is_simply_kept(tmp_path):
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    b.lease.create()
    _claim(b.history)
    fake.fail(503, writes_only=True)
    await b.lease.end_tenure("stall")                   # the release did not land
    fake.heal()
    took = await b.check()
    assert took.how == "kept" and b.lease.held
    assert b.history.watch_progress("A1")["phase"] == "started"
    assert len(fake.writes()) == 1
    await b.lease.hold_check()


@pytest.mark.parametrize("ending", ["stall", "lapse"])
async def test_a_takeover_whose_answer_was_lost_still_names_the_holder_before(tmp_path, ending):
    """The next read finds this process's own lease and adopts it as "kept". The tenure's line
    must still name the holder before, and a stall's reason must survive, because the shell
    pages on it: that page is how a hung loop reaches a human."""
    fake, clock = FakeLeaseIndex(), Clock()
    a, b = _held_by(fake, clock), _standby(fake, clock, tmp_path)
    if ending == "stall":
        await a.end_tenure("stall")                     # host-a's loop hung, and its release landed
    else:
        await b.check()
        clock.advance(300)                              # host-a stopped renewing a full TTL ago
    fake.lose_answers(2)                                # the takeover lands; its answer and the replay's are lost
    assert await b.check() is None
    assert fake.lease()["token"] == b.lease.token       # it is this standby's lease all the same
    clock.advance(10)
    took = await b.check()                              # the next read finds it
    assert took is not None and b.lease.held
    assert took.previous == "host-a" and "host-a" in took.describe()
    if ending == "stall":
        assert took.reason == "stall" and "stall" in took.describe()   # what the shell pages on
    else:
        assert "300" in took.describe()


async def test_a_create_whose_answer_was_lost_still_says_nobody_held_it(tmp_path):
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    b.lease.ensure_index()                              # so the lost answers are the create's, not the index's
    fake.lose_answers(2)                                # the create lands; its answer and the replay's are lost
    assert await b.check() is None
    assert fake.lease()["token"] == b.lease.token       # it is this standby's lease all the same
    clock.advance(10)
    took = await b.check()                              # the next read finds it
    assert took is not None and took.how == "kept" and b.lease.held
    assert took.previous is None and "nobody held it" in took.describe()


@pytest.mark.parametrize("outage", [
    lambda fake: fake.cut("host-b"),
    lambda fake: fake.fail(403, who="host-b"),
    lambda fake: fake.fail(429, who="host-b"),
])
async def test_an_outage_never_ages_a_live_holder(tmp_path, outage):
    fake, clock = FakeLeaseIndex(), Clock()
    _held_by(fake, clock)
    b = _standby(fake, clock, tmp_path)
    await b.check()
    outage(fake)
    for _ in range(60):                                 # ten minutes, twice the TTL
        clock.advance(10)
        assert await b.check() is None
    fake.heal()
    for _ in range(29):                                 # the pair was 10 s old when the reads stopped working
        assert await b.check() is None
        clock.advance(10)
    assert (await b.check()).how == "lapsed"            # 300 s of good reads, not a second less


async def test_an_outage_starts_when_the_read_that_failed_was_sent(tmp_path):
    fake, clock = FakeLeaseIndex(), Clock()
    _held_by(fake, clock)
    b = _standby(fake, clock, tmp_path)
    await b.check()
    fake.before("GET", lambda: clock.advance(40))
    fake.fail(503, times=2)
    await b.check()                                     # forty seconds, then no answer worth having
    clock.advance(10)
    assert await b.check() is None
    clock.advance(299)
    assert await b.check() is None
    clock.advance(1)
    assert (await b.check()).how == "lapsed"


async def test_a_404_that_is_not_elasticsearch_is_a_failed_read(tmp_path):
    """Read as no lease, a proxy's 404 page would start the count again, check the index and
    mark the ledger's interrupted runs lost, all for an answer nobody can use."""
    fake, clock = FakeLeaseIndex(), Clock()
    _held_by(fake, clock)
    b = _standby(fake, clock, tmp_path)
    _claim(b.history)
    for _ in range(29):
        assert await b.check() is None
        clock.advance(10)                               # 290 s into its count
    fake.fail(404, foreign=True, times=1)
    sent = len(fake.requests)
    assert await b.check() is None
    assert [method for _, method, _, _ in fake.requests[sent:]] == ["GET"]     # no index check and no create
    assert b.report().crashed and b.history.watch_progress("A1")["phase"] == "started"
    clock.advance(10)
    assert await b.check() is None                      # the ten seconds of that read count as an outage
    clock.advance(10)
    took = await b.check()
    assert (took.how, took.unrenewed) == ("lapsed", 300)


@pytest.mark.parametrize("situation", ["none", "released", "lapsed", "unreadable"])
async def test_interrupted_runs_are_marked_lost_before_the_lease_is_written(tmp_path, caplog, situation):
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    _claim(b.history)
    if situation != "none":
        a = _held_by(fake, clock)
        if situation == "released":
            await a.end_tenure("stop")
        else:
            if situation == "unreadable":
                fake.plant({"holder": 7})
            await b.check()
            clock.advance(300)
    at_the_write = []
    fake.before("PUT", lambda: at_the_write.append(b.history.watch_progress("A1")["phase"]), times=2)
    assert await b.check() is not None
    assert at_the_write[-1] == "lost"                   # the last PUT is the lease itself
    [line] = _levels(caplog, "WARNING")
    assert "1 interrupted run" in line
    if situation in ("released", "lapsed"):
        assert "host-a" in line                         # who may have worked the queue meanwhile


@pytest.mark.parametrize("ending", ["released", "lapsed"])
async def test_its_predecessors_lease_marks_nothing(tmp_path, caplog, ending):
    fake, clock = FakeLeaseIndex(), Clock()
    predecessor, b = _held_by(fake, clock, "host-b"), _standby(fake, clock, tmp_path)
    _claim(b.history)
    if ending == "released":
        await predecessor.end_tenure("stop")
    else:
        await b.check()
        clock.advance(300)
    took = await b.check()
    assert (took.how, took.previous) == (ending, "host-b")
    assert b.history.watch_progress("A1")["phase"] == "started" and _levels(caplog, "WARNING") == []


async def test_a_ledger_that_cannot_be_written_refuses_the_lease(tmp_path, monkeypatch):
    fake, clock = FakeLeaseIndex(), Clock()
    a, b = _held_by(fake, clock), _standby(fake, clock, tmp_path)
    await a.end_tenure("stop")
    _claim(b.history)
    with monkeypatch.context() as patch:
        patch.setattr(b.history, "record_watch_progress", _raise(OSError("disk full")))
        assert await b.check() is None
    assert not b.lease.held and fake.writes("host-b") == []
    report = b.report()
    assert report.crashed
    assert report.causes == ("marking interrupted runs lost in the local ledger (OSError)",)
    assert await b.check() is not None                  # it tries again at its next read


@pytest.mark.parametrize("there_was_one", [True, False])
async def test_losing_the_race_is_not_a_failure(tmp_path, caplog, there_was_one):
    fake, clock = FakeLeaseIndex(), Clock()
    b, c = _standby(fake, clock, tmp_path), manager(fake, "host-c", clock=clock)
    c.ensure_index()
    if there_was_one:
        await _held_by(fake, clock).end_tenure("stop")
    _claim(b.history)
    fake.before("PUT", lambda: c.take_over(c.read()) if there_was_one else c.create())
    assert await b.check() is None and not b.lease.held
    assert b.report().crashed is False
    assert fake.lease()["holder"] == "host-c"
    # The tenure rule's line is said before the write, which lost, and no line follows to
    # correct it. So it says what was about to happen, and never that the lease was taken.
    [line] = _levels(caplog, "WARNING")
    assert "1 interrupted run" in line and "about to take the lease" in line
    assert ("host-a" in line) is there_was_one


def _index_gone_for_good(fake):
    fake.may_create = False
    fake.drop_index()


@pytest.mark.parametrize("trouble, cause", [
    (lambda fake: fake.cut(), f"reading the lease in {NAME} (no answer)"),
    (lambda fake: fake.fail(403), f"reading the lease in {NAME} (HTTP 403)"),
    (lambda fake: fake.fail(403, writes_only=True), f"taking the lease over in {NAME} (HTTP 403)"),
    (_index_gone_for_good, f"checking the lease index {NAME} (HTTP 403)"),
])
async def test_a_report_names_the_step_that_failed(tmp_path, trouble, cause):
    fake, clock = FakeLeaseIndex(), Clock()
    a, b = _held_by(fake, clock), _standby(fake, clock, tmp_path)
    await a.end_tenure("stop")
    trouble(fake)
    assert await b.check() is None
    report = b.report()
    assert report.crashed and report.causes == (cause,)
    fake.heal()
    fake.may_create = True
    assert await b.check() is not None                  # and recovers by itself
    assert b.report().crashed is False


async def test_one_failure_in_an_interval_is_not_hidden_by_good_reads(tmp_path):
    fake, clock = FakeLeaseIndex(), Clock()
    _held_by(fake, clock)
    b = _standby(fake, clock, tmp_path)
    await b.check()
    fake.fail(403, times=1)
    await b.check()
    await b.check()
    assert b.report().crashed is True
    assert b.report().crashed is True                   # an interval without a single good read


async def test_a_repeated_failure_is_logged_once_until_things_are_quiet(tmp_path, caplog):
    fake, clock = FakeLeaseIndex(), Clock()
    _held_by(fake, clock)
    b = _standby(fake, clock, tmp_path)

    async def interval():
        for _ in range(3):
            await b.check()
        b.report()

    fake.cut()
    await interval()
    await interval()
    assert len(_levels(caplog, "WARNING")) == 1
    fake.heal()
    await interval()
    fake.cut()
    await interval()
    assert len(_levels(caplog, "WARNING")) == 2
    fake.heal()
    await b.check()                                     # one good read is not a quiet interval
    fake.cut()
    await interval()
    assert len(_levels(caplog, "WARNING")) == 2


async def test_it_says_once_whom_it_is_standing_by_for(tmp_path, caplog):
    caplog.set_level("INFO", logger="soc_copilot")
    fake, clock = FakeLeaseIndex(), Clock()
    a, b, c = _held_by(fake, clock), _standby(fake, clock, tmp_path), manager(fake, "host-c", clock=clock)
    for _ in range(3):
        await b.check()
    [line] = _levels(caplog, "INFO")
    assert "host-a" in line and a.token[:8] in line and ALERTS in line
    c.take_over(c.read())
    for _ in range(3):
        await b.check()
    assert len(_levels(caplog, "INFO")) == 2 and "host-c" in _levels(caplog, "INFO")[1]


@pytest.mark.parametrize("lease, during", [("released", "GET"), (None, "PUT")])
async def test_a_stop_is_honoured_between_requests(tmp_path, lease, during):
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    if lease:
        await _held_by(fake, clock).end_tenure("stop")
    _claim(b.history)
    fake.before(during, b.stop.set)                     # during the read, or while the index is created
    assert await b.check() is None
    assert b.history.watch_progress("A1")["phase"] == "started"
    assert fake.writes("host-b") == []
    sent = len(fake.requests)
    assert await b.check() is None and len(fake.requests) == sent


@pytest.mark.parametrize("step, method, trouble", [
    (f"reading the lease in {NAME}", "GET", lambda fake: fake.fail(403)),
    (f"checking the lease index {NAME}", "PUT", _index_gone_for_good),
])
@pytest.mark.parametrize("stopped", [False, True])
async def test_a_failure_promises_a_next_read_only_while_not_stopped(tmp_path, caplog, step, method, trouble, stopped):
    """After a stop no read follows: the standby stops and the process exits 0. So the line
    about a step that failed then says only what failed and why."""
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    if stopped:
        fake.before(method, b.stop.set)                 # the operator stops it while the request is out
    trouble(fake)
    assert await b.check() is None
    [line] = _levels(caplog, "WARNING")
    assert f"{step} failed" in line and "HTTP 403" in line
    assert ("next read" in line) is not stopped
    assert b.report().causes == (f"{step} (HTTP 403)",)  # noted for the report either way


async def test_a_standby_asks_through_a_worker_thread_and_keeps_the_ledger_on_the_loops(tmp_path, monkeypatch):
    fake, clock = FakeLeaseIndex(), Clock()
    b, c = _standby(fake, clock, tmp_path), _standby(fake, clock, tmp_path, "host-c")
    ledger = []
    for history in (b.history, c.history):
        monkeypatch.setattr(history, "interrupted_runs", lambda: ledger.append(threading.get_ident()) or [])
    assert (await b.check()).how == "created"
    await b.lease.end_tenure("stop")
    assert (await c.check()).how == "released"
    assert threading.get_ident() not in fake.threads
    assert ledger == [threading.get_ident()] * 2


async def test_an_unexpected_exception_is_a_failed_check_like_any_other(tmp_path, monkeypatch):
    fake, clock = FakeLeaseIndex(), Clock()
    b = _standby(fake, clock, tmp_path)
    monkeypatch.setattr(b.lease, "read", _raise(ValueError("surprise")))
    assert await b.check() is None
    assert b.report().causes == (f"reading the lease in {NAME} (ValueError)",)
