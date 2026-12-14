"""The lease module on its own (no API, no network, no sleep).

    uv run pytest tests/test_lease.py -v
"""
import asyncio
import dataclasses
import hashlib
import logging
import threading
from datetime import datetime

import httpx
import pytest

from soc_copilot import httpio
from soc_copilot.config import Settings
from soc_copilot.lease import (
    LeaseError,
    LeaseIndex,
    LeaseLost,
    Version,
    http_client,
    lease_id,
    settings_problem,
)
from tests.fake_lease import ALERTS, URL, Clock, FakeLeaseIndex, manager


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


# --- the settings rules ------------------------------------------------------


def _cfg(**over):
    return dataclasses.replace(Settings(), **over)


@pytest.mark.parametrize("over, interval, names", [
    ({"LEASE_TTL_SECONDS": 149}, 60, "LEASE_TTL_SECONDS"),
    ({"LEASE_STALL_SECONDS": 599}, 60, "LEASE_STALL_SECONDS"),
    ({}, 1801, "LEASE_STALL_SECONDS"),
    ({"LEASE_TTL_SECONDS": 900}, 60, "RESUME_WINDOW_MINUTES"),
    ({"ELASTIC_LEASE_INDEX": " "}, 60, "ELASTIC_LEASE_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_ALERTS_INDEX}, 60, "ELASTIC_ALERTS_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_RESULTS_INDEX}, 60, "ELASTIC_RESULTS_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_EVENTS_INDEX}, 60, "ELASTIC_EVENTS_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_MEMORY_INDEX}, 60, "ELASTIC_MEMORY_INDEX"),
])
def test_a_setting_that_would_break_the_lease_is_refused(over, interval, names):
    problem = settings_problem(_cfg(**over), interval=interval)
    assert names in problem and "\n" not in problem


@pytest.mark.parametrize("over, interval", [
    ({}, 60),
    ({"LEASE_TTL_SECONDS": 150, "LEASE_STALL_SECONDS": 300}, 150),
    ({"LEASE_TTL_SECONDS": 899}, 60),
    ({"LEASE_TTL_SECONDS": 1800, "RESUME_WINDOW_MINUTES": 0}, 60),
])
def test_settings_right_at_the_limits_are_accepted(over, interval):
    assert settings_problem(_cfg(**over), interval=interval) is None


# --- the stand-in, and the requests ------------------------------------------

NAME = FakeLeaseIndex.NAME
BODY = {
    "holder": "host-a", "token": "t", "released": False, "released_reason": None,
    "alerts_index": ALERTS, "acquired_at": "2026-12-13T00:00:00+00:00",
    "renewed_at": "2026-12-13T00:00:00+00:00",
}


def _index(fake, who="host-a"):
    return LeaseIndex(URL, "key", NAME, client=fake.client(who))


def _raw(fake, method, path, key="key", **kw):
    return fake.client().request(method, f"{URL}/{NAME}{path}", headers={"Authorization": f"ApiKey {key}"}, **kw)


@pytest.mark.parametrize("cluster, status", [
    ({}, 409), ({"auto_create": False}, 404), ({"may_create": False}, 403),
])
def test_the_stand_in_answers_a_conditional_write_to_a_missing_index(cluster, status):
    fake = FakeLeaseIndex(**cluster)
    answer = _raw(fake, "PUT", "/_doc/x?if_seq_no=3&if_primary_term=1", json=BODY)
    assert answer.status_code == status
    assert (NAME in fake.mappings) is (status == 409)
    if status == 409:
        assert "no document was found" in answer.text
        assert fake.mappings[NAME].get("dynamic") != "strict"


def test_the_stand_in_refuses_what_elasticsearch_would():
    fake = FakeLeaseIndex()
    _index(fake).ensure()
    assert _raw(fake, "PUT", "/_doc/x", json=BODY | {"surprise": 1}).status_code == 400
    assert _raw(fake, "PUT", "/_doc/x", json=BODY | {"renewed_at": "soon"}).status_code == 400
    assert _raw(fake, "PUT", "/_doc/x").status_code == 400                  # no body
    assert _raw(fake, "POST", "/_search", json={}).status_code == 400
    assert _raw(fake, "DELETE", "/_doc/x").status_code == 400
    assert fake.client().get(f"{URL}/{NAME}/_doc/x").status_code == 401


def test_the_stand_in_stops_a_loop_that_never_sleeps():
    """Left alone, it would fill the memory of the machine."""
    fake = FakeLeaseIndex()
    fake.FUSE = 3
    for _ in range(3):
        _index(fake).read("x")
    with pytest.raises(pytest.fail.Exception, match="never sleeps"):
        _index(fake).read("x")


def test_the_index_is_created_once_with_a_strict_mapping():
    fake = FakeLeaseIndex()
    _index(fake).ensure()
    _index(fake).ensure()
    assert [method for _, method, _, _ in fake.requests] == ["GET", "PUT", "GET"]
    assert fake.mappings[NAME]["dynamic"] == "strict"
    assert {k: v["type"] for k, v in fake.mappings[NAME]["properties"].items()} == {
        "holder": "keyword", "token": "keyword", "released": "boolean",
        "released_reason": "keyword", "alerts_index": "keyword",
        "acquired_at": "date", "renewed_at": "date",
    }


def test_losing_the_race_to_create_the_index_is_fine():
    fake = FakeLeaseIndex()
    fake.before("PUT", _index(fake, "host-b").ensure)
    _index(fake).ensure()
    assert fake.mappings[NAME]["dynamic"] == "strict"


def test_an_index_name_elasticsearch_refuses_is_an_error():
    fake = FakeLeaseIndex()
    fake.fail(400, writes_only=True)                    # what a name with capitals gets
    with pytest.raises(LeaseError) as caught:
        _index(fake).ensure()
    assert caught.value.outage is False


def test_writes_answer_with_the_version_or_none():
    fake = FakeLeaseIndex()
    index = _index(fake)
    assert index.read("x") is None                      # no index yet
    first = index.create("x", BODY)
    assert index.create("x", BODY) is None
    second = index.replace("x", BODY, first)
    assert second != first and index.read("x").version == second
    assert index.replace("x", BODY, first) is None      # stale
    assert index.replace("y", BODY, second) is None     # no such document
    assert index.read("y") is None


def test_a_write_refused_for_want_of_an_index_is_none_like_a_conflict():
    index = _index(FakeLeaseIndex(auto_create=False))
    assert index.create("x", BODY) is None
    assert index.replace("x", BODY, Version(0, 1)) is None


def test_a_read_returns_who_holds_it():
    fake = FakeLeaseIndex()
    fake.plant(BODY | {"released": True, "released_reason": "stall"})
    assert _index(fake).read(lease_id(ALERTS)) == (Version(0, 1), "host-a", "t", True, "stall")
    fake.plant(BODY | {"released_reason": 7})
    assert _index(fake).read(lease_id(ALERTS)) == (Version(1, 1), "host-a", "t", False, None)


@pytest.mark.parametrize("damage", [
    {"holder": 7}, {"holder": None}, {"token": None}, {"released": "no"}, {"released": None}, None,
])
def test_a_document_it_cannot_read_has_no_holder(damage):
    fake = FakeLeaseIndex()
    fake.plant(None if damage is None else BODY | {"released": True} | damage)
    assert _index(fake).read(lease_id(ALERTS)) == (Version(0, 1), None, None, False, None)


@pytest.mark.parametrize("status, outage", [
    (400, False), (401, False), (403, False), (429, True), (500, True), (503, True),
])
def test_any_other_answer_is_a_lease_error(status, outage):
    fake = FakeLeaseIndex()
    index = _index(fake)
    index.ensure()
    fake.fail(status)
    for call in (index.ensure, lambda: index.read("x"), lambda: index.create("x", BODY),
                 lambda: index.replace("x", BODY, Version(0, 1)), lambda: index.probe("probe-x", BODY)):
        with pytest.raises(LeaseError) as caught:
            call()
        assert (caught.value.brief, caught.value.outage) == (f"HTTP {status}", outage)
        assert NAME in str(caught.value) and "injected" in str(caught.value)


def test_no_answer_is_an_outage():
    fake = FakeLeaseIndex()
    fake.cut()
    with pytest.raises(LeaseError) as caught:
        _index(fake).read("x")
    assert (caught.value.brief, caught.value.outage) == ("no answer", True)


@pytest.mark.parametrize("url", ["es.test:9200", "ftp://es.test", "http://es.test:port"])
def test_a_url_httpx_cannot_use_is_not_an_outage(url):
    with pytest.raises(LeaseError) as caught:           # refused before anything is sent
        LeaseIndex(url, "key", NAME).read("x")
    assert caught.value.outage is False
    assert "ELASTIC_URL" in str(caught.value)


@pytest.mark.parametrize("answer", [
    {"text": "<html>log in</html>"}, {"json": {"found": True}}, {"json": [1]},
])
def test_a_200_that_is_not_elasticsearch_is_a_lease_error(answer):
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, **answer)))
    index = LeaseIndex(URL, "key", NAME, client=client)
    for call in (lambda: index.read("x"), lambda: index.create("x", BODY)):
        with pytest.raises(LeaseError) as caught:
            call()
        assert caught.value.outage is False


def test_every_request_is_retried_once_and_has_twenty_seconds():
    fake = FakeLeaseIndex()
    fake.fail(503, times=1)
    assert _index(fake).read("x") is None
    assert len(fake.requests) == 2
    assert http_client().timeout == httpx.Timeout(20.0)


def test_the_probe_writes_reads_and_renews():
    fake = FakeLeaseIndex()
    index = _index(fake)
    for _ in range(2):                                  # a restart overwrites its own probe
        index.probe("probe-1", BODY)
    assert [method for _, method, _, _ in fake.requests] == ["PUT", "GET", "PUT"] * 2
    assert "if_seq_no" not in fake.requests[0][2] and "if_seq_no" in fake.requests[2][2]
    assert fake.lease() is None                         # never taken for a lease


def test_a_probe_overtaken_by_another_passes():
    fake = FakeLeaseIndex()
    fake.before("GET", lambda: fake.touch("probe-1"))
    fake.before("GET", lambda: fake.before("PUT", lambda: fake.touch("probe-1")))
    _index(fake).probe("probe-1", BODY)


def test_a_probe_that_vanishes_is_an_error():
    fake = FakeLeaseIndex()
    fake.before("GET", fake.drop_index)
    with pytest.raises(LeaseError) as caught:
        _index(fake).probe("probe-1", BODY)
    assert caught.value.outage is False


# --- holding the lease -------------------------------------------------------


def _boom(*a, **k):
    raise ValueError("boom")


def _levels(caplog, level):
    return [r.getMessage() for r in caplog.records if r.levelname == level]


def _pair():
    fake, clock = FakeLeaseIndex(), Clock()
    return fake, clock, manager(fake, "host-a", clock=clock), manager(fake, "host-b", clock=clock)


def test_the_first_create_holds_the_lease():
    fake, _, a, b = _pair()
    assert a.create() is True and a.held
    assert b.create() is False and not b.held
    doc = fake.lease()
    assert (doc["holder"], doc["token"], doc["released"], doc["alerts_index"]) == ("host-a", a.token, False, ALERTS)
    assert a.token != b.token
    assert fake.requests[0][2] == f"/{NAME}/_create/{hashlib.sha256(ALERTS.encode()).hexdigest()}"


def test_the_startup_check_creates_a_strict_index_and_takes_no_lease():
    fake = FakeLeaseIndex(auto_create=False)
    for _ in range(2):                                  # a restart overwrites its own probe
        manager(fake, clock=Clock()).check_access()
    assert fake.mappings[NAME]["dynamic"] == "strict" and fake.lease() is None
    probes = {(path.split("?")[0], body["released"]) for _, method, path, body in fake.requests if method == "PUT" and "/_doc/" in path}
    assert len(probes) == 1 and all(released for _, released in probes)


async def test_it_records_when_it_was_taken_and_last_renewed():
    fake, _, a, _ = _pair()
    a.create()
    await a.hold_check()
    taken, renewed = fake.writes()
    assert renewed["acquired_at"] == taken["acquired_at"]
    times = [datetime.fromisoformat(t) for t in (taken["acquired_at"], taken["renewed_at"], renewed["renewed_at"])]
    assert times == sorted(times) and times[0].tzinfo is not None


def test_a_create_refused_with_nothing_there_is_an_error():
    a = manager(FakeLeaseIndex(auto_create=False), clock=Clock())
    with pytest.raises(LeaseError, match=NAME):
        a.create()
    assert not a.held


async def test_a_takeover_is_conditional_on_exactly_the_version_read():
    fake, _, a, b = _pair()
    a.create()
    seen = b.read()
    await a.hold_check()                                # a renewal lands first
    assert b.take_over(seen) is False and not b.held
    assert fake.lease()["holder"] == "host-a"
    assert b.take_over(b.read()) is True and b.held
    with pytest.raises(LeaseLost, match="host-b"):
        await a.hold_check()
    seen = b.read()
    fake.drop_index()
    assert a.take_over(seen) is False                   # nothing there to take over


async def test_a_lost_answer_is_settled_by_the_token():
    fake, _, a, b = _pair()
    fake.lose_answers()
    assert a.create() is True
    fake.lose_answers()
    await a.hold_check()
    assert len(fake.writes()) == 3                      # the check wrote once more on the version it adopted
    fake.lose_answers()
    await a.end_tenure("stop")
    assert fake.lease()["released"] is True and len(fake.writes()) == 4
    fake.lose_answers()
    assert b.take_over(b.read()) is True
    assert fake.lease()["holder"] == "host-b" and len(fake.writes()) == 5
    await b.hold_check()                                # on the version it read back
    assert len(fake.writes()) == 6


async def test_every_check_is_a_write_of_its_own():
    fake, _, a, _ = _pair()
    a.create()
    for _ in range(2):
        await a.hold_check()
    for _ in range(2):
        await a.fence("nothing was delivered")
    assert len(fake.writes()) == 5


async def test_a_fence_never_passes_on_an_earlier_write():
    fake, _, a, _ = _pair()
    a.create()
    fake.lose_answers(2)
    with pytest.raises(LeaseError):
        await a.hold_check()                            # it landed, and nobody told us
    assert len(fake.writes()) == 2
    fake.before("GET", lambda: fake.fail(503, writes_only=True))
    with pytest.raises(LeaseError):
        await a.fence("nothing was delivered")          # our token is there, but this fence wrote nothing
    assert a.held                                       # unconfirmed is not lost


async def test_a_renewal_refused_twice_is_an_error_not_a_loss():
    fake, _, a, _ = _pair()
    a.create()
    fake.before("PUT", fake.touch, times=2)
    with pytest.raises(LeaseError):
        await a.hold_check()
    assert a.held


@pytest.mark.parametrize("change", [
    {"holder": "host-b", "token": "other"}, {"token": "a twin's"}, {"released": True}, {"token": 7},
])
async def test_a_lease_that_is_not_ours_any_more_is_lost(change):
    fake, _, a, _ = _pair()
    a.create()
    fake.plant(fake.lease() | change)
    with pytest.raises(LeaseLost, match="nothing was delivered"):
        await a.fence("nothing was delivered")
    assert not a.held
    sent = len(fake.requests)
    with pytest.raises(LeaseLost) as caught:
        await a.hold_check()
    assert "None" not in str(caught.value)              # no alert was in flight, so nothing about one
    await a.end_tenure("stop")                          # a successor's lease is left alone
    assert len(fake.requests) == sent


async def test_a_deleted_lease_is_lost_and_its_auto_created_index_still_works():
    fake, _, a, b = _pair()
    b.ensure_index()
    a.create()
    fake.drop_index()
    with pytest.raises(LeaseLost):
        await a.hold_check()
    assert fake.mappings[NAME].get("dynamic") != "strict"
    b.ensure_index()
    assert b.create() is True
    await b.hold_check()


async def test_a_release_keeps_the_holder_and_says_why():
    fake, _, a, _ = _pair()
    a.create()
    held = fake.lease()
    await a.end_tenure("watchdog")
    let_go = fake.lease()
    assert (let_go["released"], let_go["released_reason"]) == (True, "watchdog")
    assert (let_go["holder"], let_go["token"]) == (held["holder"], held["token"])
    assert not a.held
    await a.end_tenure("error")                         # the outer finally calls it again
    assert fake.lease()["released_reason"] == "watchdog" and len(fake.writes()) == 2


async def test_a_release_goes_through_on_a_version_it_did_not_know():
    fake, _, a, _ = _pair()
    a.create()
    fake.touch()                                        # an earlier renewal landed and its answer was lost
    await a.end_tenure("stop")
    assert fake.lease()["released"] is True


@pytest.mark.parametrize("trouble", [
    lambda fake: fake.fail(503), lambda fake: fake.before("PUT", _boom),
    lambda fake: fake.before("PUT", fake.touch, times=2),               # refused twice
])
async def test_a_release_that_fails_warns_once_and_never_raises(caplog, trouble):
    fake, _, a, _ = _pair()
    a.create()
    trouble(fake)
    await a.end_tenure("stop")
    assert len(_levels(caplog, "WARNING")) == 1 and not a.held
    sent = len(fake.requests)
    await a.end_tenure("error")                         # one try per tenure
    assert len(fake.requests) == sent


async def test_the_lease_speaks_only_through_the_voice_it_was_given(caplog):
    """Library modules here never log; the shell is the one narrator (soc_copilot/logsetup.py)."""
    fake, said = FakeLeaseIndex(), []
    a = manager(fake, clock=Clock(), say=lambda level, text: said.append(level))
    a.create()
    fake.fail(503)
    await a.end_tenure("stop")
    assert said == [logging.WARNING] and caplog.records == []


async def test_the_loop_asks_through_a_worker_thread():
    """A request can take 41 s, and a blocked loop cannot hear a stop signal."""
    fake, _, a, _ = _pair()
    await asyncio.to_thread(a.create)
    await a.hold_check()
    await a.fence("nothing was delivered")
    await a.end_tenure("stop")
    assert len(fake.writes()) == 4 and threading.get_ident() not in fake.threads


async def test_ending_without_a_lease_asks_nothing():
    fake, _, a, _ = _pair()
    await a.end_tenure("error")
    assert fake.requests == []


async def test_ctrl_c_while_the_write_is_in_flight_still_releases():
    fake, _, a, _ = _pair()
    arrived, go = threading.Event(), threading.Event()
    fake.before("PUT", lambda: (arrived.set(), go.wait(5)))
    acquiring = asyncio.create_task(asyncio.to_thread(a.create))
    await asyncio.to_thread(arrived.wait, 5)
    acquiring.cancel()
    ending = asyncio.create_task(a.end_tenure("error"))
    early, _ = await asyncio.wait({ending}, timeout=0.2)
    go.set()
    await ending
    assert not early                                    # it waited for the write
    assert fake.lease()["released_reason"] == "error"


async def test_a_released_lease_can_be_taken_back_by_the_same_process():
    fake, _, a, _ = _pair()
    a.create()
    await a.end_tenure("stall")
    seen = a.read()
    fake.touch()
    assert a.take_over(seen) is False and not a.held    # refused, and its own token there is a released one
    assert a.take_over(a.read()) is True and a.held
    await a.hold_check()
    assert fake.lease()["released"] is False and fake.lease()["released_reason"] is None


def test_describe_names_everything_watchers_must_share():
    _, _, a, _ = _pair()
    for part in (NAME, lease_id(ALERTS)[:8], "300", "3600", "host-a", a.token[:8]):
        assert part in a.describe()
