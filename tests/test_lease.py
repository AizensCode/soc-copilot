"""The lease module on its own (no API, no network, no sleep).

    uv run pytest tests/test_lease.py -v
"""
import dataclasses

import httpx
import pytest

from soc_copilot import httpio
from soc_copilot.config import Settings
from soc_copilot.lease import (
    LeaseError,
    LeaseIndex,
    Version,
    http_client,
    lease_id,
    settings_problem,
)
from tests.fake_lease import ALERTS, URL, FakeLeaseIndex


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
