"""The lease module on its own (no API, no network, no sleep).

    uv run pytest tests/test_lease.py -v
"""
import asyncio
import dataclasses
import hashlib
import logging
import os
import threading
import time
from datetime import datetime

import httpx
import pytest

from soc_copilot import httpio
from soc_copilot.config import Settings
from soc_copilot.lease import (
    LeaseError,
    LeaseIndex,
    LeaseLost,
    LeaseManager,
    RenewerDied,
    Version,
    http_client,
    lease_id,
    settings_problem,
)
from tests.fake_lease import ALERTS, URL, VOICE, Clock, FakeLeaseIndex, manager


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


@pytest.mark.parametrize("minutes, asked", [
    (1, "RESUME_WINDOW_MINUTES must be 0 or at least 6"),
    (5, "RESUME_WINDOW_MINUTES must be 0 or at least 6"),
    (6, "LEASE_TTL_SECONDS must be under 180"),
])
def test_a_resume_window_no_ttl_fits_asks_for_another_window(minutes, asked):
    """A TTL under half of a window of five minutes or less is one the floor of 150 refuses."""
    problem = settings_problem(_cfg(RESUME_WINDOW_MINUTES=minutes), interval=60)
    assert asked in problem and "\n" not in problem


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
    fake = FakeLeaseIndex(auto_create=False)
    index = _index(fake)
    assert index.create("x", BODY) is None
    assert index.replace("x", BODY, Version(0, 1)) is None
    assert [method for _, method, _, _ in fake.requests] == ["PUT", "PUT"]     # both were asked, and refused with a 404
    assert NAME not in fake.mappings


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


def _noted(error: Exception, note: str) -> Exception:
    error.add_note(note)
    return error


@pytest.mark.parametrize("refusal", [
    UnicodeError("encoding with 'idna' codec failed (UnicodeError: label empty or too long)"),
    _noted(UnicodeError("label empty or too long"), "encoding with 'idna' codec failed"),
    UnicodeEncodeError("idna", "es..test", 3, 4, "label empty or too long"),
], ids=["UnicodeError", "UnicodeError with a note", "UnicodeEncodeError"])
def test_a_host_python_will_not_look_up_is_not_an_outage(refusal):
    """Python refuses a host name with an empty label, such as es..test, before it asks any
    resolver. Its idna codec says so in a UnicodeEncodeError, or in a plain UnicodeError that
    names the codec in its text or, as on Python 3.12, only in a note added to it, depending
    on the version, and none of them may pass for a key with a stray character in it."""
    def refuse(request):
        raise refusal

    client = httpx.Client(transport=httpx.MockTransport(refuse))
    with pytest.raises(LeaseError) as caught:
        LeaseIndex("http://es..test:9200", "key", NAME, client=client).read("x")
    assert (caught.value.brief, caught.value.outage) == ("unusable ELASTIC_URL", False)
    assert "ELASTIC_URL" in str(caught.value) and "ELASTIC_API_KEY" not in str(caught.value)


@pytest.mark.parametrize(
    "host", ["es..test", "a" * 64 + ".test"], ids=["empty label", "64 characters"],
)
def test_a_real_refused_host_names_the_url_and_not_the_key(host):
    """The same refusal from a real client, in whatever form this Python raises it. Nothing is
    sent and no resolver is asked: Python's idna codec refuses the name first."""
    with httpx.Client(timeout=1, trust_env=False) as client:       # no proxy in between
        with pytest.raises(LeaseError) as caught:
            LeaseIndex(f"http://{host}:9200", "key", NAME, client=client).read("x")
    assert (caught.value.brief, caught.value.outage) == ("unusable ELASTIC_URL", False)
    assert "ELASTIC_URL" in str(caught.value) and "ELASTIC_API_KEY" not in str(caught.value)


@pytest.mark.parametrize("refusal", [
    UnicodeError("encoding with 'idna' codec failed (UnicodeError: label empty or too long)"),
    _noted(UnicodeError("label empty or too long"), "encoding with 'idna' codec failed"),
    UnicodeEncodeError("idna", "proxy..test", 6, 7, "label empty or too long"),
], ids=["UnicodeError", "UnicodeError with a note", "UnicodeEncodeError"])
def test_a_refused_proxy_host_names_the_proxy_settings(refusal):
    """When ELASTIC_URL's own host is one Python looks up, the host it refused was a proxy's,
    from HTTP_PROXY, HTTPS_PROXY or ALL_PROXY, and the message must not send the operator to
    ELASTIC_URL or the key."""
    def refuse(request):
        raise refusal

    client = httpx.Client(transport=httpx.MockTransport(refuse))
    with pytest.raises(LeaseError) as caught:
        LeaseIndex("http://es.test:9200", "key", NAME, client=client).read("x")
    assert (caught.value.brief, caught.value.outage) == ("unusable proxy setting", False)
    message = str(caught.value)
    assert "HTTP_PROXY, HTTPS_PROXY or ALL_PROXY" in message
    assert "ELASTIC_URL" not in message and "ELASTIC_API_KEY" not in message


@pytest.fixture
def no_proxy_settings(monkeypatch):
    """Remove every variable that changes how httpx routes a request. urllib reads a name
    that ends in _proxy in any letter case, and drops HTTP_PROXY while REQUEST_METHOD is set."""
    for name in list(os.environ):
        if name.lower().endswith("_proxy") or name == "REQUEST_METHOD":
            monkeypatch.delenv(name)
    return monkeypatch


@pytest.mark.parametrize("variable, url", [
    ("HTTP_PROXY", "http://es.test:9200"),
    ("HTTPS_PROXY", "https://es.test:9200"),
    ("ALL_PROXY", "http://es.test:9200"),
    ("http_proxy", "http://es.test:9200"),
    ("HTTP_PROXY", "http://א1.test:9200"),
], ids=["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "lower-case http_proxy", "IDN in ELASTIC_URL"])
def test_a_real_refused_proxy_host_names_the_proxy_settings(no_proxy_settings, variable, url):
    """A real client that takes its proxy from the environment. Python refuses the proxy's
    host before it asks any resolver, so nothing is sent, and ELASTIC_URL's host is fine,
    even an international name, which the socket layer is handed in punycode."""
    no_proxy_settings.setenv(variable, "http://proxy..test:3128")
    with httpx.Client(timeout=1) as client:                  # trust_env, as http_client()
        with pytest.raises(LeaseError) as caught:
            LeaseIndex(url, "key", NAME, client=client).read("x")
    assert (caught.value.brief, caught.value.outage) == ("unusable proxy setting", False)
    message = str(caught.value)
    assert "or in their lower-case forms" in message
    assert "ELASTIC_URL" not in message and "ELASTIC_API_KEY" not in message


_LONG_A_LABEL = "xn--" + ("a" * 51 + "ß" * 6).encode("punycode").decode()   # 64 characters


@pytest.mark.parametrize("host", [
    "xn--idna-ea.test", "xn--zz.test", "xn--bcher-kva..example", _LONG_A_LABEL + ".test",
], ids=["codepoint refused", "invalid A-label", "empty label", "64-character A-label"])
def test_a_punycode_host_that_is_refused_names_the_url(host):
    """httpx decodes a punycode part of ELASTIC_URL's host with the idna package while it
    builds the request, and the socket layer refuses an A-label over 63 characters. Each is a
    bad ELASTIC_URL: not a key with a stray character, not a proxy, and not a traceback."""
    with httpx.Client(timeout=1, trust_env=False) as client:       # no proxy in between
        with pytest.raises(LeaseError) as caught:
            LeaseIndex(f"http://{host}:9200", "key", NAME, client=client).read("x")
    assert (caught.value.brief, caught.value.outage) == ("unusable ELASTIC_URL", False)
    assert "ELASTIC_URL" in str(caught.value) and "ELASTIC_API_KEY" not in str(caught.value)


def test_an_elastic_url_with_no_host_names_the_url(no_proxy_settings):
    """With ELASTIC_URL `http://` and a lease index named `/es..test`, the request reaches the
    socket layer with a host Python refuses, though ELASTIC_URL itself has none. The message
    must blame ELASTIC_URL, not a proxy that is not set."""
    with http_client() as client:
        with pytest.raises(LeaseError) as caught:
            LeaseIndex("http://", "key", "/es..test", client=client).read("x")
    assert (caught.value.brief, caught.value.outage) == ("unusable ELASTIC_URL", False)


def test_an_elastic_url_that_does_not_encode_is_still_a_lease_error():
    """A lone surrogate in ELASTIC_URL's path fails in a UnicodeEncodeError while httpx builds
    the request. The check of ELASTIC_URL's host parses that URL too, and must not raise in
    its turn: the start ends in a LeaseError, not a traceback."""
    with httpx.Client(timeout=1, trust_env=False) as client:
        with pytest.raises(LeaseError) as caught:
            LeaseIndex("http://es.test:9200/\ud800", "key", NAME, client=client).read("x")
    assert caught.value.outage is False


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


def test_a_404_that_is_not_elasticsearch_is_a_lease_error():
    """Elasticsearch's own 404s are JSON objects: `found: false` for a missing document, and an
    error for a missing index. A proxy's 404 page is neither, and must not read as no lease."""
    fake = FakeLeaseIndex(auto_create=False)
    index = _index(fake)
    assert index.read("x") is None                      # no index yet
    assert index.create("x", BODY) is None              # and none may be created by the write
    index.ensure()
    assert index.read("x") is None                      # no document
    fake.fail(404, foreign=True)
    for call in (index.ensure, lambda: index.read("x"), lambda: index.create("x", BODY),
                 lambda: index.replace("x", BODY, Version(0, 1))):
        with pytest.raises(LeaseError) as caught:
            call()
        assert (caught.value.brief, caught.value.outage) == ("not an Elasticsearch answer", False)
        assert "ELASTIC_URL" in str(caught.value) and "Not Found" in str(caught.value)


def test_every_request_is_retried_once_and_has_twenty_seconds():
    fake = FakeLeaseIndex()
    fake.fail(503, times=1)
    assert _index(fake).read("x") is None
    assert len(fake.requests) == 2
    assert http_client().timeout == httpx.Timeout(20.0)


def test_the_lease_client_keeps_no_cookies():
    """A cookie a proxy sets would go back with every later request, and one with a character
    outside ASCII makes each of them fail to build, with an error that blames the key."""
    client = http_client()
    asked = httpx.Request("GET", f"{URL}/{NAME}/_doc/x")
    client.cookies.extract_cookies(httpx.Response(200, headers={"Set-Cookie": "proxy=1; Path=/"}, request=asked))
    assert len(client.cookies) == 0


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
    assert [method for _, method, _, _ in fake.requests] == ["PUT", "GET", "PUT"]
    assert len(fake._accepted) == 1                     # its second write was refused, and that is fine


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


async def test_a_404_that_is_not_elasticsearch_never_costs_the_lease():
    """Read as a deleted lease, a proxy's 404 page would end a live tenure."""
    fake, _, a, _ = _pair()
    a.create()
    fake.fail(404, foreign=True)
    with pytest.raises(LeaseError) as caught:
        await a.hold_check()
    assert caught.value.brief == "not an Elasticsearch answer" and a.held
    fake.heal()
    await a.hold_check()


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


async def test_a_release_that_landed_never_says_the_lease_will_lapse(caplog):
    """The try on the version read can be refused because that very try landed with its answer
    lost. One more read says so by the token: the lease is released, and nothing lapses."""
    fake, _, a, _ = _pair()
    a.create()
    fake.lose_answers(2)
    with pytest.raises(LeaseError):
        await a.hold_check()                            # the renewal landed, and both its answers were lost
    assert a.held and fake.version() != tuple(a.tenure.version)
    sent = len(fake.requests)
    fake.before("GET", fake.lose_answers)               # the try after the read lands, and its answer is lost
    await a.end_tenure("stop")
    asked = [(method, body.get("released")) for _, method, _, body in fake.requests[sent:]]
    # refused on the old version, read as ours, landed and its replay refused, and read as released
    assert asked == [("PUT", True), ("GET", None), ("PUT", True), ("PUT", True), ("GET", None)]
    assert (fake.lease()["released"], fake.lease()["released_reason"]) == (True, "stop")
    assert a.tenure.released is True and a.tenure.lost is None
    assert len(fake.writes()) == 3                      # the create, the renewal and the release
    assert not [line for line in _levels(caplog, "WARNING") if "lapse" in line]


async def test_a_release_overtaken_on_its_last_try_leaves_the_new_holder_alone(caplog):
    """The same read can show that another watcher took the lease in between. Then it is that
    watcher's lease, so it is left alone, and it does not lapse."""
    fake, _, a, _ = _pair()
    a.create()
    fake.touch()                                        # an earlier renewal landed and its answer was lost

    def host_b_takes_it():
        fake.plant(fake.lease() | {"holder": "host-b", "token": "other"})

    fake.before("GET", lambda: fake.before("PUT", host_b_takes_it))   # after the read, before the try on the version read
    sent = len(fake.requests)
    await a.end_tenure("stop")
    assert (fake.lease()["holder"], fake.lease()["released"]) == ("host-b", False)
    assert len(fake.writes()) == 1                      # the create: nothing was written over host-b's lease
    assert not [line for line in _levels(caplog, "WARNING") if "lapse" in line]
    assert (a.tenure.lost, a.tenure.released) == ("host-b has it now", False)
    asked = [(method, body.get("released")) for _, method, _, body in fake.requests[sent:]]
    # refused on the old version, read as ours, refused again, and read as host-b's
    assert asked == [("PUT", True), ("GET", None), ("PUT", True), ("GET", None)]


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


# --- the renewer and the stall rule ------------------------------------------


def test_it_renews_every_third_of_the_ttl_on_the_tenures_own_schedule(caplog):
    caplog.set_level("INFO", logger="soc_copilot")
    fake, clock, a, _ = _pair()
    a.create()
    clock.advance(100)
    assert a.renewer_pass(a.tenure) == 100 and len(fake.writes()) == 2
    clock.advance(100)
    fake.before("PUT", lambda: clock.advance(30))       # a slow renewal
    assert a.renewer_pass(a.tenure) == 70               # delays the next one, shifts nothing
    assert caplog.records == []                         # and nobody hears about it


def test_a_failed_renewal_is_retried_soon_and_warns_once_per_ttl(caplog):
    caplog.set_level("INFO", logger="soc_copilot")
    fake, clock, a, _ = _pair()
    a.create()
    fake.fail(503)
    for _ in range(61):                                 # five minutes and five seconds
        assert a.renewer_pass(a.tenure) == 5
        clock.advance(5)
    assert len(_levels(caplog, "WARNING")) == 2
    fake.heal()
    assert a.renewer_pass(a.tenure) == 95               # back on schedule
    a.renewer_pass(a.tenure)
    assert len(_levels(caplog, "INFO")) == 1
    fake.fail(503)
    a.renewer_pass(a.tenure)
    assert len(_levels(caplog, "WARNING")) == 3         # a new outage is news again


def test_the_first_failed_stall_release_is_said_even_right_after_a_renewal_warned(caplog):
    """Otherwise the ERROR's "for a standby to take over" can stand alone for a TTL while the
    release keeps failing, with no line to say that no standby can take over yet."""
    fake, clock = FakeLeaseIndex(), Clock()
    a = manager(fake, clock=clock, ttl=150, stall=300)
    a.create()
    fake.fail(503, writes_only=True)
    clock.advance(290)
    assert a.renewer_pass(a.tenure) == 5                # a renewal fails, and says so
    clock.advance(10)
    assert a.renewer_pass(a.tenure) == 5                # the loop has stalled, and the release fails
    [renewal, release] = _levels(caplog, "WARNING")
    assert "Could not renew the lease" in renewal and "Could not release the lease" in release


def test_it_wakes_the_moment_the_stall_limit_is_due():
    fake, clock = FakeLeaseIndex(), Clock()
    a = manager(fake, clock=clock, ttl=300, stall=650)
    a.create()
    clock.advance(600)
    assert a.renewer_pass(a.tenure) == 50
    fake.fail(503)
    clock.advance(48)
    assert a.renewer_pass(a.tenure) == 2                # a retry does not sleep past it either


async def test_a_loop_without_progress_loses_the_lease(caplog):
    fake, clock, a, _ = _pair()
    a.create()
    clock.advance(3600)
    assert a.renewer_pass(a.tenure) is None
    assert (fake.lease()["released"], fake.lease()["released_reason"]) == (True, "stall")
    assert len(fake.writes()) == 2 and not a.held
    [line] = _levels(caplog, "ERROR")
    assert "3600" in line and _levels(caplog, "WARNING") == []
    with pytest.raises(LeaseLost, match="nothing was delivered"):
        await a.fence("nothing was delivered")
    assert len(fake.writes()) == 2


async def test_a_stall_release_is_retried_and_never_followed_by_a_renewal(caplog):
    fake, clock, a, _ = _pair()
    a.create()
    clock.advance(3600)
    fake.fail(503, writes_only=True)
    for _ in range(2):
        assert a.renewer_pass(a.tenure) == 5
    a.stamp()                                           # the loop moves again, too late
    with pytest.raises(LeaseLost):
        await a.hold_check()
    assert a.renewer_pass(a.tenure) == 5
    fake.heal()
    assert a.renewer_pass(a.tenure) is None
    assert [w["released"] for w in fake.writes()] == [False, True]
    assert len(_levels(caplog, "ERROR")) == 1


@pytest.mark.parametrize("change", [lambda fake, b: b.take_over(b.read()), lambda fake, b: fake.drop_index()])
def test_a_stall_release_stops_at_a_lease_that_is_not_its_own(change):
    fake, clock, a, b = _pair()
    a.create()
    clock.advance(3600)
    fake.fail(503, writes_only=True)
    a.renewer_pass(a.tenure)
    fake.heal()
    change(fake, b)
    there = fake.lease()
    assert a.renewer_pass(a.tenure) is None
    assert fake.lease() == there


async def test_a_failed_stall_release_is_finished_when_the_loop_comes_back():
    fake, clock, a, _ = _pair()
    a.create()
    clock.advance(3600)
    fake.fail(503, writes_only=True)
    a.renewer_pass(a.tenure)
    fake.heal()
    await a.end_tenure("stop")
    assert fake.lease()["released_reason"] == "stall"   # why it let go, not how the loop ended


async def test_an_outage_longer_than_the_stall_limit_is_not_a_stall():
    fake, clock, a, _ = _pair()
    a.create()
    fake.cut()
    for _ in range(2):
        clock.advance(2000)
        with pytest.raises(LeaseError):
            await a.hold_check()                        # the loop is alive, only its renewals fail
    assert a.renewer_pass(a.tenure) == 5 and a.held


async def test_a_fence_counts_as_progress_until_its_write_has_landed():
    fake, clock = FakeLeaseIndex(), Clock()
    a = manager(fake, clock=clock, ttl=150, stall=300)
    a.create()
    clock.advance(299)
    fake.before("PUT", lambda: clock.advance(100))      # a slow renewal
    await a.fence("nothing was delivered")
    clock.advance(250)                                  # 350 s after the fence began, 250 s after it passed
    assert a.renewer_pass(a.tenure) is not None and a.held


@pytest.mark.parametrize("check", ["hold_check", "fence"])
async def test_a_check_stamps_before_its_request_can_wait_for_the_lock(check):
    """The renewer may take the lock ahead of a check's worker. It must find the loop alive
    then, or it gives the lease up under an alert whose verdict is already paid for."""
    fake, clock = FakeLeaseIndex(), Clock()
    a = manager(fake, clock=clock)
    a.create()
    clock.advance(a.stall)                              # a model call as long as the stall limit
    confirm, passes = a._confirm, []

    def renewer_first(*args):
        passes.append(a.renewer_pass(a.tenure))         # the pass that got the lock first
        confirm(*args)

    a._confirm = renewer_first
    await (a.hold_check() if check == "hold_check" else a.fence("nothing was delivered"))
    assert passes != [None] and a.held
    assert [w["released"] for w in fake.writes()] == [False] * 3


async def test_a_stall_is_judged_only_between_requests():
    """Judged while a fence's write is still out, the stall could release the lease right behind that fence."""
    fake, clock = FakeLeaseIndex(), Clock()
    a = manager(fake, clock=clock, ttl=150, stall=300)
    a.create()
    renewer = threading.Thread(target=a.renewer_pass, args=(a.tenure,))

    def trickle():
        clock.advance(300)                              # the limit is reached while the write is out
        renewer.start()
        renewer.join(0.2)                               # time enough to look at the stamp too early

    fake.before("PUT", trickle)
    await a.fence("nothing was delivered")
    renewer.join(5)
    assert a.held and [w["released"] for w in fake.writes()] == [False] * 3


def test_a_renewer_that_finds_the_lease_gone_says_who_has_it(caplog):
    fake, _, a, b = _pair()
    a.create()
    b.take_over(b.read())
    for _ in range(2):
        assert a.renewer_pass(a.tenure) is None and not a.held
    [line] = _levels(caplog, "WARNING")
    assert "host-b" in line


async def test_nothing_renews_a_tenure_that_has_ended():
    fake, _, a, _ = _pair()
    a.create()
    fake.fail(503)
    await a.end_tenure("stop")                          # the release did not land, so the lease must lapse
    fake.heal()
    sent = len(fake.requests)
    assert a.renewer_pass(a.tenure) is None
    with pytest.raises(LeaseLost):
        await a.fence("nothing was delivered")
    assert len(fake.requests) == sent


async def test_a_tenure_ends_at_once_even_while_a_renewal_is_out():
    """The release has to wait for that renewal's answer, and the renewer must not go on meanwhile."""
    fake, _, a, _ = _pair()
    a.create()
    arrived, go = threading.Event(), threading.Event()
    fake.before("PUT", lambda: (arrived.set(), go.wait(5)))
    renewal = asyncio.create_task(asyncio.to_thread(a.renewer_pass, a.tenure))
    await asyncio.to_thread(arrived.wait, 5)
    ending = asyncio.create_task(a.end_tenure("stop"))
    await asyncio.sleep(0)                              # one turn of the loop, and no answer yet
    ended = a.tenure.ended.is_set()
    go.set()
    await asyncio.gather(renewal, ending)
    assert ended and [w["released"] for w in fake.writes()] == [False, False, True]


async def test_nothing_renews_a_tenure_that_ended_while_its_renewal_was_out():
    """That renewal can be refused although it landed: its answer was lost, and the replay is
    refused because of it. Settled as if the tenure were still held, it would read the lease and
    renew it once more after the end, while the release waits for the lock behind them."""
    fake, _, a, _ = _pair()
    a.create()
    arrived, go = threading.Event(), threading.Event()
    fake.before("PUT", lambda: (arrived.set(), go.wait(5)))
    fake.lose_answers()                                 # the renewal lands and only its answer is lost
    renewal = asyncio.create_task(asyncio.to_thread(a.renewer_pass, a.tenure))
    await asyncio.to_thread(arrived.wait, 5)
    ending = asyncio.create_task(a.end_tenure("stop"))
    await asyncio.sleep(0)                              # the tenure has ended; its release waits for the lock
    assert a.tenure.ended.is_set()
    go.set()
    await asyncio.gather(renewal, ending)
    assert (fake.lease()["released"], fake.lease()["released_reason"]) == (True, "stop")
    # the create, the renewal that was out, and the release: no renewal after the end
    assert [w["released"] for w in fake.writes()] == [False, False, True]
    asked = [(method, body.get("released")) for _, method, _, body in fake.requests]
    # the renewal's replay is refused and left alone: the only read is the release's own
    assert asked == [("PUT", False), ("PUT", False), ("PUT", False), ("PUT", True), ("GET", None), ("PUT", True)]


async def test_nothing_renews_a_tenure_that_ended_while_its_lease_was_read():
    """The end can also land while that read is out. The write on the version read comes after
    the end then, so it is left to the release as well."""
    fake, _, a, _ = _pair()
    a.create()
    fake.touch()                                        # an earlier renewal landed and its answer was lost
    fake.before("GET", lambda: a.tenure.end("stop"))    # end_tenure lands while the renewer reads the lease
    assert a.renewer_pass(a.tenure) is None
    await a.end_tenure("stop")
    assert (fake.lease()["released"], fake.lease()["released_reason"]) == (True, "stop")
    # the create and the release: the renewal refused before the end is not written again after it
    assert [w["released"] for w in fake.writes()] == [False, True]


def test_no_exception_ends_the_renewer(caplog):
    waits = []

    def wait(event, seconds):
        waits.append(seconds)
        return len(waits) > 3

    fake = FakeLeaseIndex()
    a = manager(fake, clock=Clock(), wait=wait)
    a.create()
    fake.before("PUT", _boom)
    a.run_renewer(a.tenure)
    assert waits == [100, 5, 100, 100]
    assert len(fake.writes()) == 3 and "boom" in caplog.text


def test_a_loop_that_never_moves_again_loses_the_lease_on_time():
    """The renewer's whole life. Nothing it does itself may count as the loop's progress."""
    fake, clock, waits = FakeLeaseIndex(), Clock(), []

    def wait(event, seconds):
        waits.append(seconds)
        assert len(waits) <= 36, "the stall limit has passed"
        clock.advance(seconds)
        return event.is_set()

    a = manager(fake, clock=clock, wait=wait)
    a.create()
    a.run_renewer(a.tenure)
    assert waits == [100] * 36 and fake.lease()["released_reason"] == "stall"
    assert [w["released"] for w in fake.writes()] == [False] * 36 + [True]


async def test_left_alone_the_thread_renews_after_a_third_of_the_ttl():
    """Waits a third of a second for real. The other renewer tests bring their own clock and wait."""
    fake, renewed = FakeLeaseIndex(), threading.Event()
    a = LeaseManager(_index(fake), alerts_index=ALERTS, holder="host-a", ttl=1, stall=3600, say=VOICE)
    began = time.monotonic()
    a.create()
    fake.before("PUT", renewed.set)
    a.start_tenure()
    assert renewed.wait(5) and time.monotonic() - began > 0.3
    assert a.clock is time.monotonic                    # a wall clock can be set forward and end a live lease
    await a.end_tenure("stop")


async def test_the_renewer_is_a_daemon_that_ends_with_its_tenure():
    _, _, a, _ = _pair()
    a.create()
    a.start_tenure()
    thread = a.tenure.thread
    running = thread.is_alive()
    await a.end_tenure("stop")
    thread.join(5)
    assert running and not thread.is_alive() and thread.daemon


async def test_a_dead_renewer_is_found_by_the_next_hold_check():
    fake, _, a, _ = _pair()
    a.create()
    a.run_renewer = lambda tenure: None                 # ends at once, with its tenure still open
    a.start_tenure()
    a.tenure.thread.join(5)
    await a.fence("nothing was delivered")              # the alert in flight may finish
    fake.cut()                                          # looked for first: a silent cluster does not hide it
    with pytest.raises(RenewerDied):
        await a.hold_check()
    assert a.held                                       # whoever catches this still has to release


@pytest.mark.parametrize("ending", ["taken over", "given up", "ended"])
async def test_a_renewer_with_a_reason_to_end_is_not_a_dead_one(ending):
    fake, clock = FakeLeaseIndex(), Clock()
    a = manager(fake, clock=clock, stall=0 if ending == "given up" else 3600)
    a.create()
    if ending == "taken over":
        b = manager(fake, "host-b", clock=clock)
        b.take_over(b.read())
    a.run_renewer = a.renewer_pass                      # one pass, then the thread is gone
    a.start_tenure()
    a.tenure.thread.join(5)
    if ending == "ended":
        await a.end_tenure("stop")
    with pytest.raises(LeaseLost):                      # the loop stands by; it does not exit 2
        await a.hold_check()


async def test_a_renewer_that_ends_while_the_check_looks_is_not_a_dead_one():
    _, _, a, _ = _pair()
    a.create()

    class Ending:
        def is_alive(self):
            a.tenure.lost = "host-b has it now"         # it sets its flag, and then it ends
            return False

    a.tenure.thread = Ending()
    with pytest.raises(LeaseLost):
        await a.hold_check()


async def test_a_renewer_that_cannot_start_counts_as_dead(monkeypatch, caplog):
    _, _, a, _ = _pair()
    a.create()

    def no_threads(self):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", no_threads)
        a.start_tenure()
    assert len(_levels(caplog, "ERROR")) == 1
    with pytest.raises(RenewerDied):
        await a.hold_check()
