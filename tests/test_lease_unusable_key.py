"""A setting that no request can carry, most often the API key (no API, no sleep).

The keys are made up, and the one real connection stays on this machine.

    uv run pytest tests/test_lease_unusable_key.py -v
"""
import socket
import traceback

import httpx
import pytest

from soc_copilot import httpio
from soc_copilot.lease import LeaseError, LeaseIndex
from tests.fake_lease import URL, FakeLeaseIndex

NAME = FakeLeaseIndex.NAME

unusable_keys = pytest.mark.parametrize(
    "key", ["SECRET\n", "SECRET ", "SECRÉT"], ids=["newline", "space", "accent"],
)


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


@pytest.fixture
def listener():
    """A port that takes connections and never answers. httpx checks a header
    only when it is about to write it to a connection, so a MockTransport
    would let the newline and the space through."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield server


def _refusal(listener, key):
    """What a read with this key raises."""
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    with httpx.Client(timeout=1, trust_env=False) as client:       # no proxy in between
        with pytest.raises(LeaseError) as caught:
            LeaseIndex(url, key, NAME, client=client).read("x")
    return caught.value


def _heard(listener):
    """What its connections brought. The client has closed them all by now."""
    listener.setblocking(False)
    heard = b""
    while True:
        try:
            connection, _ = listener.accept()
        except BlockingIOError:                         # that was the last one
            return heard
        with connection:
            heard += connection.recv(4096)


@unusable_keys
def test_a_key_that_cannot_be_sent_is_not_an_outage(listener, key):
    error = _refusal(listener, key)
    assert (error.brief, error.outage) == ("unusable ELASTIC_API_KEY", False)
    assert NAME in str(error) and "ELASTIC_API_KEY" in str(error)
    assert _heard(listener) == b""                      # the cluster was never asked


@unusable_keys
def test_a_traceback_does_not_show_a_key_that_cannot_be_sent(listener, key):
    shown = "".join(traceback.format_exception(_refusal(listener, key)))
    assert "SECR" not in shown                          # httpx quotes the whole header
    assert "\\xc9" not in shown                         # Python quotes the odd character


@pytest.mark.parametrize("name, holder", [
    ("leases-\udcff", "host-a"), (NAME, "host-\udcff"),
], ids=["index name", "body"])
def test_a_setting_that_is_not_utf8_is_a_lease_error(name, holder):
    """Python keeps the odd byte of such an environment variable as a lone
    surrogate, and no request can carry one."""
    fake = FakeLeaseIndex()
    with pytest.raises(LeaseError) as caught:
        LeaseIndex(URL, "key", name, client=fake.client()).create("x", {"holder": holder})
    assert caught.value.outage is False
    assert fake.requests == []
