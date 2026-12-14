"""The lease that lets several watchers share one alert queue.

Two `--watch` instances polling one alerts index both pick up the same
open alert. Both pay for the model call, both push a results row, and
both offer the alert to the case and notify policies, so one alert can
open two TheHive alerts and send two pages. Nothing in the queue itself
hands an alert to just one of them.

With `--lease`, one watcher at a time works the queue. It holds the
queue's lease, one small record in Elasticsearch, while the others stand
by, and one of them takes the lease over when the holder dies, stops or
hangs. The queue then has failover, and a second watcher started by
mistake only stands by. There is no extra throughput, because only the
holder works. Every watcher of the queue has to run with `--lease`. One
started without it ignores the lease and works the queue alongside the
holder.

The design and its reasons are in docs/design/operations.md.
"""
import hashlib
from typing import NamedTuple

import httpx

from . import httpio
from .config import Settings

# The least LEASE_TTL_SECONDS may be. One lease request can take about 41
# seconds: a 20 second timeout, httpio's one retry and its 1 second
# backoff. The holder renews every third of the TTL and tries a failed
# renewal again a few seconds later, so at 150 it can lose a whole renewal
# and still renew in time: 50 + 41 + a few + 41 seconds.
#
# The same floor covers the fences, the renewals that confirm the lease
# just before an effect. A standby may take the lease a full TTL after a
# fence was sent, so the effect it guards has to be over by then. For the
# push that is up to three requests, about 123 seconds: the fence, the
# search for a row the interrupted run already pushed, and the push
# itself. For the status write it is two, about 82.
MIN_TTL_SECONDS = 150


def settings_problem(cfg: Settings, *, interval: int) -> str | None:
    """The first rule these settings break, as one line that names the
    setting, its value and the limit, or None when they fit together.

    `interval` is the poll interval in seconds. Most of these mistakes
    would otherwise show only when a watcher crashes or a request is slow,
    with nobody watching, so the time to ask is at startup.
    """
    index = cfg.ELASTIC_LEASE_INDEX
    if not index.strip():
        return f"ELASTIC_LEASE_INDEX must not be blank, got {index!r}"
    # Each of these holds data of its own, and the lease is one record
    # overwritten in place. Only the spelling is compared, so an alias of
    # one of them still gets through.
    for other in ("ELASTIC_ALERTS_INDEX", "ELASTIC_RESULTS_INDEX",
                  "ELASTIC_EVENTS_INDEX", "ELASTIC_MEMORY_INDEX"):
        if index == getattr(cfg, other):
            return (
                f"ELASTIC_LEASE_INDEX must differ from {other}, "
                f"got {index!r} for both"
            )

    ttl = cfg.LEASE_TTL_SECONDS
    if ttl < MIN_TTL_SECONDS:
        return f"LEASE_TTL_SECONDS must be at least {MIN_TTL_SECONDS}, got {ttl}"

    # Both limits keep the stall rule well clear of ordinary silence: a
    # loop that is only sleeping between cycles must never be taken for a
    # stalled one.
    stall = cfg.LEASE_STALL_SECONDS
    if stall < 2 * ttl:
        return (
            f"LEASE_STALL_SECONDS must be at least {2 * ttl} "
            f"(twice LEASE_TTL_SECONDS={ttl}), got {stall}"
        )
    if stall < 2 * interval:
        return (
            f"LEASE_STALL_SECONDS must be at least {2 * interval} "
            f"(twice the poll interval of {interval}), got {stall}"
        )

    # A watcher restarted after a crash waits out its predecessor's lease,
    # a full TTL, before it works again, and it must still be inside the
    # resume window when it gets back to the interrupted alert. With
    # resuming off there is no window to miss.
    window = cfg.RESUME_WINDOW_MINUTES * 60
    if window > 0 and 2 * ttl >= window:
        return (
            f"LEASE_TTL_SECONDS must be under {window // 2} (half of "
            f"RESUME_WINDOW_MINUTES={cfg.RESUME_WINDOW_MINUTES}, in seconds), "
            f"got {ttl}"
        )
    return None


# --- the requests -----------------------------------------------------------

# The timeout MIN_TTL_SECONDS is worked out from. A longer one here needs a
# longer TTL there.
_TIMEOUT_SECONDS = 20.0

# Strict, so that nothing but leases gets into the index. The two dates are
# for people: no decision reads them, because the clocks of two machines
# need not agree.
_MAPPING = {
    "mappings": {
        "dynamic": "strict",
        "properties": {
            "holder": {"type": "keyword"},
            "token": {"type": "keyword"},
            "released": {"type": "boolean"},
            "released_reason": {"type": "keyword"},
            "alerts_index": {"type": "keyword"},
            "acquired_at": {"type": "date"},
            "renewed_at": {"type": "date"},
        },
    }
}


class LeaseError(RuntimeError):
    """A lease request that got no answer leasing can use.

    The message is for the log, because it quotes whatever came back.
    `brief` is the few words that may go on a page.

    `outage` is True when the cluster is down or overloaded, which passes.
    A watcher that is just starting stands by through an outage and exits on
    anything else, because a wrong URL or a missing privilege stays wrong
    however long it waits.
    """

    def __init__(self, message: str, *, brief: str, outage: bool) -> None:
        super().__init__(message)
        self.brief = brief
        self.outage = outage


class Version(NamedTuple):
    """Which write of a document this is.

    Every write gets a version of its own, and a write that names one goes
    through only while the document is still on it. When two standbys go
    for the same lapsed lease, that lets one of them in and refuses the
    other.
    """

    seq_no: int
    primary_term: int


class LeaseDoc(NamedTuple):
    """A lease as it was read.

    The token says whose it is. The holder's name cannot, because two
    processes may run under one name. Both are None when the document does
    not read as a lease.
    """

    version: Version
    holder: str | None
    token: str | None
    released: bool
    reason: str | None


def lease_id(alerts_index: str) -> str:
    """The id of one queue's lease. Each queue has its own, so several can
    share a lease index without holding each other up.

    It is a hash, so whatever the setting holds is safe in a URL. Only the
    spelling counts: a watcher that reaches the same queue through an alias
    gets a different lease and works the queue alongside the holder.
    """
    return hashlib.sha256(alerts_index.encode()).hexdigest()


def http_client() -> httpx.Client:
    """A client for all of one watcher's lease requests. It carries the
    timeout itself, because `request_sync` ignores its own when it is handed
    a client."""
    return httpx.Client(timeout=_TIMEOUT_SECONDS)


class LeaseIndex:
    """The requests on the lease index, and what their answers mean.

    It decides nothing about who may hold a lease. It turns every answer
    into a document, a version, None or a `LeaseError`. Losing a race to
    another watcher is an everyday answer here and reads as None, where the
    alert source (soc_copilot/elastic.py) makes the same RuntimeError of
    every refusal. That is why leasing sends its own requests.

    None from a write does not prove that nothing was written. Every request
    may be sent twice, and when the first try landed and only its answer was
    lost, the second is refused because of it. So the caller reads the lease
    after a None, and the token tells whose it is.

    A request can block for about 41 seconds, so none of this may run on the
    event loop's thread.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        name: str,
        client: httpx.Client | None = None,
    ) -> None:
        self.name = name
        self._base_url = base_url.rstrip("/")
        self._headers = {"Authorization": f"ApiKey {api_key}"}
        self._client = client

    def ensure(self) -> None:
        """Create the index if it is missing.

        Unlike the shared memory's, the mapping of an index that is already
        there is not checked, and neither is one that another watcher has
        just created. Leases are read by id and never searched, so leasing
        works on an index that a stray write created, too. `probe` finds out
        whether it takes the writes.
        """
        answer = self._send("GET", "/_mapping", expected=(404,))
        if answer.status_code == 404:
            answer = self._send("PUT", "", expected=(400,), json=_MAPPING)
            if answer.status_code == 400:
                # Another watcher created it between our GET and our PUT.
                if "resource_already_exists" in answer.text:
                    return
                raise self._refused(answer)
        self._body(answer)  # a login page with a 200 raises here

    def read(self, doc_id: str) -> LeaseDoc | None:
        """The lease, or None when there is none.

        A document that does not read as a lease is no error. It comes back
        without a holder, so a standby waits it out like any lease that is
        not its own and then writes over it. Raising would leave the queue
        unworked until somebody repaired the document by hand.
        """
        answer = self._send("GET", f"/_doc/{doc_id}", expected=(404,))
        if answer.status_code == 404:
            return None
        version, body = self._document(answer)
        source = body.get("_source")
        if not isinstance(source, dict):
            source = {}
        holder, token = source.get("holder"), source.get("token")
        released, reason = source.get("released"), source.get("released_reason")
        if not (
            isinstance(holder, str)
            and isinstance(token, str)
            and isinstance(released, bool)
        ):
            return LeaseDoc(version, None, None, False, None)
        if not isinstance(reason, str):
            reason = None
        return LeaseDoc(version, holder, token, released, reason)

    def create(self, doc_id: str, body: dict) -> Version | None:
        """Write the document where there is none, and return its version.
        None when there is one already, or no index to write to."""
        return self._write(f"/_create/{doc_id}", body)

    def replace(
        self, doc_id: str, body: dict, version: Version
    ) -> Version | None:
        """Write over exactly this version, and return the new one. None
        when the document has moved on, or is gone."""
        return self._write(
            f"/_doc/{doc_id}",
            body,
            params={
                "if_seq_no": version.seq_no,
                "if_primary_term": version.primary_term,
            },
        )

    def probe(self, doc_id: str, body: dict) -> None:
        """Do once everything that holding a lease takes: write a document,
        read it, and write over the version read.

        That way a key that may not do all three is found out at startup,
        and not when the holder has died and the standby's first write is
        refused.
        """
        # This write has no condition, so there is no ordinary refusal of it.
        self._write(f"/_doc/{doc_id}", body, expected=())
        seen = self.read(doc_id)
        if seen is None:
            raise self._error(
                "the probe was gone right after it was written, so somebody "
                "has just deleted the index",
                brief="the probe was gone",
                outage=False,
            )
        # None is fine here. Another start of this instance wrote its probe
        # in between, and only a key that may write gets as far as losing
        # that race.
        self.replace(doc_id, body, seen.version)

    def _write(
        self,
        path: str,
        body: dict,
        *,
        expected: tuple[int, ...] = (404, 409),
        **kwargs,
    ) -> Version | None:
        """Write a document and return its version, or None for one of the
        `expected` refusals.

        A missing index answers `replace` with a 409 where a write may
        create an index, and with a 404 where it may not. Both say that the
        document is not there, so they read the same.
        """
        answer = self._send("PUT", path, expected=expected, json=body, **kwargs)
        if answer.status_code in expected:
            return None
        version, _ = self._document(answer)
        return version

    def _send(
        self,
        method: str,
        path: str,
        *,
        expected: tuple[int, ...] = (),
        **kwargs,
    ) -> httpx.Response:
        """Send one request and return its answer, which is a 2xx or one of
        the `expected` refusals. Anything else is a `LeaseError`."""
        try:
            return httpio.request_sync(
                method,
                f"{self._base_url}/{self.name}{path}",
                client=self._client,
                timeout=_TIMEOUT_SECONDS,
                replayable=True,
                headers=self._headers,
                **kwargs,
            )
        except httpx.HTTPStatusError as e:
            if e.response.status_code in expected:
                return e.response
            raise self._refused(e.response) from e
        except (httpx.InvalidURL, httpx.UnsupportedProtocol) as e:
            # Ahead of the general case, because the second of these is an
            # HTTPError too and waiting does not repair a URL.
            raise self._error(
                f"the URL built from ELASTIC_URL is not usable ({e})",
                brief="unusable ELASTIC_URL",
                outage=False,
            ) from e
        except (httpx.LocalProtocolError, UnicodeEncodeError):
            # The request never went out, so this says nothing about the
            # cluster, and waiting does not repair a key either. The key goes
            # into the only free-form header we send, and a newline at its end
            # makes that header invalid. The message only asks about the key,
            # because any setting that is not valid UTF-8 fails here too, on
            # its way into the URL or the body.
            #
            # httpx quotes the header it refuses, key and all. Its text stays
            # out of the message and out of the chain, because a logged
            # traceback prints both.
            raise self._error(
                "the request could not be built, so nothing was sent. Is there "
                "a stray character in ELASTIC_API_KEY, such as a newline at "
                "its end?",
                brief="unusable ELASTIC_API_KEY",
                outage=False,
            ) from None
        except httpx.HTTPError as e:
            # An answer httpx cannot decode ends up here too, without its
            # status. It counts as an outage all the same, because it may have
            # been a garbled 503.
            raise self._error(
                f"no answer to {method} /{self.name}{path} "
                f"({type(e).__name__}: {e})",
                brief="no answer",
                outage=True,
            ) from e

    def _body(self, answer: httpx.Response, *numbers: str) -> dict:
        """The JSON object in a 2xx, which has to have these `numbers` in it.

        A proxy or a login page answers 200 as well. Believing it would mean
        holding a lease that nobody has written down.
        """
        try:
            body = answer.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not all(
            isinstance(body.get(name), int) for name in numbers
        ):
            raise self._error(
                f"the answer to {_asked(answer)} is not Elasticsearch's. "
                f"Is ELASTIC_URL right? It starts: {answer.text[:200]}",
                brief="not an Elasticsearch answer",
                outage=False,
            )
        return body

    def _document(self, answer: httpx.Response) -> tuple[Version, dict]:
        """The version an answer gives for its document, and its body."""
        body = self._body(answer, "_seq_no", "_primary_term")
        return Version(body["_seq_no"], body["_primary_term"]), body

    def _refused(self, answer: httpx.Response) -> LeaseError:
        status = answer.status_code
        return self._error(
            f"HTTP {status} for {_asked(answer)}: {answer.text[:200]}",
            brief=f"HTTP {status}",
            # Overload and server errors pass by themselves.
            outage=status == 429 or answer.is_server_error,
        )

    def _error(self, what: str, *, brief: str, outage: bool) -> LeaseError:
        return LeaseError(
            f"lease index {self.name!r}: {what}", brief=brief, outage=outage
        )


def _asked(answer: httpx.Response) -> str:
    return f"{answer.request.method} {answer.request.url.path}"
