"""The lease that lets several watchers share one alert queue.

Two `--watch` instances polling one alerts index both pick up the same
open alert. Both pay for the model call, both push a results row, both
write the alert's status and both offer it to the case and notify
policies, so an escalation is paged twice. Only the case is spared,
because TheHive refuses a second alert with the same `sourceRef`
(docs/design/autonomy.md). Nothing in the queue itself hands an alert to
just one of them.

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
import asyncio
import hashlib
import logging
import threading
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from http.cookiejar import CookieJar, DefaultCookiePolicy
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
    if window > 0 and 2 * MIN_TTL_SECONDS >= window:
        # No TTL the floor allows fits, so asking for a shorter one would
        # only send the operator to the floor's refusal.
        return (
            f"RESUME_WINDOW_MINUTES must be 0 or at least "
            f"{2 * MIN_TTL_SECONDS // 60 + 1}, because LEASE_TTL_SECONDS has "
            f"to be under half of the window and at least {MIN_TTL_SECONDS}, "
            f"got {cfg.RESUME_WINDOW_MINUTES}"
        )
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
    a client.

    It keeps no cookies. Leasing needs none, and one that a proxy sets
    would go back with every later request: one with a character outside
    ASCII makes each of them fail to build, and the error blames the key.

    It is built under httpio's guard, as a request's own client is: a proxy
    or no_proxy value it cannot read is a RuntimeError with `build_refusal`'s
    line, in place of httpx's error, which can quote a proxy's password."""
    no_cookies = CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))
    return httpio.build_client(httpx.Client, timeout=_TIMEOUT_SECONDS, cookies=no_cookies)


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
        self._api_key = api_key         # kept to be asked about, never shown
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

    def _unusable_key(self) -> "LeaseError":
        return self._error(
            "the request could not be built, so nothing was sent. Is there "
            "a stray character in ELASTIC_API_KEY, such as a newline at "
            "its end?",
            brief="unusable ELASTIC_API_KEY",
            outage=False,
        )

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
            answer = e.response
            if answer.status_code in expected:
                # A proxy or a web server in front of the cluster answers
                # 404 as well, and read as "no lease" or "no document" that
                # would end a live tenure or start a standby's count again.
                if answer.status_code == 404 and not _elasticsearchs_404(answer):
                    raise self._not_elasticsearch(answer) from e
                return answer
            raise self._refused(answer) from e
        except (httpx.InvalidURL, httpx.UnsupportedProtocol) as e:
            # Ahead of the general case, because the second of these is an
            # HTTPError too and waiting does not repair a URL.
            raise self._error(
                f"the URL built from ELASTIC_URL is not usable ({e})",
                brief="unusable ELASTIC_URL",
                outage=False,
            ) from e
        except (httpx.LocalProtocolError, UnicodeError) as e:
            if httpio.header_problem(self._api_key) is not None:
                # The key first: a key that no header can carry is the cause
                # whatever else is wrong, and the messages below quote the
                # character that Python refused.
                raise self._unusable_key() from None
            if isinstance(e, UnicodeError) and _url_host_refused(self._base_url):
                raise self._error(
                    f"Python will not look up the host in ELASTIC_URL ({e}), "
                    f"so nothing was sent. Is a part of the name empty, as "
                    f"with two dots in a row, over 63 characters, or a "
                    f"punycode part (xn--) that does not decode?",
                    brief="unusable ELASTIC_URL",
                    outage=False,
                ) from e
            if isinstance(e, UnicodeError) and _host_refused(e):
                # ELASTIC_URL's host is fine, so the one refused was a proxy's,
                # which httpx takes from the environment.
                raise self._error(
                    f"Python will not look up the proxy host in HTTP_PROXY, "
                    f"HTTPS_PROXY or ALL_PROXY, or in their lower-case forms "
                    f"({e}), so nothing was sent. Is a part of that name "
                    f"empty, as with two dots in a row, or over 63 characters?",
                    brief="unusable proxy setting",
                    outage=False,
                ) from e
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
            raise self._unusable_key() from None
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
            raise self._not_elasticsearch(answer)
        return body

    def _not_elasticsearch(self, answer: httpx.Response) -> LeaseError:
        return self._error(
            f"the answer to {_asked(answer)} is not Elasticsearch's. "
            f"Is ELASTIC_URL right? It starts: {answer.text[:200]}",
            brief="not an Elasticsearch answer",
            outage=False,
        )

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


def _host_refused(error: UnicodeError) -> bool:
    """Whether Python refused the host name, as it does one with an empty
    or overlong label before it asks any resolver. Its idna codec says so
    in a UnicodeEncodeError, or in a plain UnicodeError that names the
    codec in its text or, as on Python 3.12, only in a note added to it,
    depending on the version. The host is ELASTIC_URL's or a proxy's, and
    the caller tells them apart. A key or another setting fails in a
    UnicodeEncodeError of another codec."""
    if isinstance(error, UnicodeEncodeError):
        return error.encoding == "idna"
    return any("idna" in text for text in (str(error), *getattr(error, "__notes__", ())))


def _looked_up(host: str) -> bool:
    """Whether Python would look this host name up: its idna codec, which
    the socket layer runs on every name it resolves, takes it."""
    try:
        host.encode("idna")
    except UnicodeError:
        return False
    return True


def _url_host_refused(url: str) -> bool:
    """Whether httpx or Python refuses the host of this URL, which is
    ELASTIC_URL. httpx decodes a punycode part with the idna package
    while it builds the request, and the socket layer encodes the ASCII
    name it is handed with Python's idna codec, so both are asked. A URL
    with no host is refused too. A URL that does not parse at all says
    nothing about its host here."""
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, UnicodeError):
        return False
    try:
        host = parsed.raw_host.decode("ascii")
        parsed.host                     # httpx's own decode of a punycode part
    except UnicodeError:
        return True
    return not host or not _looked_up(host)


def _elasticsearchs_404(answer: httpx.Response) -> bool:
    """Whether a 404 is Elasticsearch's own. Its 404s on the lease's
    requests are JSON objects: `found: false` for a missing document, and
    an error object for a missing index."""
    try:
        body = answer.json()
    except ValueError:
        return False
    return isinstance(body, dict) and (
        body.get("found") is False or isinstance(body.get("error"), dict)
    )


# --- holding the lease ------------------------------------------------------

# How long the renewer waits before it tries again after a pass that failed:
# the few seconds MIN_TTL_SECONDS allows between a failed renewal and the next.
RETRY_SECONDS = 5.0


class LeaseLost(RuntimeError):
    """The watcher has no lease to work under any more, so it stands by.

    The message is a whole log line. It says who has the lease now or why it
    was let go and, when an alert was in flight, what of it was delivered.
    """


class RenewerDied(RuntimeError):
    """The renewer of a tenure that is still held is not running.

    It could not start, or something got past the catch-all around its
    passes. Nothing renews the lease between the loop's checks then, so it
    could lapse under an alert that is being worked. The watcher releases
    the lease and exits 2, and its supervisor starts it afresh. The message
    is a whole log line.
    """


class Tenure:
    """One spell of holding the lease.

    Every spell gets its own, so whatever is still running from the last one
    finds that one ended and cannot touch the next.

    The loop reads it without a lock, because every attribute is written
    whole and no rule needs two of them from the same moment.
    """

    def __init__(
        self, version: Version, started: float, acquired_at: str
    ) -> None:
        self.version = version  # of our last write, as far as we know
        self.started = started  # the manager's clock when it began
        self.progress = started  # the loop's last stamp, on the same clock
        self.acquired_at = acquired_at  # wall clock, for people
        self.lost: str | None = None  # a sentence naming who has it now
        self.given_up = False  # the stall rule let it go
        self.ended = threading.Event()  # set by `end`, and wakes the renewer
        self.reason: str | None = None  # why it ended
        self.release_tried = False  # ending it tries once, landed or not
        self.released = False  # a release has landed
        self.thread: threading.Thread | None = None  # the renewer
        self.warned_at: float | None = None  # when the renewer last warned

    @property
    def held(self) -> bool:
        return (
            self.lost is None and not self.given_up and not self.ended.is_set()
        )

    def end(self, reason: str) -> None:
        """End it. The first reason stands, because ending it twice is
        normal: a `finally` further out does it again."""
        if not self.ended.is_set():
            self.reason = reason
            self.ended.set()


class LeaseManager:
    """One watcher's hold on the lease of its queue.

    The token says whether a lease is this manager's own. Every process makes
    a new one, so a watcher never takes the lease of its predecessor, or of
    another watcher under the same name, for its own.

    One lock guards every request, and a method that needs several keeps it
    from the first to the last. The loop's checks and the renewer write on
    the same version, and only one of two such writes goes through. The lock
    is taken only in worker threads: a method can keep it for two minutes,
    and a blocked loop cannot hear a stop signal.

    `create` and `take_over` begin the tenure before they let the lock go,
    and `end_tenure` decides what to release only once it has the lock. So
    a lease won while Ctrl+C was landing is released, as long as its worker
    had the lock before the release did, although the task that asked for
    it is gone. One whose worker reached the lock later still wins, and
    that lease lapses a TTL after it was written, as after a crash.

    `say` is the shell's logger, because a library module has no voice of its
    own (soc_copilot/logsetup.py). `clock` is a monotonic one, because a wall
    clock can be set forward. `wait` is how the renewer sleeps.
    """

    def __init__(
        self,
        index: LeaseIndex,
        *,
        alerts_index: str,
        holder: str,
        ttl: int,
        stall: int,
        say: Callable[[int, str], None],
        clock: Callable[[], float] = time.monotonic,
        wait: Callable[[threading.Event, float], bool] = threading.Event.wait,
    ) -> None:
        self.index = index
        self.alerts_index = alerts_index
        self.holder = holder
        self.ttl = ttl
        self.stall = stall
        self.say = say
        self.clock = clock
        self.token = uuid.uuid4().hex
        self.id = lease_id(alerts_index)
        self.tenure: Tenure | None = None  # the last one stays after its end
        self._wait = wait
        self._lock = threading.Lock()

    @property
    def held(self) -> bool:
        """Whether this watcher has the lease, as far as it knows."""
        tenure = self.tenure
        return tenure is not None and tenure.held

    # These block, so the loop calls them through asyncio.to_thread.

    def read(self) -> LeaseDoc | None:
        """The lease as it is now, or None when there is none."""
        with self._lock:
            return self.index.read(self.id)

    def ensure_index(self) -> None:
        with self._lock:
            self.index.ensure()

    def check_access(self) -> None:
        """Try everything that leasing asks of the key, without touching the
        lease. What is wrong then shows at startup, and not when a standby
        has to take over."""
        # One probe per instance, so a restart leaves nothing behind.
        probe_id = "probe-" + hashlib.sha256(self.holder.encode()).hexdigest()
        with self._lock:
            self.index.ensure()
            self.index.probe(probe_id, self._body(reason="probe"))

    def create(self) -> bool:
        """Take the lease where there is none. False when another watcher
        was faster."""
        with self._lock:
            # The clock is read before the write goes out. A standby may see
            # the lease from then on, and that is when its wait begins.
            started, body = self.clock(), self._body()
            version = self.index.create(self.id, body)
            if version is None:
                seen = self.index.read(self.id)
                if seen is None:
                    raise self._error(
                        "the lease could not be created, and there is none to "
                        "read. The index is missing and a write may not "
                        "create it, or somebody has just deleted it",
                        brief="the index is missing",
                    )
                if self._lost_to(seen):
                    return False
                version = seen.version
            self.tenure = Tenure(version, started, body["acquired_at"])
            return True

    def take_over(self, seen: LeaseDoc) -> bool:
        """Take the lease from the holder that `seen` shows. False when it
        has changed since it was read."""
        with self._lock:
            started, body = self.clock(), self._body()
            version = self.index.replace(self.id, body, seen.version)
            if version is None:
                there = self.index.read(self.id)
                if self._lost_to(there):
                    return False
                version = there.version
            self.tenure = Tenure(version, started, body["acquired_at"])
            return True

    # These run on the event loop.

    def adopt(self, seen: LeaseDoc) -> None:
        """Begin a tenure on a lease that is this manager's own already. A
        write that landed with its answer lost leaves one behind, and so does
        a release that failed."""
        self.tenure = Tenure(seen.version, self.clock(), _now())

    def start_tenure(self) -> None:
        """Start the renewer of the tenure that has just begun.

        Its thread is a daemon and nobody joins it, so a stop never waits for
        a renewal that is out. It ends by itself once its tenure has.
        """
        tenure = self.tenure
        self.stamp()
        thread = threading.Thread(
            target=self.run_renewer,
            args=(tenure,),
            name="lease-renewer",
            daemon=True,
        )
        # Kept before it starts, so that a thread that never ran is found
        # dead like one that stopped.
        tenure.thread = thread
        try:
            thread.start()
        except Exception as e:
            # Not raised: the next hold check finds the thread dead, and that
            # is where the loop deals with a renewer that is not running.
            self.say(
                logging.ERROR,
                f"Could not start the lease renewer, so the next hold check "
                f"stops this watcher: {e}",
            )

    def stamp(self) -> None:
        """Note that the loop is getting somewhere. The stall rule counts
        from the last stamp."""
        tenure = self.tenure
        if tenure is not None:
            tenure.progress = self.clock()

    async def hold_check(self) -> None:
        """Renew the lease now, before the loop starts on anything new.

        Raises `LeaseLost` when there is no lease to work under, and
        `LeaseError` when the renewal could not be confirmed. The lease is
        still held then, but nothing may start on it.

        First of all, it raises `RenewerDied` when the renewer of a tenure
        that is still held is not running. Looked for after the request, that
        would hide behind the `LeaseError` of a silent cluster. The fences do
        not look: each of them renews the lease itself, so the alert in flight
        may finish.
        """
        tenure = self.tenure
        if tenure is not None and tenure.thread is not None:
            # Alive first and the flags second. A renewer that ends for a good
            # reason sets its flag before it ends, so one seen stopped has left
            # its flag where the second read finds it.
            if not tenure.thread.is_alive() and tenure.held:
                raise RenewerDied(
                    f"The lease renewer is not running while this watcher "
                    f"holds the lease on {self.alerts_index}, so nothing would "
                    f"keep it renewed."
                )
        # This counts whatever becomes of the request: a loop that keeps
        # asking through a long outage is not a stalled one.
        self.stamp()
        await asyncio.to_thread(self._confirm, self.tenure)

    async def fence(self, delivered: str) -> None:
        """The same check right before an effect.

        A standby waits out a full TTL from the write this sends, and
        MIN_TTL_SECONDS is chosen so that the effect is over by then.
        `delivered` says what of the alert is out already, for `LeaseLost`.
        """
        self.stamp()
        await asyncio.to_thread(self._confirm, self.tenure, delivered)

    async def end_tenure(self, reason: str) -> None:
        """End the tenure and release its lease, if there is any to release.

        It tries once per tenure, because a silent cluster holds up every try
        for 41 seconds and a supervisor waits only so long. Nothing that goes
        wrong is raised: this runs while a watcher stops or fails, and an
        exception from here would hide why.
        """
        tenure = self.tenure
        if tenure is not None:
            # Now and without the lock. A renewal may be out, and the renewer
            # must not start another while the release waits for that one.
            tenure.end(reason)
        try:
            # Without a tenure too, because a create or a takeover may be out.
            await asyncio.to_thread(self._let_go, reason)
        except Exception as e:  # no thread could be started for it
            self._warn_of_lapse(e)

    def describe(self) -> str:
        """For the startup line. Watchers of one queue that do not share a
        lease show up when these lines are compared."""
        return (
            f"lease {self.index.name}/{self.id[:8]}, TTL {self.ttl}s, "
            f"stall limit {self.stall}s, holder {self.holder}, "
            f"token {self.token[:8]}"
        )

    # These run in a worker thread.

    def _confirm(
        self, tenure: Tenure | None, delivered: str | None = None
    ) -> None:
        """Renew the lease of this tenure, or raise `LeaseLost` when it has
        none any more."""
        with self._lock:
            if tenure is not None and tenure.held:
                self._rewrite(tenure)
            if tenure is None or not tenure.held:
                raise LeaseLost(self._lost_line(tenure, delivered))
            # Stamped again before the lock is let go. The stall rule reads
            # the stamp under the lock, so the effect behind a fence has a
            # full stall limit from here.
            tenure.progress = self.clock()

    def _let_go(self, reason: str) -> None:
        """What `end_tenure` does in its thread."""
        try:
            with self._lock:
                tenure = self.tenure
                if tenure is None:
                    return
                tenure.end(reason)  # one that began while this waited
                if tenure.lost or tenure.released or tenure.release_tried:
                    return
                # Noted here and not on the loop, because a job whose caller
                # is cancelled before a thread picks it up never runs.
                tenure.release_tried = True
                self._rewrite(
                    tenure, "stall" if tenure.given_up else tenure.reason
                )
        except Exception as e:
            # Said from here, because a caller that was cancelled meanwhile
            # hears nothing.
            self._warn_of_lapse(e)

    # These run on the renewer's thread.

    def run_renewer(self, tenure: Tenure) -> None:
        """The renewer's thread: a pass whenever the last one said, until the
        tenure ends or a pass returns None.

        No exception out of a pass ends it, because a renewer that died would
        leave the lease of a working loop to lapse. One that comes out of a
        pass is said, and the next pass follows after RETRY_SECONDS.
        """
        seconds = self._until_scheduled(tenure, self.clock())
        while not self._wait(tenure.ended, seconds):
            try:
                seconds = self.renewer_pass(tenure)
            except Exception as e:
                self.say(
                    logging.WARNING,
                    f"A pass of the lease renewer failed, so it tries again "
                    f"in {RETRY_SECONDS:g}s: {type(e).__name__}: {e}",
                )
                seconds = RETRY_SECONDS
            if seconds is None:
                return

    def renewer_pass(self, tenure: Tenure) -> float | None:
        """Renew the lease of this tenure, or give it up and release it when
        the loop has stalled. Returns the seconds to the next pass, or None
        when there is nothing left to do.

        Nothing here stamps the loop's progress: a renewer that works says
        nothing about whether the loop does.
        """
        with self._lock:
            if tenure.ended.is_set() or tenure.lost or tenure.released:
                return None
            # Read only now that the lock is held. A fence stamps again before
            # it lets the lock go, so no stall judged here can release the
            # lease between a fence's write and the effect behind it.
            silent = self.clock() - tenure.progress
            if not tenure.given_up and silent >= self.stall:
                tenure.given_up = True
                # A release that fails is news of its own, even right after
                # a renewal's failure was said.
                tenure.warned_at = None
                self.say(
                    logging.ERROR,
                    f"The watch loop has made no progress for {silent:.0f}s "
                    f"(LEASE_STALL_SECONDS={self.stall}), so this watcher "
                    f"gives up the lease on {self.alerts_index} for a standby "
                    f"to take over.",
                )
            try:
                # Once given up, it is only ever released, even when the loop
                # moves again. The loop's next check finds it given up.
                self._rewrite(tenure, "stall" if tenure.given_up else None)
            except LeaseError as e:
                failure = e
            else:
                failure = None
            if tenure.ended.is_set():
                # It ended while the write was out, and what the write found
                # out belongs to a tenure that is over.
                return None
            now = self.clock()
            if failure is not None:
                self._warn_of_failure(tenure, failure, now)
                if tenure.given_up:
                    return RETRY_SECONDS
                return min(RETRY_SECONDS, self._until_stall(tenure, now))
            if tenure.lost:
                self.say(logging.WARNING, self._lost_line(tenure, None))
                return None
            if tenure.released:
                return None
            if tenure.warned_at is not None:
                tenure.warned_at = None
                self.say(
                    logging.INFO,
                    f"Renewed the lease on {self.alerts_index} again.",
                )
            return min(
                self._until_scheduled(tenure, now),
                self._until_stall(tenure, now),
            )

    def _until_scheduled(self, tenure: Tenure, now: float) -> float:
        """Seconds to the next renewal on the tenure's own schedule: whole
        multiples of a third of the TTL since it began, so that a slow
        renewal delays the next one without shifting the rest."""
        third = self.ttl / 3
        return third - (now - tenure.started) % third

    def _until_stall(self, tenure: Tenure, now: float) -> float:
        """Seconds until the loop's silence reaches the stall limit. The
        renewer wakes then, so a handover does not wait for the next renewal
        on the schedule."""
        return max(0.0, self.stall - (now - tenure.progress))

    # These need the lock to be held already.

    def _rewrite(self, tenure: Tenure, reason: str | None = None) -> None:
        """Write the lease again: a renewal or, with a reason, a release.

        A refusal is settled by reading the lease. A release that finds it
        ours and released is done, because a try of it landed already.
        Otherwise, when it is not ours any more, `lost` says who has it. When
        it is, an earlier write of ours landed and only its answer was lost,
        so we write once more on the version read. The earlier write is not
        enough by itself: a standby may have been counting from it for a
        while, and a fence promises a full TTL.

        Refused a second time, a renewal is an error, for the same reason: it
        never succeeds on a version it did not write itself. A release reads
        the lease once more and goes by the same rule, because all it needs
        is a released lease of ours, and its last try may have landed with
        only its answer lost. Only a lease that still reads as ours and held
        is an error then.

        Once its tenure has ended, a renewal stops before the read and before
        the write on the version read, whichever comes next, and leaves the
        lease to the release that follows the end.
        """
        if self._put(tenure, reason):
            return
        # A renewal of a tenure that has ended makes no more requests, because
        # the release that follows the end waits for the lock behind them. The
        # end lands without the lock, so it is looked for before each of them.
        if reason is None and tenure.ended.is_set():
            return
        seen = self.index.read(self.id)
        if self._settled(tenure, seen, reason):
            return
        tenure.version = seen.version
        if reason is None and tenure.ended.is_set():
            return
        if self._put(tenure, reason):
            return
        if reason is not None:
            seen = self.index.read(self.id)
            if self._settled(tenure, seen, reason):
                return
        raise self._error(
            "the write was refused twice, although the lease read in "
            "between is this watcher's own",
            brief="refused twice",
        )

    def _settled(
        self, tenure: Tenure, seen: LeaseDoc | None, reason: str | None
    ) -> bool:
        """Whether the lease read after a refused write settles that write.

        It does for a release that finds its own lease released, and for a
        lease that is not ours any more, which `lost` then names. A lease
        that is ours and held settles nothing. Every read in `_rewrite` comes
        here, so that one rule judges them all.
        """
        ours = seen is not None and seen.token == self.token
        if reason is not None and ours and seen.released:
            tenure.released = True  # it had landed already
            return True
        tenure.lost = self._lost_to(seen)
        return tenure.lost is not None

    def _put(self, tenure: Tenure, reason: str | None) -> bool:
        """Send that write, on the version of the tenure. False when it is
        refused."""
        version = self.index.replace(
            self.id, self._body(tenure.acquired_at, reason), tenure.version
        )
        if version is None:
            return False
        tenure.version = version
        if reason is not None:
            tenure.released = True
        return True

    # What is written and what is said.

    def _body(
        self, acquired_at: str | None = None, reason: str | None = None
    ) -> dict:
        """The lease as this manager writes it, and always the whole of it,
        because a write replaces the document. With a reason it is released."""
        now = _now()
        return {
            "holder": self.holder,
            "token": self.token,
            "released": reason is not None,
            "released_reason": reason,
            "alerts_index": self.alerts_index,
            "acquired_at": acquired_at or now,
            "renewed_at": now,
        }

    def _lost_to(self, seen: LeaseDoc | None) -> str | None:
        """Who has the lease now, as a sentence, or None when it is ours."""
        if seen is None:
            return "nobody has it now, because it was deleted"
        if seen.token is None:
            return (
                "nobody can tell who has it now, because its document does "
                "not read as a lease"
            )
        if seen.released:
            return f"nobody has it now, because {seen.holder} released it"
        if seen.token == self.token:
            return None
        if seen.holder == self.holder:
            return f"another process running as {seen.holder} has it now"
        return f"{seen.holder} has it now"

    def _lost_line(self, tenure: Tenure | None, delivered: str | None) -> str:
        """The message of a `LeaseLost`."""
        if tenure is None:
            why = "this watcher has not taken it"
        elif tenure.lost:
            why = tenure.lost
        elif tenure.given_up:
            why = (
                f"it was given up, because the watch loop made no progress "
                f"for {self.stall}s"
            )
        else:
            why = f"this watcher let it go ({tenure.reason})"
        if delivered:
            why = f"{why}; {delivered}"
        return f"Lost the lease on {self.alerts_index}: {why}."

    def _warn_of_lapse(self, error: Exception) -> None:
        self.say(
            logging.WARNING,
            f"Could not release the lease, so it will lapse {self.ttl}s "
            f"after its last renewal: {error}",
        )

    def _warn_of_failure(
        self, tenure: Tenure, error: LeaseError, now: float
    ) -> None:
        """Say that a pass of the renewer failed: the first time, and then
        once per TTL while they keep failing. It tries again every few
        seconds, and a long outage would otherwise bury everything else."""
        if tenure.warned_at is not None and now - tenure.warned_at < self.ttl:
            return
        tenure.warned_at = now
        what = (
            "release the lease for a standby"
            if tenure.given_up
            else "renew the lease"
        )
        self.say(
            logging.WARNING,
            f"Could not {what}; trying again every {RETRY_SECONDS:g}s, and it "
            f"lapses {self.ttl}s after its last renewal if no try lands: "
            f"{error}",
        )

    def _error(self, what: str, *, brief: str) -> LeaseError:
        return LeaseError(
            f"lease index {self.index.name!r}: {what}",
            brief=brief,
            outage=False,
        )


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
