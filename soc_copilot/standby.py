"""The standby's side of the lease: when to take it, and the tenure rule.

Every watcher starts as a standby. It reads the lease every READ_SECONDS,
or every poll interval if that is shorter, and takes it when there is
none, when its holder released it, or when the same version and token
have stood unrenewed for a full TTL. Only the standby's own monotonic
clock judges that, because the clocks of two machines need not agree,
and time in which its reads failed does not count (see `Expiry`). A
lease that this instance released on a watchdog exit or an error is left
alone for twice READ_SECONDS first, so that a restart does not hand the
queue straight back to the watcher that was sick (see `_LEAVE_SECONDS`).

A watcher's progress ledger is its own, and it may hold interrupted runs:
alerts whose latest entry is "started". While this watcher stood by,
another one may have worked the queue and finished those alerts, and an
analyst may since have re-opened one. Resuming it then would deliver a
stale verdict. So before a standby writes the lease under its own name,
by creating it or by taking it over from a holder other than this
instance (a holder it cannot read included), it marks every such run
lost. find_resumable (soc_copilot/resume.py) resumes only a latest
"started", so those alerts get a fresh investigation if they are still
open.

A takeover from this instance's own id, its predecessor before a
restart, skips the rule: nobody else has held the lease since the rule
last ran, so the interrupted runs are this instance's own and stay
resumable. That holds only because the rule runs before the write. Run
after it, a process that died in between would leave the lease naming
this instance with the rule never applied, and the restart would skip it.

The design and its reasons are in docs/design/operations.md.
"""
import asyncio
import logging
from collections.abc import Callable
from typing import NamedTuple

from .history import AlertHistoryStore
from .lease import LeaseDoc, LeaseError, LeaseManager
from .watchdog import CycleReport

# How often a standby reads the lease, unless the poll interval is shorter.
# A released lease is taken over within this long, so stopping the active
# watcher hands the queue over in seconds, and a read is one small GET.
READ_SECONDS = 10.0

# How long a standby leaves alone a lease that this instance released on a
# watchdog exit or an error, by its own clock and outages excluded. That
# release is how a sick active watcher hands the queue over, and a
# supervisor may restart the process at once under the same instance id,
# as docker compose's `restart: unless-stopped` does. Taken back at the
# restart's first read, the queue would go back to the watcher that was
# sick, ahead of a healthy standby reading every READ_SECONDS. Twice that
# long lets the standby go first.
_LEAVE_SECONDS = 2 * READ_SECONDS


def mark_interrupted_lost(history: AlertHistoryStore) -> int:
    """Append a "lost" entry for every interrupted run in `history`'s
    progress ledger, and return how many there were.

    Each entry keeps the run's own doc_id and attempt id, so the ledger
    still says which attempt was given up. An append that fails raises,
    and the standby must not take the lease then, because the runs it has
    not marked would still be resumable. It tries again at its next read,
    and a run marked already is no longer interrupted, so none is marked
    twice.
    """
    runs = history.interrupted_runs()
    for run in runs:
        # The fold keeps any line that has an alert_id. One edited by hand
        # may lack a doc_id, and that must not stop every takeover.
        history.record_watch_progress(
            run["alert_id"], run.get("doc_id"), "lost",
            attempt_id=run.get("attempt_id"),
        )
    return len(runs)


class Takeover(NamedTuple):
    """How a standby got the lease, for the line its tenure begins with.

    `how` is "created", "released", "lapsed" or "kept". `previous` is the
    holder before, None when there was none or it could not be read.
    `reason` is why that holder released it, and `unrenewed`, for
    "lapsed", how many seconds the lease stood unrenewed.

    "kept" is a lease this process had written already. When a create or
    takeover of this standby left it there, with its answer lost, the other
    fields are the ones that write would have returned, because the tenure's
    line names the holder before and a takeover after a stall release pages.
    After a release that did not land, `previous` is this instance's own id.
    """

    how: str
    previous: str | None = None
    reason: str | None = None
    unrenewed: float | None = None

    def describe(self) -> str:
        """The holder before, and the release reason or the seconds it
        stood unrenewed, as a clause for the line the shell logs when the
        tenure begins."""
        if self.how == "created":
            return "nobody held it, so this watcher created it"
        if self.how == "kept":
            # The fields tell which write left the lease, as the standby
            # fills them in. A takeover of a release that gave no reason,
            # which only a hand edit leaves, then reads like a release of
            # this process's that did not land.
            if self.unrenewed is not None:
                how = "lapsed"
            elif self.reason is not None:
                how = "released"
            elif self.previous is None:
                how = "created"
            else:
                return (
                    "it was still this process's own, left by a write whose "
                    "answer was lost or by a release that did not land"
                )
            return (
                f"{self._replace(how=how).describe()}; the answer to this "
                f"watcher's write was lost, and a later read showed it had "
                f"landed"
            )
        previous = self.previous
        if previous is None:
            previous = "a holder that could not be read"
        if self.how == "released":
            if self.reason is None:
                return f"{previous} released it"
            return f"{previous} released it ({self.reason})"
        return f"{previous} left it unrenewed for {self.unrenewed:.0f}s"


# Where `Expiry` starts: no read has come back yet, so the first one starts
# an age whatever it shows, no lease included.
_UNSEEN = object()


class Expiry:
    """How long the lease has stood unrenewed, by the standby's own clock.

    The holder renews every third of the TTL, and every renewal changes the
    version, so a version and token that stood for a full TTL belong to a
    holder that stopped renewing. No time written in the lease is read,
    because the clocks of two machines need not agree.

    Time in which the standby's reads failed does not count. Nobody can
    renew through an outage, and a standby that kept counting would take
    over a live holder the moment the cluster came back. An outage runs
    from the sending of the first read that failed to the return of the
    next read that worked, so a read that hangs for its whole timeout
    counts from its start.
    """

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._pair: object = _UNSEEN  # the token and version last read
        self._first_seen = 0.0  # when the read that first showed them returned
        self._outage = 0.0  # time in outages since then
        self._outage_since: float | None = None  # the open outage's start

    def read_failed(self, sent: float) -> None:
        """A read sent at `sent`, by the same clock, got no answer worth
        having."""
        if self._outage_since is None:
            self._outage_since = sent

    def saw(self, doc: LeaseDoc | None) -> float:
        """A read has just returned `doc`. The seconds that its version and
        token have stood, outages excluded."""
        now = self._clock()
        if self._outage_since is not None:
            self._outage += now - self._outage_since
            self._outage_since = None
        pair = None if doc is None else (doc.token, doc.version)
        if pair != self._pair:
            self._pair, self._first_seen, self._outage = pair, now, 0.0
        return now - self._first_seen - self._outage


class Standby:
    """One spell of standing by: the reads of the lease, what each calls
    for, and the reports the watchdog judges.

    The requests go through worker threads, because one can block for about
    41 seconds and a blocked loop cannot hear a stop. The ledger stays on
    the loop's thread, the only one that uses the history store.

    Nothing that fails is raised. A step that fails ends the check, is said
    once as a WARNING, and goes into the next report, and the next read
    tries again. That is how a standby that cannot read the lease, or can
    and cannot take it, reaches a page.
    """

    def __init__(
        self,
        lease: LeaseManager,
        history: AlertHistoryStore,
        stop: asyncio.Event,
    ) -> None:
        self.lease = lease
        self.history = history
        self.stop = stop
        self._expiry = Expiry(lease.clock)
        # The holder and token the standing-by line last named.
        self._said: tuple[str | None, str | None] | None = None
        # Since the last report: whether a read worked, and the notes of
        # the steps that failed, each once and in order.
        self._read_worked = False
        self._notes: dict[str, None] = {}
        # The failures said since the last quiet report, by step and message.
        self._warned: set[tuple[str, str]] = set()
        # What the last create or takeover would have returned, kept when it
        # raised: it may have landed with its answer lost, and the read that
        # then finds this process's lease has nothing else to tell how the
        # lease was got.
        self._attempt: Takeover | None = None

    async def check(self) -> Takeover | None:
        """Read the lease once and do what the read calls for. Returns how
        the lease was got, or None when it was not.

        It returns as soon as it has the lease, with nothing slow after the
        write, because the lease has no renewer until the caller starts one.
        """
        lease = self.lease
        if self.stop.is_set():
            return None
        # Before the request goes out, because an outage counts from there.
        sent = lease.clock()
        try:
            seen = await asyncio.to_thread(lease.read)
        except Exception as e:
            self._expiry.read_failed(sent)
            self._failed(f"reading the lease in {lease.index.name}", e)
            return None
        self._read_worked = True
        unrenewed = self._expiry.saw(seen)
        mine = (
            seen is not None
            and seen.token == lease.token
            and not seen.released
        )
        if not mine:
            # The create or takeover that raised did not land, or the lease
            # has moved on since: either way it is not how the lease is got.
            self._attempt = None
        # Looked at again here and after the index check: once the operator
        # has asked for a stop, nothing may be marked or written.
        if self.stop.is_set():
            return None
        if seen is None:
            return await self._create()
        if mine:
            # A write of this process landed and only its answer was lost,
            # or its release did not land. Where the tenure rule applied, it
            # ran before this process first wrote the lease. When the write
            # was a create or takeover of this standby, what it would have
            # returned still says how the lease was got.
            lease.adopt(seen)
            attempt, self._attempt = self._attempt, None
            if attempt is None:
                return Takeover("kept", seen.holder)
            return attempt._replace(how="kept")
        if not seen.released and unrenewed < lease.ttl:
            self._standing_by(seen)
            return None
        if (
            seen.released
            and seen.holder == lease.holder
            and seen.reason in ("watchdog", "error")
            and unrenewed < _LEAVE_SECONDS
        ):
            # A process of this instance let the lease go on its way out,
            # and this one is most likely its restart (see _LEAVE_SECONDS).
            # A release for a stop or a stall is taken at once as before.
            self._standing_by(seen)
            return None
        return await self._take_over(seen, unrenewed)

    def report(self) -> CycleReport:
        """What the reads and steps since the last report came to.

        Quiet only when at least one read worked and nothing failed, so one
        good read cannot hide a step that keeps failing. Otherwise crashed,
        with what failed as its causes. Either way the next report starts
        afresh.
        """
        if self._read_worked and not self._notes:
            report = CycleReport()
            # A failure that comes back after a quiet interval is news again.
            self._warned.clear()
        else:
            report = CycleReport(crashed=True, causes=tuple(self._notes))
        self._read_worked = False
        self._notes = {}
        return report

    async def _create(self) -> Takeover | None:
        """There is no lease, so create it."""
        lease = self.lease
        try:
            # Before every create: a lease index that somebody deleted gets
            # its strict mapping back, where the write would create the
            # index with a dynamic one.
            await asyncio.to_thread(lease.ensure_index)
        except Exception as e:
            self._failed(f"checking the lease index {lease.index.name}", e)
            return None
        if self.stop.is_set():
            return None
        if not self._tenure_rule(None):
            return None
        took = Takeover("created")
        try:
            won = await asyncio.to_thread(lease.create)
        except Exception as e:
            # It may have landed with its answer lost (see `check`).
            self._attempt = took
            self._failed(f"creating the lease in {lease.index.name}", e)
            return None
        # False: another watcher was faster, which is no failure.
        return took if won else None

    async def _take_over(
        self, seen: LeaseDoc, unrenewed: float
    ) -> Takeover | None:
        """The lease was released, or has stood unrenewed for a full TTL, so
        take it over on exactly the version read."""
        lease = self.lease
        # Under this instance's own id, the lease was written by a process
        # of this instance after the rule had run, so nobody else has held
        # it since.
        if seen.holder != lease.holder and not self._tenure_rule(seen):
            return None
        if seen.released:
            took = Takeover("released", seen.holder, seen.reason)
        else:
            took = Takeover("lapsed", seen.holder, unrenewed=unrenewed)
        try:
            won = await asyncio.to_thread(lease.take_over, seen)
        except Exception as e:
            # It may have landed with its answer lost (see `check`).
            self._attempt = took
            self._failed(f"taking the lease over in {lease.index.name}", e)
            return None
        if not won:
            # Another watcher was faster, or the holder renewed after all.
            return None
        return took

    def _tenure_rule(self, seen: LeaseDoc | None) -> bool:
        """Mark the interrupted runs lost, right before the lease is written
        under this watcher's name. False when that failed, and then the
        lease must not be written, because a run left unmarked would be
        resumed. `seen` is the lease about to be taken over, None for a
        create.

        On the loop's thread, because the history store is used only there.
        """
        try:
            marked = mark_interrupted_lost(self.history)
        except Exception as e:
            self._failed("marking interrupted runs lost in the local ledger", e)
            return False
        if marked:
            if seen is None:
                meanwhile = (
                    "there was none, so nothing tells who worked the queue "
                    "since they were claimed"
                )
            else:
                holder = seen.holder
                if holder is None:
                    holder = "a holder that could not be read"
                meanwhile = (
                    f"{holder} held it meanwhile and may have finished them"
                )
            # Said before the write, which can still lose the race or fail,
            # so it says what is about to happen and never that it did.
            self.lease.say(
                logging.WARNING,
                f"Marked {marked} interrupted run(s) lost, because this "
                f"standby is about to take the lease on "
                f"{self.lease.alerts_index}: {meanwhile}. Any of them still "
                f"open gets a fresh investigation.",
            )
        return True

    def _standing_by(self, seen: LeaseDoc) -> None:
        """Say whom this standby waits for, or which release of its own
        instance it leaves alone: once, and again only when the holder or
        the token changes. A renewal changes only the version, so a holder
        that keeps renewing is named once."""
        said = (seen.holder, seen.token)
        if said == self._said:
            return
        self._said = said
        alerts = self.lease.alerts_index
        if seen.token is None:
            line = (
                f"Standing by: nobody can tell who holds the lease on "
                f"{alerts}, because its document does not read as a lease."
            )
        elif seen.released:
            # Only a release this standby leaves alone gets here (see check).
            line = (
                f"Standing by: this instance, {seen.holder}, released the "
                f"lease on {alerts} ({seen.reason}), so this standby leaves "
                f"it to another watcher for {_LEAVE_SECONDS:.0f}s before "
                f"it takes it back."
            )
        else:
            line = (
                f"Standing by: {seen.holder} holds the lease on {alerts} "
                f"(token {seen.token[:8]})."
            )
        self.lease.say(logging.INFO, line)

    def _failed(self, step: str, error: Exception) -> None:
        """Note a step that failed for the next report, and say it: once per
        step and message, and again only after a quiet interval, so that a
        long outage does not bury everything else."""
        if isinstance(error, LeaseError):
            brief, message = error.brief, str(error)
        else:
            brief = type(error).__name__
            message = f"{brief}: {error}"
        self._notes[f"{step} ({brief})"] = None
        if (step, message) not in self._warned:
            self._warned.add((step, message))
            # Once the operator has asked for a stop, no read follows, so the
            # line promises none.
            retry = ""
            if not self.stop.is_set():
                retry = "; the standby tries again at its next read"
            self.lease.say(
                logging.WARNING,
                f"While standing by, {step} failed{retry}: {message}",
            )
