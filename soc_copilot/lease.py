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
