"""CLI entry point.

    # Investigate a local alert file
    uv run soc-copilot <alert.json> [--agentic] [--report [out.html]] [--case] [--debug [out.json]]

    # Pull open detection alerts from Elastic and investigate each
    uv run soc-copilot --from-elastic [N] [--agentic] [--push] [--report] [--case]

    # Stay running: poll Elastic, investigate every new open alert,
    # push the result, acknowledge the alert. With --auto-close, alerts
    # whose investigation passes the closure policy (high-confidence
    # false positive, no escalation/injection/campaign) are closed
    # autonomously instead of acknowledged.
    uv run soc-copilot --watch [interval_seconds] [--agentic] [--auto-close] [--case] [--notify] [--dedup [WINDOW_H]] [--lease]

    --dedup suppresses near-duplicate repeats of recent high-confidence
    false positives instead of re-investigating them (soc_copilot/dedup.py
    spells out the gates; window in hours, default 24).

    --tiered runs a cheap first-pass model and promotes only the alerts
    that are not a clean high-confidence false positive to the strong
    model (soc_copilot/routing.py spells out the gates). Composes with
    --dedup: dedup suppresses repeats first, then --tiered handles the
    first look at whatever is left.

    --case opens a TheHive alert for investigations a human should own
    (escalated, true-positive, or campaign-correlated). Requires
    THEHIVE_URL and THEHIVE_API_KEY.

    --notify POSTs a webhook for escalations and campaigns only (never
    routine acknowledgements), so an unattended --watch can page an
    on-call analyst. Requires WEBHOOK_URL.

    # Pull analyst rulings from TheHive back into the copilot's memory:
    # prior sightings then carry the human's verdict beside the
    # copilot's own, and a ruling outranks the recorded opinion.
    uv run soc-copilot --sync-feedback

    # Interrogate a recorded investigation: one-shot with a question,
    # or an interactive session without one. Answers are grounded in
    # the stored record — no new tool calls, no re-investigation.
    uv run soc-copilot --ask ALERT_ID ["question"]

    # The SOC morning digest: what the copilot investigated in the
    # window, what rulings came back, what needs a human first.
    uv run soc-copilot --digest [hours]

    # Export analyst-ruled investigations as labeled eval cases under
    # data/evals/cases/, replayed by tests/test_regression_cases.py.
    # Without an ID, exports everything eligible.
    uv run soc-copilot --export-case [ALERT_ID]

    # Age old records out of the history store into a timestamped
    # archive (retention, not performance). Nothing is deleted, and the
    # two files that are SAFETY inputs — analyst rulings and the TheHive
    # provenance ledger — are held back unless asked for explicitly.
    uv run soc-copilot --rotate-history [DAYS] [--dry-run] [--include-human-records]

    # What the desk learned about the DETECTIONS: which rules spend
    # analyst attention on nothing, which confirmed compromises arrived
    # ranked as routine, and where an exception can safely be scoped.
    uv run soc-copilot --tuning-report [DAYS]

    # Environment-context entries the record supports, as EVIDENCE for an
    # operator to act on. Mined from analyst-dismissed alerts only, and
    # written nowhere: soc_copilot/inventory.py explains why the role
    # field is left for the human.
    uv run soc-copilot --propose-inventory [DAYS]

    # Which memory this instance is talking to, how much is in it, and
    # — when it is shared — which other instances have written to it.
    uv run soc-copilot --memory-status

    # Copy a local JSONL history into shared memory (HISTORY_BACKEND=
    # elastic). Idempotent: re-running imports nothing twice.
    uv run soc-copilot --migrate-memory [--dry-run]

    # Import the DETECTION RULE inventory from Kibana's detection engine
    # to data/rules/, so coverage has something to diff against.
    uv run soc-copilot --import-rules

    # What the estate watches for, and what it only CLAIMS to watch for:
    # four evidence states over the techniques tracked adversary groups
    # actually use, plus the rules that have never fired.
    uv run soc-copilot --coverage-report
"""
import argparse
import asyncio
import functools
import json
import logging
import os
import re
import signal
import sys
import uuid
from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from pathlib import Path

from .copilot import SOCCopilot
from .dedup import DEFAULT_WINDOW_HOURS as DEDUP_WINDOW_HOURS
from .lease import LeaseError, LeaseLost, LeaseManager, RenewerDied, settings_problem
from .logsetup import alert_context, configure_logging
from .models import Alert, Investigation
from .rotate import DEFAULT_RETENTION_DAYS as ROTATE_RETENTION_DAYS
from .standby import READ_SECONDS, Standby, Takeover
from .watchdog import CycleReport, Watchdog

# The CLI's voice (configured in cli() via logsetup.configure_logging —
# nowhere else). The split this module holds: a command's PRODUCT (an
# investigation JSON, the scorecard, the digest, usage) is print() on
# stdout, pipeable; everything that NARRATES — progress, failures,
# health — goes through this logger to stderr, where it carries a level
# and, in JSON mode, a timestamp and the alert id being worked.
# The name is pinned, NOT __name__: under `python -m soc_copilot.main`
# this module runs as "__main__", which sits outside the "soc_copilot"
# hierarchy configure_logging configures — every INFO line would vanish
# into the stdlib's lastResort handler (review catch).
log = logging.getLogger("soc_copilot.main")

# How often watch mode pulls analyst rulings back from TheHive. Rulings
# change on a human cadence, so minutes — not poll cycles — is the unit.
FEEDBACK_SYNC_INTERVAL = 300

USAGE = (
    "Usage:\n"
    "  soc-copilot <path/to/alert.json> [--agentic] [--tiered] [--report [out.html]] [--case] [--debug [out.json]]\n"
    "  soc-copilot --from-elastic [N] [--agentic] [--tiered] [--push] [--report] [--case]\n"
    "  soc-copilot --watch [interval_seconds] [--agentic] [--tiered] [--auto-close] [--case] [--notify] [--dedup [WINDOW_H]] [--lease]\n"
    "  soc-copilot --sync-feedback\n"
    "  soc-copilot --scorecard\n"
    "  soc-copilot --tuning-report [DAYS]\n"
    "  soc-copilot --propose-inventory [DAYS]\n"
    "  soc-copilot --ask ALERT_ID [\"question\"]\n"
    "  soc-copilot --digest [hours]\n"
    "  soc-copilot --export-case [ALERT_ID]\n"
    "  soc-copilot --rotate-history [DAYS] [--dry-run] [--include-human-records]\n"
    "  soc-copilot --memory-status\n"
    "  soc-copilot --migrate-memory [--dry-run]\n"
    "  soc-copilot --import-rules\n"
    "  soc-copilot --coverage-report"
)


async def _run_export_case(args: argparse.Namespace) -> None:
    """Export ruled investigations as labeled eval cases.

    With an alert ID, exports that one (and says exactly why not, when
    it can't). Without, exports everything eligible and lists the ruled
    alerts that can't be exported yet so the operator knows what a
    re-investigation would unlock.
    """
    from .evalcase import export_case, exportable_alert_ids
    from .history import open_store

    store = open_store()
    alert_id = args.alert_id

    if alert_id:
        try:
            path = export_case(store, alert_id)
        except ValueError as e:
            log.error("%s", e)
            sys.exit(1)
        print(f"Exported {alert_id} -> {path}")
        return

    eligible = exportable_alert_ids(store)
    for aid in eligible:
        # The product: the list of what was exported, on stdout, pipeable.
        print(f"Exported {aid} -> {export_case(store, aid)}")
    known = {r["alert_id"] for r in store.iter_records()}
    blocked = [
        aid for aid in store.dispositions()
        if aid in known and aid not in eligible
    ]
    for aid in blocked:
        log.info(
            "Skipped %s: ruled, but the record predates full-record "
            "storage — re-investigate to make it exportable.", aid,
        )
    if not eligible and not blocked:
        log.info(
            "Nothing to export: no analyst-ruled investigations on "
            "record. Sync feedback after analysts work the queue."
        )


async def _run_rotate_history(args: argparse.Namespace) -> None:
    """Age old records out of the history store into a timestamped archive.

    Retention, not performance — see soc_copilot/rotate.py. The report is
    the PRODUCT (stdout, pipeable); the warnings around it are narration.
    Nothing is deleted: rotation splits each file and moves the old part.
    """
    from .history import open_store
    from .rotate import (
        ConcurrentWriteError,
        apply_rotation,
        plan_rotation,
    )

    store = open_store()
    plan = plan_rotation(
        store, args.days,
        include_human_records=args.include_human_records,
    )

    print(f"Retention: {args.days} days (records before "
          f"{plan.cutoff.isoformat()} are archived)")
    if not plan.files:
        print("Nothing to rotate: no record is older than the cutoff.")
        _warn_held_back(plan)
        return

    for fp in plan.files:
        notes = []
        if fp.pinned:
            notes.append(f"{fp.pinned} pinned by an analyst ruling")
        if fp.unclassifiable:
            notes.append(f"{fp.unclassifiable} unclassifiable")
        print(f"  {fp.name}: {len(fp.archived)} archived, "
              f"{len(fp.retained)} retained"
              + (f" ({', '.join(notes)}, all kept)" if notes else ""))
    _warn_held_back(plan)

    if args.dry_run:
        print(f"\nDry run — nothing was changed. Archive would be written "
              f"to {plan.archive_dir}")
        return

    log.warning(
        "Rotating with the watch loop RUNNING would lose records written "
        "between the read and the replace. That race is detected and "
        "aborted, but detection is not avoidance — stop the service first."
    )
    try:
        archive = apply_rotation(plan)
    except ConcurrentWriteError as e:
        log.error("%s", e)
        sys.exit(1)
    except OSError as e:
        # Deliberately does NOT claim the live files are untouched. The
        # replaces run in sequence, so a failure on the second of three
        # leaves the first already rotated — and an earlier version of
        # this message told the operator otherwise, which would have
        # steered them to delete the archive holding the only surviving
        # copy of those records (review catch).
        log.error(
            "Rotation failed partway (%s). Some live files may ALREADY be "
            "rotated and others not. Do not delete %s — it holds the only "
            "copy of anything that was archived. Compare each live file "
            "against its archived counterpart before re-running.",
            e, plan.archive_dir,
        )
        sys.exit(1)
    print(f"\nArchived {plan.archived_total} record(s) to {archive}")


def _warn_held_back(plan) -> None:
    """Name what was deliberately NOT rotated, and what rotating it would
    cost. Silence here would let an operator believe a retention policy
    had been applied to files this command left alone."""
    for note in plan.held_back:
        log.warning(
            "HELD BACK (pass --include-human-records to rotate it too) — %s",
            note,
        )


async def _run_digest(args: argparse.Namespace) -> None:
    """Print the SOC briefing for the reporting window (default 24h).

    A quiet window is answered deterministically — no API call is spent
    narrating an empty day.
    """
    from .config import settings
    from .digest import build_digest_data, render_quiet, write_briefing
    from .history import open_store

    store = open_store()
    data = build_digest_data(store, since_hours=args.hours)
    if data["quiet"]:
        print(render_quiet(data))
        return
    # Only the narrated path spends the API — require the key here, not
    # up front, so a quiet digest still costs nothing (and needs no key).
    settings.require("ANTHROPIC_KEY")
    print(await write_briefing(data))


async def _run_ask(args: argparse.Namespace) -> None:
    """Follow-up mode: interrogate a recorded investigation.

    With a question argument, answers once and exits (scriptable).
    Without one, holds an interactive session — later questions ride on
    the same conversation, so "and why high confidence?" works.
    """
    from .config import settings
    from .followup import FollowUpSession
    from .history import open_store

    settings.require("ANTHROPIC_KEY")  # every answer is an LLM call
    alert_id = args.alert_id
    store = open_store()
    try:
        session = FollowUpSession(alert_id, history_store=store)
    except KeyError:
        known = list(dict.fromkeys(r["alert_id"] for r in store.iter_records()))
        log.error("No investigation on record for %r.", alert_id)
        if known:
            log.info(
                "Investigated alerts (oldest first):\n%s",
                "\n".join(f"  {aid}" for aid in known),
            )
        sys.exit(1)

    question = args.question
    if question:
        print(await session.ask(question))
        return

    log.info(
        "Follow-up session on %s — answers come from the stored "
        "record only. Empty line or Ctrl+D to exit.", alert_id,
    )
    while True:
        try:
            q = input("ask> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not q:
            break
        print(await session.ask(q), flush=True)
        print(flush=True)


async def _run_scorecard() -> None:
    """Print the copilot-vs-analyst accuracy record from local memory."""
    from .history import open_store
    from .scorecard import build_scorecard, render_scorecard

    store = open_store()
    print(render_scorecard(build_scorecard(store)))


async def _run_tuning_report(args: argparse.Namespace) -> None:
    """Print what the desk learned about the DETECTIONS: which rules
    spend analyst attention on nothing, which confirmed compromises
    arrived ranked as routine, and where an exception can safely go."""
    from .history import open_store
    from .tuning import build_tuning_report, render_tuning_report

    store = open_store()
    print(render_tuning_report(build_tuning_report(store, days=args.days)))


async def _run_propose_inventory(args: argparse.Namespace) -> None:
    """Print environment-context entries the desk's record supports —
    evidence only. Writes nothing: the inventory is the trust anchor, and
    the role field is the operator's claim to make (soc_copilot/inventory.py)."""
    from .assets import load_inventory
    from .history import open_store
    from .inventory import propose_entries, render_proposals

    store = open_store()
    result = propose_entries(store, load_inventory(), days=args.days)
    print(render_proposals(result))


async def _annotate_elastic(
    changed: list[dict], stop: asyncio.Event | None = None
) -> None:
    """Stamp new rulings onto the investigations index, when Elastic is
    configured — this is what puts the human's verdict next to the
    copilot's on the dashboard. Never fatal: the ruling is already safe
    in the history store."""
    if not changed:
        return
    from .elastic import ElasticAlertSource

    try:
        source = ElasticAlertSource()
    except RuntimeError:
        return  # no Elastic configured — memory still has the rulings
    for d in changed:
        if stop is not None and stop.is_set():
            # A stop landing mid-sync must not chain another ruling's
            # 20s-plus-retry write: with enough rulings this loop alone
            # could outlast the supervisor's grace and turn a drain into
            # a SIGKILL (review catch). The rulings are already safe in
            # the history store; the stamp is retried next start.
            log.warning(
                "Draining for shutdown: %d Elastic annotation(s) "
                "deferred to the next start.",
                len(changed) - changed.index(d),
            )
            return
        try:
            n = await source.annotate_disposition(
                d["alert_id"], d["human_verdict"], d.get("summary")
            )
            if n:
                log.info(
                    "  -> stamped onto %d investigation doc(s) in Elastic", n
                )
        except Exception as e:
            log.warning("  -> Elastic annotation failed: %s", e)


def _print_rulings(changed: list[dict], known: set[str]) -> None:
    for d in changed:
        marker = (
            "" if d["alert_id"] in known
            else " (no local investigation on record)"
        )
        note = f' — "{d["summary"]}"' if d.get("summary") else ""
        log.info(
            "%s: analyst ruled %s [%s]%s%s",
            d["alert_id"], d["human_verdict"], d["source"], note, marker,
        )


_REJECT_EXPLAIN = {
    # A different TheHive object reused an alert id we cased: a probable
    # spoof, and the one rejection that is genuinely alarming.
    "thehive-id-mismatch": "a different TheHive object reused an alert id "
                           "this copilot created — probable spoof",
    # No local record we ever worked this alert: forged, from another feed,
    # or (benignly) handled before provenance tracking existed. Reported,
    # but not asserted to be an attack.
    "no-local-record": "no record this copilot investigated or created this "
                       "alert (forged, foreign, or predates provenance "
                       "tracking)",
}


def _print_rejected_rulings(rejected: list[dict]) -> None:
    """A rejected ruling did not enter memory: its alert has no provenance
    tying it to this copilot, so trusting it would let a self-asserted
    'soc-copilot' TheHive alert poison the accuracy record and the
    precedent-aware closure signal. A thehive-id-mismatch is the alarming
    kind (a spoof of an alert we cased); a no-local-record is reported but
    not accused — on an upgrade with an empty ledger it is simply the
    operator's own pre-provenance history, and re-casing those alerts (or a
    fresh deployment) resolves it."""
    spoof = [r for r in rejected if r["reason"] == "thehive-id-mismatch"]
    lead = "⚠ " if spoof else ""
    log.warning(
        "%s%d ruling(s) not applied (no provenance linking the alert to "
        "this copilot):", lead, len(rejected),
    )
    for r in rejected:
        why = _REJECT_EXPLAIN.get(r["reason"], r["reason"])
        log.warning(
            "  %s: %s (thehive id %s)", r["alert_id"], why, r.get("thehive_id")
        )


async def _run_import_rules(source=None) -> None:
    """Pull the detection-rule inventory from Kibana into a snapshot.

    A snapshot rather than a live query on every report, for the same
    reason the reputation cassette exists: a coverage map that silently
    changes because someone toggled a rule between two runs is a document
    nobody can act on. The file records when it was taken and the report
    says how old it is.

    The snapshot is the product; the counts on stdout are the receipt for
    it, and the caveat about unmapped rules is narration through the
    logger.
    """
    from .rules import KibanaRuleSource, write_snapshot

    try:
        source = source or KibanaRuleSource()
        rules = await source.fetch()
    except RuntimeError as e:
        log.error("%s", e)
        sys.exit(1)

    from .rules import SNAPSHOT_PATH

    path = write_snapshot(rules, SNAPSHOT_PATH, source_url=source.url)
    enabled = sum(1 for r in rules if r.enabled)
    mapped = sum(1 for r in rules if r.techniques)
    print(f"Imported {len(rules)} rule(s) -> {path}")
    print(f"  {enabled} enabled, {len(rules) - enabled} disabled")
    print(f"  {mapped} carry an ATT&CK mapping, "
          f"{len(rules) - mapped} carry none")
    rejected = sum(len(r.rejected_claims) for r in rules)
    if rejected:
        # Values that sat where a technique id should be and are not one
        # (a tactic id, a technique NAME, converter output). They were
        # dropped rather than counted — a row for a technique that does
        # not exist would inflate the headline percentages — and dropped
        # silently is how an operator ships a mapping that maps nothing.
        log.warning(
            "%d value(s) in threat blocks are not technique ids and were "
            "not counted (e.g. %s). Fix the mappings in Kibana if these "
            "were meant to be claims.",
            rejected,
            ", ".join(sorted({
                c for r in rules for c in r.rejected_claims
            })[:3]),
        )
    if mapped < len(rules):
        # A rule with no mapping cannot contribute to any technique's
        # state, so it is invisible to the coverage map while being very
        # much part of the estate. Better said than discovered.
        log.info(
            "%d rule(s) have no ATT&CK mapping and so cannot make any "
            "technique CONFIRMED, FIRING or WRITTEN. They still appear "
            "in the never-fired list.", len(rules) - mapped,
        )


async def _run_coverage_report() -> None:
    """Diff the detection inventory against the desk's own record."""
    from .coverage import build_coverage, render_coverage
    from .history import open_store
    from .rules import SNAPSHOT_PATH, load_sigma_rules, read_snapshot

    # Passed rather than defaulted, so the path is resolved when the
    # command runs instead of when the module was imported.
    deployed, meta = read_snapshot(SNAPSHOT_PATH)
    report = build_coverage(
        open_store(), deployed, load_sigma_rules(), snapshot=meta
    )
    print(render_coverage(report))


async def _run_memory_status(store=None) -> None:
    """Which memory this instance is talking to, and who else is in it.

    The operator question this answers is "am I actually sharing?", which
    a configuration file cannot answer: HISTORY_BACKEND says what was
    asked for, and this says what happened — the index really reached,
    the ledgers really shared, and the other instances really writing.
    It is also the one command that must work when the cold-start refusal
    would fire, because reporting the situation is how you decide what to
    do about it.
    """
    from collections import Counter

    from .history import open_store
    from .memory import LEDGERS, SHARED_LEDGERS

    # `store` is injectable for the same reason every side-effect client
    # in this project is: so the shared branch can be exercised against a
    # fake cluster instead of only the local one.
    store = store or open_store(allow_cold=True)
    print(store.backend.describe())
    print(f"writing as: {store.writer}")
    print()
    for ledger in LEDGERS:
        where = (
            "shared" if store.shared and ledger in SHARED_LEDGERS else "local"
        )
        count = len(store.log(ledger).records())
        print(f"  {ledger:<16} {count:>8} records  ({where})")

    if not store.shared:
        return

    print()
    writers = Counter(
        rec.get("writer") or "(unattributed)" for rec in store.iter_records()
    )
    if not writers:
        print("No investigations in shared memory yet.")
    else:
        print("Investigations by writer:")
        for name, count in writers.most_common():
            mine = "   <- this instance" if name == store.writer else ""
            print(f"  {name:<28} {count:>8}{mine}")
        _report_clock_skew(store)
        _report_unmigrated(store)
        unattributed = writers.get("(unattributed)", 0)
        if unattributed:
            # Not a warning about integrity — a statement about REACH:
            # dedup and resume skip records they cannot attribute, so
            # these are records the desk can cite but never borrow.
            log.info(
                "%d record(s) carry no writer: they still ground prior "
                "sightings, correlation and the overturn block, but "
                "dedup and resume will not act on them.", unattributed,
            )


def _report_unmigrated(store) -> None:
    """Say when a local ledger holds more than this instance put into
    shared memory.

    The start-up guard asks only whether this instance is represented at
    all, so a migration that died a third of the way through disarms it
    with its first record and the desk starts on a fraction of its own
    memory. Counting is not proof — records legitimately leave the local
    files by rotation — so this reports rather than refuses, on the one
    command an operator reads before trusting the switch.
    """
    from .memory import CLOSURES, SHARED_LEDGERS, JsonlBackend

    # The shared ledgers have no local path on this backend, so anchor on
    # one that does and let JsonlBackend derive the sibling names.
    root = store.backend.paths[CLOSURES].parent
    local = JsonlBackend(root / "investigations.jsonl")
    for ledger in sorted(SHARED_LEDGERS):
        here = len(local.log(ledger).records())
        mine = sum(
            1 for rec in store.log(ledger).records()
            if rec.get("writer") == store.writer
        )
        if here > mine:
            log.warning(
                "%s: %d record(s) in %s, but only %d written by '%s' in "
                "shared memory. If that is a half-finished import, "
                "re-run --migrate-memory (it imports nothing twice).",
                ledger, here, local.paths[ledger], mine, store.writer,
            )


def _report_clock_skew(store) -> None:
    """Say how far the newest shared record is from this host's clock.

    Shared memory orders records by wall-clock timestamps from writers
    nobody sequences, and each instance only re-reads a lag window behind
    its own tail — so two instances whose clocks are further apart than
    that window cannot see each other's writes at all. Nothing else in
    the system notices: both desks look healthy, both report full counts,
    and each is quietly missing the other. This is the number that turns
    that into something an operator can read.
    """
    from datetime import datetime, timezone

    from .memory import SHARED_LEDGERS, ElasticLog

    lag = store.backend.lag_seconds
    now = datetime.now(timezone.utc)
    for ledger in sorted(SHARED_LEDGERS):
        log = store.log(ledger)
        if not isinstance(log, ElasticLog):
            continue
        newest = log.newest_written_at()
        if newest is None:
            continue
        ahead = (newest - now).total_seconds()
        print(
            f"  newest {ledger} record was written "
            f"{_relative(ahead)} by its writer's clock"
        )
        if ahead > lag:
            log_ = logging.getLogger("soc_copilot")
            log_.warning(
                "A writer's clock is %.0fs AHEAD of this host, past the "
                "%.0fs re-read window. Instances further apart than that "
                "window cannot see each other's writes — fix the clocks "
                "(NTP) before trusting shared memory.", ahead, lag,
            )


def _relative(seconds: float) -> str:
    if seconds >= 0:
        return f"{seconds:.0f}s in the FUTURE"
    return f"{-seconds:.0f}s ago"


async def _run_migrate_memory(args: argparse.Namespace, shared=None) -> None:
    """Copy a local JSONL history into shared memory.

    Re-runnable: document ids are derived from the records, so a second
    run reports what was already there rather than doubling the desk's
    memory (which matters, because a half-finished import has really
    written half).
    """
    from .config import settings
    from .memory import JsonlBackend, instance_id, migrate_to_shared, open_backend

    if settings.HISTORY_BACKEND != "elastic":
        log.error(
            "--migrate-memory imports INTO shared memory, and "
            "HISTORY_BACKEND is %r. Set HISTORY_BACKEND=elastic (with "
            "ELASTIC_URL and ELASTIC_API_KEY) and run it again.",
            settings.HISTORY_BACKEND,
        )
        sys.exit(1)

    shared = shared or open_backend(settings, allow_cold=True)
    local = JsonlBackend(settings.HISTORY_PATH)
    writer = instance_id(settings)

    result = migrate_to_shared(
        local, shared, writer=writer, dry_run=args.dry_run
    )
    verb = "would import" if args.dry_run else "imported"
    for ledger, (imported, already, stamped) in sorted(result.items()):
        line = f"  {ledger:<16} {verb} {imported}"
        if already:
            line += f", {already} already present"
        print(line)
        if stamped:
            # An assertion the operator is making, said out loud: these
            # records had no writer, and importing them claims them for
            # this instance — which is what lets dedup borrow their
            # verdicts and resume deliver them.
            log.warning(
                "%s: %d record(s) had no writer and were claimed for "
                "'%s'. That is this desk asserting they are its own; "
                "dedup and resume will act on them accordingly.",
                ledger, stamped, writer,
            )
    if args.dry_run:
        print("Dry run: nothing was written.")
    else:
        print(
            "Done. The local files are left exactly as they were — move "
            "them aside once --memory-status shows what you expect."
        )
        # Imported records carry their ORIGINAL write times, which are
        # older than any running instance's re-read window, so a tail
        # already in flight will never pick them up.
        log.warning(
            "Restart any running --watch instance: imported records are "
            "backdated to when they were first written, and a loop that "
            "is already tailing shared memory only re-reads a short "
            "window behind its own position."
        )


async def _run_sync_feedback() -> None:
    """Pull analyst rulings from TheHive into the copilot's memory.

    After this, prior sightings carry the human's verdict beside the
    copilot's own — memory stops being an echo chamber of the copilot's
    opinions. Watch mode does this by itself on a timer; the CLI form
    exists for cron jobs and one-off catch-ups.
    """
    from .casemgmt import TheHiveClient, sync_dispositions
    from .history import open_store

    store = open_store()
    known = {r["alert_id"] for r in store.iter_records()}
    failed = False
    try:
        changed, total, rejected = await sync_dispositions(TheHiveClient(), store)
    except RuntimeError as e:
        log.error("%s", e)
        failed = True
    except Exception as e:
        # Escaping, it would end the run in a traceback, which prints its
        # text and its chain: InvalidURL quotes part of THEHIVE_URL, and an
        # error raised while reading a 404 is chained to the HTTPStatusError,
        # whose text holds the whole URL. So only the class is named.
        log.error("Feedback sync failed: %s", type(e).__name__)
        failed = True
    if failed:
        # Outside the except blocks, so the SystemExit has no __context__
        # holding the error. Its text or its chain can quote THEHIVE_URL:
        # our own RuntimeError is raised from the httpx error, and an
        # HTTPStatusError's text holds the whole URL.
        sys.exit(1)
    if rejected:
        _print_rejected_rulings(rejected)
    if total == 0:
        log.info("No analyst rulings found for alerts this copilot created.")
        return
    _print_rulings(changed, known)
    await _annotate_elastic(changed)
    log.info(
        # Where the rulings LANDED, asked of the backend rather than of a
        # filename: with shared memory there is no dispositions file, and
        # this line runs after the sync has already succeeded — reaching
        # for a path here failed the whole command on its last narration.
        "%d new/changed ruling(s), %d already known (%s)",
        len(changed), total - len(changed), store.backend.describe(),
    )


async def _maybe_open_case(
    alert: Alert, investigation: Investigation, case: bool, store=None
) -> str | None:
    """Open a TheHive alert when --case is set and the policy says a human
    should own this. Returns the created TheHive alert id (so a caller can
    link to it), or None. Never fatal: case management is an output
    channel, so a TheHive outage must not lose an investigation that
    already succeeded.

    When `store` is given, the created alert is recorded to the provenance
    ledger — the gate that lets --sync-feedback later trust a ruling for
    this alert. Skipping that recording would make the ruling un-trustable,
    so the ledger write matters as much as the POST.
    """
    if not case:
        return None
    from .casemgmt import TheHiveClient, should_open_case

    open_case, reason = should_open_case(investigation)
    if not open_case:
        log.info("No case opened (%s)", reason)
        return None
    try:
        case_id = await TheHiveClient().create_alert(alert, investigation)
    except RuntimeError as e:
        log.warning("Case creation failed: %s", e)
        return None
    except Exception as e:
        # In --watch the alert is acknowledged and recorded as completed by
        # now, so an error that escaped here would be logged as the alert's
        # own, promise a retry that never comes and lose the page after it.
        # Only the class is named: the text of an error that is not our own
        # may quote THEHIVE_URL or what TheHive sent back.
        log.warning("Case creation failed: %s", type(e).__name__)
        return None
    log.info("Opened TheHive alert %s (%s)", case_id, reason)
    if store is not None:
        # The provenance write is what lets a future ruling on this alert
        # be trusted, so it matters — but a disk error here must not undo a
        # case that already succeeded (the "never fatal" contract), so its
        # own failure is caught. A dropped ledger line degrades to that
        # alert's later ruling reporting as no-local-record, not a crash.
        try:
            store.record_created_alert(alert.alert_id, case_id)
        except OSError as e:
            # The ledger is a local file in every mode, and an OSError is
            # the failure a local file has.
            log.warning(
                "Opened alert %s but failed to record its provenance (%s); "
                "a later ruling on %s may not sync.",
                case_id, e, alert.alert_id,
            )
        except Exception as e:
            # Anything else is unexpected from a local file, and the text
            # of an error we do not expect is not known to be safe to show,
            # so only the class is named.
            log.warning(
                "Opened alert %s but failed to record its provenance (%s); "
                "a later ruling on %s may not sync.",
                case_id, type(e).__name__, alert.alert_id,
            )
    return case_id


async def _maybe_notify(
    alert: Alert,
    investigation: Investigation,
    notify: bool,
    thehive_alert_id: str | None = None,
) -> None:
    """Page a webhook when --notify is set and the investigation is an
    escalation or campaign. Never fatal: a webhook outage must not lose an
    investigation. Fires only for page-worthy findings — routine
    acknowledgements stay silent so the channel doesn't become noise.
    """
    if not notify:
        return
    from .config import settings
    from .notify import WebhookClient, build_notification, should_notify

    page, reason = should_notify(investigation)
    if not page:
        return
    case_link = None
    if thehive_alert_id and settings.THEHIVE_URL:
        base = settings.THEHIVE_URL.rstrip("/")
        case_link = f"{base}/index.html#!/alert/{thehive_alert_id}/details"
    try:
        await WebhookClient().post(
            build_notification(alert, investigation, case_link)
        )
        log.info("Notified webhook (%s)", reason)
    except RuntimeError as e:
        log.warning("Webhook notification failed: %s", e)
    except Exception as e:
        # By now the alert is acknowledged and recorded as completed, so a
        # failure that escaped here would be logged as the alert's own and
        # promise a retry that never comes. Only the class is named: the
        # text of an error that is not our own may quote the URL.
        log.warning("Webhook notification failed: %s", type(e).__name__)


def positive_int(what: str):
    """An argparse `type` that accepts only positive integers, rejecting
    anything else loudly. A numeric token is always the user's intended
    value — argparse treats a lone `-1` as a value here (no option looks
    like a negative number), so `--digest -1` is rejected, never silently
    defaulted."""

    def _parse(raw: str) -> int:
        try:
            value = int(raw)
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"{what} must be a positive integer, got {raw!r}"
            )
        if value <= 0:
            raise argparse.ArgumentTypeError(
                f"{what} must be a positive integer, got {value}"
            )
        return value

    return _parse


# Command token -> (canonical name, parser-builder). The token keeps the
# historical `--command` shape so every documented invocation still works;
# each command gets its OWN argparse parser, so an unknown or misspelled
# flag (a typo'd --auto-close in a systemd unit) is now REJECTED with a
# clear error instead of silently ignored — the whole point of this
# change, since a swallowed flag silently changes autonomous behavior.
def _p(prog: str) -> argparse.ArgumentParser:
    # allow_abbrev=False is load-bearing: with argparse's default (True) a
    # truncated flag like `--au` is silently accepted as `--auto-close`,
    # which would re-open the exact silent-autonomous-behavior hole this
    # change exists to close. Only exact flag names are accepted.
    return argparse.ArgumentParser(
        prog=f"soc-copilot {prog}", add_help=True, allow_abbrev=False
    )


def _parse_args(argv: list[str]) -> tuple[str, argparse.Namespace]:
    """Pick the command from argv[0] and parse the rest with that
    command's parser. Returns (command, namespace). Exits (argparse's
    own code 2) on an unknown command or flag, or a bad value."""
    if not argv or argv[0] in ("-h", "--help"):
        print(USAGE)
        sys.exit(0 if argv else 1)

    cmd, rest = argv[0], argv[1:]

    if not cmd.startswith("-"):
        # Default command: investigate a local alert file.
        p = _p("<alert.json>")
        p.add_argument("file")
        p.add_argument("--agentic", action="store_true")
        p.add_argument("--tiered", action="store_true")
        p.add_argument(
            "--report", nargs="?", const="investigation_report.html",
            default=None, metavar="OUT.html",
        )
        p.add_argument(
            "--debug", nargs="?", const="last_run_debug.json",
            default=None, metavar="OUT.json",
            help="also dump the full alert/evidence/investigation JSON",
        )
        p.add_argument("--case", action="store_true")
        return "file", p.parse_args(argv)

    if cmd == "--from-elastic":
        p = _p("--from-elastic")
        p.add_argument("limit", nargs="?", type=positive_int("alert limit"),
                       default=3)
        p.add_argument("--agentic", action="store_true")
        p.add_argument("--tiered", action="store_true")
        p.add_argument("--push", action="store_true")
        p.add_argument("--report", action="store_true")
        p.add_argument("--case", action="store_true")
        return "from-elastic", p.parse_args(rest)

    if cmd == "--watch":
        p = _p("--watch")
        p.add_argument("interval", nargs="?",
                       type=positive_int("poll interval seconds"), default=60)
        p.add_argument("--agentic", action="store_true")
        p.add_argument("--tiered", action="store_true")
        p.add_argument("--auto-close", action="store_true")
        p.add_argument("--case", action="store_true")
        p.add_argument("--notify", action="store_true")
        p.add_argument(
            "--dedup", nargs="?", const=DEDUP_WINDOW_HOURS,
            type=positive_int("dedup window hours"), default=None,
            metavar="WINDOW_H",
            help="suppress near-duplicate repeats of recent high-confidence "
                 "false positives instead of re-investigating them",
        )
        p.add_argument(
            "--lease", action="store_true",
            help="share the queue with other --lease watchers: one holds its "
                 "lease in Elasticsearch and works, the others stand by and "
                 "take over when it stops, dies or hangs",
        )
        return "watch", p.parse_args(rest)

    if cmd == "--ask":
        # The question is free text and can legitimately begin with a dash
        # ("--why did you escalate?"), so it must NOT pass through
        # argparse's option detection — parse it verbatim, exactly as the
        # old sys.argv[2]/[3] handling did.
        if not rest:
            print(f"--ask requires an ALERT_ID.\n\n{USAGE}", file=sys.stderr)
            sys.exit(2)
        return "ask", argparse.Namespace(
            alert_id=rest[0],
            question=rest[1] if len(rest) > 1 else None,
        )

    if cmd == "--digest":
        p = _p("--digest")
        p.add_argument("hours", nargs="?", type=positive_int("window hours"),
                       default=24)
        return "digest", p.parse_args(rest)

    if cmd == "--tuning-report":
        p = _p("--tuning-report")
        p.add_argument(
            "days", nargs="?", type=positive_int("window days"), default=None,
            help="only consider alerts investigated in the last DAYS days "
                 "(default: all recorded history)",
        )
        return "tuning-report", p.parse_args(rest)

    if cmd == "--propose-inventory":
        p = _p("--propose-inventory")
        p.add_argument(
            "days", nargs="?", type=positive_int("window days"), default=None,
            help="only mine alerts the desk INVESTIGATED in the last DAYS "
                 "days (investigated_at, as the digest windows; a ruling "
                 "that arrived later still counts). Default: all history. "
                 "The window never scopes the true-positive disqualifier.",
        )
        return "propose-inventory", p.parse_args(rest)

    if cmd == "--export-case":
        p = _p("--export-case")
        p.add_argument("alert_id", nargs="?", default=None)
        return "export-case", p.parse_args(rest)

    if cmd == "--rotate-history":
        p = _p("--rotate-history")
        p.add_argument(
            "days", nargs="?", type=positive_int("retention days"),
            default=ROTATE_RETENTION_DAYS,
            help="archive records older than this many days",
        )
        p.add_argument(
            "--dry-run", action="store_true",
            help="report what would move, change nothing",
        )
        p.add_argument(
            "--include-human-records", action="store_true",
            help="ALSO rotate analyst rulings and the TheHive provenance "
                 "ledger; both are safety inputs and are held back by "
                 "default (the command explains what each one costs)",
        )
        return "rotate-history", p.parse_args(rest)

    if cmd == "--migrate-memory":
        p = _p("--migrate-memory")
        p.add_argument(
            "--dry-run", action="store_true",
            help="report what would be imported, write nothing",
        )
        return "migrate-memory", p.parse_args(rest)

    if cmd in ("--sync-feedback", "--scorecard", "--memory-status",
               "--import-rules", "--coverage-report"):
        _p(cmd).parse_args(rest)  # accepts nothing; rejects stray args
        return cmd.lstrip("-"), argparse.Namespace()

    # A leading-dash token that is not a known command: don't silently
    # treat it as a filename — say so and exit.
    print(f"Unknown command '{cmd}'.\n\n{USAGE}", file=sys.stderr)
    sys.exit(2)


def _telemetry_line(inv: Investigation) -> str:
    """One-line cost/latency summary, or '' when nothing was recorded."""
    tel = inv.telemetry
    if not tel:
        return ""
    from .pricing import is_priced

    cost = f"${tel.cost_usd:.4f}" if is_priced(tel.model) else "cost unpriced"
    tools = f" tools={tel.tool_calls}" if tel.tool_calls else ""
    retries = f" retries={tel.retries}" if tel.retries else ""
    routing = f"\n  routing: {tel.routing}" if tel.routing else ""
    return (
        f"[{cost} · {tel.duration_seconds:.1f}s · "
        f"{tel.input_tokens}in/{tel.output_tokens}out · "
        f"{tel.api_calls} call(s){tools}{retries}]{routing}"
    )


def _require_investigation_keys() -> None:
    """Every real investigation calls the model and the enrichment tools;
    demand those keys up front so a keyless run fails fast and legibly
    (the library itself stays lazy — see soc_copilot/config.py)."""
    from .config import settings

    settings.require(
        "ANTHROPIC_KEY", "ABUSEIPDB_KEY", "VIRUSTOTAL_KEY", "URLSCAN_KEY"
    )


async def _investigate(
    copilot: SOCCopilot,
    alert: Alert,
    agentic: bool,
    tiered: bool = False,
    attempt_id: str | None = None,
) -> Investigation:
    mode = "agentic — model decides tool calls" if agentic else (
        "phase one — fixed enrichment pipeline"
    )
    if tiered:
        log.info("[mode: %s; tiered — cheap first pass, promote if in doubt]",
                 mode)
        inv = await copilot.investigate_tiered(
            alert, agentic=agentic, attempt_id=attempt_id
        )
    else:
        log.info("[mode: %s]", mode)
        inv = (
            await copilot.investigate_agentic(alert, attempt_id=attempt_id)
            if agentic
            else await copilot.investigate(alert, attempt_id=attempt_id)
        )
    from .actions import render_actions

    actions = render_actions(inv.response_actions)
    if actions:
        # Narration, not the product: the JSON on stdout carries the same
        # actions in full, so a piped run loses nothing.
        log.info("%s", actions)
    line = _telemetry_line(inv)
    if line:
        log.info("%s", line)
    return inv


def _write_report(alert: Alert, inv: Investigation, out: Path) -> None:
    from .report import render_report

    out.write_text(render_report(alert, inv))
    log.info("HTML report written to %s", out)


async def _run_file(args: argparse.Namespace) -> None:
    _require_investigation_keys()
    alert_path = Path(args.file)
    with alert_path.open() as f:
        alert = Alert(**json.load(f))

    copilot = SOCCopilot()
    with alert_context(alert.alert_id):
        investigation = await _investigate(
            copilot, alert, args.agentic, getattr(args, "tiered", False)
        )

        # Opt-in: a tool should not drop files into the operator's working
        # directory unasked. The investigation JSON still prints to stdout
        # below, so nothing is lost by default.
        if args.debug:
            debug_path = Path(args.debug)
            with debug_path.open("w") as f:
                json.dump(
                    {
                        "mode": "agentic" if args.agentic else "phase_one",
                        "alert": alert.model_dump(mode="json"),
                        "evidence_raw": [
                            e.model_dump(mode="json")
                            for e in investigation.evidence
                        ],
                        "investigation": investigation.model_dump(mode="json"),
                    },
                    f,
                    indent=2,
                    default=str,
                )
            log.info("Full debug written to %s", debug_path)

        if args.report:
            _write_report(alert, investigation, Path(args.report))

        await _maybe_open_case(alert, investigation, args.case, copilot.history)

    # The deliverable: stdout, print — `soc-copilot alert.json | jq` works
    # because every narrated line above went to stderr.
    print(investigation.model_dump_json(indent=2))


async def _run_elastic(args: argparse.Namespace) -> None:
    from .elastic import ElasticAlertSource

    _require_investigation_keys()
    limit = args.limit
    try:
        source = ElasticAlertSource()
    except RuntimeError as e:
        log.error("%s", e)
        sys.exit(1)
    log.info("Fetching up to %d open detection alerts from Elastic...", limit)
    alerts = await source.fetch_alerts(limit=limit)
    if not alerts:
        log.info("No open alerts found.")
        return

    copilot = SOCCopilot()
    for alert in alerts:
        with alert_context(alert.alert_id):
            log.info("\n=== %s — %s ===", alert.alert_id, alert.title)
            investigation = await _investigate(
                copilot, alert, args.agentic, getattr(args, "tiered", False)
            )

            campaign = bool(
                investigation.correlation
                and investigation.correlation.is_campaign
            )
            log.info(
                "verdict=%s confidence=%s escalate=%s campaign=%s "
                "injection_flags=%d",
                investigation.verdict, investigation.confidence,
                investigation.escalation_recommended, campaign,
                len(investigation.injection_flags),
            )

            if args.report:
                reports_dir = Path("reports")
                reports_dir.mkdir(exist_ok=True)
                _write_report(
                    alert, investigation,
                    reports_dir / f"{alert.alert_id}.html",
                )

            if args.push:
                doc_id = await source.push_investigation(alert, investigation)
                log.info("Pushed investigation to Elastic (doc id: %s)", doc_id)

            await _maybe_open_case(
                alert, investigation, args.case, copilot.history
            )


def _prioritize(
    copilot: SOCCopilot, fresh: list[tuple[str, Alert]]
) -> list[tuple[str, Alert, str]]:
    """Order this cycle's fresh alerts the way a human lead would — a
    coordinated campaign and recurring true positives ahead of raw
    severity — using only deterministic pre-LLM signals (severity, prior
    sightings, a correlation pass). Returns (doc_id, alert, reason),
    highest priority first; ties keep Elastic's recency order.

    The signals are recomputed from the store here, cheaply and without
    the API, so a backlog is triaged before any model call is spent —
    the investigation recomputes the same memory internally, which is a
    small duplicate read the summary-index roadmap item will remove.
    """
    from .config import settings
    from .triage import priority_score

    scored = []
    for doc_id, alert in fresh:
        priors = copilot.history.prior_sightings(alert)
        correlation = copilot.history.correlate(
            alert, window_hours=settings.CORRELATION_WINDOW_HOURS
        )
        score, why = priority_score(alert, priors, correlation)
        scored.append((score, doc_id, alert, why))
    scored.sort(key=lambda t: t[0], reverse=True)  # stable: ties keep order
    return [(doc_id, alert, why) for _, doc_id, alert, why in scored]


async def _already_indexed(source, alert_id: str, since) -> bool:
    """Did the interrupted run's own push land? Any failure to ask
    answers "no".

    Every gate in soc_copilot/resume.py fails toward a fresh
    investigation; this one lives outside that function and used to be
    the exception — an unreachable or unreadable results index (a 404
    before anything has ever been pushed, or a least-privilege key with
    write but not read) turned a RuntimeError loose and failed the alert
    INSTEAD of completing it. That failure was self-perpetuating: the
    state that triggers a resume is exactly the state a failed resume
    preserves, so every resumable alert failed on every cycle for the
    whole window — worked==0 with failures, which the watchdog scores as
    sick, pages at 3 cycles and exits(2) at 30 (review catch, two
    lenses). Degrading to "assume not indexed" costs at worst the one
    duplicate results row this check exists to avoid, and keeps the
    alert moving.
    """
    try:
        return await source.has_investigation(alert_id, since.isoformat())
    except Exception as e:
        log.warning(
            "Could not check whether the interrupted run already indexed "
            "%s (%s); pushing the result rather than risking losing it — "
            "this may leave a duplicate results row.", alert_id, e,
        )
        return False


async def _work_alert(
    copilot: SOCCopilot,
    source,
    doc_id: str,
    alert: Alert,
    seen: set[str],
    *,
    agentic: bool,
    tiered: bool,
    auto_close: bool,
    notify: bool,
    case: bool,
    dedup_window: int | None,
    resume_window: int = 0,
    fence: Callable[[str], Awaitable[None]] | None = None,
) -> str:
    """Work ONE alert from the watch queue: investigate (or resume an
    interrupted run, or borrow a dedup-suppressed conclusion), push the
    result, set the alert's status, and offer the outcome to the
    case/notify policies. Returns how the conclusion was reached —
    "worked", "resumed", or "borrowed" — which is what keeps the
    watchdog from reading a model-free completion as proof the model
    pipeline is alive. Raises on failure — the cycle catches and retries
    the alert next poll.

    The ORDER of effects is the contract this seam exists to pin, and the
    tests in tests/test_watch.py hold it:

    1. push_investigation  — the result lands in Elastic first
    2. set_alert_status    — closed (auto-close) or acknowledged
    3. record_closure      — LAST, only after both Elastic writes, so the
       local log asserts what HAPPENED, not what was about to happen. A
       push failure leaves no phantom closure (review catch from the
       scorecard increment); a crash between the status write and the
       record undercounts automation instead — the safe direction.
    4. seen.add + progress "completed" — only a fully-recorded alert is
       marked done, in memory for this process and on disk for the next
    5. case/notify         — never for an auto-closed alert (it needs no
       human owner, so it must generate no case noise and no page)

    That order is what makes the resume path (soc_copilot/resume.py)
    necessary: the history record is written inside the investigate call,
    BEFORE step 1, so every crash from there to step 2 leaves a paid-for
    verdict on disk and an alert still open.

    What makes it SAFE is the progress ledger, written either side of that
    span (step 0 "started", step 4 "completed"). An earlier draft argued
    instead that steps 3-5 could not have run in a resumable state,
    "because if step 2 had completed the alert would not be in the open
    queue" — which inverts the implication. Step 2 completing means the
    alert LEFT the queue then, not that it cannot be back in it now: any
    workflow_status reset (an analyst demanding a second look, a Kibana
    bulk action, a SOAR playbook) puts a fully-worked alert back. Three
    review lenses found it, and the reproduction showed a resume undoing
    an analyst's re-open, opening a SECOND TheHive case, paging twice and
    appending a duplicate closure. The ledger makes the premise true by
    construction rather than by inference: a "completed" alert is never
    resumed, so a re-open gets the fresh look it asked for.

    A claim alone is still not enough. An attempt can die after "started"
    and before its own record, and then the latest record is an older
    one: a completed run's from before a re-open, or a one-shot
    `--from-elastic` run's. So every attempt carries an id, written on
    its claim and on the record its investigation writes, and only a
    matching pair is resumed. A resume claims the alert again under the
    interrupted attempt's id, so a crash mid-resume stays resumable.

    With a lease, `fence` renews it right before step 1 and right before
    step 2, so nothing is delivered on a lease nobody could confirm. The
    first comes once the conclusion is in hand and the auto-close
    decision is made, ahead of a resume's search for its own row as well
    as the push, so it guards the fresh, resumed and borrowed paths
    alike. Two are enough. A fence that passes has written a new version
    of the lease, a standby takes over no earlier than a full TTL after
    that write was sent, and MIN_TTL_SECONDS (soc_copilot/lease.py)
    makes every TTL long enough for a fence and the step it guards to
    finish, as long as only watchers write the lease. So a lease lost at
    the first fence has delivered nothing of the alert, and one lost at
    the second only its results row. After step 2 nothing asks for the
    lease again: the status write is made with refresh=true and only
    open alerts are fetched, so a watcher that takes over no longer sees
    this alert, and nobody else would record its closure, open its case
    or send its page. A fence raises LeaseLost or LeaseError, which end
    the cycle and fail no alert (see _watch_once).
    """
    from .closure import should_auto_close

    outcome = "worked"
    investigation = None
    resumed_at = None
    # Names this attempt on its claim in the progress ledger and on the
    # record its investigation writes. A resume trusts a record only when
    # the two match, because only then did the interrupted attempt itself
    # reach that conclusion.
    attempt_id = uuid.uuid4().hex
    if resume_window:
        from .resume import find_resumable

        found = find_resumable(copilot.history, alert, resume_window)
        if found:
            investigation, resumed_at = found.investigation, found.investigated_at
            outcome = "resumed"
            # Claim it again as the SAME attempt, so a crash during this
            # resume leaves the record matching the claim and still
            # resumable, instead of costing the model call it saves.
            attempt_id = found.attempt_id
            # WARNING, not INFO: an alert acknowledged with a verdict this
            # process never computed is the one line an operator must be
            # able to find when reconstructing what a crash cost them.
            log.warning("[resume: %s]", found.reason)
    # Step 0 of the ordering contract: claim the alert BEFORE spending
    # anything on it, so a crash from here to step 4 is legible as an
    # interruption rather than inferred from circumstance.
    copilot.history.record_watch_progress(
        alert.alert_id, doc_id, "started", attempt_id=attempt_id
    )
    if investigation is None and dedup_window:
        from .dedup import try_suppress

        result = try_suppress(copilot.history, alert, dedup_window)
        if result:
            investigation, suppressed_reason = result
            outcome = "borrowed"
            log.info("[dedup: %s — no model call spent]", suppressed_reason)
    if investigation is None:
        investigation = await _investigate(
            copilot, alert, agentic, tiered, attempt_id=attempt_id
        )
    close, reason = (
        should_auto_close(investigation) if auto_close else (False, None)
    )
    if fence is not None:
        await fence("nothing of this alert was delivered")
    # A resumed run may already have pushed before it died — the push is
    # the write immediately before the status write it never reached. /_doc
    # mints a new id every time, so an unconditional re-push would index a
    # second row for one investigation and double-count its cost in every
    # dashboard. One search settles it, scoped to results indexed since
    # THIS run's investigation so an older row for the same alert cannot
    # answer for it.
    if outcome == "resumed" and await _already_indexed(
        source, alert.alert_id, resumed_at
    ):
        result_id = "(already indexed by the interrupted run)"
        log.info("Result already in the index from the interrupted run; "
                 "not indexing a second copy.")
    else:
        result_id = await source.push_investigation(
            alert,
            investigation,
            auto_closed=close,
            closure_reason=reason,
        )
    if fence is not None:
        await fence("only this alert's results row was delivered")
    await source.set_alert_status(
        doc_id, "closed" if close else "acknowledged"
    )
    if close:
        copilot.history.record_closure(alert.alert_id, reason)
    seen.add(doc_id)
    # The durable twin of seen.add, and the fact that stops this alert
    # being mistaken for an interrupted one if it is ever re-opened.
    copilot.history.record_watch_progress(alert.alert_id, doc_id, "completed")
    if not close:
        case_id = await _maybe_open_case(
            alert, investigation, case, copilot.history
        )
        await _maybe_notify(alert, investigation, notify, case_id)
    disposition = (
        f"alert CLOSED autonomously ({reason})"
        if close
        else "alert acknowledged"
    )
    log.info(
        "verdict=%s confidence=%s escalate=%s -> pushed %s, %s",
        investigation.verdict, investigation.confidence,
        investigation.escalation_recommended, result_id, disposition,
    )
    # Which of the three ways this completed. Both model-free ways
    # ("resumed", "borrowed") must stay out of the watchdog's `worked`
    # count: neither is proof the investigation pipeline is alive.
    return outcome


def _die_by_signal(loop: asyncio.AbstractEventLoop, sig: int) -> None:
    """Terminate the way the signal itself would have, had nothing been
    listening: restore the default disposition and re-raise on ourselves,
    so the wait status is WIFSIGNALED — what a supervisor calls a clean
    stop — rather than an exit CODE of 143, which systemd classifies as
    a failure (review catch).

    A module-level seam so tests can observe the death without dying:
    patching os._exit is not enough once the process really does die by
    signal, and a handler bug then takes the whole test runner with it —
    which is exactly what happened when this fix first landed.
    """
    loop.remove_signal_handler(sig)
    os.kill(os.getpid(), sig)


def _install_stop_handler(
    stop: asyncio.Event, sig: int = signal.SIGTERM
) -> None:
    """Make SIGTERM a DRAIN, not a kill: `systemctl stop` and
    `docker stop` both deliver it, and until now it cut down whatever
    alert was mid-investigation — safe by write ordering, but paid for
    (the model call was spent and the verdict discarded). The handler
    sets the stop event; the watch loop finishes the alert in flight,
    starts nothing new, and exits 0.

    A SECOND signal is the operator saying "now": the process dies BY
    that signal rather than exiting with its number. Both report 143 to
    a shell, but only death-by-signal is what supervisors call a clean
    stop — an exit CODE of 143 is a failure to systemd, which with
    `Restart=on-failure` would leave the unit failed or, outside a stop
    job, restart the process the operator just force-stopped (review
    catch: the docstring claimed dashboards read both shapes alike, and
    systemd is exactly the supervisor that does not).

    Unix-only (loop.add_signal_handler), like the deployment itself; a
    loop without signal support says so plainly instead of surfacing an
    empty configuration error."""
    loop = asyncio.get_running_loop()

    def _on_signal() -> None:
        if stop.is_set():
            log.error(
                "Second stop signal — exiting immediately. Mid-alert "
                "work is discarded (safe by write ordering)."
            )
            # Nothing runs after this: the signal is unblocked and
            # delivered to this thread immediately.
            _die_by_signal(loop, sig)
            return
        log.warning(
            "Stop signal received — finishing the alert in flight, then "
            "exiting cleanly. Send the signal again to exit immediately "
            "(`systemctl kill`, or repeat `docker stop`)."
        )
        stop.set()

    try:
        loop.add_signal_handler(sig, _on_signal)
    except NotImplementedError as e:
        # Only reachable on an event loop without Unix signal support
        # (native Windows). Left as a RuntimeError so cli() prints one
        # line, but WITH a message: NotImplementedError subclasses
        # RuntimeError and arrives empty, so the operator got a bare
        # "Configuration error:" blaming a config that is fine.
        raise RuntimeError(
            "--watch needs a Unix event loop for its graceful stop "
            "(SIGTERM drain); this platform's loop has no signal support"
        ) from e


def _should_sync_feedback(
    feedback: bool, stop: asyncio.Event, last_sync: float, now: float
) -> bool:
    """Whether this cycle should pull analyst rulings from TheHive.

    A predicate rather than an inline condition so the STOP clause is
    pinned by a test: starting a full TheHive sync after a stop signal
    can spend a chunk of the supervisor's grace on work no one is
    waiting for, and as shell code inside the loop nothing executed it
    (review catch)."""
    if not feedback or stop.is_set():
        return False
    return now - last_sync >= FEEDBACK_SYNC_INTERVAL


async def _sleep_or_stop(stop: asyncio.Event, interval: float) -> bool:
    """The poll-cycle sleep, interruptible by the stop event. Returns
    True to keep looping, False when the shutdown drain should begin —
    immediately if the stop already happened during the cycle, mid-sleep
    if the signal lands there (a stop must never wait out the interval;
    at the default 60s that would eat most of a supervisor's grace
    period doing nothing)."""
    if stop.is_set():
        return False
    try:
        await asyncio.wait_for(stop.wait(), timeout=interval)
    except TimeoutError:
        return True
    return False


async def _watch_once(
    copilot: SOCCopilot,
    source,
    seen: set[str],
    *,
    agentic: bool,
    tiered: bool,
    auto_close: bool,
    notify: bool,
    case: bool,
    dedup_window: int | None,
    resume_window: int = 0,
    stop: asyncio.Event | None = None,
    lease: LeaseManager | None = None,
) -> CycleReport:
    """One poll cycle: fetch open alerts, work the fresh ones in priority
    order. A single alert's failure is contained to that alert — logged,
    left un-acknowledged (and out of `seen`), and so retried next cycle
    — never allowed to kill the cycle or the alerts queued behind it.
    Raises only when the FETCH itself fails; the loop shell logs that as
    a failed cycle and retries after the interval.

    Returns a CycleReport of what was accomplished — the watchdog's
    input. Counting here rather than in the shell keeps the judgment
    testable: the per-alert catch below is exactly the spot that
    swallows an every-alert failure (expired API key) so quietly that
    only these counts can surface it.

    With a `lease`, the cycle confirms it before the fetch and before
    each alert, hands each alert the lease's fence (see _work_alert),
    and stamps the lease's progress once an alert is done with, however
    it went. What a check or a fence raises ends the cycle and is no
    alert's failure. A lost lease leaves the report as it stands. One
    that could not be confirmed is an ERROR naming the lease index, and
    the report is crashed unless an alert was worked. A renewer found
    dead is an ERROR and then SystemExit(2), the one other way out of
    here.
    """
    report = CycleReport()
    if stop is not None and stop.is_set():
        # The stop landed before this cycle began (during the previous
        # sleep or the feedback sync). Fetching now would spend up to
        # ~41s of the supervisor's grace — a 20s timeout plus a
        # replayable retry — to build a queue we are about to abandon
        # (review catch).
        log.warning("Draining for shutdown: skipping this poll cycle.")
        return report
    fence = lease.fence if lease is not None else None
    # The alert being worked, so that the line about a fence that stopped
    # it, said below and outside its block, still carries its id.
    in_flight = None
    try:
        # The lease is confirmed before the fetch and before each alert,
        # so no model call starts on a lease that could not be confirmed
        # a moment earlier. Each check comes after its stop check: against
        # a silent cluster it can spend ~41s of the supervisor's grace too.
        if lease is not None:
            await lease.hold_check()
            # A stop may land while the check is out, which can take ~41s,
            # and a drain starts nothing new, not even a fetch. So the
            # stop is looked at again here.
            if stop is not None and stop.is_set():
                log.warning("Draining for shutdown: skipping this poll cycle.")
                return report
        hits = await source.fetch_alert_hits(limit=10, status="open")
        fresh = [(d, a) for d, a in hits if d not in seen]
        prioritized = _prioritize(copilot, fresh)
        for worked_ahead, (doc_id, alert, why) in enumerate(prioritized):
            # The drain point: a stop landing mid-alert lets THAT alert
            # finish (its model call is already paid for; the write ordering
            # completes it honestly), and everything behind it stays open in
            # Elastic for the next start. Checked between alerts only —
            # in-flight work is never cancelled.
            if stop is not None and stop.is_set():
                log.warning(
                    "Draining for shutdown: leaving %d fresh alert(s) "
                    "unstarted — they stay open in Elastic for the next "
                    "start.", len(prioritized) - worked_ahead,
                )
                break
            if lease is not None:
                await lease.hold_check()
                # Looked at again for the same reason as before the fetch:
                # a stop that landed while the check was out leaves this
                # alert and those behind it unstarted.
                if stop is not None and stop.is_set():
                    log.warning(
                        "Draining for shutdown: leaving %d fresh alert(s) "
                        "unstarted — they stay open in Elastic for the next "
                        "start.", len(prioritized) - worked_ahead,
                    )
                    break
            # The correlation id: every line logged while THIS alert is being
            # worked — the mode line, tool chatter, the failure — carries its
            # id in JSON mode, so one alert's story greps out of the night.
            with alert_context(alert.alert_id):
                in_flight = alert.alert_id
                log.info(
                    "\n=== %s — %s [priority: %s] ===",
                    alert.alert_id, alert.title, why,
                )
                try:
                    outcome = await _work_alert(
                        copilot, source, doc_id, alert, seen,
                        agentic=agentic, tiered=tiered, auto_close=auto_close,
                        notify=notify, case=case, dedup_window=dedup_window,
                        resume_window=resume_window, fence=fence,
                    )
                    if outcome == "borrowed":
                        report.borrowed += 1
                    elif outcome == "resumed":
                        report.resumed += 1
                    else:
                        report.worked += 1
                except (LeaseLost, LeaseError, RenewerDied):
                    # The lease's, never this alert's: they end the cycle
                    # below. Counted here, they would send the operator to
                    # fix an alert in Elastic.
                    raise
                except Exception as e:
                    report.failed += 1
                    report.failed_ids.add(alert.alert_id)
                    log.error("FAILED (will retry next cycle): %s", e)
                finally:
                    # Finishing an alert is progress whatever became of
                    # it: the stall rule counts from the last stamp, and
                    # an alert that failed slowly is no hung loop.
                    if lease is not None:
                        lease.stamp()
            in_flight = None
    except LeaseLost as e:
        # Another watcher has the queue now, or this one let it go. The
        # line says who has it or why it was let go, and what of an alert
        # in flight was delivered.
        with alert_context(in_flight) if in_flight else nullcontext():
            log.warning("%s", e)
    except LeaseError as e:
        # Crashed unless an alert was worked: borrowed and resumed ones
        # prove nothing about the pipeline (soc_copilot/watchdog.py), and
        # a crashed streak is systemic, so the page and the exit apply,
        # and the cause lets them name the lease index.
        with alert_context(in_flight) if in_flight else nullcontext():
            log.error(
                "Could not confirm the lease in %s, so this cycle ends "
                "here (no alert is at fault): %s", lease.index.name, e,
            )
        report.crashed = report.worked == 0
        report.causes += (
            f"confirming the lease in {lease.index.name} ({e.brief})",
        )
    except RenewerDied as e:
        # Nothing would keep the lease renewed between the checks, so it
        # could lapse under an alert being worked, and a supervisor starts
        # this watcher afresh. A plain SystemExit, not the watchdog's, so
        # that the release on the way out gives the reason `error`.
        log.error("%s", e)
        raise SystemExit(2) from e
    return report


async def _page_watch_health(text: str) -> None:
    """Best-effort page about the copilot's OWN health.

    Uses the webhook channel whenever WEBHOOK_URL is configured — even
    without --notify. That flag gates per-alert noise; this is the desk
    reporting itself down, which is the one message the channel exists
    for. No URL, or a failed POST (the webhook may share the outage),
    degrades to a loud line: never fatal, and never silent.
    """
    from .config import settings
    from .notify import WebhookClient

    if not settings.WEBHOOK_URL:
        log.warning("HEALTH: %s (no WEBHOOK_URL configured; cannot page)",
                    text)
        return
    try:
        # Top-level `text` is the channel's contract (see notify.py): it is
        # what Slack/Mattermost/generic hooks render, and they 400-reject a
        # payload without it — which would have turned this page into the
        # exact silent failure it exists to announce (review catch). The
        # structured fields ride beside it for programmatic consumers.
        await WebhookClient().post({
            "text": f"🤒 {text}",
            "kind": "copilot-health",
            "summary": text,
        })
        log.warning("HEALTH: paged webhook — %s", text)
    except RuntimeError as e:
        log.error("HEALTH: could not page webhook (%s) — %s", e, text)
    except Exception as e:
        # Broad on purpose: this is the best-effort path of last resort,
        # and anything escaping here would kill the loop at the exact
        # moment it first tried to report sickness — httpx.InvalidURL from
        # a typo'd WEBHOOK_URL is not an httpx.HTTPError, so the narrower
        # RuntimeError-only catch did exactly that (review catch).
        # Only the class is named: the text of an error that is not our
        # own may quote WEBHOOK_URL, as idna's does for a host label.
        log.error(
            "HEALTH: could not page webhook (%s) — %s", type(e).__name__, text
        )


class WatchdogExit(SystemExit):
    """The watchdog's exit 2. A SystemExit, so the process still exits 2
    for a supervisor to restart, but a type of its own, so a lease
    released on the way out can name the watchdog as the reason."""


def _what_failed(causes: tuple[str, ...]) -> str:
    """The sentence a health line carries to name what failed outside any
    single alert. Empty without causes, so a streak of failing alerts
    keeps its old wording."""
    return f" What failed: {'; '.join(causes)}." if causes else ""


async def _act_on_watch_health(
    action: str | None,
    sick_cycles: int,
    *,
    systemic: bool = True,
    stuck_ids: frozenset[str] = frozenset(),
    causes: tuple[str, ...] = (),
    standby: bool = False,
) -> None:
    """Carry out the watchdog's verdict. Split from the loop shell so the
    page-once and exit-nonzero behaviors are pinned by tests rather than
    read off an infinite loop.

    The page must tell the truth about what happens next, and that
    depends on which kind of sick the desk is: a systemic streak really
    is counting down to an exit, but a confined streak (one poisoned
    alert) pages and then HOLDS — observe() never returns "exit" for it —
    so promising "will exit for a supervisor restart" there asserts a
    restart that never comes to the one person acting on the page
    (review catch).

    A standby has pages of its own. It completes no work, so they speak
    of taking over instead. It works no alerts, so its sick intervals
    are all crashed and its streak is always systemic: it needs no stuck
    page. A failed lease request or a standby's failed step names no
    alert, so the pages that promise or announce an exit say what
    failed. They also say what a standby cannot tell: whether anybody
    works the queue. In an outage that outlasts the active watcher's
    exit, or at a start into one, every watcher is a standby."""
    failed = _what_failed(causes)
    if action == "page":
        if standby:
            await _page_watch_health(
                f"soc-copilot standby is unhealthy: {sick_cycles} intervals "
                f"in a row it could not have taken over.{failed} If no "
                f"watcher holds the lease, nobody is working the queue. "
                f"Still trying; will exit for a supervisor restart if this "
                f"persists."
            )
        elif systemic:
            await _page_watch_health(
                f"soc-copilot watch loop is unhealthy: {sick_cycles} "
                f"consecutive cycles completed no work. Still retrying; "
                f"will exit for a supervisor restart if this persists."
                f"{failed}"
            )
        else:
            ids = ", ".join(sorted(stuck_ids)) or "one alert"
            await _page_watch_health(
                f"soc-copilot watch loop is stuck: {sick_cycles} "
                f"consecutive cycles completed no work, all failing on "
                f"{ids}. The process stays up and keeps retrying — ack or "
                f"fix that alert in Elastic. It escalates to an exit only "
                f"if more alerts start failing."
            )
    elif action == "exit":
        if standby:
            await _page_watch_health(
                f"soc-copilot standby is exiting after {sick_cycles} "
                f"intervals in a row in which it could not have taken "
                f"over, so a supervisor can restart it.{failed} If no "
                f"watcher holds the lease, nobody is working the queue."
            )
            log.error(
                "Standby exiting: %d intervals in a row it could not have "
                "taken over.%s", sick_cycles, failed,
            )
        else:
            await _page_watch_health(
                f"soc-copilot watch loop is exiting after {sick_cycles} "
                f"consecutive failed cycles so a supervisor can restart it."
                f"{failed}"
            )
            log.error(
                "Watch loop exiting: %d consecutive cycles completed no "
                "work. A supervisor (systemd/docker) should restart the "
                "process; without one, restart it manually.", sick_cycles,
            )
        raise WatchdogExit(2)


async def _run_watch_cycle(
    copilot: SOCCopilot,
    source,
    seen: set[str],
    watchdog: Watchdog,
    args: argparse.Namespace,
    stop: asyncio.Event | None = None,
    *,
    lease: LeaseManager | None = None,
) -> None:
    """One SUPERVISED cycle: work the queue, report to the watchdog, act.

    This is the seam that keeps the health wiring testable — the crash
    path (a failed fetch becomes a crashed CycleReport, never a healthy
    one) lives here, and the active watcher's observe→act handoff is
    reached only from here, through _judge, not from the infinite loop
    (review catch: as shell code, a mutant discarding the action survived
    every test). A standby's reports go through _judge from _stand_by.
    """
    from .config import settings

    # Read OUTSIDE the try: a configuration problem is not a poll-cycle
    # failure, and laundering it into one would report "retrying in 60s"
    # about something no retry can fix, while sickening the watchdog
    # toward an exit(2) restart loop that reruns the same bad config.
    resume_window = settings.RESUME_WINDOW_MINUTES
    try:
        report = await _watch_once(
            copilot, source, seen,
            agentic=args.agentic, tiered=args.tiered,
            auto_close=args.auto_close, notify=args.notify,
            case=args.case, dedup_window=args.dedup,
            resume_window=resume_window, stop=stop, lease=lease,
        )
    except Exception as e:
        report = CycleReport(crashed=True)
        if stop is not None and stop.is_set():
            # Promising a retry here would be a lie the very next line
            # contradicts: the drain exits without another cycle (review
            # catch).
            log.error(
                "Poll cycle failed during shutdown drain (not retried; "
                "open alerts stay open in Elastic): %s", e,
            )
        else:
            log.error(
                "Poll cycle failed (retrying in %ds): %s", args.interval, e
            )
    if stop is not None and stop.is_set():
        # A drained cycle is NOT evidence: it was cut short on purpose.
        # Observing it would let a partially-quiet drain fake a recovery
        # mid-outage (resetting the sick streak with a "recovered" line
        # while nothing recovered), and a sick drained cycle could page
        # — or raise the watchdog's exit(2) — during an operator stop
        # that is about to exit 0. The watchdog judges full cycles only.
        return
    if lease is not None and not lease.held:
        # Nor is a cycle that ended without the lease: the queue is
        # another watcher's now, or about to be. Cut short by that, a
        # quiet cycle would fake a recovery, as a drained one would, and
        # a sick one would count against the role this watcher is leaving.
        return
    await _judge(watchdog, report)


async def _judge(
    watchdog: Watchdog, report: CycleReport, *, standby: bool = False
) -> None:
    """Show the watchdog one report, then log and act on its verdict.

    One place for both roles, so a standby (`standby=True`) is judged the
    same way as the active watcher and only the wording of its lines
    differs."""
    prev_sick = watchdog.consecutive_sick
    action = watchdog.observe(report)
    _log_watch_health(watchdog, action, prev_sick, standby=standby)
    await _act_on_watch_health(
        action, watchdog.consecutive_sick,
        systemic=watchdog.systemic, stuck_ids=watchdog.streak_failed_ids,
        causes=watchdog.streak_causes, standby=standby,
    )


def _log_watch_health(
    watchdog: Watchdog,
    action: str | None,
    prev_sick: int,
    *,
    standby: bool = False,
) -> None:
    """The heartbeat between the thresholds. The page (at 3) and the
    exit (at 30) each announce themselves, but the 26 cycles between
    them used to pass in silence — an operator reading the log during an
    outage had per-cycle FAILED lines and no way to know how deep into
    the countdown the desk was, or whether the streak even COULD end in
    an exit. Every sick cycle that takes no action now says where the
    streak stands and which kind of sick it is (systemic — counting
    down to a supervisor restart — or one poisoned alert that pages and
    holds forever). Recovery is announced at the same WARNING level the
    sickness was, so a level-filtered view that saw the outage start
    also sees it end.

    A standby's lines count intervals and speak of taking over, since it
    completes no work. Its streak is always systemic, so its heartbeat
    gives the exit threshold instead of a scope, and names what failed."""
    if prev_sick and not watchdog.consecutive_sick:
        if standby:
            log.warning(
                "HEALTH: recovered: this standby can take over again after "
                "%d sick interval(s).", prev_sick,
            )
            return
        log.warning(
            "HEALTH: recovered — work is completing again after %d sick "
            "cycle(s).", prev_sick,
        )
        return
    if action is not None or not watchdog.consecutive_sick:
        return  # page/exit speak for themselves; healthy needs no pulse
    # After the threshold, the page already fired (or was attempted and
    # said so at ERROR) — phrasing it as still ahead would misreport the
    # outage's own timeline (review catch).
    page_word = (
        "paged at" if watchdog.consecutive_sick >= watchdog.page_after
        else "pages at"
    )
    if standby:
        log.warning(
            "HEALTH: standby sick streak at %d consecutive interval(s), "
            "%s %d, exits at %d.%s",
            watchdog.consecutive_sick, page_word, watchdog.page_after,
            watchdog.exit_after, _what_failed(watchdog.streak_causes),
        )
        return
    if watchdog.systemic:
        scope = (
            f"systemic — exits for a supervisor restart at "
            f"{watchdog.exit_after}"
        )
    else:
        ids = ", ".join(sorted(watchdog.streak_failed_ids))
        scope = (
            f"confined to {ids} — pages then holds; a lone failing alert "
            f"never exits the desk (ack or fix it in Elastic)"
        )
    log.warning(
        "HEALTH: sick streak at %d consecutive cycle(s), %s %d (%s).",
        watchdog.consecutive_sick, page_word, watchdog.page_after, scope,
    )


async def _open_lease(source, holder: str) -> LeaseManager:
    """This watcher's lease manager, once a startup check has shown that
    the key can do everything leasing will ask of it.

    A wrong ELASTIC_URL, a bad key or a missing privilege stays wrong
    however long the watcher waits, so it exits 1 here, and not when the
    holder dies and the first takeover is refused. An outage passes, so
    the watcher starts standing by without the check: its reads fail
    until the cluster answers, and its watchdog pages and exits as for a
    watcher whose fetch fails.
    """
    # http_client is looked up on the module when this runs, so that a
    # test can hand the lease a stand-in for the cluster.
    from .config import settings
    from .lease import LeaseIndex, http_client

    index = LeaseIndex(
        source.url, source.api_key, settings.ELASTIC_LEASE_INDEX,
        client=http_client(),
    )
    # The lease speaks through the shell's voice (soc_copilot/logsetup.py),
    # also from its renewer's thread, which logging allows.
    lease = LeaseManager(
        index,
        alerts_index=source.alerts_index,
        holder=holder,
        ttl=settings.LEASE_TTL_SECONDS,
        stall=settings.LEASE_STALL_SECONDS,
        say=log.log,
    )
    try:
        # In a worker thread, like every lease request: one can block for
        # ~41s, and a blocked loop cannot hear a stop.
        await asyncio.to_thread(lease.check_access)
    except LeaseError as e:
        if e.outage:
            log.warning(
                "The cluster is down or overloaded, so this watcher starts "
                "standing by without the startup check of the lease index: "
                "%s", e,
            )
            return lease
        hint = ""
        if e.brief in ("HTTP 401", "HTTP 403"):
            hint = (
                f" The key needs read, write and view_index_metadata on "
                f"{index.name}, plus create_index unless the index exists."
            )
        log.error("--lease: %s%s", e, hint)
        sys.exit(1)
    return lease


async def _work_queue(
    copilot: SOCCopilot,
    source,
    seen: set[str],
    watchdog: Watchdog,
    args: argparse.Namespace,
    stop: asyncio.Event,
    *,
    feedback: bool = False,
    lease: LeaseManager | None = None,
) -> None:
    """The active watcher's loop: sync analyst feedback when it is due,
    run one supervised cycle, sleep, and again. Without a lease it is the
    whole watch loop and ends only on a stop. With one it is a tenure's
    work, and it also ends once the lease is no longer held.

    It runs no hold check of its own. _watch_once catches what its checks
    raise, and one raised here would escape _run_watch, where cli would
    call it a configuration error. A poll that fails is the watchdog's
    business, as it is without a lease, and never ends the tenure.

    The record of the last sync starts empty on every call, so every
    tenure begins with a sync: a standby syncs nothing, and its first
    alerts are then worked with the rulings that came back while it stood
    by. Under a lease the progress is stamped before and after the sync,
    because the stall rule counts from the last stamp and a slow sync is
    no hung loop.
    """
    import time

    last_feedback_sync = float("-inf")
    # Under a lease, a cycle that lost it, or a pause that its loss cut
    # short, ends the tenure's work here.
    while lease is None or lease.held:
        if _should_sync_feedback(
            feedback, stop, last_feedback_sync, time.monotonic()
        ):
            last_feedback_sync = time.monotonic()
            if lease is not None:
                lease.stamp()
            try:
                from .casemgmt import TheHiveClient, sync_dispositions

                changed, _, rejected = await sync_dispositions(
                    TheHiveClient(), copilot.history
                )
                if rejected:
                    _print_rejected_rulings(rejected)
                if changed:
                    log.info("Analyst feedback synced from TheHive:")
                    known = {
                        r["alert_id"]
                        for r in copilot.history.iter_records()
                    }
                    _print_rulings(changed, known)
                    await _annotate_elastic(changed, stop=stop)
            except RuntimeError as e:
                log.warning("Feedback sync failed (will retry): %s", e)
            except Exception as e:
                # This line comes back at every sync. Only the class is
                # named: the text of an error that is not our own may quote
                # THEHIVE_URL, as InvalidURL does with the head of a password
                # that holds a raw "/".
                log.warning(
                    "Feedback sync failed (will retry): %s", type(e).__name__
                )
            if lease is not None:
                lease.stamp()
        await _run_watch_cycle(
            copilot, source, seen, watchdog, args, stop=stop, lease=lease
        )
        if not await _pause(stop, args.interval, lease):
            return


async def _pause(
    stop: asyncio.Event, interval: float, lease: LeaseManager | None = None
) -> bool:
    """The sleep between two cycles. Returns False once stopped, as
    _sleep_or_stop does.

    Under a lease it sleeps in slices of at most READ_SECONDS and ends
    early once the lease is no longer held, lost to another watcher or
    given up by the stall rule. A watcher whose lease is gone is then
    back to standing by, and able to take the lease again, within
    seconds, and not at the end of an interval that may be an hour long.
    """
    if lease is None:
        return await _sleep_or_stop(stop, interval)
    left = interval
    while left > 0 and lease.held:
        nap = min(READ_SECONDS, left)
        if not await _sleep_or_stop(stop, nap):
            return False
        left -= nap
    # A pause that the lease's loss cut short, or kept from starting,
    # still reports a stop.
    return not stop.is_set()


async def _stand_by(
    lease: LeaseManager,
    history,
    watchdog: Watchdog,
    stop: asyncio.Event,
    interval: float,
) -> Takeover | None:
    """One spell of standing by: read the lease every READ_SECONDS, or
    every poll interval if that is shorter, until this watcher gets it.
    Returns how it got the lease, or None once stopped.

    Once per poll interval, by the lease's clock, the watchdog judges the
    standby's report, so a standby that cannot take over pages and exits
    like a watcher whose fetch fails. A stop ends the spell before
    anything more is judged: a standby holds nothing, so it exits 0 even
    in the middle of an outage. An interval that ends in a takeover counts
    as quiet, so the watchdog is shown an empty report then, and a sick
    streak ends with its recovery line and not with a page.
    """
    standby, since = Standby(lease, history, stop), lease.clock()
    while True:
        takeover = await standby.check()
        if takeover is not None:
            await _judge(watchdog, CycleReport(), standby=True)
            return takeover
        if stop.is_set():
            return None
        now = lease.clock()
        if now - since >= interval:
            since = now
            await _judge(watchdog, standby.report(), standby=True)
        # A stop that lands during this sleep ends the spell at the next
        # pass, whose check then asks nothing of the cluster.
        await _sleep_or_stop(stop, min(READ_SECONDS, interval))


async def _hold_tenure(
    lease: LeaseManager,
    takeover: Takeover,
    work: Callable[[], Awaitable[None]],
) -> None:
    """One tenure: start renewing the lease, say how it was got, work the
    queue, and let the lease go on every way out.

    The renewer starts before anything slow, such as the page, because
    until it runs nothing renews the lease. The release gives the reason
    the tenure ended: `stop` when the work returns, which it does on a
    stop or once the lease is no longer held, `watchdog` on the watchdog's
    exit, and `error` on anything else, cancellation included. A lease
    that was lost has nothing to release, and one given up by the stall
    rule is released as `stall` (soc_copilot/lease.py). A second SIGTERM,
    a SIGKILL or a crash leaves the lease to lapse a TTL later.
    """
    reason = "error"
    try:
        lease.start_tenure()
        log.warning(
            "Took the lease on %s: %s. Working the queue.",
            lease.alerts_index, takeover.describe(),
        )
        # This page is how a hung loop reaches a human. Keyed on the reason
        # and not on how: a takeover whose answer was lost comes back as
        # "kept", with the reason the lease was taken on.
        if takeover.reason == "stall":
            await _page_watch_health(
                f"soc-copilot: {lease.holder} took the alert queue over from "
                f"{takeover.previous}, whose watch loop stopped making "
                f"progress. Check {takeover.previous}."
            )
        await work()
        reason = "stop"
    except WatchdogExit:
        reason = "watchdog"
        raise
    finally:
        await lease.end_tenure(reason)


async def _take_turns(
    lease: LeaseManager,
    history,
    work: Callable[[Watchdog], Awaitable[None]],
    stop: asyncio.Event,
    interval: float,
) -> None:
    """Stand by until the lease is got, work under it while it is held,
    and stand by again, until a stop.

    Each role has its own watchdog, and a change of role switches which
    one is fed. Each spell standing by gets a fresh one: a spell that ends
    in a takeover ends its streak with an empty report, and any other ends
    the process. The active role's watchdog keeps its streak through a
    spell of up to twice the TTL standing by, so two sick watchers that
    keep trading the lease, about a TTL apart, still reach a page. After a
    longer spell it starts afresh, so a streak from a tenure long past
    cannot turn one sick cycle into a page or an exit.

    Every tenure has ended, through _hold_tenure's finally, before the
    next spell begins. The renewer counts on that: the renewer of an old
    tenure, still trying to land a stall release, would otherwise take
    the next tenure's lease, which carries this process's token too, for
    its own and release it.
    """
    active, left = Watchdog(), None
    try:
        while (takeover := await _stand_by(lease, history, Watchdog(), stop, interval)) is not None:
            if left is not None and lease.clock() - left > 2 * lease.ttl:
                active = Watchdog()      # too long ago to count toward the same streak
            await _hold_tenure(lease, takeover, functools.partial(work, active))
            left = lease.clock()
    finally:
        # Ends a tenure that check began and _hold_tenure never got to
        # run. A lease still being won when a Ctrl+C lands, or one written
        # with both its answers lost and a stop before or during the next
        # read, may escape it and lapse a TTL later, as after a crash.
        await lease.end_tenure("error")


# httpx reasons that quote a host or a port taken from the URL. A user name
# or password holding a raw '/', '?' or '#' ends the authority early, so the
# quoted "host" or "port" is then part of the secret.
_QUOTING_REASONS = (
    "Invalid IPv4 address", "Invalid IPv6 address",
    "Invalid IDNA hostname", "Invalid port",
)
# Reasons that quote nothing from the value. Each passes whole only on
# equality or a full match, so a later httpx that appends a quoted value to
# one of them falls through to the fixed phrase instead of printing it.
_FIXED_REASONS = frozenset({
    "URL too long",
    "For absolute URLs, path must be empty or begin with '/'",
    "Relative URLs cannot have a path starting with '//'",
    "Relative URLs cannot have a path starting with ':'",
})
# The names httpx 0.29.0 can put in a component slot: the keys its urlparse
# validates (httpx/_urlparse.py:140-149).
_COMPONENT_NAME = "(?:scheme|authority|path|query|fragment|userinfo|host|port)"
_FIXED_COMPONENT = re.compile(
    f"URL component '{_COMPONENT_NAME}' too long"
    f"|Invalid URL component '{_COMPONENT_NAME}'"
)
# Every slot takes only those names, here and above, because an open slot
# would pass whole a later httpx message that puts something else there,
# such as part of the value.
_CONTROL_CHARACTER = re.compile(
    f"Invalid non-printable ASCII character in URL(?: {_COMPONENT_NAME} component)?,"
    r" '(?:\\t|\\n|\\r|\\x[0-9a-f]{2})' at position [0-9]+\."
)


def _webhook_url_reason(e: Exception, value: str) -> tuple[str, str]:
    """The reason to log for a refused WEBHOOK_URL, and an optional hint.

    The value is a secret, and some httpx reasons quote part of it, so only
    reasons known to quote nothing pass whole; anything else, such as a
    reason a later httpx adds, gets a fixed phrase because nothing proves
    it safe.
    """
    text = str(e)
    for name in _QUOTING_REASONS:
        if text.startswith(name):
            hint = ""
            if "@" in value:
                hint = (" If it holds a user name and password, "
                        "percent-encode any '/', '?' or '#' in them.")
            return name, hint
    if _CONTROL_CHARACTER.fullmatch(text):
        # Without httpx's own full stop: the line adds one after the bracket.
        return text[:-1], ""
    if text in _FIXED_REASONS or _FIXED_COMPONENT.fullmatch(text):
        return text, ""
    return "httpx refused it for a reason that is not shown", ""


async def _run_watch(args: argparse.Namespace) -> None:
    """Continuous mode: the copilot works the open-alert queue by itself.

    Each cycle: fetch open alerts, order them by deterministic priority
    (soc_copilot/triage.py — campaign and recurring-true-positive signals ahead
    of raw severity, so a backlog is worked the way a human lead would),
    investigate each, push the result, acknowledge the alert in Elastic
    (which removes it from the next poll — acknowledgement IS the dedupe;
    the per-session seen-set is a second guard for the window where a
    status write hasn't taken effect). A failed alert is logged and
    retried on a later cycle rather than killing the loop.

    Dedupe survives a restart too, but not by remembering doc ids. The
    loop records its own progress on each alert (started before it
    commits, completed once every effect has landed — the durable twin
    of `seen`), so a crash between the model call and the
    acknowledgement is a recorded fact rather than an inference. The
    next start FINISHES that run from its own record instead of buying
    the same conclusion again (soc_copilot/resume.py,
    RESUME_WINDOW_MINUTES). The alert then leaves the queue the normal
    way, which is the property a naive "never work this id twice"
    blacklist would have destroyed — and a COMPLETED alert is never
    resumed, so re-opening one in Elastic still gets a fresh look.

    With --auto-close, investigations that pass the deterministic closure
    policy (soc_copilot/closure.py: high-confidence false positive, no
    escalation/injection/campaign signals) close the alert autonomously,
    with the policy reason recorded in the results index. Everything else
    is acknowledged for a human, exactly as without the flag.

    When TheHive is configured, analyst rulings are synced back every
    FEEDBACK_SYNC_INTERVAL seconds — the copilot keeps learning from the
    humans working its cases without an operator remembering to run
    --sync-feedback. A sync failure is logged and retried next time,
    never fatal.

    The loop also watches ITSELF: every cycle reports what it
    accomplished to a Watchdog (soc_copilot/watchdog.py), and a desk
    that stops completing work — the fetch failing outright, or every
    attempted alert failing the way an expired API key makes them —
    pages the webhook once per outage and, if the outage persists, exits
    non-zero so a supervisor can restart it. Before this, that state was
    an endless per-cycle FAILED line printed to nobody.

    Stopping is a DRAIN, not a kill: SIGTERM (systemctl stop, docker
    stop) lets the alert in flight finish — its model call is already
    paid for — starts nothing new, and exits 0; a second SIGTERM exits
    immediately. The drain point sits between alerts in _watch_once and
    inside the interruptible sleep, both tested seams; in-flight work is
    never cancelled, so the write-ordering contract needs no new cases.

    With --lease, several watchers share one queue and one of them works
    it at a time (soc_copilot/lease.py). Each takes turns between two
    roles. It starts as a standby, which works nothing and reads the
    queue's lease, and takes the lease once nobody has it, its holder has
    released it, or it has gone unrenewed for a full TTL. Then it is the
    active watcher and works the queue as above, under the lease, until
    the lease is lost or given up and it stands by again. A stop ends
    either role: the active watcher drains as above and then releases the
    lease, so a standby takes over within seconds. Each role has a
    watchdog of its own, and a standby that cannot take over pages and
    exits like a watcher whose fetch fails.

    The lease's renewer is the one piece of concurrent work: a thread
    that belongs to one tenure. It renews the lease even while the loop
    is blocked on a synchronous read (soc_copilot/httpio.py), and gives
    the lease up for a standby when the loop stops making progress.
    Nothing else runs concurrently: the loop awaits each lease request
    that it hands to a worker thread.

    This shell owns real construction and the startup checks. The loop
    and its feedback-sync timer are _work_queue, the two roles are
    _take_turns, and both are driven by tests (tests/test_watch_lease.py).
    Everything the loop DOES is _watch_once/_work_alert — the seam
    tests/test_watch.py pins, so the ordering contract above is held by
    tests rather than by careful reading — everything the watchdog
    DECIDES and the health actions DO is pinned the same way
    (tests/test_watchdog.py), and the stop path (drain point, signal
    handler, interruptible sleep) is pinned beside them.
    """
    from .config import settings
    from .elastic import ElasticAlertSource

    _require_investigation_keys()
    interval = args.interval
    try:
        source = ElasticAlertSource()
    except RuntimeError as e:
        log.error("%s", e)
        sys.exit(1)

    if args.notify and not settings.WEBHOOK_URL:
        # Fail loudly at startup rather than silently never paging.
        log.error("--notify requires WEBHOOK_URL in your .env")
        sys.exit(1)
    if settings.WEBHOOK_URL:
        # The health watchdog pages this URL even without --notify, so a
        # malformed value must fail HERE, not at 03:00 when the first page
        # fires and httpx.InvalidURL is all the operator gets (review
        # catch: startup previously checked truthiness only).
        # The value is never printed: a webhook URL holds its own secret,
        # and a stray character at its end once put all of it in the journal.
        import httpx

        reason = None
        try:
            port = httpx.URL(settings.WEBHOOK_URL).port
        except httpx.InvalidURL as e:
            reason = _webhook_url_reason(e, settings.WEBHOOK_URL)
        except UnicodeError:
            # A byte that is not UTF-8 reaches Python as a lone surrogate.
            # In the user name, password, path or query, httpx fails to
            # encode it with a UnicodeEncodeError, not an InvalidURL; in the
            # host or the port it raises the InvalidURL handled above.
            reason = "it holds a byte that is not valid UTF-8", ""
        else:
            # httpx accepts any integer as the port, and at page time the
            # connect fails for one outside this range, with an
            # OverflowError inside an ExceptionGroup.
            if port is not None and not 0 <= port <= 65535:
                reason = "its port is outside 0 to 65535", ""
        if reason:
            # Outside the except blocks, so the SystemExit has no
            # __context__ holding the error: an InvalidURL quotes the value.
            log.error(
                "WEBHOOK_URL is not a usable URL (%s). Its value is not "
                "shown, because a webhook URL holds its own secret.%s",
                *reason)
            sys.exit(1)
    if args.lease:
        # Before the copilot is built, which can already reach the shared
        # memory: a setting that breaks a rule fails at once, whether or
        # not the cluster answers.
        problem = settings_problem(settings, interval=interval)
        if problem:
            log.error("--lease: %s", problem)
            sys.exit(1)
    copilot = SOCCopilot()
    seen: set[str] = set()
    stop = asyncio.Event()
    _install_stop_handler(stop)
    lease = None
    if args.lease:
        # After the stop handler: against a slow cluster the check takes a
        # while, and a SIGTERM during it drains like any other.
        lease = await _open_lease(source, copilot.history.writer)
    mode = "agentic" if args.agentic else "phase one"
    feedback = bool(settings.THEHIVE_URL and settings.THEHIVE_API_KEY)
    # When watch runs under nohup/systemd its output is the operator's
    # only heartbeat; the logging handler flushes per record, so nothing
    # here needs flush=True anymore.
    log.info(
        "Watching %s every %ds (%s mode%s%s%s%s%s%s%s). Ctrl+C to stop.",
        source.alerts_index, interval, mode,
        ", tiered on" if args.tiered else "",
        ", auto-close on" if args.auto_close else "",
        ", notifications on" if args.notify else "",
        f", dedup on ({args.dedup}h window)" if args.dedup else "",
        ", analyst-feedback sync on" if feedback else "",
        f", resume window {settings.RESUME_WINDOW_MINUTES}m"
        if settings.RESUME_WINDOW_MINUTES > 0 else ", resume off",
        # What an operator compares between watchers: two of one queue
        # that do not share a lease show up here.
        f", {lease.describe()}" if lease is not None else "",
    )
    if lease is None:
        await _work_queue(
            copilot, source, seen, Watchdog(), args, stop, feedback=feedback
        )
    else:
        def work(watchdog: Watchdog) -> Awaitable[None]:
            return _work_queue(
                copilot, source, seen, watchdog, args, stop,
                feedback=feedback, lease=lease,
            )

        await _take_turns(lease, copilot.history, work, stop, interval)
    # The drain's clean end: in-flight work finished, nothing started
    # since the signal, exit 0 — a supervisor reads it as a stop, not a
    # failure to restart.
    log.info(
        "Stopped cleanly: drained in-flight work; unstarted "
        "alerts stay open in Elastic for the next start."
    )


async def _dispatch(command: str, args: argparse.Namespace) -> None:
    if command == "sync-feedback":
        await _run_sync_feedback()
    elif command == "scorecard":
        await _run_scorecard()
    elif command == "memory-status":
        await _run_memory_status()
    elif command == "import-rules":
        await _run_import_rules()
    elif command == "coverage-report":
        await _run_coverage_report()
    elif command == "migrate-memory":
        await _run_migrate_memory(args)
    elif command == "tuning-report":
        await _run_tuning_report(args)
    elif command == "propose-inventory":
        await _run_propose_inventory(args)
    elif command == "ask":
        await _run_ask(args)
    elif command == "digest":
        await _run_digest(args)
    elif command == "export-case":
        await _run_export_case(args)
    elif command == "rotate-history":
        await _run_rotate_history(args)
    elif command == "from-elastic":
        await _run_elastic(args)
    elif command == "watch":
        await _run_watch(args)
    else:
        await _run_file(args)


def cli() -> None:
    """Console entry point (`soc-copilot`), also used by `python -m`."""
    # Parse synchronously (argparse exits with code 2 on a bad flag/value,
    # which is the whole safety point) before entering the event loop.
    command, args = _parse_args(sys.argv[1:])
    configured = False
    try:
        from .config import settings

        # The one place logging is configured — before any dispatch, so
        # every narrated line of every command speaks through it.
        configure_logging(settings.LOG_FORMAT, settings.LOG_LEVEL)
        configured = True
        asyncio.run(_dispatch(command, args))
    except KeyboardInterrupt:
        # Must live OUTSIDE asyncio.run: on Python 3.12 a SIGINT reaches
        # the coroutine as CancelledError and KeyboardInterrupt is raised
        # only at the run() boundary, so a handler inside _dispatch was
        # dead code and Ctrl+C died with a traceback (review catch).
        # stderr like all narration — a piped stdout product stays clean.
        print("\nStopped.", file=sys.stderr)
        sys.exit(130)
    except RuntimeError as e:
        # A missing-key (or other configuration) error should read as one
        # clear line, not a stack trace — the message already names the
        # exact environment variable to set. Spoken through the logger
        # when it exists (so JSON mode stays JSON to the last line), and
        # through bare stderr when the logging config ITSELF was the
        # broken thing.
        if configured:
            log.error("Configuration error: %s", e)
        else:
            print(f"Configuration error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    cli()
