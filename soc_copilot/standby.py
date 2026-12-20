"""The standby's side of the lease: the tenure rule.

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
from .history import AlertHistoryStore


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
