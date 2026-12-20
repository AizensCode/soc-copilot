"""Standing by, taking over, and the tenure rule (no API, no network, no sleep).

    uv run pytest tests/test_standby.py -v
"""


from soc_copilot.history import AlertHistoryStore
from soc_copilot.standby import mark_interrupted_lost

# --- the tenure rule ---------------------------------------------------------


def _claim(history, alert_id="A1"):
    """An interrupted run: claimed, never finished."""
    history.record_watch_progress(alert_id, f"doc-{alert_id}", "started", attempt_id=f"try-{alert_id}")


def test_every_interrupted_run_is_marked_lost_once(tmp_path):
    history = AlertHistoryStore(tmp_path / "investigations.jsonl")
    for alert_id in ("A1", "A2", "A3"):
        _claim(history, alert_id)
    history.record_watch_progress("A2", "doc-A2", "completed")
    assert mark_interrupted_lost(history) == 2
    entry = history.watch_progress("A1")
    assert (entry["phase"], entry["doc_id"], entry["attempt_id"]) == ("lost", "doc-A1", "try-A1")
    assert history.watch_progress("A2")["phase"] == "completed"
    assert mark_interrupted_lost(history) == 0
