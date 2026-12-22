"""A re-opened alert is worked again by the watcher that completed it.

The in-memory seen-set used to keep such an alert out until the process
restarted. The Elastic source now remembers document versions: a version
newer than the one its own status write produced means someone else wrote
the document since, which is a re-open. A stale read of the watcher's own
write carries an older version and is not one.

A small fake alerts index on an httpx.MockTransport serves the REAL
ElasticAlertSource; only the cluster and the model call are faked.

    uv run pytest tests/test_watch_reopen.py -v
"""
import copy
import json
import logging

import httpx
import pytest

from soc_copilot.elastic import ElasticAlertSource
from soc_copilot.main import _watch_once
from tests.test_elastic import DOTTED_HIT, NESTED_HIT
from tests.test_watch import (
    _alert,
    _closing_inv,
    _escalating_inv,
    _FakeCopilot,
    _FakeSource,
)

ALERTS = ".alerts-security.alerts-default"
RESULTS = "soc-copilot-investigations"

KW = dict(
    agentic=False, tiered=False, auto_close=False, notify=False,
    case=False, dedup_window=None, resume_window=30,
)


def _source_doc(alert_id: str) -> dict:
    src = copy.deepcopy(NESTED_HIT["_source"])
    src["kibana"]["alert"]["uuid"] = alert_id
    return src


class _FakeIndex:
    """The alerts index and the results index, behind one MockTransport."""

    def __init__(self):
        self.docs: dict[str, dict] = {}  # id -> {"_source", "_version"}
        self.search_bodies: list[dict] = []
        self.stale: dict[str, dict] = {}  # id -> the older copy to serve once
        self._results = 0
        # Answers to _update leave out `_version` when this is set.
        self.answer_version = True

    def add(self, doc_id: str, version: int = 1) -> None:
        self.docs[doc_id] = {"_source": _source_doc(doc_id), "_version": version}

    def add_dotted(self, doc_id: str, version: int = 1) -> None:
        """A document that keeps its status as a top-level dotted key."""
        src = copy.deepcopy(DOTTED_HIT["_source"])
        src["kibana.alert.uuid"] = doc_id
        src["kibana.alert.workflow_status"] = "open"
        self.docs[doc_id] = {"_source": src, "_version": version}

    def foreign_write(self, doc_id: str) -> None:
        """Someone else writes the doc (an assign, a tag): a new version,
        the status untouched."""
        self.docs[doc_id]["_version"] += 1

    @staticmethod
    def _statuses(doc: dict) -> set:
        """Every status the doc stores, in either shape: a term query on
        the dotted field name matches a value stored either way."""
        src = doc["_source"]
        found = {src.get("kibana.alert.workflow_status")}
        found.add(src.get("kibana", {}).get("alert", {}).get("workflow_status"))
        found.discard(None)
        return found

    @staticmethod
    def _status(doc: dict) -> str:
        """The nested status, which is the one the update writes."""
        return doc["_source"]["kibana"]["alert"]["workflow_status"]

    def reopen(self, doc_id: str) -> None:
        """What Kibana's status change does: status open, one more version."""
        doc = self.docs[doc_id]
        doc["_source"].setdefault("kibana", {}).setdefault("alert", {})[
            "workflow_status"
        ] = "open"
        doc["_version"] += 1

    def serve_stale_once(self, doc_id: str, source_doc: dict, version: int) -> None:
        """The next search returns this older copy of the document, as a
        search that has not seen the latest write yet would."""
        self.stale[doc_id] = {"_source": source_doc, "_version": version}

    def snapshot(self, doc_id: str) -> dict:
        return copy.deepcopy(self.docs[doc_id])

    def _hit(self, doc_id: str, doc: dict) -> dict:
        return {"_id": doc_id, "_source": doc["_source"], "_version": doc["_version"]}

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        if path == f"/{ALERTS}/_search":
            self.search_bodies.append(body)
            want = body["query"]["bool"]["filter"][0]["term"][
                "kibana.alert.workflow_status"
            ]
            hits = []
            for doc_id, doc in self.docs.items():
                if doc_id in self.stale:
                    hits.append(self._hit(doc_id, self.stale.pop(doc_id)))
                elif want in self._statuses(doc):
                    hits.append(self._hit(doc_id, doc))
            if not self.answer_version:
                for h in hits:
                    del h["_version"]
            return httpx.Response(200, json={"hits": {"hits": hits}})
        if path.startswith(f"/{ALERTS}/_update/"):
            doc_id = path.rsplit("/", 1)[1]
            doc = self.docs[doc_id]
            status = body["doc"]["kibana"]["alert"]["workflow_status"]
            # A partial update merges the nested object; it does not touch
            # a top-level dotted key of the same name.
            doc["_source"].setdefault("kibana", {}).setdefault("alert", {})[
                "workflow_status"
            ] = status
            doc["_version"] += 1
            answer = {"_id": doc_id, "result": "updated"}
            if self.answer_version:
                answer["_version"] = doc["_version"]
            return httpx.Response(200, json=answer)
        if path == f"/{RESULTS}/_doc":
            self._results += 1
            return httpx.Response(201, json={"_id": f"res-{self._results}"})
        if path == f"/{RESULTS}/_search":
            return httpx.Response(200, json={"hits": {"hits": []}})
        raise AssertionError(f"unexpected request {request.method} {path}")


def _real_source(index: _FakeIndex) -> ElasticAlertSource:
    client = httpx.AsyncClient(transport=httpx.MockTransport(index.handle))
    return ElasticAlertSource(
        url="https://elastic.test:9200", api_key="key123", client=client,
        alerts_index=ALERTS, results_index=RESULTS,
    )


def _setup(tmp_path):
    index = _FakeIndex()
    index.add("A1")
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    return index, _real_source(index), copilot


async def test_fetch_asks_for_each_hit_version():
    index = _FakeIndex()
    index.add("A1")
    await _real_source(index).fetch_alert_hits()

    assert index.search_bodies[0]["version"] is True


@pytest.mark.parametrize(
    "fetched, written, expected",
    [
        (None, None, False),
        (5, None, False),
        (None, 5, False),
        (5, 5, False),
        (4, 5, False),
        (6, 5, True),
    ],
)
async def test_reopened_compares_the_two_versions(fetched, written, expected):
    # None means the answer carries no `_version`.
    index = _FakeIndex()
    source = _real_source(index)
    index.add("A1", version=(written or 1) - 1)

    index.answer_version = written is not None
    await source.set_alert_status("A1", "acknowledged")

    # Someone sets the alert open again; the search then reports `fetched`.
    index.reopen("A1")
    index.docs["A1"]["_version"] = fetched or 1
    index.answer_version = fetched is not None
    await source.fetch_alert_hits()

    assert source.reopened("A1") is expected


async def test_a_reopened_alert_is_investigated_again_by_the_same_watcher(tmp_path):
    index, source, copilot = _setup(tmp_path)
    seen: set[str] = set()

    await _watch_once(copilot, source, seen, **KW)
    assert copilot.investigated == ["A1"]
    assert _FakeIndex._status(index.docs["A1"]) == "acknowledged"

    index.reopen("A1")
    await _watch_once(copilot, source, seen, **KW)
    assert copilot.investigated == ["A1", "A1"]
    assert _FakeIndex._status(index.docs["A1"]) == "acknowledged"

    await _watch_once(copilot, source, seen, **KW)
    assert copilot.investigated == ["A1", "A1"]


async def test_a_stale_read_after_the_watchers_own_write_is_not_worked_again(tmp_path):
    index, source, copilot = _setup(tmp_path)
    seen: set[str] = set()
    before = index.snapshot("A1")  # open, the version it had before the write

    await _watch_once(copilot, source, seen, **KW)
    assert copilot.investigated == ["A1"]

    index.serve_stale_once("A1", before["_source"], before["_version"])
    await _watch_once(copilot, source, seen, **KW)

    assert copilot.investigated == ["A1"]
    assert source.reopened("A1") is False


async def test_a_source_without_versions_keeps_todays_rule(tmp_path):
    alert = _alert("A1")
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _FakeSource(hits=[("d1", alert)])
    seen: set[str] = set()

    await _watch_once(copilot, source, seen, **KW)
    source.status.clear()  # the analyst re-opens it
    copilot._invs = {"A1": _escalating_inv("A1")}
    await _watch_once(copilot, source, seen, **KW)

    assert copilot.investigated == ["A1"]


async def test_the_reopen_is_logged(tmp_path, caplog):
    index, source, copilot = _setup(tmp_path)
    seen: set[str] = set()

    await _watch_once(copilot, source, seen, **KW)
    index.reopen("A1")
    with caplog.at_level(logging.INFO):
        caplog.clear()
        await _watch_once(copilot, source, seen, **KW)

    lines = [
        r.getMessage() for r in caplog.records
        if r.levelname == "INFO" and "was re-opened" in r.getMessage()
    ]
    assert lines == [
        "A1 was re-opened in Elastic after this watcher completed it, "
        "so it is investigated again."
    ]


async def test_a_second_rework_refreshes_the_written_version(tmp_path):
    # The watcher's own write after a rework must replace the version it
    # remembers. If it kept the first one, a stale copy served after the
    # rework would look newer than that write and be worked a third time.
    index, source, copilot = _setup(tmp_path)
    seen: set[str] = set()

    await _watch_once(copilot, source, seen, **KW)
    index.reopen("A1")
    open_copy = index.snapshot("A1")
    await _watch_once(copilot, source, seen, **KW)
    assert copilot.investigated == ["A1", "A1"]

    index.serve_stale_once("A1", open_copy["_source"], open_copy["_version"])
    await _watch_once(copilot, source, seen, **KW)

    assert copilot.investigated == ["A1", "A1"]


async def test_a_foreign_write_to_a_dotted_status_doc_is_not_a_reopen(tmp_path):
    # Our nested merge leaves the dotted "open" in place, so the alert still
    # matches the open query after we acknowledge it; a later assign or tag
    # raises the version and must not send it round again.
    index = _FakeIndex()
    index.add_dotted("A1")
    copilot = _FakeCopilot(tmp_path, {"A1": _closing_inv("A1")})
    source = _real_source(index)
    seen: set[str] = set()

    await _watch_once(copilot, source, seen, **KW)
    assert copilot.investigated == ["A1"]

    index.foreign_write("A1")
    await _watch_once(copilot, source, seen, **KW)

    assert copilot.investigated == ["A1"]
    assert source.reopened("A1") is False


async def test_a_nested_status_doc_with_a_foreign_write_then_reopen_is_worked(tmp_path):
    index, source, copilot = _setup(tmp_path)
    seen: set[str] = set()

    await _watch_once(copilot, source, seen, **KW)
    index.foreign_write("A1")
    index.reopen("A1")
    await _watch_once(copilot, source, seen, **KW)

    assert copilot.investigated == ["A1", "A1"]


# --- dedup: a re-opened borrowed alert gets a fresh look -------------------

DEDUP = dict(KW, dedup_window=24)


def _dedup_setup(tmp_path):
    index = _FakeIndex()
    index.add("A0")
    copilot = _FakeCopilot(
        tmp_path, {"A0": _closing_inv("A0"), "A1": _closing_inv("A1")}
    )
    return index, copilot


async def _borrow_a1(index, copilot):
    """A0 is worked for real, then A1 (same fingerprint) borrows its verdict."""
    source = _real_source(index)
    seen: set[str] = set()
    await _watch_once(copilot, source, seen, **DEDUP)
    index.add("A1")
    await _watch_once(copilot, source, seen, **DEDUP)
    return source, seen


async def test_an_alert_with_no_completed_run_still_borrows(tmp_path):
    index, copilot = _dedup_setup(tmp_path)
    await _borrow_a1(index, copilot)

    assert copilot.investigated == ["A0"]
    assert _FakeIndex._status(index.docs["A1"]) == "acknowledged"


async def test_a_reopened_borrowed_alert_gets_its_own_look(tmp_path):
    index, copilot = _dedup_setup(tmp_path)
    source, seen = await _borrow_a1(index, copilot)
    assert copilot.investigated == ["A0"]

    index.reopen("A1")
    await _watch_once(copilot, source, seen, **DEDUP)

    assert copilot.investigated == ["A0", "A1"]


async def test_a_borrowed_alert_reopened_across_a_restart_gets_its_own_look(tmp_path):
    index, copilot = _dedup_setup(tmp_path)
    await _borrow_a1(index, copilot)
    assert copilot.investigated == ["A0"]

    index.reopen("A1")
    # A new process: fresh source state and seen set, the same history store.
    await _watch_once(copilot, _real_source(index), set(), **DEDUP)

    assert copilot.investigated == ["A0", "A1"]
