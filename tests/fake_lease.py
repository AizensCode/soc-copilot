"""A fake Elasticsearch, faithful to exactly what leasing uses.

Anything else is a 400, so an unplanned request cannot pass by accident.
"""
import json
import logging
import re
import threading
from datetime import datetime

import httpx
import pytest

from soc_copilot.lease import LeaseIndex, LeaseManager, lease_id

ALERTS = "soc-alerts"
URL = "http://es.test:9200"
VOICE = logging.getLogger("soc_copilot.main").log          # the shell's, so caplog hears the lease

_MAPPING = re.compile(r"^/([^/]+)/_mapping$")
_CREATE = re.compile(r"^/([^/]+)/_create/([^/]+)$")
_DOC = re.compile(r"^/([^/]+)/_doc/([^/]+)$")
_INDEX = re.compile(r"^/([^/]+)$")


class Clock:
    """A monotonic clock a test moves by hand."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeLeaseIndex:
    NAME = "soc-copilot-leases"
    FUSE = 20_000                                       # requests in one test; the busiest makes a few thousand

    def __init__(self, *, auto_create: bool = True, may_create: bool = True) -> None:
        self.auto_create, self.may_create = auto_create, may_create
        self.asked = 0
        self.requests: list[tuple[str, str, str, dict]] = []
        self.threads: set[int] = set()                  # that sent them
        self.mappings: dict[str, dict] = {}
        self._docs: dict[str, dict[str, tuple[dict, int]]] = {}
        self._seq: dict[str, int] = {}
        self._accepted: list[tuple[str, str, dict]] = []
        self._failures: list[dict] = []
        self._cut: set[str | None] = set()
        self._lost_answers = 0
        self._hooks: list[list] = []
        self._lock = threading.RLock()

    # --- for tests ---
    def client(self, who: str = "host-a") -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(lambda r: self._handle(who, r)))

    def _lease_row(self):
        rows = [(d, v) for d, v in self._docs.get(self.NAME, {}).items() if not d.startswith("probe-")]
        assert len(rows) <= 1, rows
        return rows[0] if rows else None

    def lease(self) -> dict | None:
        row = self._lease_row()
        return dict(row[1][0]) if row else None

    def version(self) -> tuple[int, int] | None:
        row = self._lease_row()
        return (row[1][1], 1) if row else None

    def writes(self, who: str | None = None) -> list[dict]:
        return [b for w, d, b in self._accepted if who in (None, w) and not d.startswith("probe-")]

    def plant(self, source: dict | None, doc_id: str | None = None) -> None:
        """Put a document there as it is. None stands for an index that keeps no source."""
        with self._lock:
            self.mappings.setdefault(self.NAME, {"dynamic": True})
            self._store(self.NAME, doc_id or lease_id(ALERTS), source and dict(source))

    def touch(self, doc_id: str | None = None) -> None:
        doc_id = doc_id or lease_id(ALERTS)
        self.plant(self._docs[self.NAME][doc_id][0], doc_id)

    def drop_index(self) -> None:
        for store in (self.mappings, self._docs, self._seq):
            store.pop(self.NAME, None)

    def fail(self, status, *, writes_only=False, who=None, after=0, times=None, foreign=False) -> None:
        """Answer with `status` instead. `foreign` answers with a web page, as a proxy in front of the cluster would."""
        self._failures.append(dict(status=status, writes_only=writes_only, who=who, after=after, times=times, foreign=foreign))

    def cut(self, who: str | None = None) -> None:
        self._cut.add(who)

    def heal(self) -> None:
        self._failures.clear()
        self._cut.clear()

    def lose_answers(self, n: int = 1) -> None:
        self._lost_answers = n

    def before(self, method, action, times=1) -> None:
        self._hooks.append([method, action, times])

    # --- the server ---
    def _store(self, index, doc_id, body):
        seq = self._seq.get(index, -1) + 1
        self._seq[index] = seq
        self._docs.setdefault(index, {})[doc_id] = (body, seq)
        return seq

    def _handle(self, who, request):
        with self._lock:
            self.asked += 1
            if self.asked > self.FUSE:                  # not an Exception, so no handler under test swallows it
                pytest.fail(f"more than {self.FUSE} requests: some loop never sleeps")
            self.threads.add(threading.get_ident())
            if None in self._cut or who in self._cut:
                raise httpx.ConnectError("connection refused")
            path = request.url.raw_path.decode()
            body = json.loads(request.content) if request.content else {}
            self.requests.append((who, request.method, path, body))
            if not request.headers.get("authorization", "").startswith("ApiKey "):
                return _error(401, "security_exception", "missing authentication credentials")
            for hook in [h for h in self._hooks if h[0] == request.method]:
                hook[2] -= 1
                if hook[2] <= 0:
                    self._hooks.remove(hook)
                hook[1]()
            write = request.method == "PUT"
            for f in self._failures:
                if (f["writes_only"] and not write) or f["who"] not in (None, who):
                    continue
                if f["after"] > 0:
                    f["after"] -= 1
                    continue
                if f["times"] is not None:
                    if f["times"] <= 0:
                        continue
                    f["times"] -= 1
                if f["foreign"]:
                    return httpx.Response(f["status"], text="<html><body>Not Found</body></html>")
                return _error(f["status"], "injected", f"injected {f['status']}")
            answer = self._answer(who, request, body)
            if write and self._lost_answers > 0:
                self._lost_answers -= 1
                raise httpx.ReadTimeout("the answer was lost")
            return answer

    def _answer(self, who, request, body):
        method, path, params = request.method, request.url.path, dict(request.url.params)
        if (m := _MAPPING.match(path)) and method == "GET":
            if m[1] not in self.mappings:
                return _error(404, "index_not_found_exception", f"no such index [{m[1]}]")
            return httpx.Response(200, json={m[1]: {"mappings": self.mappings[m[1]]}})
        if (m := _DOC.match(path)) and method == "GET":
            index, doc_id = m.groups()
            if index not in self.mappings:
                return _error(404, "index_not_found_exception", f"no such index [{index}]")
            row = self._docs.get(index, {}).get(doc_id)
            if row is None:
                return httpx.Response(404, json={"_index": index, "_id": doc_id, "found": False})
            return httpx.Response(200, json={
                "_index": index, "_id": doc_id, "_version": 1, "_seq_no": row[1],
                "_primary_term": 1, "found": True, **({"_source": row[0]} if row[0] else {})})
        if (m := _CREATE.match(path)) and method == "PUT" and not params:
            return self._write(who, *m.groups(), body, create=True)
        if (m := _DOC.match(path)) and method == "PUT":
            if params and set(params) != {"if_seq_no", "if_primary_term"}:
                return _error(400, "illegal_argument_exception", f"unrecognized parameters {sorted(params)}")
            wanted = (int(params["if_seq_no"]), int(params["if_primary_term"])) if params else None
            return self._write(who, *m.groups(), body, wanted=wanted)
        if (m := _INDEX.match(path)) and method == "PUT":
            if m[1] in self.mappings:
                return _error(400, "resource_already_exists_exception", f"index [{m[1]}] already exists")
            if not self.may_create:
                return _error(403, "security_exception", "action [indices:admin/create] is unauthorized")
            self.mappings[m[1]] = body.get("mappings", {})
            return httpx.Response(200, json={"acknowledged": True, "index": m[1]})
        return _error(400, "illegal_argument_exception", f"{method} {path} is not a request leasing makes")

    def _write(self, who, index, doc_id, body, *, create=False, wanted=None):
        if not body:
            return _error(400, "parse_exception", "request body is required")
        if index not in self.mappings:
            if not self.may_create:
                return _error(403, "security_exception", "action [indices:admin/auto_create] is unauthorized")
            if not self.auto_create:
                return _error(404, "index_not_found_exception", f"no such index [{index}] and [action.auto_create_index] is [false]")
            self.mappings[index] = {"dynamic": True}
        mapping = self.mappings[index]
        if mapping.get("dynamic") == "strict":
            known = mapping.get("properties", {})
            for field, value in body.items():
                if field not in known:
                    return _error(400, "strict_dynamic_mapping_exception", f"introduction of [{field}] is not allowed")
                if not _fits(known[field]["type"], value):
                    return _error(400, "document_parsing_exception", f"failed to parse field [{field}]")
        row = self._docs.get(index, {}).get(doc_id)
        if create and row is not None:
            return _error(409, "version_conflict_engine_exception", f"[{doc_id}]: version conflict, document already exists")
        if wanted is not None and row is None:
            return _error(409, "version_conflict_engine_exception", f"[{doc_id}]: version conflict, required seqNo [{wanted[0]}], but no document was found")
        if wanted is not None and wanted != (row[1], 1):
            return _error(409, "version_conflict_engine_exception", f"[{doc_id}]: version conflict, required seqNo [{wanted[0]}], current document has seqNo [{row[1]}]")
        seq = self._store(index, doc_id, body)
        self._accepted.append((who, doc_id, body))
        return httpx.Response(200 if row else 201, json={
            "_index": index, "_id": doc_id, "result": "updated" if row else "created",
            "_seq_no": seq, "_primary_term": 1})


def _fits(kind, value):
    if value is None:
        return True
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "date":
        try:
            return bool(datetime.fromisoformat(value))
        except (TypeError, ValueError):
            return False
    return isinstance(value, str)


def _error(status, kind, reason):
    return httpx.Response(status, json={"error": {"type": kind, "reason": reason}, "status": status})


def until_ended(event: threading.Event, seconds: float) -> bool:
    """A renewer's wait that only its tenure's end interrupts, so no renewal happens behind a test's back."""
    return event.wait()


def manager(fake, who="host-a", *, clock, ttl=300, stall=3600, say=VOICE, wait=until_ended) -> LeaseManager:
    index = LeaseIndex(URL, "key", fake.NAME, client=fake.client(who))
    return LeaseManager(index, alerts_index=ALERTS, holder=who, ttl=ttl, stall=stall, say=say, clock=clock, wait=wait)
