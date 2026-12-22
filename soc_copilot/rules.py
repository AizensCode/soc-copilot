"""The detection inventory: what rules EXIST, as opposed to what fired.

Every report before this one reads the desk's record of alerts. That is
a record of detections that worked at least well enough to produce
something — and it is structurally incapable of saying anything about a
detection that never fired, or about an attack technique nothing in the
estate is watching for. The tuning report says so in as many words and
refuses to draw a coverage map for exactly that reason.

This module is the missing half: a list of the rules themselves, so the
two can be diffed.

Two sources, and the difference between them is the whole point.

- **Elastic detection rules**, pulled from Kibana's detection engine by
  `--import-rules`. These are DEPLOYED: something in the estate is
  running them against real data, and their ATT&CK mapping is a claim an
  operator wrote and a SIEM is acting on.
- **The Sigma rules committed under data/sigma/**, which are NOT
  deployed. They are reference logic this copilot matches against an
  alert's raw log to corroborate an investigation. Counting them as
  coverage would be the classic way a security programme lies to itself
  — the ATT&CK guidance names it first among its pitfalls, and it is
  worth stating in this project's own terms: a rule file in a git repo
  detects nothing. They are carried here as a separate, weaker claim:
  the behaviour is RECOGNISABLE by logic this project holds, which is a
  reason to deploy something, not evidence that anything is deployed.

`deployed` is therefore a field, not a comment, and soc_copilot/coverage.py
reads it before it will call anything covered.

The import writes a snapshot to disk rather than querying Kibana on every
report, for the same reason the reputation cassette exists: the analysis
must be reproducible and runnable offline, and a coverage map that
silently changes because someone toggled a rule between two runs is a
document nobody can act on. The snapshot records WHEN it was taken, and
the report says how old it is.
"""
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import httpio
from .config import settings
from .sigma import RULES_DIR as SIGMA_DIR
from .sigma import load_rules as load_sigma_files
from .sigma import tags_to_techniques
from .textsafe import one_line

# Where --import-rules leaves its snapshot.
SNAPSHOT_PATH = Path("data/rules/elastic_rules.json")

# What an ATT&CK technique id looks like. Anything else in a rule's
# threat block — a tactic id, a technique NAME, free text a converter
# emitted — is not a technique and must not be counted as one: the
# coverage report turns every string here into a row of its own state
# table, so junk claims inflate the headline percentages with techniques
# that do not exist.
_TCODE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Kibana's detection-engine listing is paged; 100 is its own default and
# comfortably under the limit it enforces.
_PAGE_SIZE = 100
# A backstop on paging, so a server that never advances cannot spin.
_MAX_PAGES = 200


@dataclass
class DetectionRule:
    """One detection, from whichever inventory named it."""

    rule_id: str
    name: str
    source: str                      # "elastic" | "sigma"
    deployed: bool
    enabled: bool = True
    techniques: list[str] = field(default_factory=list)
    # Values that appeared where a technique id should be and are not
    # one. Kept rather than dropped, so the import can say how many
    # rules carry mappings the coverage map cannot use.
    rejected_claims: list[str] = field(default_factory=list)
    level: str = "medium"
    origin: str = ""                 # file name, or the Kibana object id
    indexes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "source": self.source,
            "deployed": self.deployed,
            "enabled": self.enabled,
            "techniques": list(self.techniques),
            "rejected_claims": list(self.rejected_claims),
            "level": self.level,
            "origin": self.origin,
            "indexes": list(self.indexes),
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "DetectionRule":
        return cls(
            rule_id=str(raw.get("rule_id") or ""),
            name=one_line(str(raw.get("name") or "")),
            source=str(raw.get("source") or "elastic"),
            # A snapshot that forgot to say is NOT assumed deployed:
            # `deployed` is what licenses a coverage claim, so an absent
            # field has to fail toward claiming less.
            deployed=bool(raw.get("deployed")),
            # Absent means we cannot establish it, and an unknown state
            # must not license a coverage claim. Reading it as disabled
            # fails toward claiming LESS, and is not silent either: the
            # report lists disabled rules, so a snapshot missing the
            # field reads as every rule switched off rather than as a
            # quietly optimistic map.
            enabled=bool(raw.get("enabled", False)),
            # One-lined at the boundary: a technique code is a key and
            # a label, and a snapshot is a file on disk that some other
            # tool may have written.
            techniques=_valid_codes(raw.get("techniques")),
            rejected_claims=_rejected_codes(raw.get("techniques")),
            # (both technique readers are total over null/scalar values:
            # _codes iterates only when handed a real list, so a snapshot
            # carrying `"techniques": null` — or a bare string, which
            # Python would happily iterate per CHARACTER — normalizes to
            # empty instead of crashing the coverage report.)
            level=str(raw.get("level") or "medium"),
            origin=str(raw.get("origin") or ""),
            indexes=_str_list(raw.get("indexes")),
        )


def load_sigma_rules(rules_dir: str = str(SIGMA_DIR)) -> list[DetectionRule]:
    """The committed Sigma corpus as inventory entries. Never deployed."""
    out: list[DetectionRule] = []
    for rule in load_sigma_files(rules_dir):
        out.append(
            DetectionRule(
                rule_id=rule["id"],
                name=one_line(rule["title"]),
                source="sigma",
                deployed=False,
                techniques=sorted(set(tags_to_techniques(rule["tags"]))),
                level=rule["level"],
                origin=rule["file"],
            )
        )
    return out


def _str_list(values: object) -> list[str]:
    """The strings in `values`, when it is actually a list. A null or a
    bare string (which iterates per character) normalizes to empty."""
    return [
        v for v in (values if isinstance(values, list) else [])
        if isinstance(v, str)
    ]


def _codes(values: object) -> list[str]:
    """Every string in `values`, one-lined and upper-cased, deduped."""
    out: list[str] = []
    for value in values if isinstance(values, list) else []:
        if isinstance(value, str) and one_line(value):
            code = one_line(value).upper()
            if code not in out:
                out.append(code)
    return out


def _valid_codes(values: object) -> list[str]:
    return [c for c in _codes(values) if _TCODE.match(c)]


def _rejected_codes(values: object) -> list[str]:
    return [c for c in _codes(values) if not _TCODE.match(c)]


def threat_claims(threat: object) -> list[str]:
    """Every string a Kibana rule's `threat` block offers as a technique,
    valid or not. Sub-techniques included."""
    out: list[str] = []

    def add(value: object) -> None:
        if isinstance(value, str) and one_line(value):
            code = one_line(value).upper()
            if code not in out:
                out.append(code)

    entries = threat if isinstance(threat, list) else []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        techniques = entry.get("technique")
        for technique in techniques if isinstance(techniques, list) else []:
            if not isinstance(technique, dict):
                continue
            # Kibana ALWAYS nests a sub-technique under its parent's
            # entry, so a rule mapped only to T1059.001 still arrives
            # with T1059 in the block. That parent id is structure, not
            # a claim — counting it would mark the parent covered off a
            # rule the operator scoped to one sub-technique, which is
            # over-claiming by data shape. The parent counts only when
            # it stands alone (no usable sub-technique beneath it).
            subs = technique.get("subtechnique")
            sub_ids = [
                sub.get("id")
                for sub in (subs if isinstance(subs, list) else [])
                if isinstance(sub, dict)
                and isinstance(sub.get("id"), str) and one_line(sub["id"])
            ]
            # Only a sub id SHAPED like a technique suppresses the
            # parent: "the operator scoped this to a sub-technique" is
            # only evidenced by a real one. A junk sub id ("not-a-code",
            # converter debris) would otherwise swallow the parent claim
            # entirely — the junk gets rejected downstream AND the
            # parent never gets counted, so the rule loses its claim on
            # both ends. The junk ids are still emitted, so the import's
            # rejected-claims warning still names them.
            valid_subs = [
                sub_id for sub_id in sub_ids
                if _TCODE.match(one_line(sub_id).upper())
            ]
            for sub_id in sub_ids:
                add(sub_id)
            if not valid_subs:
                add(technique.get("id"))
    return out


def techniques_of(threat: object) -> list[str]:
    """Every T-code in a Kibana rule's `threat` block, sub-techniques
    included.

    Only values shaped like a technique id survive. A rule whose threat
    block carries a tactic id, a technique NAME, or whatever a converter
    emitted is not making a claim this report can check, and counting it
    would put a row for a technique that does not exist into the state
    table and into the percentages computed from it.

    A rule mapped to T1059.001 is evidence about T1059.001 and about
    T1059: the parent is what an operator asks "are we watching for
    command interpreters?" about, and a sub-technique detection answers
    it partially. Both are recorded and the report keeps them distinct —
    rolling a sub-technique up into its parent and calling the parent
    covered is the other half of the over-claiming problem (coverage of
    T1059 does not imply coverage of T1059.005).
    """
    return _valid_codes(threat_claims(threat))


def normalize_kibana_rule(raw: dict) -> DetectionRule | None:
    """One Kibana detection rule as an inventory entry, or None.

    None for a rule with no usable name: the report joins firings to
    rules BY NAME (it is what an alert document carries), so a nameless
    rule could never be matched to anything and would only ever appear as
    a phantom dead detection.
    """
    name = one_line(str(raw.get("name") or ""))
    if not name:
        return None
    raw_indexes = raw.get("index")
    indexes = [
        i for i in (raw_indexes if isinstance(raw_indexes, list) else [])
        if isinstance(i, str)
    ]
    return DetectionRule(
        # rule_id is the stable, human-authored id; `id` is the saved
        # object. Prefer the former so a rule re-imported into another
        # space keeps its identity.
        rule_id=str(raw.get("rule_id") or raw.get("id") or name),
        name=name,
        source="elastic",
        deployed=True,
        # Same rule as the snapshot reader: an absent flag cannot
        # license a coverage claim.
        enabled=bool(raw.get("enabled", False)),
        techniques=techniques_of(raw.get("threat")),
        rejected_claims=_rejected_codes(threat_claims(raw.get("threat"))),
        level=str(raw.get("severity") or "medium"),
        origin=str(raw.get("id") or ""),
        indexes=indexes,
    )


class KibanaRuleSource:
    """Reads the detection engine's rule list.

    Kibana rather than Elasticsearch: detection rules are saved objects
    behind Kibana's API, not documents in an index, so this is a
    different host and a different base URL from everything else the
    project talks to — which is why it gets its own setting instead of
    being derived from ELASTIC_URL.
    """

    def __init__(
        self,
        url: str | None = None,
        api_key: str | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.url = (url or settings.KIBANA_URL or "").rstrip("/")
        self.api_key = api_key or settings.ELASTIC_API_KEY
        if not self.url or not self.api_key:
            raise RuntimeError(
                "Kibana is not configured. Set KIBANA_URL (and "
                "ELASTIC_API_KEY) in your .env to use --import-rules."
            )
        self._client = client

    async def fetch(self) -> list[DetectionRule]:
        """Every detection rule the key can see, deduped by rule_id.

        The dedupe is about PAGING, not about tidiness: the listing is
        sorted by name and a rule edited while the import is walking it
        can move between pages, arriving twice or not at all. Keying by
        rule_id makes the first of those harmless. The second is not
        fixable from here and is why the snapshot records the time it
        was taken.
        """
        rules: dict[str, DetectionRule] = {}
        for page in range(1, _MAX_PAGES + 1):
            data = await self._get(
                "/api/detection_engine/rules/_find",
                {"page": page, "per_page": _PAGE_SIZE,
                 "sort_field": "name", "sort_order": "asc"},
            )
            batch = data.get("data")
            batch = batch if isinstance(batch, list) else []
            for raw in batch:
                if isinstance(raw, dict):
                    rule = normalize_kibana_rule(raw)
                    if rule is not None:
                        rules[rule.rule_id] = rule
            if len(batch) < _PAGE_SIZE:
                total = data.get("total")
                if isinstance(total, int) and len(rules) < total:
                    # The listing is sorted by name and rules can be
                    # edited while we walk it; a rule renamed FORWARD
                    # past our cursor is simply never seen. A silently
                    # short snapshot then overwrites a good one, and
                    # every missing rule's techniques go BLIND while the
                    # dead-rule list fills with phantoms. The server
                    # said how many there are, so hold it to that.
                    raise RuntimeError(
                        f"Kibana reported {total} rules but the listing "
                        f"yielded {len(rules)} — it changed while being "
                        f"paged. Re-run --import-rules."
                    )
                return list(rules.values())
        raise RuntimeError(
            f"Kibana returned more than {_MAX_PAGES * _PAGE_SIZE} rules "
            f"without exhausting; refusing to page further"
        )

    async def _get(self, path: str, params: dict) -> dict:
        try:
            resp = await httpio.request(
                "GET",
                f"{self.url}{path}",
                client=self._client,
                timeout=30.0,
                replayable=True,          # a listing; safe to ask twice
                params=params,
                headers={
                    "Authorization": f"ApiKey {self.api_key}",
                    "kbn-xsrf": "true",
                },
            )
            try:
                return resp.json()
            except ValueError as e:
                # A 200 that is not JSON is what a login page or a
                # reverse proxy answers when KIBANA_URL points somewhere
                # that is not Kibana's API. The operator needs the first
                # bytes, not a JSONDecodeError traceback.
                raise RuntimeError(
                    f"Kibana answered {path} with something that is not "
                    f"JSON (starts {resp.text[:80]!r}). Is KIBANA_URL "
                    f"really Kibana's API endpoint?"
                ) from e
        except httpx.HTTPStatusError as e:
            raise RuntimeError(
                f"Kibana returned HTTP {e.response.status_code} for {path}: "
                f"{e.response.text[:200]}"
            ) from e
        except (httpx.LocalProtocolError, UnicodeError):
            # httpx and h11 quote the header they refuse, key and all.
            why = httpio.unsendable("ELASTIC_API_KEY", self.api_key) or (
                httpio.URL_FALLBACK.format(url_setting="KIBANA_URL")
            )
            raise RuntimeError(
                f"Kibana request to {path} could not be built: {why}"
            ) from None
        except httpx.HTTPError as e:
            raise RuntimeError(f"Kibana unreachable ({path}): {e}") from e


# --- the snapshot -----------------------------------------------------------


def write_snapshot(
    rules: list[DetectionRule],
    path: Path = SNAPSHOT_PATH,
    taken_at: datetime | None = None,
    source_url: str = "",
) -> Path:
    """Write the imported inventory, with when and where it came from."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "format": 1,
        "taken_at": (taken_at or datetime.now(timezone.utc)).isoformat(),
        "source": source_url,
        "rule_count": len(rules),
        "rules": [r.to_dict() for r in sorted(rules, key=lambda r: r.name)],
    }
    # Written through a temporary file: a crash mid-write would
    # otherwise leave truncated JSON, and the next coverage report would
    # fail to parse the inventory it is supposed to diff against.
    tmp = path.with_suffix(path.suffix + ".writing")
    tmp.write_text(json.dumps(payload, indent=2) + "\n")
    os.replace(tmp, path)
    return path


def read_snapshot(path: Path = SNAPSHOT_PATH) -> tuple[list[DetectionRule], dict]:
    """(rules, meta) from the snapshot, or ([], {}) when there is none.

    An absent snapshot is not an error and must not be treated as one —
    it is the ordinary state of a desk that has not imported yet. What
    would be an error is answering "no rules" as though it were a
    finding, which is why the report checks the meta and says which of
    the two it is looking at.
    """
    path = Path(path)
    if not path.exists():
        return [], {}
    try:
        payload = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as e:
        # Deliberately not treated as "no inventory": that path prints a
        # friendly "run --import-rules" and would hide a corrupt file
        # behind a message about one that was never written.
        raise RuntimeError(
            f"the detection inventory at {path} could not be read ({e}). "
            f"Re-run `soc-copilot --import-rules`; the coverage report "
            f"will not guess at an inventory it cannot parse."
        ) from e
    fmt = payload.get("format")
    if fmt is not None and fmt != 1:
        raise RuntimeError(
            f"the detection inventory at {path} is format {fmt!r}, which "
            f"this version does not read. Re-run `soc-copilot "
            f"--import-rules` with the version that will read it."
        )
    raw = payload.get("rules")
    rules = [
        DetectionRule.from_dict(r)
        for r in (raw if isinstance(raw, list) else [])
        if isinstance(r, dict)
    ]
    declared = payload.get("rule_count")
    if isinstance(declared, int) and declared != len(rules):
        # write_snapshot records the count precisely so this read can
        # notice a truncated or hand-edited file. A snapshot declaring
        # five rules and carrying one is not a smaller inventory — it is
        # a damaged one, and reading it quietly would turn every missing
        # rule's techniques BLIND while the file still parses.
        raise RuntimeError(
            f"the detection inventory at {path} declares "
            f"{declared} rule(s) but carries {len(rules)} — the file was "
            f"truncated or edited. Re-run `soc-copilot --import-rules`."
        )
    meta = {
        "taken_at": payload.get("taken_at"),
        "source": payload.get("source", ""),
        "path": str(path),
    }
    return rules, meta
