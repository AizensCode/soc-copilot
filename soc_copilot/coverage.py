"""What the estate is watching for — and what it only CLAIMS to watch for.

The tuning report reads detections that fired. This reads the detection
inventory (soc_copilot/rules.py) and diffs it against the same record, so
for the first time the desk can say something about a detection that has
never produced an alert, and about a technique nothing is watching.

That is also the most dangerous report in this repo to get wrong, because
the failure mode is not a wrong number — it is a green square. A coverage
map is a document executives look at to decide the estate is fine, and
every mechanism below exists to stop it claiming more than the evidence
supports. The ATT&CK guidance puts over-claiming first among its
pitfalls, in exactly these terms: logging a data source is not detecting
a technique, and a rule must actually fire on malicious patterns.

**Four states, and each needs strictly more than the last.**

- CONFIRMED — a deployed, enabled rule claims the technique, it has
  fired here, and an analyst ruled at least one of those firings a true
  positive. Something is watching AND it has caught something real.
  Confirmation is per RULE — the disposition ledger ties a verdict to
  an alert, never to a technique — so only a rule claiming exactly ONE
  technique can turn its confirmation into a CONFIRMED square. A
  multi-technique rule's confirmed firing proves the RULE catches
  something real while saying nothing about which claim it validated;
  its techniques stay FIRING and the rule-level fact is reported as its
  own line, because minting three green squares from one confirmed
  alert is this report's exact failure mode.
- FIRING — a deployed, enabled rule claims it and has fired, but nothing
  it caught was ever confirmed. It works; whether it works on an ATTACK
  is unproven.
- WRITTEN — a deployed, enabled rule claims it and has never fired here.
  This is NOT coverage. It may be mis-scoped, pointed at an index that
  no longer exists, or simply never exercised, and the desk has no way
  to tell those apart from a rule that is quietly broken.
- BLIND — nothing enabled and deployed claims it.

**A disabled rule is BLIND, not WRITTEN.** A switched-off rule is
indistinguishable from an absent one at the moment an attacker uses the
technique, and a coverage map that counts it is a map that lies in the
one direction that matters.

**The Sigma rules in this repo are not deployed** and never enter the
four states. They are logic this project matches for corroboration
(soc_copilot/sigma.py); a rule file in a git repo detects nothing. They
get one line of their own — the behaviour is RECOGNISABLE by logic the
project holds — which is a reason to deploy something, not evidence that
anything is deployed.

**The model's technique attribution can only ever open a gap.** Every
state above is derived from operator-written rule tags plus observed
firings; none of it comes from the copilot's own ATT&CK mapping, because
a desk that learns its coverage from its own model output is grading its
own homework. The mapping is used once, in one direction: a technique the
copilot attributed to an alert an ANALYST confirmed as a true positive,
for which no enabled deployed rule claims anything, is reported as caught
without a claim. That can only ever add a gap, never remove one.

**The denominator is stated, not implied.** BLIND is computed over the
492 techniques that tracked adversary groups have actually used
(data/mitre/technique_groups.json, ATT&CK v19.1) — not over all of
ATT&CK. That is a deliberate choice and a better one for a SOC: it is
the set worth prioritising, and it comes with the group attribution, so
the blind list is ranked by how many tracked groups use each technique
instead of arriving as an undifferentiated wall.

**With no imported inventory there is no coverage map.** Zero deployed
rules would render every technique BLIND, which is a statement about the
import rather than about the estate — so the map is REFUSED and the
command says what to run instead.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .history import AlertHistoryStore
from .mitre_groups import load_group_map
from .rules import DetectionRule
from .textsafe import one_line, sanitize_lines
from .tuning import detection_of

# How many blind techniques the report names before it stops. The blind
# list is ranked by tracked-group usage, so the head is the actionable
# part; a full dump is a wall nobody reads.
TOP_BLIND = 25

CONFIRMED, FIRING, WRITTEN, BLIND = (
    "confirmed", "firing", "written", "blind",
)
# Strongest first. Used for both ordering and "the best state any rule
# claiming this technique reached".
_LADDER = (CONFIRMED, FIRING, WRITTEN, BLIND)


@dataclass
class Observed:
    """What the desk's own record says fired, and how it went."""

    # rule name (provenance "rule" only) -> alert ids it produced
    rule_alerts: dict[str, set[str]] = field(default_factory=dict)
    # rule name -> alert ids an analyst ruled a true positive
    rule_confirmed: dict[str, set[str]] = field(default_factory=dict)
    # sigma rule id -> alert ids its logic recognised
    sigma_matched: dict[str, set[str]] = field(default_factory=dict)
    # technique -> alert ids, from CONFIRMED true positives only
    confirmed_techniques: dict[str, set[str]] = field(default_factory=dict)


@dataclass
class CoverageReport:
    states: dict[str, str] = field(default_factory=dict)
    # technique -> the enabled deployed rules claiming it
    claimants: dict[str, list[str]] = field(default_factory=dict)
    # technique -> tracked groups known to use it
    groups: dict[str, list[str]] = field(default_factory=dict)
    dead_rules: list[DetectionRule] = field(default_factory=list)
    # Enabled deployed rule names shared by more than one rule. Firings
    # join by name, so evidence under these names is ambiguous; their
    # techniques are capped at WRITTEN.
    ambiguous_names: list[str] = field(default_factory=list)
    disabled_rules: list[DetectionRule] = field(default_factory=list)
    # Disabled in the inventory, yet the record shows them firing: the
    # snapshot is stale, and every technique they claim is being counted
    # BLIND while the desk demonstrably has detection for it.
    disabled_but_firing: list[DetectionRule] = field(default_factory=list)
    uninventoried: list[tuple[str, int]] = field(default_factory=list)
    caught_without_a_claim: dict[str, list[str]] = field(default_factory=dict)
    # technique -> rules claiming its PARENT or one of its siblings. Not
    # a claim on the technique itself, so it never suppresses the gap;
    # printed beside it so an operator can dismiss one at a glance.
    near_claims: dict[str, list[str]] = field(default_factory=dict)
    # technique -> confirmed alert ids, where a rule CLAIMS the technique
    # but has never fired while the desk confirmed it happening.
    claimant_never_fired: dict[str, list[str]] = field(default_factory=dict)
    # technique -> multi-technique rules that were confirmed AS RULES.
    # The confirmation cannot be attributed to a technique, so these stay
    # FIRING on the ladder and the rule-level fact is said here instead.
    rule_level_confirmed: dict[str, list[str]] = field(default_factory=dict)
    recognisable_only: dict[str, list[str]] = field(default_factory=dict)
    snapshot: dict = field(default_factory=dict)
    deployed_count: int = 0
    enabled_count: int = 0
    universe_size: int = 0
    # Techniques a deployed rule claims that the group map does not
    # carry. Counted apart from the denominator rather than folded into
    # it: the report states its denominator, so the number it divides by
    # has to be the number it named.
    extra_claims: int = 0

    @property
    def has_inventory(self) -> bool:
        return self.deployed_count > 0

    def counts(self) -> dict[str, int]:
        out = {state: 0 for state in _LADDER}
        for state in self.states.values():
            out[state] += 1
        return out


def observe(store: AlertHistoryStore) -> Observed:
    """Fold the history store into what fired and what was confirmed.

    Suppressed near-duplicates are counted as firings — the detection
    really did fire; the copilot chose not to pay for a second look —
    but they carry no independent confirmation, so a borrowed verdict
    can never promote a technique to CONFIRMED. Only an analyst ruling
    does that, which is the same ground-truth rule the tuning and
    inventory reports follow.
    """
    seen = Observed()
    rulings = store.dispositions()
    for rec in store.iter_records():
        alert_id = rec.get("alert_id")
        if not isinstance(alert_id, str) or not alert_id:
            continue
        human = (rulings.get(alert_id) or {}).get("human_verdict")

        name, provenance = detection_of(rec)
        if provenance == "rule":
            seen.rule_alerts.setdefault(name, set()).add(alert_id)
            if human == "true_positive":
                seen.rule_confirmed.setdefault(name, set()).add(alert_id)

        investigation = rec.get("investigation")
        investigation = investigation if isinstance(investigation, dict) else {}
        for match in investigation.get("sigma_matches") or ():
            if isinstance(match, dict) and isinstance(
                match.get("rule_id"), str
            ):
                seen.sigma_matched.setdefault(
                    match["rule_id"], set()
                ).add(alert_id)

        # Model output, and the ONLY thing it is allowed to do here is
        # open a gap — so it is read exclusively off alerts a human
        # confirmed, and only ever consulted for the caught-without-a-
        # claim list below.
        if human == "true_positive":
            for technique in investigation.get("attack_techniques") or ():
                code = _tcode(technique)
                if code:
                    seen.confirmed_techniques.setdefault(
                        code, set()
                    ).add(alert_id)
    return seen


_TCODE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?(?!\d)")


def _tcode(value: object) -> str | None:
    """The T-code from a technique string the model wrote, which arrives
    as "T1110.001 - Brute Force: Password Guessing" — or, less politely,
    as anything at all: this is model output, so the parser is a regex
    search rather than positional slicing. The first version took
    `.split()[0]` and (a) crashed on a string of control characters that
    one_line collapses to nothing, and (b) silently DROPPED a code the
    rest of the codebase's T-code parser would have found ("T1110.001-Brute",
    no spaces) — and a dropped code here is a gap the report fails to
    open, which is this module's one unforgivable direction."""
    if not isinstance(value, str):
        return None
    match = _TCODE_RE.search(one_line(value).upper())
    return match.group(0) if match else None


def build_coverage(
    store: AlertHistoryStore,
    deployed: list[DetectionRule],
    reference: list[DetectionRule],
    snapshot: dict | None = None,
) -> CoverageReport:
    """Diff the inventory against the record. Pure, deterministic."""
    seen = observe(store)
    universe = load_group_map().get("techniques") or {}
    report = CoverageReport(
        snapshot=dict(snapshot or {}),
        deployed_count=len(deployed),
        universe_size=len(universe),
    )

    # `deployed` AND `enabled`, and the first check is the one this
    # module's own contract rests on: rules.py promises "coverage.py
    # reads it before it will call anything covered", and until this
    # line existed that sentence was false — the parameter was named
    # `deployed` and the FIELD was never read, so a hand-merged snapshot
    # carrying reference rules (`deployed: false`) would have drawn a
    # full map from logic nothing is running (review catch, four lenses
    # independently).
    deployed = [r for r in deployed if r.deployed]
    report.deployed_count = len(deployed)
    enabled = [r for r in deployed if r.enabled]
    report.enabled_count = len(enabled)
    report.disabled_rules = sorted(
        (r for r in deployed if not r.enabled), key=lambda r: r.name
    )

    # Rules that CANNOT be told apart in the alert record: an alert
    # carries the rule's NAME, so when two deployed rules share one,
    # every firing under that name is ambiguous between them. Promotion
    # on ambiguous evidence is over-claiming (a dead clone would borrow
    # its live sibling's confirmations — and vanish from the dead list),
    # so collided names are capped at WRITTEN and reported as a problem
    # to fix in the SIEM, where it is fixable and this join is not.
    #
    # Counted over ALL deployed rules, not just the enabled ones. The
    # routine Kibana workflow is clone-tweak-disable-the-original, and
    # the original's historical firings — and its analyst confirmation —
    # sit in the store under the shared name. An enabled clone treated
    # as sole owner of that name would be promoted to CONFIRMED on
    # evidence that belongs entirely to a rule that is now switched off
    # (review catch: the first version counted enabled rules only).
    names_seen: dict[str, int] = {}
    for rule in deployed:
        names_seen[rule.name] = names_seen.get(rule.name, 0) + 1
    collided = {name for name, n in names_seen.items() if n > 1}
    report.ambiguous_names = sorted(
        name for name in collided
        if any(r.name == name for r in enabled)
    )

    # --- what each enabled rule has done ------------------------------------
    best: dict[str, str] = {}
    for rule in enabled:
        fired = seen.rule_alerts.get(rule.name)
        confirmed = seen.rule_confirmed.get(rule.name)
        state = CONFIRMED if confirmed else (FIRING if fired else WRITTEN)
        if confirmed and len(rule.techniques) > 1:
            # A confirmation is per RULE — the disposition ledger holds
            # (alert_id, verdict) and nothing ties it to a technique —
            # so a rule claiming three techniques would mint three
            # CONFIRMED squares from one confirmed alert, two of them
            # about attacks nobody has shown it catching. Same cap as
            # collided names, same reason: promotion on ambiguous
            # evidence is over-claiming. The rule-level fact is real and
            # is not discarded — it is reported as its own line rather
            # than laundered into the per-technique ladder.
            state = FIRING
            for technique in rule.techniques:
                report.rule_level_confirmed.setdefault(
                    technique, []
                ).append(rule.name)
        if rule.name in collided:
            state = WRITTEN
        for technique in rule.techniques:
            report.claimants.setdefault(technique, []).append(rule.name)
            # The BEST state any claimant reached: one rule that has
            # caught something real is enough to say the technique has
            # been caught, and one rule that never fired must not drag a
            # working sibling down.
            if _LADDER.index(state) < _LADDER.index(best.get(technique, BLIND)):
                best[technique] = state

    for technique in sorted(universe):
        report.states[technique] = best.get(technique, BLIND)
        groups = universe.get(technique) or []
        report.groups[technique] = [g for g in groups if isinstance(g, str)]
    # A rule may claim a technique this repo's group map does not carry
    # (a technique no tracked group has used). Report it rather than drop
    # it: the claim is real evidence even where the denominator is silent.
    for technique, state in best.items():
        if technique not in report.states:
            report.extra_claims += 1
        report.states.setdefault(technique, state)
        report.groups.setdefault(technique, [])

    # --- rules the inventory knows that have never fired --------------------
    report.dead_rules = sorted(
        (
            r for r in enabled
            if not seen.rule_alerts.get(r.name) and r.name not in collided
        ),
        key=lambda r: r.name,
    )

    report.disabled_but_firing = sorted(
        (
            r for r in report.disabled_rules
            if seen.rule_alerts.get(r.name) and r.name not in collided
        ),
        key=lambda r: r.name,
    )

    # --- detections firing that the inventory does not know -----------------
    known_names = {r.name for r in deployed}
    report.uninventoried = sorted(
        (
            (name, len(alerts))
            for name, alerts in seen.rule_alerts.items()
            if name not in known_names
        ),
        key=lambda row: (-row[1], row[0]),
    )

    # --- what the desk caught that nothing claims ---------------------------
    claimed = {t for t, rules in report.claimants.items() if rules}
    for technique, alerts in seen.confirmed_techniques.items():
        if technique in claimed:
            # Claimed — but if NO claimant has EVER fired while the
            # desk confirmed the technique in the wild, the claim is
            # disproven where it matters: the attack happened, something
            # else caught it, and the rule that says "I watch for this"
            # produced nothing. That is stronger evidence of a broken
            # rule than any dead-rule listing, so it gets its own line.
            #
            # The check is on FIRINGS, not on the WRITTEN state: the
            # ambiguous-name cap also produces WRITTEN, and a rule that
            # fired under a shared name has not had its claim disproven
            # — it has had its evidence made unattributable, which the
            # AMBIGUOUS NAMES section already reports. Asserting "never
            # fired" about a rule the record shows firing would make
            # this section lie in the loud direction, which is cheaper
            # than the quiet one but still a lie.
            claimant_fired = any(
                seen.rule_alerts.get(name)
                for name in report.claimants.get(technique, [])
            )
            if report.states.get(technique) == WRITTEN and not claimant_fired:
                report.claimant_never_fired[technique] = sorted(alerts)
            continue
        report.caught_without_a_claim[technique] = sorted(alerts)
        # A claim on the PARENT (or on a sibling sub-technique) is not a
        # claim on this one, and must not suppress the gap: the state
        # table already says a parent claim leaves a sub-technique BLIND,
        # and a gap list that quietly disagreed with the table would hide
        # exactly the technique the table calls uncovered. It is worth
        # SAYING, though — an operator can dismiss "we have a rule for
        # the parent" in one glance — so the near miss is printed beside
        # the gap rather than used to delete it.
        parent = technique.split(".")[0]
        near: list[str] = []
        for other in sorted(claimed):
            if other == parent or other.split(".")[0] == parent:
                near.extend(report.claimants.get(other, []))
        if near:
            report.near_claims[technique] = sorted(set(near))

    # --- recognisable, but not deployed -------------------------------------
    for rule in reference:
        if not seen.sigma_matched.get(rule.rule_id):
            continue
        for technique in rule.techniques:
            if report.states.get(technique) in (None, BLIND):
                report.recognisable_only.setdefault(
                    technique, []
                ).append(rule.name)
    return report


def _pct(part: int, whole: int) -> str:
    """A percentage that does not round a real number down to nothing.

    Against a 492-technique denominator every honest coverage figure is
    small, and "0%" for two confirmed techniques reads as none at all —
    which understates in the one direction this report must not, since
    an operator who sees 0% may conclude the report is broken rather
    than that the estate is thin."""
    if not whole:
        return "n/a"
    value = 100.0 * part / whole
    if part and value < 10:
        return f"{value:.1f}%"
    return f"{value:.0f}%"


def render_coverage(report: CoverageReport, now: datetime | None = None) -> str:
    """The operator-facing report.

    Every value interpolated below came from alert content or a rule
    name an operator typed into a SIEM, so the emitted lines go through
    soc_copilot/textsafe.py — a rule named with a newline could
    otherwise forge a CONFIRMED row, which on this particular report
    means forging the sentence "we are watching for that".
    """
    lines: list[str] = ["DETECTION COVERAGE", ""]

    if not report.has_inventory:
        lines += _no_inventory(report)
        return "\n".join(sanitize_lines(lines))

    lines += [
        f"Inventory: {report.deployed_count} deployed rule(s), "
        f"{report.enabled_count} enabled, imported "
        f"{_age(report.snapshot.get('taken_at'), now)}",
        _denominator_line(report),
        "",
    ]

    counts = report.counts()
    total = sum(counts.values())
    lines += [
        "  " + _pct(counts[CONFIRMED], total).rjust(5)
        + f"  CONFIRMED  {counts[CONFIRMED]:>4}  a rule fired and an "
          "analyst confirmed one of those firings",
        "  " + _pct(counts[FIRING], total).rjust(5)
        + f"  FIRING     {counts[FIRING]:>4}  a rule fired; nothing it "
          "caught was ever confirmed",
        "  " + _pct(counts[WRITTEN], total).rjust(5)
        + f"  WRITTEN    {counts[WRITTEN]:>4}  a rule claims it and has "
          "NEVER fired in retained history — not coverage",
        "  " + _pct(counts[BLIND], total).rjust(5)
        + f"  BLIND      {counts[BLIND]:>4}  nothing enabled and deployed "
          "claims it",
        "",
        "WRITTEN is not coverage. A rule that has never fired may be "
        "mis-scoped, pointed at",
        "an index that no longer exists, or quietly broken, and nothing "
        "here can tell those",
        "apart from one that simply has not been exercised.",
        "",
    ]

    lines += _rule_level_section(report)
    lines += _ambiguous_section(report)
    lines += _blind_section(report)
    lines += _written_section(report)
    lines += _rule_sections(report)
    lines += _gap_section(report)
    lines += _recognisable_section(report)
    return "\n".join(sanitize_lines(lines))


def _denominator_line(report: CoverageReport) -> str:
    """What the percentages below are a fraction OF, said before they are
    read. A report that names one denominator and divides by another is
    the quietest way to be wrong about coverage."""
    base = (
        f"Denominator: the {report.universe_size} techniques tracked "
        f"adversary groups have used "
        f"(data/mitre/technique_groups.json). Not all of ATT&CK."
    )
    if report.extra_claims:
        base += (
            f" Plus {report.extra_claims} technique(s) your rules claim "
            f"that this map does not carry, counted here but never BLIND."
        )
    return base


def _no_inventory(report: CoverageReport) -> list[str]:
    """What to say when there is nothing to diff against.

    Not a coverage map with every square red: that would be a claim
    about the estate made from the absence of an import, and it is
    exactly the shape of statement this module exists to refuse.
    """
    if report.snapshot.get("taken_at"):
        # An import RAN and found nothing deployed. Saying "run the
        # import" here would send the operator in a circle; the truthful
        # message is that the listing came back empty, which is a fact
        # about the key's visibility or the estate, not about this tool.
        lines = [
            f"The import {_age(report.snapshot.get('taken_at'), None)} "
            "returned ZERO deployed rules —",
            "so there is no coverage map here.",
            "",
            "Either the API key cannot see the detection engine's rules, "
            "or nothing is",
            "deployed. Both are worth knowing; neither is a map.",
            "",
        ]
    else:
        lines = [
            "No deployed rule inventory — so there is no coverage map "
            "here.",
            "",
            "Rendering every technique BLIND would be a statement about "
            "the import, not about",
            "the estate. Run `soc-copilot --import-rules` (needs "
            "KIBANA_URL and ELASTIC_API_KEY)",
            "and this becomes a real diff.",
            "",
        ]
    if report.uninventoried:
        lines += [
            "What the record already shows firing, with no definition "
            "imported for any of it:",
        ]
        for name, count in report.uninventoried[:10]:
            lines.append(f"  {count:>4}x  {name}")
        lines.append("")
    if report.caught_without_a_claim:
        lines += [
            f"{len(report.caught_without_a_claim)} technique(s) appear in "
            "analyst-confirmed true positives.",
            "Whether anything is WATCHING for them is precisely the "
            "question the import answers.",
            "",
        ]
    return lines


def _blind_section(report: CoverageReport) -> list[str]:
    blind = [t for t, s in report.states.items() if s == BLIND]
    if not blind:
        return []
    # Ranked by how many tracked groups use the technique: the blind list
    # is only actionable if it arrives in an order, and "adversaries this
    # project can name have used it" is the order a SOC would choose.
    blind.sort(key=lambda t: (-len(report.groups.get(t, [])), t))
    lines = [
        f"BLIND — nothing enabled and deployed claims these "
        f"({len(blind)} of {report.universe_size}),",
        "ranked by how many tracked adversary groups have used them:",
        "",
    ]
    for technique in blind[:TOP_BLIND]:
        groups = report.groups.get(technique, [])
        named = ", ".join(groups[:3])
        more = f" +{len(groups) - 3} more" if len(groups) > 3 else ""
        lines.append(
            f"  {technique:<12} {len(groups):>3} group(s)"
            + (f"  {named}{more}" if named else "")
        )
    if len(blind) > TOP_BLIND:
        lines.append(f"  ... and {len(blind) - TOP_BLIND} more")
    lines.append("")
    return lines


def _written_section(report: CoverageReport) -> list[str]:
    written = sorted(t for t, s in report.states.items() if s == WRITTEN)
    if not written:
        return []
    lines = [
        f"WRITTEN, NEVER FIRED — {len(written)} technique(s) whose only "
        "claimants have produced",
        "nothing here. Treat as unproven, not as covered:",
        "",
    ]
    for technique in written[:TOP_BLIND]:
        claimants = report.claimants.get(technique, [])
        lines.append(f"  {technique:<12} {', '.join(claimants[:3])}")
    if len(written) > TOP_BLIND:
        lines.append(f"  ... and {len(written) - TOP_BLIND} more")
    lines.append("")
    return lines


def _rule_sections(report: CoverageReport) -> list[str]:
    lines: list[str] = []
    if report.dead_rules:
        lines += [
            f"RULES THAT HAVE NEVER FIRED — {len(report.dead_rules)} "
            "enabled rule(s) with no alert in",
            "the desk's retained history (--rotate-history ages records "
            "out, so a long-quiet",
            "rule and a never-firing one look alike past the retention "
            "window):",
            "",
        ]
        for rule in report.dead_rules[:TOP_BLIND]:
            techniques = ", ".join(rule.techniques[:3]) or "no ATT&CK mapping"
            lines.append(f"  {rule.name}  [{techniques}]")
        if len(report.dead_rules) > TOP_BLIND:
            lines.append(
                f"  ... and {len(report.dead_rules) - TOP_BLIND} more"
            )
        lines.append("")
    if report.disabled_rules:
        lines += [
            f"DISABLED — {len(report.disabled_rules)} rule(s) exist and are "
            "switched off. Their",
            "techniques are counted BLIND, because a disabled rule and an "
            "absent one are the",
            "same thing at the moment an attacker uses the technique:",
            "",
        ]
        for rule in report.disabled_rules[:10]:
            fired = " — but the record shows it FIRING" if any(
                r.name == rule.name for r in report.disabled_but_firing
            ) else ""
            lines.append(f"  {rule.name}{fired}")
        if report.disabled_but_firing:
            lines += [
                "",
                f"{len(report.disabled_but_firing)} of those have produced "
                "alerts here, so the snapshot is stale — re-run",
                "`--import-rules`. Until then their techniques are counted "
                "BLIND while the desk",
                "demonstrably has detection for them.",
            ]
        lines.append("")
    if report.uninventoried:
        lines += [
            f"FIRING, NOT INVENTORIED — {len(report.uninventoried)} "
            "detection(s) produced alerts but",
            "are absent from the import. Either the snapshot is stale, or "
            "something is",
            "generating alerts that the rule listing does not cover:",
            "",
        ]
        for name, count in report.uninventoried[:10]:
            lines.append(f"  {count:>4}x  {name}")
        lines.append("")
    return lines


def _age(taken_at: object, now: datetime | None) -> str:
    """The snapshot's timestamp WITH its age, because the docstrings
    promise the report says how old the inventory is and a bare ISO
    date makes the reader do the arithmetic the promise was about."""
    if not isinstance(taken_at, str) or not taken_at:
        return "at an unrecorded time"
    try:
        taken = datetime.fromisoformat(taken_at)
    except ValueError:
        return one_line(taken_at)
    if taken.tzinfo is None:
        taken = taken.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    delta = now - taken
    if delta.total_seconds() < -60:
        # A snapshot from the future is evidence of a skewed clock or a
        # hand-edited file, and clamping it to "today" would present
        # exactly that inventory as freshly imported — hiding the one
        # signal (an implausible timestamp) that something is wrong.
        return f"{taken_at} (in the FUTURE — check the clock)"
    days = max(0, delta.days)
    age = "today" if days == 0 else (
        "1 day ago" if days == 1 else f"{days} days ago"
    )
    return f"{taken_at} ({age})"


def _rule_level_section(report: CoverageReport) -> list[str]:
    if not report.rule_level_confirmed:
        return []
    techniques = sorted(report.rule_level_confirmed)
    lines = [
        f"CONFIRMED AT RULE LEVEL ONLY — {len(techniques)} technique(s) "
        "held at FIRING although",
        "their claiming rule caught something an analyst confirmed. The "
        "rule claims several",
        "techniques and the record cannot say which one the confirmed "
        "firing exercised, so",
        "none of them gets the CONFIRMED square off it. Narrow the "
        "rule's mapping in the",
        "SIEM and the next confirmation will land on a technique:",
        "",
    ]
    for technique in techniques[:10]:
        names = sorted(set(report.rule_level_confirmed[technique]))
        lines.append(f"  {technique:<12} {', '.join(names[:2])}")
    lines.append("")
    return lines


def _ambiguous_section(report: CoverageReport) -> list[str]:
    if not report.ambiguous_names:
        return []
    lines = [
        f"AMBIGUOUS NAMES — {len(report.ambiguous_names)} rule name(s) "
        "shared by more than one",
        "enabled rule. Alerts carry only the NAME, so firings under these "
        "cannot be",
        "attributed to a specific rule; their techniques are capped at "
        "WRITTEN until the",
        "rules are renamed in the SIEM, where this is fixable and this "
        "report's join is not:",
        "",
    ]
    for name in report.ambiguous_names[:10]:
        lines.append(f"  {name}")
    lines.append("")
    return lines


def _gap_section(report: CoverageReport) -> list[str]:
    lines: list[str] = []
    if report.claimant_never_fired:
        lines += [
            "CLAIM DISPROVEN IN THE FIELD — the technique was used (an "
            "analyst confirmed the",
            "alert), something ELSE caught it, and the rule that claims "
            "it has never fired.",
            "Stronger evidence of a broken rule than any never-fired "
            "listing:",
            "",
        ]
        for technique, alerts in sorted(report.claimant_never_fired.items()):
            claimants = report.claimants.get(technique, [])
            lines.append(
                f"  {technique:<12} claimed by {', '.join(claimants[:2])}; "
                f"confirmed on {', '.join(alerts[:3])}"
            )
        lines.append("")
    if not report.caught_without_a_claim:
        return lines
    lines += [
        "CAUGHT WITHOUT A CLAIM — techniques the copilot mapped onto "
        "alerts an ANALYST",
        "confirmed as true positives, where no enabled deployed rule "
        "claims the technique.",
        "Something real was caught; nothing in the inventory says it "
        "should have been:",
        "",
    ]
    for technique, alerts in sorted(report.caught_without_a_claim.items()):
        near = report.near_claims.get(technique)
        note = (
            f"   (nearest claim: {', '.join(near[:2])} — on the family, "
            f"not on {technique})" if near else ""
        )
        lines.append(
            f"  {technique:<12} {len(alerts)} confirmed: "
            f"{', '.join(alerts[:4])}{note}"
        )
    lines += [
        "",
        "This list is the ONLY place the model's own ATT&CK mapping is "
        "used, and it can only",
        "open a gap — never close one. A desk that learned its coverage "
        "from its own model",
        "output would be grading its own homework.",
        "",
    ]
    return lines


def _recognisable_section(report: CoverageReport) -> list[str]:
    if not report.recognisable_only:
        return []
    lines = [
        f"RECOGNISABLE, NOT DEPLOYED — {len(report.recognisable_only)} "
        "BLIND technique(s) that the",
        "Sigma logic committed in this repo already matched on real "
        "alerts. A rule file in a",
        "git repo detects nothing, so this is NOT coverage — it is a "
        "shortlist of detections",
        "that are already written and known to fire on this desk's data:",
        "",
    ]
    for technique, names in sorted(report.recognisable_only.items()):
        lines.append(f"  {technique:<12} {', '.join(sorted(set(names))[:3])}")
    lines.append("")
    return lines
