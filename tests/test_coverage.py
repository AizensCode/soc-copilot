"""Unit tests for the coverage report (soc_copilot/coverage.py).

The failure mode this report has is not a wrong number — it is a green
square. Almost every test here is therefore a REFUSAL: a thing the
report must decline to call covered.

    uv run pytest tests/test_coverage.py -v
"""
from datetime import datetime, timedelta, timezone

from soc_copilot.coverage import (
    BLIND,
    CONFIRMED,
    FIRING,
    WRITTEN,
    _tcode,
    build_coverage,
    observe,
    render_coverage,
)
from soc_copilot.history import AlertHistoryStore
from soc_copilot.models import Alert, Investigation, SigmaMatch
from soc_copilot.rules import DetectionRule

_T = datetime(2026, 8, 1, 12, 0, tzinfo=timezone.utc)


def _store(tmp_path) -> AlertHistoryStore:
    return AlertHistoryStore(tmp_path / "investigations.jsonl")


def _fire(
    store, alert_id, rule_name, techniques=(), ruled=None,
    sigma=(), verdict="true_positive", minutes=0, raw=None,
):
    """One recorded investigation of an alert that a named rule produced."""
    alert = Alert(
        alert_id=alert_id, timestamp=_T + timedelta(minutes=minutes),
        source="siem", severity="high", title=f"alert {alert_id}",
        raw_log=raw if raw is not None
        else {"detection": {"rule_name": rule_name}},
        indicators={"ips": ["10.0.0.9"]},
    )
    inv = Investigation(
        alert_id=alert_id, verdict=verdict, confidence="high",
        hypothesis="h", escalation_recommended=False,
        attack_techniques=list(techniques),
        sigma_matches=[
            SigmaMatch(rule_id=r, title=f"sigma {r}", level="high")
            for r in sigma
        ],
    )
    store.record(alert, inv)
    if ruled:
        store.record_disposition(alert_id, ruled, "thehive")


def _deployed(name, techniques, enabled=True) -> DetectionRule:
    return DetectionRule(
        rule_id=name.lower().replace(" ", "-"), name=name, source="elastic",
        deployed=True, enabled=enabled, techniques=list(techniques),
    )


# --- the evidence ladder ----------------------------------------------------


def test_a_rule_that_fired_and_was_confirmed_is_confirmed(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="true_positive")
    report = build_coverage(
        store, [_deployed("Brute force", ["T1110"])], []
    )
    assert report.states["T1110"] == CONFIRMED


def test_a_rule_that_fired_without_a_confirmation_is_only_firing(tmp_path):
    """It works; whether it works on an ATTACK is unproven."""
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force")
    report = build_coverage(
        store, [_deployed("Brute force", ["T1110"])], []
    )
    assert report.states["T1110"] == FIRING


def test_the_copilots_own_verdict_never_promotes_a_technique(tmp_path):
    """A desk that learned its coverage from its own model output would
    be grading its own homework: only an ANALYST ruling promotes."""
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", verdict="true_positive")   # no ruling
    report = build_coverage(
        store, [_deployed("Brute force", ["T1110"])], []
    )
    assert report.states["T1110"] == FIRING


def test_an_analyst_calling_it_a_false_positive_never_promotes(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="false_positive")
    report = build_coverage(
        store, [_deployed("Brute force", ["T1110"])], []
    )
    assert report.states["T1110"] == FIRING


def test_a_rule_that_never_fired_is_written_not_covered(tmp_path):
    report = build_coverage(
        _store(tmp_path), [_deployed("Kerberoasting", ["T1558.003"])], []
    )
    assert report.states["T1558.003"] == WRITTEN


def test_a_disabled_rule_leaves_its_technique_blind(tmp_path):
    """A switched-off rule and an absent one are the same thing at the
    moment an attacker uses the technique."""
    report = build_coverage(
        _store(tmp_path),
        [_deployed("DCSync", ["T1003.006"], enabled=False)], [],
    )
    assert report.states["T1003.006"] == BLIND
    assert [r.name for r in report.disabled_rules] == ["DCSync"]
    assert report.claimants.get("T1003.006") is None


def test_one_working_rule_is_not_dragged_down_by_a_silent_sibling(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="true_positive")
    report = build_coverage(store, [
        _deployed("Brute force", ["T1110"]),
        _deployed("Brute force (legacy)", ["T1110"]),
    ], [])
    assert report.states["T1110"] == CONFIRMED


def test_a_subtechnique_claim_does_not_cover_its_parent(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Encoded PowerShell", ruled="true_positive")
    report = build_coverage(
        store, [_deployed("Encoded PowerShell", ["T1059.001"])], []
    )
    assert report.states["T1059.001"] == CONFIRMED
    assert report.states["T1059"] == BLIND


# --- what the desk caught that nothing claims -------------------------------


def test_a_confirmed_technique_with_no_claimant_is_reported_as_a_gap(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown correlation",
          techniques=["T1078 - Valid Accounts"], ruled="true_positive")
    report = build_coverage(store, [_deployed("Other", ["T1110"])], [])
    assert report.caught_without_a_claim["T1078"] == ["A1"]


def test_the_model_can_only_open_a_gap_never_close_one(tmp_path):
    """The model's mapping is read exclusively off analyst-confirmed
    alerts, and only ever to ADD a gap. A technique it attributes can
    never become CONFIRMED, FIRING or WRITTEN by that route."""
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown correlation",
          techniques=["T1078 - Valid Accounts"], ruled="true_positive")
    report = build_coverage(store, [_deployed("Other", ["T1110"])], [])
    assert report.states["T1078"] == BLIND


def test_an_unruled_alerts_techniques_are_not_a_gap(tmp_path):
    """Same ground-truth rule as everywhere else: without an analyst,
    the mapping is an opinion about an alert nobody has judged."""
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown", techniques=["T1078 - Valid Accounts"])
    report = build_coverage(store, [_deployed("Other", ["T1110"])], [])
    assert report.caught_without_a_claim == {}


def test_a_claim_on_the_parent_does_not_delete_a_subtechnique_gap(tmp_path):
    """The state table says a parent claim leaves a sub-technique BLIND.
    A gap list that quietly disagreed would hide exactly the technique
    the table calls uncovered — so the near miss is PRINTED beside the
    gap instead of being used to delete it."""
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown", techniques=["T1059.001 - PowerShell"],
          ruled="true_positive")
    report = build_coverage(store, [_deployed("Shells", ["T1059"])], [])
    assert report.caught_without_a_claim == {"T1059.001": ["A1"]}
    assert report.near_claims["T1059.001"] == ["Shells"]
    out = render_coverage(report)
    assert "nearest claim: Shells" in out
    assert "not on T1059.001" in out


def test_a_gap_with_no_family_claim_carries_no_near_miss(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown", techniques=["T1078 - Valid Accounts"],
          ruled="true_positive")
    report = build_coverage(store, [_deployed("Shells", ["T1059"])], [])
    assert report.caught_without_a_claim == {"T1078": ["A1"]}
    assert report.near_claims == {}


def test_a_disabled_rule_that_is_firing_means_a_stale_snapshot(tmp_path):
    """Its techniques are counted BLIND while the desk demonstrably has
    detection for them, so the report has to say which of the two it
    thinks is happening."""
    store = _store(tmp_path)
    _fire(store, "A1", "DCSync")
    report = build_coverage(
        store, [_deployed("DCSync", ["T1003.006"], enabled=False)], []
    )
    assert report.states["T1003.006"] == BLIND
    assert [r.name for r in report.disabled_but_firing] == ["DCSync"]
    out = render_coverage(report)
    assert "snapshot is stale" in out
    assert "the record shows it FIRING" in out


# --- the operator lists -----------------------------------------------------


def test_rules_that_never_fired_are_listed(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force")
    report = build_coverage(store, [
        _deployed("Brute force", ["T1110"]),
        _deployed("Kerberoasting", ["T1558.003"]),
    ], [])
    assert [r.name for r in report.dead_rules] == ["Kerberoasting"]


def test_a_firing_detection_absent_from_the_import_is_flagged(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown correlation")
    _fire(store, "A2", "Homegrown correlation", minutes=5)
    report = build_coverage(store, [_deployed("Brute force", ["T1110"])], [])
    assert report.uninventoried == [("Homegrown correlation", 2)]


def test_an_alert_title_is_never_treated_as_a_rule_name(tmp_path):
    """A title is not a rule. Joining on it would let alert content
    invent a detection — and, worse, satisfy one."""
    store = _store(tmp_path)
    _fire(store, "A1", "unused", raw={"host": "web-01"},
          ruled="true_positive")
    report = build_coverage(
        store, [_deployed("alert A1", ["T1110"])], []
    )
    assert report.states["T1110"] == WRITTEN
    assert report.uninventoried == []


# --- the refusals -----------------------------------------------------------


def test_with_no_inventory_no_coverage_map_is_drawn(tmp_path):
    """Rendering every technique BLIND would be a statement about the
    import, not about the estate."""
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="true_positive")
    report = build_coverage(store, [], [])
    assert report.has_inventory is False
    out = render_coverage(report)
    assert "No deployed rule inventory" in out
    assert "BLIND —" not in out
    assert "CONFIRMED " not in out


def test_the_denominator_is_stated_in_the_report(tmp_path):
    report = build_coverage(
        _store(tmp_path), [_deployed("Brute force", ["T1110"])], []
    )
    out = render_coverage(report)
    assert "Not all of ATT&CK" in out
    assert str(report.universe_size) in out


def test_written_is_labelled_as_not_coverage(tmp_path):
    report = build_coverage(
        _store(tmp_path), [_deployed("Kerberoasting", ["T1558.003"])], []
    )
    assert "not coverage" in render_coverage(report).lower()


def test_a_small_but_real_percentage_never_renders_as_zero(tmp_path):
    """An operator who reads 0% for two confirmed techniques concludes
    the report is broken rather than that the estate is thin."""
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="true_positive")
    out = render_coverage(
        build_coverage(store, [_deployed("Brute force", ["T1110"])], [])
    )
    line = [ln for ln in out.splitlines() if "CONFIRMED" in ln][0]
    assert "0%" not in line and "%" in line


# --- sigma is recognisable, not deployed ------------------------------------


def test_sigma_matches_never_produce_coverage(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown", sigma=["sig-1"], ruled="true_positive")
    sigma = [DetectionRule("sig-1", "Encoded PowerShell", "sigma", False,
                           techniques=["T1059.001"])]
    report = build_coverage(store, [_deployed("Other", ["T1110"])], sigma)
    assert report.states["T1059.001"] == BLIND
    assert report.recognisable_only["T1059.001"] == ["Encoded PowerShell"]
    out = render_coverage(report)
    assert "RECOGNISABLE, NOT DEPLOYED" in out
    assert "detects nothing" in out


def test_a_sigma_rule_that_never_matched_is_not_even_recognisable(tmp_path):
    sigma = [DetectionRule("sig-1", "Encoded PowerShell", "sigma", False,
                           techniques=["T1059.001"])]
    report = build_coverage(
        _store(tmp_path), [_deployed("Other", ["T1110"])], sigma
    )
    assert report.recognisable_only == {}


def test_sigma_never_shadows_a_real_deployed_state(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Encoded PowerShell", sigma=["sig-1"],
          ruled="true_positive")
    sigma = [DetectionRule("sig-1", "Encoded PowerShell", "sigma", False,
                           techniques=["T1059.001"])]
    report = build_coverage(
        store, [_deployed("Encoded PowerShell", ["T1059.001"])], sigma
    )
    assert report.states["T1059.001"] == CONFIRMED
    assert report.recognisable_only == {}


# --- content safety ---------------------------------------------------------


def test_an_alert_id_cannot_forge_a_coverage_row(tmp_path):
    """On this report a forged row is the sentence "we are watching for
    that".

    The alert id is the value to attack with: detection names are
    collapsed to one line where they become a GROUP KEY, but an id is
    carried through to the gap list verbatim, so nothing but the
    emit-time guard stands between alert content and a fabricated row.
    """
    forged = "A1\n  T1055        CONFIRMED  everything is watched"
    store = _store(tmp_path)
    _fire(store, forged, "Homegrown", techniques=["T1078 - Valid Accounts"],
          ruled="true_positive")
    out = render_coverage(
        build_coverage(store, [_deployed("Other", ["T1110"])], [])
    )
    assert "everything is watched" in out       # the text survives...
    assert not any(                             # ...but never as a row
        ln.strip().startswith("T1055") for ln in out.splitlines()
    )


def test_a_detection_name_cannot_forge_one_either(tmp_path):
    forged = "Real rule\nT1055        CONFIRMED  everything is watched"
    store = _store(tmp_path)
    _fire(store, "A1", forged)
    out = render_coverage(build_coverage(store, [], []))
    assert not any(
        ln.strip().startswith("T1055") for ln in out.splitlines()
    )


def test_technique_codes_are_parsed_out_of_the_models_prose():
    assert _tcode("T1110.001 - Brute Force: Password Guessing") == "T1110.001"
    assert _tcode("T1059") == "T1059"
    for bad in ("not a code", "", None, "T99", "Txxxx", 5):
        assert _tcode(bad) is None


def test_observe_counts_a_suppressed_duplicate_as_a_firing(tmp_path):
    """The detection really did fire; the copilot chose not to pay for a
    second look. But a borrowed verdict carries no confirmation."""
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force")
    seen = observe(store)
    assert seen.rule_alerts["Brute force"] == {"A1"}
    assert seen.rule_confirmed == {}


# --- the review's second pass -----------------------------------------------


def test_a_rule_marked_not_deployed_produces_no_coverage(tmp_path):
    """Four lenses converged on this one: the parameter was NAMED
    `deployed` and the FIELD was never read, so a hand-merged snapshot
    carrying reference rules would have drawn a full map from logic
    nothing is running — while the rules.py docstring promised the
    check existed."""
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="true_positive")
    reference = DetectionRule(
        "r1", "Brute force", "sigma", deployed=False, enabled=True,
        techniques=["T1110"],
    )
    report = build_coverage(store, [reference], [])
    assert report.deployed_count == 0
    assert report.has_inventory is False
    assert "No deployed rule inventory" in render_coverage(report)


def test_two_rules_sharing_a_name_cannot_promote_each_other(tmp_path):
    """Alerts carry only the NAME, so firings under a shared name are
    ambiguous between the rules that bear it. Promotion on ambiguous
    evidence would let a dead clone borrow its live sibling's
    confirmations — and vanish from the dead list while doing it."""
    store = _store(tmp_path)
    _fire(store, "A1", "Suspicious PowerShell", ruled="true_positive")
    report = build_coverage(store, [
        _deployed("Suspicious PowerShell", ["T1059.001"]),
        _deployed("Suspicious PowerShell", ["T1003.001"]),
    ], [])
    assert report.states["T1059.001"] == WRITTEN
    assert report.states["T1003.001"] == WRITTEN
    assert report.ambiguous_names == ["Suspicious PowerShell"]
    assert report.dead_rules == []          # ambiguous, not "dead"
    out = render_coverage(report)
    assert "AMBIGUOUS NAMES" in out and "capped at" in out


def test_a_unique_name_is_untouched_by_the_collision_guard(tmp_path):
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="true_positive")
    report = build_coverage(store, [_deployed("Brute force", ["T1110"])], [])
    assert report.states["T1110"] == CONFIRMED
    assert report.ambiguous_names == []


def test_a_claim_disproven_in_the_field_gets_its_own_line(tmp_path):
    """The technique was used, an analyst confirmed the alert, something
    ELSE caught it — and the rule claiming the technique has never
    fired. Stronger evidence of a broken rule than a never-fired
    listing, and the state table alone (WRITTEN) would bury it."""
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown", techniques=["T1558.003 - Kerberoasting"],
          ruled="true_positive")
    report = build_coverage(
        store, [_deployed("Kerberoasting", ["T1558.003"])], []
    )
    assert report.claimant_never_fired == {"T1558.003": ["A1"]}
    assert report.caught_without_a_claim == {}
    out = render_coverage(report)
    assert "CLAIM DISPROVEN IN THE FIELD" in out
    assert "Kerberoasting" in out


def test_a_multi_technique_rules_confirmation_mints_no_confirmed_square(
    tmp_path,
):
    """The disposition ledger ties a verdict to an ALERT, never to a
    technique. A rule claiming three techniques would otherwise mint
    three CONFIRMED squares from one confirmed alert — two of them about
    attacks nobody has shown it catching, which is this report's exact
    failure mode. The rule-level fact is real and gets its own line
    instead of being laundered into the ladder."""
    store = _store(tmp_path)
    _fire(store, "A1", "Multi", ruled="true_positive")
    report = build_coverage(
        store, [_deployed("Multi", ["T1110", "T1486", "T1490"])], []
    )
    assert report.states["T1110"] == FIRING
    assert report.states["T1486"] == FIRING
    assert report.states["T1490"] == FIRING
    assert set(report.rule_level_confirmed) == {"T1110", "T1486", "T1490"}
    out = render_coverage(report)
    assert "CONFIRMED AT RULE LEVEL ONLY" in out
    assert "Narrow the" in out


def test_a_single_technique_rules_confirmation_still_confirms(tmp_path):
    """The cap must not tax the rule that earns the square: one claim,
    one confirmation, unambiguous."""
    store = _store(tmp_path)
    _fire(store, "A1", "Brute force", ruled="true_positive")
    report = build_coverage(store, [_deployed("Brute force", ["T1110"])], [])
    assert report.states["T1110"] == CONFIRMED
    assert report.rule_level_confirmed == {}


def test_a_sibling_single_technique_rule_can_still_confirm_over_the_cap(
    tmp_path,
):
    """Best-state-wins is unchanged: a single-technique rule's
    confirmation beats a multi-technique sibling's FIRING on the same
    technique."""
    store = _store(tmp_path)
    _fire(store, "A1", "Multi", ruled="true_positive")
    _fire(store, "A2", "Focused", ruled="true_positive", minutes=5)
    report = build_coverage(store, [
        _deployed("Multi", ["T1110", "T1486"]),
        _deployed("Focused", ["T1110"]),
    ], [])
    assert report.states["T1110"] == CONFIRMED
    assert report.states["T1486"] == FIRING


def test_a_rule_that_fired_under_a_shared_name_is_not_called_never_fired(
    tmp_path,
):
    """The ambiguous-name cap also produces WRITTEN, and a rule that
    fired under a shared name has not had its claim disproven — its
    evidence is unattributable, which AMBIGUOUS NAMES already reports.
    Asserting "never fired" about a rule the record shows firing would
    make the disproven section lie in the loud direction."""
    store = _store(tmp_path)
    _fire(store, "A1", "Suspicious PowerShell",
          techniques=["T1059.001 - PowerShell"], ruled="true_positive")
    report = build_coverage(store, [
        _deployed("Suspicious PowerShell", ["T1059.001"]),
        _deployed("Suspicious PowerShell", ["T1003.001"]),
    ], [])
    assert report.states["T1059.001"] == WRITTEN      # capped, said
    assert report.claimant_never_fired == {}          # but not "never fired"


def test_the_report_states_the_snapshots_age_not_just_its_date(tmp_path):
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 8, 20, tzinfo=timezone.utc)
    taken = (now - timedelta(days=3)).isoformat()
    report = build_coverage(
        _store(tmp_path), [_deployed("Brute force", ["T1110"])], [],
        snapshot={"taken_at": taken},
    )
    assert "(3 days ago)" in render_coverage(report, now=now)


def test_an_import_that_found_zero_rules_is_not_confused_with_no_import(
    tmp_path,
):
    """"Run --import-rules" after the import ran is a circle; the
    truthful message is that the listing came back empty — the key's
    visibility or the estate, not this tool."""
    report = build_coverage(
        _store(tmp_path), [], [],
        snapshot={"taken_at": "2026-08-19T00:00:00+00:00"},
    )
    out = render_coverage(report)
    assert "returned ZERO deployed rules" in out
    assert "Run `soc-copilot --import-rules`" not in out


def test_tcode_is_total_over_garbage_and_finds_unspaced_codes():
    """Model output: the parser must neither crash on a string one_line
    collapses to nothing, nor DROP a code the codebase's own T-code
    parser would find — a dropped code is a gap the report fails to
    open."""
    assert _tcode("\x00\x01\x02") is None
    assert _tcode("T1110.001-Brute Force") == "T1110.001"
    assert _tcode("prefix T1078 suffix") == "T1078"
    assert _tcode("T12345") is None          # five digits is not a code


# --- the tests lens ---------------------------------------------------------


def test_an_enabled_rule_is_not_promoted_on_a_disabled_namesakes_firings(
    tmp_path,
):
    """The routine Kibana workflow is clone-tweak-disable-the-original,
    and the original's historical firings — and its analyst confirmation
    — sit in the store under the shared name. An enabled clone treated
    as sole owner of that name would be CONFIRMED on evidence that
    belongs entirely to a rule that is now switched off."""
    store = _store(tmp_path)
    _fire(store, "A1", "Suspicious PowerShell", ruled="true_positive")
    report = build_coverage(store, [
        _deployed("Suspicious PowerShell", ["T1059.001"]),               # clone
        _deployed("Suspicious PowerShell", ["T1059.001"], enabled=False),  # original
    ], [])
    assert report.states["T1059.001"] == WRITTEN
    assert report.ambiguous_names == ["Suspicious PowerShell"]
    # And the disabled namesake is NOT diagnosed as a stale snapshot:
    # the firing may belong to its enabled twin.
    assert report.disabled_but_firing == []


def test_the_blind_list_leads_with_the_most_used_techniques(tmp_path):
    """The blind list is the one part of the report a SOC acts on, and
    only its head is read — so the ordering and the truncation are
    behaviour, not presentation."""
    report = build_coverage(
        _store(tmp_path), [_deployed("Anything", ["T1110"])], []
    )
    out = render_coverage(report)
    lines = out.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("BLIND —"))
    rows = [
        ln.split() for ln in lines[start:]
        if ln.startswith("  T") and "group(s)" in ln
    ]
    counts = [int(r[1]) for r in rows]
    assert len(rows) == 25                      # TOP_BLIND, exactly
    assert counts == sorted(counts, reverse=True)
    assert counts[0] >= 80                      # the T1105-class head
    assert any("and " in ln and " more" in ln for ln in lines[start:start + 40])


def test_a_claim_outside_the_group_map_is_kept_and_said(tmp_path):
    """A technique introduced after the map's ATT&CK version (or a
    deprecated id) must not silently vanish from the states — the claim
    is real evidence even where the denominator is silent — and the
    denominator line must say the base has company."""
    store = _store(tmp_path)
    _fire(store, "A1", "Future rule", ruled="true_positive")
    report = build_coverage(
        store, [_deployed("Future rule", ["T9999"])], []
    )
    assert report.states["T9999"] == CONFIRMED
    assert report.extra_claims == 1
    out = render_coverage(report)
    assert "1 technique(s) your rules claim" in out


def test_recognisable_only_never_relabels_a_written_technique(tmp_path):
    """The Sigma section is a shortlist for BLIND techniques only. A
    WRITTEN technique creeping in would relabel deployed-but-unfired as
    merely recognisable — a different and weaker claim than the one the
    inventory is making."""
    store = _store(tmp_path)
    _fire(store, "A1", "Homegrown", sigma=["sig-1"])
    sigma = [DetectionRule("sig-1", "Kerb logic", "sigma", False,
                           techniques=["T1558.003"])]
    report = build_coverage(
        store, [_deployed("Kerberoasting", ["T1558.003"])], sigma
    )
    assert report.states["T1558.003"] == WRITTEN
    assert report.recognisable_only == {}


def test_a_future_dated_snapshot_is_not_presented_as_fresh(tmp_path):
    """Clamping a future taken_at to "today" presents exactly the
    inventory whose timestamp is implausible as freshly imported."""
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 8, 20, tzinfo=timezone.utc)
    report = build_coverage(
        _store(tmp_path), [_deployed("X", ["T1110"])], [],
        snapshot={"taken_at": (now + timedelta(days=30)).isoformat()},
    )
    out = render_coverage(report, now=now)
    assert "in the FUTURE" in out and "check the clock" in out
    assert "today" not in out
