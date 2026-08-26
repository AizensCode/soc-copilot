"""Unit tests for the detection inventory (soc_copilot/rules.py).

No Kibana: the HTTP layer runs through httpx.MockTransport. The point
under test is mostly one field — `deployed` — because it is what
licenses every coverage claim downstream.

    uv run pytest tests/test_rules.py -v
"""
import json

import httpx
import pytest

from soc_copilot.rules import (
    DetectionRule,
    KibanaRuleSource,
    load_sigma_rules,
    normalize_kibana_rule,
    read_snapshot,
    techniques_of,
    write_snapshot,
)


def _rule(**over) -> dict:
    base = {
        "id": "obj-1", "rule_id": "r-1", "name": "Brute force login",
        "enabled": True, "severity": "high", "index": ["logs-*"],
        "threat": [{
            "framework": "MITRE ATT&CK",
            "technique": [{
                "id": "T1110", "name": "Brute Force",
                "subtechnique": [{"id": "T1110.001"}],
            }],
        }],
    }
    base.update(over)
    return base


# --- the committed Sigma corpus is never deployed ---------------------------


def test_sigma_rules_are_loaded_but_never_marked_deployed():
    """A rule file in a git repo detects nothing. Counting it as
    coverage is the classic way a security programme lies to itself, so
    the distinction is a field rather than a comment."""
    rules = load_sigma_rules()
    assert rules, "the committed Sigma corpus should not be empty"
    assert all(r.source == "sigma" for r in rules)
    assert not any(r.deployed for r in rules)


def test_every_committed_sigma_rule_carries_an_attack_mapping():
    """An unmapped rule is invisible to the coverage map — it can never
    make a technique CONFIRMED, FIRING or WRITTEN."""
    unmapped = [r.name for r in load_sigma_rules() if not r.techniques]
    assert unmapped == []


# --- normalizing what Kibana returns ----------------------------------------


def test_a_kibana_rule_becomes_a_deployed_inventory_entry():
    rule = normalize_kibana_rule(_rule())
    assert rule is not None
    assert rule.deployed is True and rule.source == "elastic"
    assert rule.rule_id == "r-1" and rule.origin == "obj-1"
    # NOT ["T1110", "T1110.001"]: the parent id in the threat block is
    # Kibana's nesting structure, not a claim — see the next test.
    assert rule.techniques == ["T1110.001"]
    assert rule.indexes == ["logs-*"]


def test_a_parent_that_only_carries_subs_is_not_itself_a_claim():
    """Kibana always nests a sub-technique under its parent's entry, so
    a rule an operator scoped to T1059.001 still ARRIVES with T1059 in
    the block. Counting that parent would mark it covered by data shape
    alone — coverage of T1059.001 does not imply coverage of T1059."""
    assert techniques_of([{"technique": [
        {"id": "T1059", "subtechnique": [{"id": "T1059.001"}]},
    ]}]) == ["T1059.001"]


def test_a_parent_standing_alone_is_a_claim_on_the_parent():
    assert techniques_of([{"technique": [{"id": "T1059"}]}]) == ["T1059"]
    # An empty or garbage subtechnique list does not swallow the parent.
    assert techniques_of([{"technique": [
        {"id": "T1059", "subtechnique": []},
    ]}]) == ["T1059"]
    assert techniques_of([{"technique": [
        {"id": "T1059", "subtechnique": [{"no": "id"}, None]},
    ]}]) == ["T1059"]


def test_junk_in_the_threat_block_is_rejected_not_counted():
    """A tactic id or a technique NAME where an id should be is not a
    claim this report can check; counting it would put a row for a
    technique that does not exist into the state table."""
    rule = normalize_kibana_rule(_rule(threat=[{"technique": [
        {"id": "TA0006"}, {"id": "Credential Access"}, {"id": "T1110"},
    ]}]))
    assert rule.techniques == ["T1110"]
    assert rule.rejected_claims == ["TA0006", "CREDENTIAL ACCESS"]


def test_a_rule_with_no_name_is_dropped():
    """Firings join to rules BY NAME, so a nameless rule could never
    match anything and would only ever appear as a phantom dead
    detection."""
    assert normalize_kibana_rule(_rule(name="")) is None
    assert normalize_kibana_rule(_rule(name="   ")) is None


def test_a_malformed_threat_block_yields_no_techniques_rather_than_raising():
    for threat in (None, "T1110", [{"technique": "T1110"}], [{}], [None]):
        assert techniques_of(threat) == []


def test_the_disabled_flag_survives_the_round_trip(tmp_path):
    path = tmp_path / "rules.json"
    write_snapshot(
        [DetectionRule("r1", "Off", "elastic", True, enabled=False)], path
    )
    [back], meta = read_snapshot(path)
    assert back.enabled is False and back.deployed is True
    assert meta["taken_at"]


def test_a_snapshot_that_forgets_to_say_is_not_assumed_deployed(tmp_path):
    """`deployed` licenses a coverage claim, so an absent field has to
    fail toward claiming less."""
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"rules": [{"rule_id": "r1", "name": "X"}]}))
    [back], _ = read_snapshot(path)
    assert back.deployed is False


def test_an_absent_snapshot_is_not_an_error(tmp_path):
    rules, meta = read_snapshot(tmp_path / "nope.json")
    assert rules == [] and meta == {}


# --- the Kibana listing -----------------------------------------------------


def _source(handler, **kw) -> KibanaRuleSource:
    return KibanaRuleSource(
        url="https://kibana.test:5601", api_key="k",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        **kw,
    )


async def test_the_listing_is_paged_to_exhaustion():
    pages = {1: [_rule(rule_id=f"r{i}", name=f"Rule {i}") for i in range(100)],
             2: [_rule(rule_id="r100", name="Rule 100")]}
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        seen[page] = request.url.params.get("per_page")
        return httpx.Response(200, json={"data": pages.get(page, [])})

    rules = await _source(handler).fetch()
    assert len(rules) == 101
    assert set(seen) == {1, 2}


async def test_the_request_carries_the_headers_kibana_wants():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(request.headers)
        return httpx.Response(200, json={"data": []})

    await _source(handler).fetch()
    assert captured["authorization"] == "ApiKey k"
    assert captured["kbn-xsrf"] == "true"


async def test_an_http_error_surfaces_with_context():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="missing privileges")

    with pytest.raises(RuntimeError, match="HTTP 403"):
        await _source(handler).fetch()


async def test_an_outage_surfaces_as_runtimeerror(monkeypatch):
    from soc_copilot import httpio

    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(RuntimeError, match="unreachable"):
        await _source(handler).fetch()


def test_an_unconfigured_source_says_what_to_set(monkeypatch):
    import soc_copilot.rules as rules_mod

    monkeypatch.setattr(
        rules_mod, "settings",
        type("S", (), {"KIBANA_URL": None, "ELASTIC_API_KEY": None})(),
    )
    with pytest.raises(RuntimeError, match="KIBANA_URL"):
        KibanaRuleSource()


def test_a_rule_that_does_not_say_whether_it_is_enabled_is_not(tmp_path):
    """An unknown state must not license a coverage claim. Reading it as
    disabled fails toward claiming LESS, and is not silent either: the
    report lists disabled rules."""
    assert normalize_kibana_rule(_rule(enabled=None)).enabled is False
    raw = _rule()
    del raw["enabled"]
    assert normalize_kibana_rule(raw).enabled is False

    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"rules": [
        {"rule_id": "r1", "name": "X", "deployed": True},
    ]}))
    [back], _ = read_snapshot(path)
    assert back.enabled is False


def test_technique_codes_are_normalized_on_the_way_in(tmp_path):
    """The group map is keyed on upper-case codes, so a snapshot written
    by another tool in lower case would claim techniques that silently
    match nothing."""
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"rules": [{
        "rule_id": "r1", "name": "X", "deployed": True, "enabled": True,
        "techniques": ["t1110", " T1059.001 ", "", 7],
    }]}))
    [back], _ = read_snapshot(path)
    assert back.techniques == ["T1110", "T1059.001"]


def test_the_snapshot_is_written_atomically(tmp_path, monkeypatch):
    """A crash mid-write would leave truncated JSON, and the next
    coverage report would fail to parse the inventory it is meant to
    diff against."""
    import soc_copilot.rules as rules_mod

    path = tmp_path / "rules.json"
    write_snapshot([DetectionRule("r1", "Good", "elastic", True)], path)

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(rules_mod.os, "replace", boom)
    with pytest.raises(OSError):
        write_snapshot([DetectionRule("r2", "New", "elastic", True)], path)
    # The previous inventory is still readable and still itself.
    [back], _ = read_snapshot(path)
    assert back.name == "Good"


def test_a_rule_with_no_index_is_normalized_rather_than_crashing():
    """Not every rule type reads an index — a machine-learning rule has
    no `index` at all, and Kibana sends the key as null."""
    assert normalize_kibana_rule(_rule(index=None)).indexes == []
    raw = _rule()
    del raw["index"]
    assert normalize_kibana_rule(raw).indexes == []
    assert normalize_kibana_rule(_rule(index=["a", 7, None])).indexes == ["a"]


def test_a_corrupt_snapshot_is_loud_rather_than_read_as_unimported(tmp_path):
    """The no-inventory path prints a friendly "run --import-rules".
    Falling into it on a corrupt file would hide the corruption behind a
    message about a file that was never written."""
    path = tmp_path / "rules.json"
    path.write_text('{"rules": [ truncated')
    with pytest.raises(RuntimeError, match="could not be read"):
        read_snapshot(path)


async def test_a_listing_that_moved_while_being_paged_is_refused():
    """The listing is sorted by name and rules can be edited mid-walk; a
    rule renamed forward past the cursor is never seen. A silently short
    snapshot then overwrites a good one, every missing rule's techniques
    go BLIND, and the dead-rule list fills with phantoms."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "data": [_rule(rule_id="r1", name="Only one")], "total": 5,
        })

    with pytest.raises(RuntimeError, match="changed while being paged"):
        await _source(handler).fetch()


async def test_a_complete_listing_passes_the_total_check():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "data": [_rule(rule_id="r1", name="Only one")], "total": 1,
        })

    assert len(await _source(handler).fetch()) == 1


async def test_a_non_json_200_names_the_likely_misconfiguration():
    """A login page or a reverse proxy answers 200 with HTML when
    KIBANA_URL points somewhere that is not Kibana's API. The operator
    needs the first bytes, not a JSONDecodeError traceback."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<!DOCTYPE html><html>...")

    with pytest.raises(RuntimeError, match="KIBANA_URL"):
        await _source(handler).fetch()


def test_a_snapshot_with_null_or_scalar_list_fields_normalizes(tmp_path):
    """`"indexes": null` must not crash, and a bare string must not be
    iterated per character into one-letter index patterns."""
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"rules": [{
        "rule_id": "r1", "name": "X", "deployed": True, "enabled": True,
        "techniques": None, "indexes": "logs-*",
    }]}))
    [back], _ = read_snapshot(path)
    assert back.techniques == [] and back.indexes == []


def test_a_junk_sub_id_does_not_swallow_the_parent_claim():
    """Only a sub id SHAPED like a technique suppresses the parent. A
    converter's debris under a correct parent would otherwise cost the
    rule its claim on both ends — junk rejected downstream AND parent
    never counted — while the import warning still names the junk."""
    threat = [{"technique": [
        {"id": "T1059", "subtechnique": [{"id": "not-a-code"}]},
    ]}]
    assert techniques_of(threat) == ["T1059"]
    rule = normalize_kibana_rule(_rule(threat=threat))
    assert rule.techniques == ["T1059"]
    assert rule.rejected_claims == ["NOT-A-CODE"]


def test_a_snapshot_that_declares_more_rules_than_it_carries_is_loud(tmp_path):
    """write_snapshot records the count precisely so this read can
    notice a truncated or hand-edited file. Five declared, one carried,
    is not a smaller inventory — it is a damaged one, and reading it
    quietly turns every missing rule's techniques BLIND while the file
    still parses."""
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({
        "rule_count": 5,
        "rules": [{"rule_id": "r1", "name": "X", "deployed": True,
                   "enabled": True}],
    }))
    with pytest.raises(RuntimeError, match="declares 5 rule"):
        read_snapshot(path)


def test_a_snapshot_from_a_newer_format_is_refused_not_guessed_at(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"format": 2, "rules": []}))
    with pytest.raises(RuntimeError, match="format 2"):
        read_snapshot(path)


def test_the_written_snapshot_reads_back_under_its_own_receipt(tmp_path):
    path = tmp_path / "rules.json"
    write_snapshot([
        DetectionRule("r1", "A", "elastic", True),
        DetectionRule("r2", "B", "elastic", True),
    ], path)
    rules, _ = read_snapshot(path)
    assert [r.name for r in rules] == ["A", "B"]
