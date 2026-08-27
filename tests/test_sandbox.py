"""Sandbox behaviour evidence — the digest, the overlap, and the wiring.

The VirusTotal behaviour summary for a well-known file is hundreds of KB
of mostly the sandbox's own operating system; what reaches the prompt
must be bounded by construction, and what it says about THIS host must
come from the deterministic overlap check, never from a sandbox label.
All API-free and network-free.

    uv run pytest tests/test_sandbox.py -v
"""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest

from soc_copilot.copilot import SOCCopilot
from soc_copilot.history import AlertHistoryStore
from soc_copilot.models import Alert
from soc_copilot.sandbox import (
    MAX_IDS_ALERTS,
    MAX_IOC_HASHES,
    MAX_IOCS,
    MAX_LISTED,
    MAX_NETWORK,
    MAX_TECHNIQUES,
    describe_behavior,
    grade_behavior,
    is_background_host,
    overlap_with_alert,
    summarize_behavior,
    summarize_scan,
)
from soc_copilot.tools.base import Tool, ToolResult
from soc_copilot.tools.registry import ToolRegistry
from soc_copilot.tools.vt_behavior import VTBehaviorTool

_T = datetime(2026, 8, 26, 9, 0, tzinfo=timezone.utc)
_HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
_DROPPED = "96ad1146eb96877eab5942ae0736b82d8b5e2039a80d3d6932665c1a4c87dcf7"


def _alert(raw_log=None, **indicators) -> Alert:
    return Alert(
        alert_id="SB-1", timestamp=_T, source="edr", severity="high",
        title="Suspicious executable", raw_log=raw_log or {"host": "ws-1"},
        indicators={"ips": [], "hashes": [_HASH], "domains": [], **indicators},
    )


def _report(**over) -> dict:
    base = {
        "verdicts": ["MALWARE"],
        "verdict_confidence": 90,
        "verdict_labels": ["AgentTesla"],
        "tags": ["PERSISTENCE"],
        "mitre_attack_techniques": [
            {"id": "T1547.001", "severity": "IMPACT_SEVERITY_HIGH",
             "signature_description": "Run key set"},
        ],
        "processes_created": ["evil.exe"],
        "command_executions": ["cmd /c whoami"],
        "dns_lookups": [
            {"hostname": "c2.evil.example", "resolved_ips": ["45.83.220.19"]},
            {"hostname": "ctldl.windowsupdate.com", "resolved_ips": ["13.107.4.50"]},
        ],
        "ip_traffic": [
            {"destination_ip": "45.83.220.19", "destination_port": 443,
             "transport_layer_protocol": "TCP"},
            {"destination_ip": "10.0.2.2", "destination_port": 53,
             "transport_layer_protocol": "UDP"},
        ],
        "files_dropped": [{"path": "C:\\Users\\x\\a.dll", "sha256": _DROPPED, "type": "PE"}],
        "registry_keys_set": [
            {"key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd",
             "value": "C:\\Users\\x\\evil.exe"},
            {"key": "HKCU\\Software\\Classes\\Local Settings\\MuiCache",
             "value": "1"},
        ],
        "ids_alerts": [
            {"rule_msg": "ET MALWARE AgentTesla Exfil", "rule_category": "malware",
             "alert_severity": "high", "alert_context": {"dest_ip": "45.83.220.19",
                                                          "dest_port": 587}},
        ],
    }
    base.update(over)
    return base


# --- the digest is bounded and one-line whatever the sample wrote --------


def test_the_digest_is_bounded_however_large_the_report():
    report = _report(
        dns_lookups=[{"hostname": f"h{i}.evil.example", "resolved_ips": [f"45.83.{i // 250}.{i % 250}"]}
                     for i in range(300)],
        files_dropped=[{"path": f"f{i}", "sha256": f"{i:064x}", "type": "PE"}
                       for i in range(500)],
        processes_created=[f"proc{i}.exe " + "x" * 400 for i in range(200)],
        command_executions=[f"cmd{i}" for i in range(200)],
        registry_keys_set=[{"key": f"HKCU\\Software\\k{i}", "value": "v"} for i in range(200)],
        mitre_attack_techniques=[{"id": f"T1{i:03d}", "severity": "IMPACT_SEVERITY_LOW"}
                                 for i in range(100)],
    )
    digest = summarize_behavior(report)
    assert len(digest["contacted_hosts"]) == MAX_NETWORK and digest["hosts_total"] == 300
    assert len(digest["files_dropped"]) == MAX_LISTED and digest["files_dropped_total"] == 500  # distinct
    assert len(digest["processes"]) == MAX_LISTED
    assert all(len(p) <= 200 and p.endswith("…") for p in digest["processes"])
    assert len(digest["commands"]) == MAX_LISTED
    assert len(digest["registry_keys_set"]) == MAX_LISTED
    assert len(digest["techniques"]) == MAX_TECHNIQUES
    assert len(digest["iocs"]["hosts"]) == MAX_IOCS
    assert len(digest["iocs"]["hashes"]) <= MAX_IOC_HASHES
    # the whole thing has to fit a prompt, not just each list
    assert len(json.dumps(digest)) < 12_000


def test_every_string_is_one_printable_line():
    """Sandbox output is attacker-written text: a command line with an
    ANSI escape and a newline must not reach a terminal or a report."""
    report = _report(
        processes_created=["evil.exe\n\x1b[31mFAKE ALERT\x1b[0m"],
        dns_lookups=[{"hostname": "c2.evil.example\r\n", "resolved_ips": []}],
        files_dropped=[{"path": "a\u2028b", "sha256": _DROPPED, "type": "PE\n"}],
    )
    dump = json.dumps(summarize_behavior(report))
    assert "\\n" not in dump and "\\r" not in dump and "\\u001b" not in dump
    assert "\\u2028" not in dump


def test_junk_shapes_do_not_crash_and_read_as_no_report():
    junk = {
        "dns_lookups": "not a list", "files_dropped": [1, None, "x"],
        "verdict_confidence": "high", "mitre_attack_techniques": [None, {"id": 5}],
        "ip_traffic": [{"destination_ip": 42}], "registry_keys_set": [{"key": None}],
        "verdicts": None, "tags": {"a": 1},
    }
    digest = summarize_behavior(junk)
    assert digest["has_report"] is False
    assert digest["verdict_confidence"] is None
    assert summarize_behavior("nonsense")["has_report"] is False


# --- background chatter sorts last and never counts ------------------------


@pytest.mark.parametrize("host,background", [
    ("ctldl.windowsupdate.com", True),
    ("ocsp.digicert.com", True),
    ("_ldap._tcp.dc._msdcs.corp", True),
    ("api.snapcraft.io", True),
    ("localhost", True),
    ("WORKSTATION", True),
    ("1.0.168.192.in-addr.arpa", True),
    ("c2.evil.example", False),
    ("evil-windowsupdate.com", False),      # suffix match is on a label boundary
    ("cdn.discordapp.com", False),           # not on the list: a C2 host stays interesting
])
def test_background_hosts_are_the_sandboxs_own(host, background):
    assert is_background_host(host) is background


def test_background_chatter_sorts_after_the_interesting_hosts():
    report = _report(dns_lookups=[
        {"hostname": "ctldl.windowsupdate.com", "resolved_ips": []},
        {"hostname": "ocsp.digicert.com", "resolved_ips": []},
        {"hostname": "c2.evil.example", "resolved_ips": []},
    ], ip_traffic=[
        {"destination_ip": "10.0.2.2", "destination_port": 53, "transport_layer_protocol": "UDP"},
        {"destination_ip": "45.83.220.19", "destination_port": 443, "transport_layer_protocol": "TCP"},
    ])
    digest = summarize_behavior(report)
    assert digest["contacted_hosts"][0] == "c2.evil.example"
    assert digest["contacted_hosts"][-1] in ("ctldl.windowsupdate.com", "ocsp.digicert.com")
    assert digest["contacted_ips"][0] == "45.83.220.19:443/TCP"
    assert digest["contacted_ips"][-1] == "10.0.2.2:53/UDP"      # private, shown last
    # iocs.ips is the overlap set: the private gateway (10.0.2.2) is excluded
    assert digest["iocs"]["ips"] == ["45.83.220.19"]


def test_background_and_private_addresses_never_count_as_overlap():
    """The sandbox and the alerting host both talk to Windows Update and
    both sit behind a 10/8 gateway. Neither is a link."""
    digest = summarize_behavior(_report())
    alert = _alert(domains=["windowsupdate.com"], ips=["10.0.2.2"],
                   raw_log={"dns": "ctldl.windowsupdate.com", "gw": "10.0.2.2"})
    overlap = overlap_with_alert(digest["iocs"], alert, exclude_hash=_HASH)
    assert overlap == {"ips": [], "hosts": [], "hashes": [], "any": False}


# --- the overlap check is what ties the file to the host ------------------


def test_a_sandbox_destination_named_by_the_alert_is_an_overlap():
    digest = summarize_behavior(_report())
    by_ip = overlap_with_alert(digest["iocs"], _alert(ips=["45.83.220.19"]), exclude_hash=_HASH)
    assert by_ip["ips"] == ["45.83.220.19"] and by_ip["any"]
    under = overlap_with_alert(digest["iocs"], _alert(domains=["evil.example"]), exclude_hash=_HASH)
    assert under["hosts"] == ["c2.evil.example"]          # subdomain of an alert domain
    in_log = overlap_with_alert(
        digest["iocs"], _alert(raw_log={"dns_query": "c2.evil.example"}), exclude_hash=_HASH
    )
    assert in_log["hosts"] == ["c2.evil.example"]
    near_miss = overlap_with_alert(
        digest["iocs"], _alert(raw_log={"note": "notc2.evil.example.org"}), exclude_hash=_HASH
    )
    assert near_miss["any"] is False                     # boundary, not substring


def test_a_dropped_file_the_alert_saw_is_an_overlap_but_the_sample_itself_is_not():
    digest = summarize_behavior(_report())
    alert = _alert(raw_log={"second_stage_sha256": _DROPPED, "file_sha256": _HASH})
    overlap = overlap_with_alert(digest["iocs"], alert, exclude_hash=_HASH)
    assert overlap["hashes"] == [_DROPPED]
    # a sample that drops a copy of itself is not a link to anything
    self_drop = summarize_behavior(_report(files_dropped=[{"path": "copy.exe", "sha256": _HASH}]))
    assert overlap_with_alert(self_drop["iocs"], alert, exclude_hash=_HASH)["hashes"] == []


def test_an_overlap_over_junk_iocs_is_empty_not_an_error():
    alert = _alert(ips=["45.83.220.19"])
    assert overlap_with_alert({"ips": [None, 5, "45.83.220.19"], "hosts": 3}, alert)["ips"] == [
        "45.83.220.19"
    ]
    assert overlap_with_alert("junk", alert)["any"] is False


# --- grading: high on overlap only, medium on a confident label ------------


def test_high_needs_an_overlap_and_a_label_alone_is_at_most_medium():
    confident = summarize_behavior(_report(ids_alerts=[]))
    none = {"ips": [], "hosts": [], "hashes": [], "any": False}
    assert grade_behavior(confident, none) == "medium"
    assert grade_behavior(confident, {**none, "hosts": ["c2.evil.example"], "any": True}) == "high"
    # EICAR's actual shape: MALWARE and CLEAN together at confidence 5
    rumour = summarize_behavior(_report(verdicts=["MALWARE", "TROJAN", "CLEAN"],
                                        verdict_confidence=5, ids_alerts=[]))
    assert grade_behavior(rumour, none) == "low"
    # an IDS signature on the detonation's traffic is worth a medium by itself
    ids_only = summarize_behavior(_report(verdicts=["CLEAN"], verdict_confidence=0))
    assert grade_behavior(ids_only, none) == "medium"
    assert grade_behavior(summarize_behavior({}), none) == "low"


def test_techniques_dedupe_to_their_highest_severity_and_reject_junk():
    digest = summarize_behavior(_report(mitre_attack_techniques=[
        {"id": "T1055", "severity": "IMPACT_SEVERITY_LOW", "signature_description": "a"},
        {"id": "T1055", "severity": "IMPACT_SEVERITY_HIGH", "signature_description": "b"},
        {"id": "t1059.001", "severity": "IMPACT_SEVERITY_INFO"},
        {"id": "TXXXX"}, {"id": "T1059.0001"}, "T1003", None,
    ]))
    assert [(t["id"], t["severity"]) for t in digest["techniques"]] == [
        ("T1055", "high"), ("T1059.001", "info"),
    ]
    assert digest["techniques"][0]["description"] == "b"


def test_persistence_shaped_registry_writes_are_listed_apart():
    digest = summarize_behavior(_report())
    assert [k["key"] for k in digest["persistence_keys"]] == [
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd"
    ]
    assert [k["key"] for k in digest["registry_keys_set"]] == [
        "HKCU\\Software\\Classes\\Local Settings\\MuiCache"
    ]


def test_ids_alerts_sort_by_severity_and_name_the_destination():
    digest = summarize_behavior(_report(ids_alerts=[
        {"rule_msg": "low thing", "alert_severity": "low", "alert_context": {}},
        {"rule_msg": "ET MALWARE beacon", "alert_severity": "high",
         "alert_context": {"hostname": "c2.evil.example", "dest_port": 443}},
    ]))
    assert digest["ids_alerts"][0]["message"] == "ET MALWARE beacon"
    assert digest["ids_alerts"][0]["destination"] == "c2.evil.example:443"


# --- the claim says what the evidence is NOT --------------------------------


def test_the_claim_names_the_limits_of_sandbox_evidence():
    digest = summarize_behavior(_report())
    none = {"ips": [], "hosts": [], "hashes": [], "any": False}
    text = describe_behavior(_HASH, digest, none)
    assert "not what happened on this host" in text
    assert "not a reputation score" in text
    assert "leads about the FILE" in text
    ip_only = describe_behavior(_HASH, digest, {**none, "ips": ["45.83.220.19"], "any": True})
    assert "ADDRESS CORRELATION" in ip_only and "45.83.220.19" in ip_only
    assert "lead, not proof" in ip_only          # an IP match is not a proven link
    hit = describe_behavior(_HASH, digest, {**none, "hosts": ["c2.evil.example"], "any": True})
    assert "OVERLAP WITH THIS ALERT: c2.evil.example" in hit
    absent = describe_behavior(_HASH, summarize_behavior({}), none)
    assert "not evidence of benignity" in absent


# --- the tool: replayable, bounded, honest about 404 -----------------------


def _tool(handler) -> VTBehaviorTool:
    return VTBehaviorTool(client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


async def test_a_404_is_no_report_not_a_failure():
    result = await _tool(lambda r: httpx.Response(404, json={})).execute(file_hash=_HASH)
    assert result.success and result.data == {"found": False, "hash": _HASH, "has_report": False}


async def test_a_200_runs_the_digest_and_keeps_the_hash():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        return httpx.Response(200, json={"data": _report()})

    result = await _tool(handler).execute(file_hash=_HASH)
    assert seen["path"] == f"/api/v3/files/{_HASH}/behaviour_summary"
    assert result.success and result.data["found"] and result.data["has_report"]
    assert result.data["hash"] == _HASH
    assert result.data["contacted_hosts"][0] == "c2.evil.example"


async def test_a_200_without_a_summary_object_is_no_report():
    result = await _tool(lambda r: httpx.Response(200, json={"data": "?"})).execute(file_hash=_HASH)
    assert result.success and result.data["found"] and not result.data["has_report"]


async def test_an_upstream_error_is_a_failed_lookup():
    result = await _tool(lambda r: httpx.Response(503, text="over capacity")).execute(file_hash=_HASH)
    assert not result.success and "503" in result.error


# --- wiring: phase one asks only for known hashes; both paths ground -------


class _FakeHash(Tool):
    name = "check_file_hash"
    description = "d"
    input_schema = {"type": "object", "properties": {"file_hash": {"type": "string"}}}

    async def execute(self, file_hash: str) -> ToolResult:
        found = file_hash != "unknown"
        return ToolResult(tool_name=self.name, success=True,
                          data={"found": found, "hash": file_hash, "malicious_count": 60,
                                "total_engines": 70, "file_type": "PE", "common_names": []})


class _FakeBehavior(Tool):
    name = "check_file_behavior"
    description = "d"
    input_schema = {"type": "object", "properties": {"file_hash": {"type": "string"}}}

    def __init__(self, report=None):
        self.calls: list[str] = []
        self._report = report if report is not None else _report()

    async def execute(self, file_hash: str) -> ToolResult:
        self.calls.append(file_hash)
        return ToolResult(tool_name=self.name, success=True,
                          data={"found": True, "hash": file_hash,
                                **summarize_behavior(self._report)})


def _copilot(tmp_path, behavior: _FakeBehavior) -> SOCCopilot:
    registry = ToolRegistry([_FakeHash(), behavior])
    return SOCCopilot(history_store=AlertHistoryStore(tmp_path / "h.jsonl"), tools=registry)


async def test_phase_one_fetches_behaviour_only_for_hashes_virustotal_knows(tmp_path):
    behavior = _FakeBehavior()
    copilot = _copilot(tmp_path, behavior)
    assert copilot.behavior_tool is behavior          # one seam for both paths
    evidence = await copilot.enrich(_alert(hashes=[_HASH, "unknown"]))
    assert behavior.calls == [_HASH]
    assert [e.source_tool for e in evidence] == [
        "check_file_hash", "check_file_behavior", "check_file_hash",
    ]
    detonation = evidence[1]
    assert list(detonation.raw_data)[0] == "alert_overlap"
    assert "iocs" not in detonation.raw_data              # consumed, not re-read
    assert detonation.raw_data["contacted_hosts"][0] == "c2.evil.example"
    assert detonation.confidence == "medium" and "not what happened on this host" in detonation.claim


async def test_phase_one_grades_by_overlap_and_the_model_never_sets_it(tmp_path):
    copilot = _copilot(tmp_path, _FakeBehavior())
    # A host the sandbox reached that sits under an alert DOMAIN is a
    # specific link -> high. The model never set this; the copilot did.
    ev = await copilot.enrich(_alert(domains=["evil.example"]))
    [host_hit] = [e for e in ev if e.source_tool == "check_file_behavior"]
    assert host_hit.confidence == "high"
    assert host_hit.raw_data["alert_overlap"]["hosts"] == ["c2.evil.example"]
    assert "OVERLAP WITH THIS ALERT" in host_hit.claim
    # A bare-IP match is a correlation, not a proven link -> medium. The
    # address sits in the raw log, so phase one has no IP to route to a
    # (real, network-bound) reputation tool.
    [_, ip_hit] = await copilot.enrich(_alert(raw_log={"destination_ip": "45.83.220.19"}))
    assert ip_hit.confidence == "medium"
    assert ip_hit.raw_data["alert_overlap"]["ips"] == ["45.83.220.19"]
    assert "ADDRESS CORRELATION" in ip_hit.claim


async def test_a_failed_behaviour_lookup_is_recorded_as_unanswered(tmp_path):
    class _Broken(_FakeBehavior):
        async def execute(self, file_hash: str) -> ToolResult:
            return ToolResult(tool_name=self.name, success=False, data={}, error="HTTP 503")

    copilot = _copilot(tmp_path, _Broken())
    [_, detonation] = await copilot.enrich(_alert())
    assert detonation.success is False and detonation.confidence == "low"
    assert "HTTP 503" in detonation.claim


def _final(alert_id="SB-1") -> str:
    return json.dumps({
        "alert_id": alert_id, "verdict": "true_positive", "confidence": "high",
        "hypothesis": "h", "attack_techniques": [], "suggested_pivots": [],
        "escalation_recommended": True, "escalation_draft": None,
        "reasoning_transcript": "r", "duplicate_of": None, "sigma_matches": [],
        "phishing": None,
    })


class _ToolThenFinal:
    """A fake Anthropic client: one tool_use turn, then the final JSON.
    Records every request so the test can read what the model was shown."""

    def __init__(self, tool_name: str, tool_input: dict):
        self.requests: list[dict] = []
        self._turns = [
            SimpleNamespace(
                content=[SimpleNamespace(type="tool_use", id="tu1", name=tool_name,
                                         input=tool_input)],
                stop_reason="tool_use",
                usage=SimpleNamespace(input_tokens=10, output_tokens=5),
            ),
            SimpleNamespace(
                content=[SimpleNamespace(type="text", text=_final())],
                stop_reason="end_turn",
                usage=SimpleNamespace(input_tokens=10, output_tokens=5),
            ),
        ]
        self.messages = self

    async def create(self, **kwargs):
        # Snapshot: the loop keeps appending to the same `messages` list
        # after this call returns, so a reference would show the END of
        # the conversation, not what this request carried.
        self.requests.append({**kwargs, "messages": list(kwargs["messages"])})
        return self._turns.pop(0)


async def test_the_agentic_loop_grounds_the_result_before_the_model_reads_it(tmp_path):
    copilot = _copilot(tmp_path, _FakeBehavior())
    client = _ToolThenFinal("check_file_behavior", {"file_hash": _HASH})
    copilot.client = client
    inv = await copilot.investigate_agentic(_alert(ips=["45.83.220.19"]), record=False)
    # what the model was handed: the overlap comes first, inside the window
    tool_result = client.requests[1]["messages"][-1]["content"][0]
    assert tool_result["type"] == "tool_result"
    shown = json.loads(tool_result["content"])
    assert shown["alert_overlap"]["ips"] == ["45.83.220.19"]
    assert tool_result["content"].startswith('{"alert_overlap"')
    assert "iocs" not in shown and shown["contacted_hosts"][0] == "c2.evil.example"
    # and what was recorded as evidence carries the same computed fact
    [detonation] = [e for e in inv.evidence if e.source_tool == "check_file_behavior"]
    assert detonation.raw_data["alert_overlap"]["any"] is True


def test_the_grounding_hook_leaves_every_other_result_alone():
    alert = _alert()
    other = ToolResult(tool_name="check_ip_reputation", success=True, data={"a": 1})
    assert SOCCopilot._ground_tool_result(other, alert) is other
    failed = ToolResult(tool_name="check_file_behavior", success=False, data={}, error="x")
    assert SOCCopilot._ground_tool_result(failed, alert) is failed
    absent = ToolResult(tool_name="check_file_behavior", success=True,
                        data={"found": False, "hash": _HASH, "has_report": False})
    assert SOCCopilot._ground_tool_result(absent, alert) is absent


# --- a finished URLScan result, digested -----------------------------------


def test_summarize_scan_reads_the_landing_page_not_the_submission():
    result = {
        "page": {"url": "https://final.evil.example/login", "ip": "45.83.220.7",
                 "country": "NL", "server": "nginx", "status": "200",
                 "title": "Sign in\nto your account", "mimeType": "text/html",
                 "tlsIssuer": "R3"},
        "task": {"time": "2026-08-26T09:00:00.000Z",
                 "reportURL": "https://urlscan.io/result/u/",
                 "screenshotURL": "https://urlscan.io/screenshots/u.png"},
        "verdicts": {"overall": {"malicious": True, "score": 100,
                                 "categories": ["phishing"], "tags": ["kit"],
                                 "brands": [{"name": "Microsoft", "vertical": ["Tech"]}]}},
        "lists": {"domains": [f"d{i}.example" for i in range(40)], "ips": ["45.83.220.7"]},
        "data": {"requests": [{}] * 7},
        "meta": {"processors": {"download": {"data": [
            {"filename": "invoice.exe", "mimeType": "application/x-dosexec",
             "filesize": 1234, "sha256": "AB" * 32},
        ]}}},
    }
    digest = summarize_scan(result, "https://start.evil.example/r")
    assert digest["final_host"] == "final.evil.example" and digest["redirected"] is True
    assert digest["page_title"] == "Sign in to your account"
    assert digest["malicious"] is True and digest["brands"] == ["Microsoft"]
    assert len(digest["domains_contacted"]) == 15 and digest["requests_count"] == 7
    assert digest["downloads"] == [{"filename": "invoice.exe", "mime": "application/x-dosexec",
                                    "size": 1234, "sha256": "ab" * 32}]
    assert summarize_scan({}, "https://x.example/")["redirected"] is False
    assert summarize_scan("junk", "https://x.example/")["malicious"] is False


# ======================================================================
# Regressions for the adversarial review of the behaviour-evidence increment.
# Each pins a confirmed finding; the pre-fix code failed the one named.
# ======================================================================


def _bg_report() -> dict:
    """A report whose only network is the sandbox OS's own chatter: hosts
    that ARE background, and the addresses they resolve to."""
    return {
        "verdicts": ["CLEAN"], "verdict_confidence": 0,
        "dns_lookups": [
            {"hostname": "ctldl.windowsupdate.com", "resolved_ips": ["13.107.4.50"]},
            {"hostname": "is5-ssl.mzstatic.com", "resolved_ips": ["23.208.144.24"]},
            {"hostname": "bg.microsoft.map.fastly.net", "resolved_ips": ["199.232.210.172"]},
            {"hostname": "x.elb.us-west-2.amazonaws.com", "resolved_ips": ["100.22.10.168"]},
        ],
        "ip_traffic": [
            {"destination_ip": "13.107.4.50", "destination_port": 443, "transport_layer_protocol": "TCP"},
            {"destination_ip": "23.208.144.24", "destination_port": 443, "transport_layer_protocol": "TCP"},
        ],
        "tags": ["IDLE"],
    }


@pytest.mark.parametrize("bg_ip", ["13.107.4.50", "23.208.144.24", "199.232.210.172", "100.22.10.168"])
def test_a_background_resolved_address_never_manufactures_a_host_link(bg_ip):
    """Finding: an address a background host (Windows Update, mzstatic, a
    fastly map, an ELB) resolved to is the sandbox OS's own chatter — the
    exact thing a firewall/EDR network alert carries. It must never grade
    the detonation `high` and claim it is tied to this host."""
    digest = summarize_behavior(_bg_report())
    assert bg_ip not in digest["iocs"]["ips"]
    alert = _alert(ips=[bg_ip], raw_log={"destination.ip": bg_ip})
    overlap = overlap_with_alert(digest["iocs"], alert, exclude_hash=_HASH)
    assert overlap["any"] is False
    assert grade_behavior(digest, overlap) != "high"


def test_a_loopback_or_private_ip_literal_url_never_overlaps():
    """Finding: an IPv4 literal reaching `hosts` through the URL path
    (http_conversations / memory URLs) skipped the global-IP guard, so
    127.0.0.1 or 10.0.2.2 in the raw log graded `high`."""
    report = {
        "verdicts": ["MALWARE"], "verdict_confidence": 90,
        "http_conversations": [{"url": "http://127.0.0.1:8080/"}],
        "memory_pattern_urls": ["http://10.0.2.2/x", "http://[::1]/y"],
    }
    digest = summarize_behavior(report)
    assert digest["iocs"]["hosts"] == []            # IP literals are not names
    assert digest["iocs"]["ips"] == []              # none are global
    alert = _alert(raw_log={"local_address": "127.0.0.1", "gateway": "10.0.2.2"})
    overlap = overlap_with_alert(digest["iocs"], alert, exclude_hash=_HASH)
    assert overlap["any"] is False and grade_behavior(digest, overlap) != "high"


def test_a_raw_log_prefix_match_is_not_an_overlap():
    """Finding: the raw-log token regex let `c2.evil.example` match inside
    `c2.evil.example.org`, so an unrelated longer domain in the log faked
    an overlap."""
    iocs = {"hosts": ["c2.evil.example"], "ips": [], "hashes": []}
    near = overlap_with_alert(iocs, _alert(raw_log={"dns": "c2.evil.example.org"}))
    assert near["any"] is False
    exact = overlap_with_alert(iocs, _alert(raw_log={"dns": "c2.evil.example"}))
    assert exact["hosts"] == ["c2.evil.example"]


@pytest.mark.parametrize("parent", ["amazonaws.com", "cloudfront.net", "fastly.net", "com", "co.uk"])
def test_a_shared_or_public_parent_domain_never_makes_chatter_an_overlap(parent):
    """Finding: `under` accepted any alert domain, so a cloud parent or a
    bare public suffix in the alert made every sandbox subdomain of it an
    overlap. A per-tenant subdomain of amazonaws.com tells you nothing
    about another tenant."""
    iocs = {"hosts": [f"x.{parent}" if "." in parent else f"host.{parent}"],
            "ips": [], "hashes": []}
    overlap = overlap_with_alert(iocs, _alert(domains=[parent]))
    assert overlap["any"] is False
    # a SPECIFIC alert domain still matches its own subdomain
    good = overlap_with_alert({"hosts": ["cdn.evil.example"], "ips": [], "hashes": []},
                              _alert(domains=["evil.example"]))
    assert good["hosts"] == ["cdn.evil.example"]


def test_a_self_copy_is_excluded_across_every_hash_form():
    """Finding: exclude_hash matched one form only, so a sample dropping a
    copy of itself overlapped `high` when the alert listed the file's
    sha256 but the lookup used its md5. All known forms are excluded."""
    dropped = "d" * 64
    iocs = {"hosts": [], "ips": [], "hashes": [dropped]}
    alert = _alert(raw_log={"file.sha256": dropped})
    forms = {"e" * 32, "f" * 40, dropped}       # md5, sha1, sha256 of the sample
    self_drop = overlap_with_alert(iocs, alert, exclude_hashes=forms)
    assert self_drop["any"] is False
    # a DIFFERENT dropped file the alert saw is still an overlap
    other = overlap_with_alert({"hosts": [], "ips": [], "hashes": ["a" * 64]},
                               _alert(raw_log={"second_stage": "a" * 64}), exclude_hashes=forms)
    assert other["hashes"] == ["a" * 64]


def test_hostile_strings_are_bounded_and_one_lined_everywhere():
    """Finding: endpoint proto strings, ids-alert severities and URL-path
    host names skipped one_line / length caps, so a hostile body produced a
    multi-MB digest carrying newlines and ANSI escapes."""
    report = {
        "verdicts": ["MALWARE"], "verdict_confidence": 90,
        "ip_traffic": [{"destination_ip": "45.83.220.9", "destination_port": 443,
                        "transport_layer_protocol": "TCP\n\x1b[31m" + "Z" * 100000}],
        "ids_alerts": [{"rule_msg": "m", "alert_severity": "HIGH\n" + "Q" * 50000,
                        "alert_context": {}}],
        "http_conversations": [{"url": "http://" + "a" * 5000 + ".evil.example/"}],
        "memory_pattern_domains": ["evil .example"],
    }
    dump = json.dumps(summarize_behavior(report))
    assert "\\n" not in dump and "\\u001b" not in dump and "\\u2028" not in dump
    assert len(dump) < 12_000                        # bounded whatever the sample wrote


def test_ipv6_destinations_are_kept_not_silently_dropped():
    """Finding: only dotted-quad addresses were parsed, so an IPv6 C2 the
    alert names could never overlap and ips_total read 0."""
    report = {
        "verdicts": ["MALWARE"], "verdict_confidence": 90,
        "ip_traffic": [{"destination_ip": "2001:db8:1::abcd", "destination_port": 443,
                        "transport_layer_protocol": "TCP"},
                       {"destination_ip": "2606:4700:4700::1111", "destination_port": 443,
                        "transport_layer_protocol": "TCP"}],
    }
    digest = summarize_behavior(report)
    assert "2606:4700:4700::1111" in digest["iocs"]["ips"]       # global v6 kept
    assert "2001:db8:1::abcd" not in digest["iocs"]["ips"]       # documentation v6 excluded
    overlap = overlap_with_alert(digest["iocs"], _alert(ips=["2606:4700:4700::1111"]))
    assert overlap["ips"] == ["2606:4700:4700::1111"]


def test_a_non_finite_verdict_confidence_does_not_crash_the_digest():
    """Finding: int(float('inf')) raised inside the pure digest, turning a
    real report into a failed lookup."""
    for bad in (float("inf"), float("-inf"), float("nan")):
        digest = summarize_behavior({"verdicts": ["MALWARE"], "verdict_confidence": bad,
                                     "processes_created": ["evil.exe"]})
        assert digest["has_report"] is True and digest["verdict_confidence"] is None


def test_the_claim_reports_totals_not_capped_list_lengths():
    """Finding: describe_behavior read len(capped list) as the count, so
    forty IDS alerts read as six and thirty Run-key writes as eight."""
    report = _report(
        ids_alerts=[{"rule_msg": f"a{i}", "alert_severity": "high", "alert_context": {}}
                    for i in range(40)],
        registry_keys_set=[
            {"key": f"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\k{i}", "value": "v"}
            for i in range(30)],
    )
    digest = summarize_behavior(report)
    assert digest["ids_alerts_total"] == 40 and len(digest["ids_alerts"]) == MAX_IDS_ALERTS
    assert digest["persistence_total"] == 30 and len(digest["persistence_keys"]) == MAX_LISTED
    text = describe_behavior(_HASH, digest, {"ips": [], "hosts": [], "hashes": [], "any": False})
    assert "40 IDS alerts" in text and "30 persistence-shaped" in text


def test_the_grade_driving_fields_survive_the_agentic_window_cut():
    """Finding: a full digest exceeds the 6000-char agentic window, so a
    mid-JSON cut hid the totals and overlap. ground() front-loads them."""
    from soc_copilot.sandbox import ground
    report = _report(
        processes_created=[f"p{i} " + "x" * 190 for i in range(8)],
        command_executions=[f"c{i} " + "y" * 190 for i in range(8)],
    )
    digest = summarize_behavior(report)
    grounded = ground(digest, {"ips": [], "hosts": [], "hashes": [], "any": True})
    window = json.dumps(grounded)[:6000]
    for key in ('"alert_overlap"', '"verdicts"', '"hosts_total"',
                '"contacted_ips_total"', '"files_dropped_total"'):
        assert key in window, f"{key} fell outside the agentic window"


async def test_the_agentic_loop_grades_behaviour_evidence(tmp_path):
    """Finding: the agentic path ran every tool result through one generic
    converter, so EICAR, a 'no report' and a confirmed host link all
    recorded as a flat `medium` 'see raw_data'. It now grades and captions
    behaviour evidence the same way phase one does, from the alert_overlap
    the grounding hook computed."""
    copilot = _copilot(tmp_path, _FakeBehavior())
    client = _ToolThenFinal("check_file_behavior", {"file_hash": _HASH})
    copilot.client = client
    # alert names the sandbox host's parent domain -> a specific overlap -> high
    inv = await copilot.investigate_agentic(
        _alert(domains=["evil.example"]), record=False
    )
    [det] = [e for e in inv.evidence if e.source_tool == "check_file_behavior"]
    assert det.confidence == "high"
    assert "OVERLAP WITH THIS ALERT" in det.claim
    assert "see raw_data" not in det.claim


async def test_behaviour_is_fetched_once_per_file_across_hash_forms(tmp_path):
    """Findings: an alert listing md5+sha1+sha256 of ONE file fetched
    behaviour three times (six VT calls) and, worse, a self-copy graded
    `high` under whichever form the lookup did not use. The reputation
    report names the file's own hashes, so behaviour is fetched once and
    every form is excluded from the overlap."""
    md5, sha1, sha256 = "e" * 32, "f" * 40, "a" * 64

    class _MultiFormHash(Tool):
        name = "check_file_hash"
        description = "d"
        input_schema = {"type": "object", "properties": {"file_hash": {"type": "string"}}}

        async def execute(self, file_hash: str) -> ToolResult:
            return ToolResult(tool_name=self.name, success=True, data={
                "found": True, "hash": file_hash, "malicious_count": 60,
                "total_engines": 70, "sha256": sha256, "sha1": sha1, "md5": md5,
                "file_type": "PE", "common_names": [],
            })

    # the sample dropped a copy of itself: its sha256 is in files_dropped
    behavior = _FakeBehavior(_report(files_dropped=[{"path": "copy", "sha256": sha256}]))
    registry = ToolRegistry([_MultiFormHash(), behavior])
    copilot = SOCCopilot(history_store=AlertHistoryStore(tmp_path / "h.jsonl"), tools=registry)
    alert = Alert(alert_id="A", timestamp=_T, source="edr", severity="high", title="t",
                  raw_log={"file.sha256": sha256},
                  indicators={"ips": [], "hashes": [md5, sha1, sha256], "domains": []})
    evidence = await copilot.enrich(alert)
    assert behavior.calls == [md5]                      # one behaviour call, not three
    [det] = [e for e in evidence if e.source_tool == "check_file_behavior"]
    # the dropped copy of the sample is excluded whichever form the alert listed
    assert det.raw_data["alert_overlap"]["hashes"] == []
    assert det.confidence != "high"
