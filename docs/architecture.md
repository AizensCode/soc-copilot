[Documentation index](README.md)

# Architecture

How an alert moves through the copilot, the two ways it can investigate, and where everything lives in the repository.

- [How an alert flows](#how-an-alert-flows)
- [Two operating modes](#two-operating-modes)
- [Project layout](#project-layout)

## How an alert flows

```mermaid
flowchart TD
    Alert["Alert JSON<br/>(SIEM/EDR)"] --> Copilot

    subgraph Copilot["SOC Copilot"]
        direction TB
        Phase1["<b>Phase 1: Fixed pipeline</b><br/>Python routes IOCs to tools<br/>deterministically"]
        Phase2["<b>Phase 2: Agentic loop</b><br/>LLM decides which tools to call<br/>iteratively"]

        Registry["<b>Tool Registry</b><br/>• AbuseIPDB (IPs)<br/>• VirusTotal (hashes)<br/>• VirusTotal behaviour (hashes)<br/>• URLScan (domains)<br/>• MITRE Groups (TTP→actor)<br/>• Internal log search (agentic)<br/>• Live URL scan (agentic, opt-in)"]

        LLM["<b>Claude Sonnet 5</b><br/>system prompt with grounding,<br/>MITRE accuracy, behavior/payload"]

        Validation["<b>Pydantic validation</b><br/>schema-checked output"]

        History["<b>Case history</b><br/>prior sightings + campaign<br/>correlation (cross-alert memory)"]

        Phase1 --> Registry
        Phase2 --> Registry
        Registry --> LLM
        LLM --> Validation
        History -.->|prior sightings| Phase1
        History -.->|prior sightings| Phase2
        Validation -.->|persist| History
    end

    Copilot --> Output["Investigation JSON"]

    classDef alert fill:#1f2937,stroke:#3b82f6,color:#e5e7eb
    classDef phase fill:#1e3a8a,stroke:#60a5fa,color:#e5e7eb
    classDef tool fill:#065f46,stroke:#10b981,color:#e5e7eb
    classDef llm fill:#581c87,stroke:#a855f7,color:#e5e7eb
    classDef output fill:#1f2937,stroke:#3b82f6,color:#e5e7eb
    classDef store fill:#78350f,stroke:#f59e0b,color:#e5e7eb

    class Alert,Output alert
    class Phase1,Phase2 phase
    class Registry tool
    class LLM llm
    class Validation output
    class History store
```

Both modes produce the same `Investigation` schema, and the same eval harness runs either one.

## Two operating modes

Phase 1 is a fixed enrichment pipeline. Python reads the alert's indicators and sends each one to its lookup: IPs to AbuseIPDB, file hashes to VirusTotal (reputation, then sandbox behaviour for a hash VirusTotal already knows), and domains to URLScan. Claude gets the collected evidence and returns a structured investigation in one LLM call. That makes phase 1 cheap, predictable and easy to debug.

Phase 2 is an agentic loop, and the Python layer does no routing. The model reads the alert, picks the tools it wants, looks at what they return, decides whether it needs more, and then writes the investigation. On top of the lookups phase 1 uses, it can ask the MITRE ATT&CK group map for threat-actor context, search the SIEM's own telemetry with `search_internal_logs`, and, when the operator sets `URLSCAN_SUBMIT=true`, submit a URL for a live scan. An alert takes several LLM calls this way, and the loop copes with combinations of indicators that no Python rule anticipated.

Phase 1 is the production-safe baseline: when the shape of an alert is known, fixed routing is faster and cheaper. Phase 2 earns its cost on alerts with mixed indicators, ambiguous cases and novel TTPs. The eval harness runs both modes against the same expectations, so the two can be compared directly.

## Project layout

```text
soc-copilot/
├── soc_copilot/
│   ├── copilot.py          # The main class: investigate() and investigate_agentic()
│   ├── models.py           # Pydantic models: Alert, Evidence, GroupMatch, PriorSighting, Correlation, InjectionFlag, Telemetry, Investigation
│   ├── mitre_groups.py     # Technique→threat-group matcher (reads the local map)
│   ├── history.py          # AlertHistoryStore: the memory's QUERIES (prior sightings, correlation)
│   ├── memory.py           # Where the memory LIVES: JSONL or a shared Elastic index, behind one log interface
│   ├── rules.py            # The detection inventory: Kibana rules (deployed) and Sigma files (not)
│   ├── coverage.py         # Four-state coverage map over the inventory, refusing to claim more than the evidence
│   ├── sandbox.py          # Detonation evidence: bounded behaviour digest, alert overlap, URL submission policy
│   ├── triage.py           # Deterministic watch-queue priority ordering
│   ├── injection.py        # Prompt-injection scanner for untrusted alert content
│   ├── textsafe.py         # One rule for putting untrusted strings into operator-facing text
│   ├── phishing.py         # Deterministic phishing deep-dive: email authentication and URL analysis
│   ├── sigma.py            # Sigma rule matcher: which detection logic fires on this raw log
│   ├── assets.py           # Asset-inventory matcher: verified environment context
│   ├── inventory.py        # Proposes environment context from analyst rulings; never writes it
│   ├── closure.py          # Autonomous-closure policy (deterministic gates)
│   ├── actions.py          # Typed containment actions derived from a finished investigation
│   ├── dedup.py            # Near-duplicate suppression: no second LLM spend on a repeat
│   ├── routing.py          # Tiered model routing: cheap first pass, strong model for anything not cleanly disposable
│   ├── resume.py           # Cross-restart dedupe: finish an interrupted run instead of redoing it
│   ├── lease.py            # The queue's lease (--lease): one watcher works, the others stand by
│   ├── standby.py          # Standing by: when to take the lease over, and the tenure rule
│   ├── rotate.py           # History rotation: retention by archiving, never a delete
│   ├── report.py           # Renders an investigation as a self-contained HTML report
│   ├── elastic.py          # Elastic SIEM source: pull ECS alerts, push results
│   ├── casemgmt.py         # TheHive output: investigation → alert with observables
│   ├── notify.py           # Escalation webhook: page a human on escalations/campaigns
│   ├── httpio.py           # The one outbound-HTTP policy: one retry, replayable-gated
│   ├── watchdog.py         # Watch-loop dead-man's switch: page once, exit when systemic
│   ├── logsetup.py         # The CLI's voice: levels, JSON lines, per-alert correlation id
│   ├── config.py           # Settings + lazy env loading (require() validates at use)
│   ├── scorecard.py        # Copilot-vs-analyst accuracy record (pure functions)
│   ├── tuning.py           # Detection tuning report: what the record says about the rules
│   ├── pricing.py          # Committed model price table (cost estimation)
│   ├── followup.py         # Follow-up mode: interrogate a recorded investigation
│   ├── digest.py           # SOC morning digest: deterministic assembly + narrated briefing
│   ├── evalcase.py         # Export analyst-ruled investigations as labeled eval cases
│   ├── main.py             # CLI: file / --from-elastic / --watch / --sync-feedback / --scorecard / --ask / --digest / --export-case / --memory-status / --migrate-memory / --import-rules / --coverage-report / --propose-inventory / --tuning-report / --rotate-history
│   ├── prompts/
│   │   ├── system.py       # Phase 1 system prompt
│   │   ├── agentic.py      # Phase 2 system prompt
│   │   ├── followup.py     # Follow-up mode system prompt (record-bounded answers)
│   │   └── digest.py       # Briefing system prompt (cite IDs, no padding, calibrated voice)
│   └── tools/
│       ├── base.py         # Tool ABC, ToolResult model
│       ├── registry.py     # ToolRegistry: injectable tool set + dispatch
│       ├── abuseipdb.py    # IP reputation
│       ├── virustotal.py   # File hash reputation
│       ├── vt_behavior.py  # What the file did in VirusTotal's sandboxes (bounded digest)
│       ├── urlscan.py      # Domain reputation
│       ├── urlscan_submit.py # Live URL scan — opt-in, policy-gated, agentic only
│       ├── threat_actor.py # MITRE ATT&CK Groups (TTP → threat actor)
│       └── logsearch.py    # Internal SIEM log search (allowlisted, read-only, agentic)
├── scripts/
│   ├── build_group_map.py  # One-time: STIX bundle → committed group map
│   ├── elastic_dev_up.sh   # Start/restart the local dev Elastic stack
│   ├── elastic_dev_seed.sh # Seed the demo alerts index
│   ├── elastic_dev_events_seed.sh # Seed the events index (search_internal_logs)
│   ├── kibana_dashboard_import.sh   # Install the analyst console
│   ├── kibana_soc_dashboard.ndjson  # The console, as saved objects
│   └── thehive_dev_up.sh   # Start + bootstrap a local TheHive (Docker)
├── deploy/
│   ├── soc-copilot-watch.service  # Hardened systemd unit (the bare-metal supervisor)
│   └── RUNBOOK.md          # Operator runbook: writes, exit codes, pages, rotation
├── tests/
│   ├── test_investigations.py  # The eval harness (API-backed)
│   ├── test_fixtures.py    # Invariants over the labeled alert set itself (no API)
│   ├── test_history.py     # Cross-alert memory + correlation unit tests (no API)
│   ├── test_injection.py   # Prompt-injection scanner unit tests (no API)
│   ├── test_sigma.py       # Sigma matcher semantics + rule coverage (no API)
│   ├── test_closure.py     # Autonomous-closure policy gates (no API)
│   ├── test_report.py      # HTML report rendering + escaping unit tests (no API)
│   ├── test_elastic.py     # ECS normalization + Elastic HTTP unit tests (no API)
│   ├── test_casemgmt.py    # TheHive payload mapping + HTTP unit tests (no API)
│   ├── test_notify.py      # Webhook policy, payload, HTTP wrapper (no API)
│   ├── test_httpio.py      # Retry policy: connect-always, replayable-gated, bounded (no API)
│   ├── test_watch.py       # Watch-loop seam: ordering contract, failure containment (no API)
│   ├── test_watchdog.py    # Dead-man's switch: sickness, latch, systemic exit (no API)
│   ├── test_logsetup.py    # The CLI's voice: JSON lines, correlation id, idempotence (no API)
│   ├── test_history_index.py # Query index vs brute-force full scans: equivalence (no API)
│   ├── test_triage.py      # Priority scorer + store-backed ordering (no API)
│   ├── test_tools.py       # Tool dispatch guardrails (no API)
│   ├── test_sandbox.py     # Behaviour digest bounds, overlap, grading, both-path wiring (no API)
│   ├── test_urlscan_submit.py # Submission policy, poll flow, the opt-in (no API)
│   ├── recorded/           # Real wire shapes captured through the tools (URLScan result)
│   ├── test_logsearch.py   # Log-search allowlist, term-safety, bounds, degradation (no API)
│   ├── fake_siem.py        # The SIEM as a fixture: strict in-memory events index + two seeded worlds
│   ├── test_fake_siem.py   # Fidelity + strictness tests of the SIEM double itself (no API)
│   ├── test_logsearch_eval.py     # Differential eval: same alert, two SIEM worlds (API-backed)
│   ├── test_campaign_scenario.py  # Multi-stage campaign eval (API-backed, own store)
│   ├── test_feedback.py    # Analyst-ruling sync + memory annotation (no API)
│   ├── test_scorecard.py   # Accuracy-record math + rendering (no API)
│   ├── test_assets.py      # Asset-inventory matcher unit tests (no API)
│   ├── test_followup.py    # Full-record storage + grounding builder + session (no API)
│   ├── test_tool_injection.py     # Injection planted in a tool output, both modes (API-backed)
│   ├── test_digest.py      # Digest windowing, dedupe, ruling joins, quiet path (no API)
│   ├── test_telemetry.py   # Pricing, accumulation, persistence, spend rollup (no API)
│   ├── test_config.py      # Lazy config: keyless load, require(), env overrides (no API)
│   ├── test_evalcase.py    # Exporter shape, refusals, agreement stamp (no API)
│   ├── test_regression_cases.py   # Replay ruled cases vs analyst labels (API-backed)
│   ├── test_tiered_routing_live.py# Live safety eval for tiered routing (API-backed)
│   ├── harness.py          # One construction point for a cassette-backed eval copilot
│   ├── eval_checks.py      # The one predicate for whether an investigation meets its expectation
│   ├── cassette.py         # Recorded external reputation for the eval harness
│   ├── record_cassette.py  # Refresh the recorded reputation cassette from the live services
│   ├── calibrate.py        # Calibration runner: recorded pass rates per property
│   ├── ab_compare.py       # Model A/B: is the new model safe to switch to?
│   ├── fake_memory.py      # A fake Elasticsearch, faithful to what shared memory uses
│   ├── fake_lease.py       # A fake Elasticsearch, faithful to exactly what leasing uses
│   ├── virtual_time.py     # One clock for several watch loops in one test, with no real waiting
│   ├── test_actions.py     # Typed response actions (no API)
│   ├── test_agentic_parse.py# Parsing the agent's final turn (no API)
│   ├── test_ab_compare.py  # A/B diff arithmetic and report shape (no API)
│   ├── test_calibrate.py   # Calibration runner arithmetic and report shape (no API)
│   ├── test_cassette.py    # The reputation cassette the harness pins on (no API)
│   ├── test_cli.py         # CLI argument parsing (no API)
│   ├── test_coverage.py    # The coverage report (no API)
│   ├── test_dedup.py       # Near-duplicate suppression (no API)
│   ├── test_enricher_wiring.py# Deterministic enrichers attached in both modes (no API)
│   ├── test_eval_checks.py # The shared expectation predicate (no API)
│   ├── test_inventory.py   # Environment-context proposals (no API)
│   ├── test_lease.py       # The lease on its own: requests, renewer, stall rule, settings (no API)
│   ├── test_memory.py      # Where the desk's memory lives: JSONL and Elastic (no API)
│   ├── test_phishing.py    # The deterministic phishing analyzer (no API)
│   ├── test_resume.py      # The cross-restart resume policy (no API)
│   ├── test_rotate.py      # History rotation (no API)
│   ├── test_routing.py     # Tiered model routing (no API)
│   ├── test_rules.py       # The detection inventory (no API)
│   ├── test_sanity.py      # Pytest infrastructure works (no API)
│   ├── test_shared_memory_safety.py# What sharing a memory does and does not share (no API)
│   ├── test_standby.py     # Standing by, taking over, and the tenure rule (no API)
│   ├── test_textsafe.py    # Untrusted strings in operator-facing text (no API)
│   ├── test_tuning.py      # The detection tuning report (no API)
│   ├── test_watch_lease.py # The watch loop under a lease: checks, fences, roles, two watchers (no API)
│   ├── alert_loading.py    # Shared loader: native fixtures + ECS hits via normalize_hit
│   └── expectations.py     # Per-alert correctness criteria
├── data/
│   ├── sample_alerts/      # Labeled alerts (23: attacks, benign twins, adversarial — incl. 2 ECS-shaped)
│   ├── asset_context.json  # Operator-owned asset inventory (environment context)
│   ├── scenarios/          # Deliberately coupled multi-alert scenarios (campaign eval)
│   ├── sigma/              # Curated SigmaHQ rules + provenance (DRL-licensed)
│   ├── mitre/              # Generated technique→group lookup (committed)
│   ├── history/            # Runtime case history (gitignored)
│   ├── evals/cases/        # Analyst-ruled regression cases (--export-case)
│   └── evals/runs/         # Captured before/after investigations
├── .github/workflows/ci.yml  # Lint + free suite on every push/PR (no secrets)
└── pyproject.toml
```
