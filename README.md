# SOC Copilot

[![CI](https://github.com/AizensCode/soc-copilot/actions/workflows/ci.yml/badge.svg)](https://github.com/AizensCode/soc-copilot/actions/workflows/ci.yml)

An AI-assisted security alert investigator. Give it a SIEM or EDR alert and it gathers threat intelligence, reasons through the evidence, and writes a structured investigation: a verdict, a MITRE ATT&CK mapping, suggested pivots, and an escalation draft ready to send.

It started as a learning project for agentic LLM patterns in a SOC and grew, feature by feature, toward a real assistant. It is still research-grade, with 23 labeled sample alerts and one eval harness, and every feature is backed by tests you can run.

## Quick example

Input, a brute-force SSH alert:

```json
{
  "alert_id": "ALRT-2026-0419-001",
  "source": "siem",
  "severity": "high",
  "title": "Multiple failed SSH authentications from single source",
  "raw_log": {
    "service": "sshd",
    "host": "prod-web-02.internal",
    "failed_attempts": 847,
    "source_ip": "185.220.101.47"
  },
  "indicators": {"ips": ["185.220.101.47"]}
}
```

Output (truncated):

```json
{
  "verdict": "true_positive",
  "confidence": "high",
  "hypothesis": "Automated SSH brute-force / credential stuffing attack from a known Tor exit node, targeting common privileged accounts...",
  "attack_techniques": [
    "T1110.001 - Brute Force: Password Guessing",
    "T1110.003 - Brute Force: Password Spraying",
    "T1090.003 - Proxy: Multi-hop Proxy"
  ],
  "escalation_recommended": true,
  "escalation_draft": "ESCALATION — Production host targeted by..."
}
```

The agent got there by calling AbuseIPDB, reading 90+ historical abuse reports, identifying the IP as a Tor exit node, and tying each claim to tool output. The response includes the full reasoning transcript.

## Quick start

You need Python 3.12 or newer and [uv](https://github.com/astral-sh/uv).

```bash
uv sync
cp .env.example .env
# Edit .env with your Anthropic, AbuseIPDB, and VirusTotal keys

uv run soc-copilot data/sample_alerts/brute_force_ssh.json
uv run soc-copilot data/sample_alerts/brute_force_ssh.json --agentic
uv run pytest tests/ -m "not live" -q
```

The last line runs the free test suite, which needs no API key and no network. [Running it](docs/usage.md) covers every other command: Elastic, watch mode, TheHive, reports and the live evals.

## How it works

The copilot investigates in one of two modes, and both produce the same `Investigation` schema. Phase 1 is a fixed pipeline: Python routes each indicator to its lookup, and Claude writes the investigation in one call. Phase 2 is an agentic loop in which the model picks its own tools, including a search of the SIEM's own logs.

Every factual claim in an investigation has to point at the tool output behind it, and threat-actor attribution comes from a local MITRE ATT&CK map instead of the model's memory. [Architecture](docs/architecture.md) has the diagram and the project layout.

## What it does

- Investigates single alerts and renders an HTML report an analyst can triage from. See [Keeping the verdict grounded](docs/design/grounding.md).
- Pulls alerts from Elastic, works the queue unattended, and closes clean false positives under a deterministic policy. See [Running unattended](docs/design/operations.md) and [What the copilot may do on its own](docs/design/safety.md).
- Opens TheHive alerts, pages a human for escalations, skips near-duplicate repeats, and sends easy alerts to a cheaper model. See [Queue handling, escalation and cost](docs/design/autonomy.md).
- Remembers past alerts, spots campaigns, and learns from analyst rulings synced back from TheHive. See [Memory and analyst feedback](docs/design/memory.md).
- Reports to the SOC with a morning digest, an accuracy scorecard, detection tuning advice and an ATT&CK coverage map. See [Reports for the SOC](docs/design/reporting.md).
- Reads phishing headers, attachments and QR codes, OAuth consent grants, WAF hits and sandbox behaviour. See [Alert families and enrichment](docs/design/alert-families.md).
- Measures itself with an eval harness, recorded reputation data, calibration runs and model A/B comparisons. See [How the copilot is evaluated](docs/design/evaluation.md) and [Calibration and recorded dependencies](docs/design/calibration.md).

## Documentation

The [documentation index](docs/README.md) lists every guide and design note. Every item on the [roadmap](docs/roadmap.md) has shipped, and what remains open is listed there. [Limitations](docs/limitations.md) says where the project's claims stop.

## Why I built this

I'm a SOC analyst. Most of my job is the same investigation pattern repeated across thousands of alerts: triage, enrich, decide, document. LLMs are very good at this kind of structured judgment work, but most "AI for SOC" tools I've seen are either thin wrappers around GPT or heavyweight enterprise products that don't show their work.

I wanted to know what the architecture actually looks like: what breaks, what works, where the model's reasoning lives, how you keep it honest. The answers are interesting. The failure modes are subtle. The eval discipline is harder than the agent itself.

This codebase is what I learned, written down.

## Contributors

- [AizensCode](https://github.com/AizensCode), author.
- Claude (Anthropic), AI pair programmer through [Claude Code](https://claude.com/claude-code).

## License

MIT. See [LICENSE](LICENSE).
