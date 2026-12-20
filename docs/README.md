# Documentation

[Back to the project README](../README.md)

## Guides

- [Running it](usage.md): install, configure, and every CLI command, grouped by task.
- [Local Elastic dev stack](elastic-dev-stack.md): a single-node Elasticsearch and Kibana on your own machine for trying the SIEM features.
- [Operator runbook](../deploy/RUNBOOK.md): what the unattended desk writes, its exit codes and pages, and how to rotate history.
- [Architecture](architecture.md): the flow diagram, the two operating modes and the project layout.

## Design notes

These notes cover the parts of the project that taught me something. Each one points at code or tests you can check.

- [Keeping the verdict grounded](design/grounding.md): evidence behind every claim, the EICAR lesson, attribution computed in code, Sigma explanations, the environment inventory, follow-up questions and the HTML report.
- [What the copilot may do on its own](design/safety.md): hostile alert content, the gates on autonomous closure, which analyst rulings to trust, and typed response actions.
- [How the copilot is evaluated](design/evaluation.md): choosing the model, expectations as invariants, benign twins, tests for the fixtures, the campaign scenario, regression cases from analyst rulings, and CI.
- [Calibration and recorded dependencies](design/calibration.md): an in-memory SIEM for the harness, recorded reputation, the calibration runner and model A/B tests.
- [Queue handling, escalation and cost](design/autonomy.md): queue priority, TheHive alerts, paging a human, near-duplicate suppression, tiered model routing and cost telemetry.
- [Memory and analyst feedback](design/memory.md): cross-alert memory, campaign correlation, analyst rulings, shared memory for a team, history rotation and inventory proposals.
- [Reports for the SOC](design/reporting.md): the morning digest, the scorecard, the detection tuning report and the coverage report.
- [Alert families and enrichment](design/alert-families.md): phishing headers, attachments and QR codes, OAuth consent grants, WAF false positives, internal log search and sandbox behaviour.
- [Running unattended](design/operations.md): watch-loop robustness, the dead-man's switch, structured logging, resuming after a crash and one active watcher with standbys.

## Status

- [Roadmap](roadmap.md): what shipped and what is still open.
- [Limitations](limitations.md): where the project's claims stop.
