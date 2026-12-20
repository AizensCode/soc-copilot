[Documentation index](README.md)

# Running it

How to install and configure the copilot, and every command the CLI offers, grouped by what you are trying to do.

- [Install and configure](#install-and-configure)
- [Investigate one alert](#investigate-one-alert)
- [Work alerts from Elastic](#work-alerts-from-elastic)
- [Run unattended](#run-unattended)
- [Analyst feedback and reports](#analyst-feedback-and-reports)
- [Detections, coverage and inventory](#detections-coverage-and-inventory)
- [Shared memory and retention](#shared-memory-and-retention)
- [Tests and evals](#tests-and-evals)

## Install and configure

You need Python 3.12 or newer and [uv](https://github.com/astral-sh/uv). `uv sync` installs the dependencies and the `soc-copilot` command itself.

```bash
uv sync
cp .env.example .env
# Edit .env with your Anthropic, AbuseIPDB, and VirusTotal keys
```

Where to get the keys, and what the free tiers allow:

- Anthropic: [console.anthropic.com](https://console.anthropic.com). Measured on Sonnet, a phase-one investigation costs about $0.04 and an agentic one about $0.13 on live alerts; see [Cost telemetry](design/autonomy.md#cost-telemetry).
- AbuseIPDB: [abuseipdb.com](https://www.abuseipdb.com). Free tier, 1000 requests a day.
- VirusTotal: [virustotal.com](https://www.virustotal.com). Free tier, 4 requests a minute and 500 a day. A hash VirusTotal knows costs two calls: reputation, then behaviour.
- URLScan: [urlscan.io](https://urlscan.io). Free tier, 1000 scans a day and 60 a minute for search. Live submissions draw on a separate per-visibility quota and stay off unless `URLSCAN_SUBMIT=true`.

The MITRE ATT&CK group map (`data/mitre/technique_groups.json`) is committed, so threat-actor lookup works with no extra key. To refresh it against the latest ATT&CK release:

```bash
uv run python scripts/build_group_map.py
```

## Investigate one alert

Run a sample alert in phase 1 mode, in agentic mode, or with a self-contained HTML report an analyst can read and triage from:

```bash
uv run soc-copilot data/sample_alerts/brute_force_ssh.json
uv run soc-copilot data/sample_alerts/brute_force_ssh.json --agentic
uv run soc-copilot data/sample_alerts/brute_force_ssh.json --report report.html
```

`--ask` answers questions about a recorded investigation from the stored record only, with no new tool calls. Give it a question for a one-shot answer, or leave the question out for an interactive session where follow-ups continue the same conversation.

```bash
uv run soc-copilot --ask ALRT-2026-0419-001 "why true positive?"
uv run soc-copilot --ask ALRT-2026-0419-001
```

## Work alerts from Elastic

These commands need `ELASTIC_URL` and `ELASTIC_API_KEY` in `.env`. To try them without a production SIEM, set up the [local Elastic dev stack](elastic-dev-stack.md).

Pull open detection alerts, investigate them, and push the results back:

```bash
uv run soc-copilot --from-elastic 3 --push --report
```

Keep running: poll Elastic, investigate every new open alert, push the result, and acknowledge the alert so it leaves the open queue:

```bash
uv run soc-copilot --watch 60
```

## Run unattended

`--watch` is meant to run under a supervisor: a non-root container that restarts after a reboot, or the hardened systemd unit. The [operator runbook](../deploy/RUNBOOK.md) covers day-to-day operations.

```bash
# One-time: echo "HOST_UID=$(id -u)" >> .env && echo "HOST_GID=$(id -g)" >> .env
docker compose up -d --build      # see deploy/RUNBOOK.md for operations
# bare metal: deploy/soc-copilot-watch.service (edit paths/user, then enable)
```

Three flags make the desk fully hands-off. `--auto-close` closes high-confidence false positives under a deterministic policy ([`soc_copilot/closure.py`](../soc_copilot/closure.py)). `--case` opens a TheHive alert for anything a human should own and needs `THEHIVE_URL` and `THEHIVE_API_KEY`. `--notify` pages a webhook for escalations and campaigns, so a finding at 03:00 does not wait for the start of the shift; it needs `WEBHOOK_URL`.

```bash
uv run soc-copilot --watch 60 --auto-close --case --notify
```

Two opt-in flags cut the cost of volume. `--dedup` suppresses near-duplicate repeats of recent high-confidence false positives instead of investigating them again; the window is in hours (default 24) and the gates are in [`soc_copilot/dedup.py`](../soc_copilot/dedup.py). `--tiered` sends the first look through a cheap model and promotes to the strong model only the alerts that are not a clean high-confidence false positive ([`soc_copilot/routing.py`](../soc_copilot/routing.py)).

```bash
uv run soc-copilot --watch 60 --auto-close --dedup --tiered
```

`--lease` lets several watchers share one alert queue for failover, not for throughput. Start every watcher of the queue with it. One of them holds the queue's lease in Elasticsearch and works the queue, and the others stand by and take over when it dies, stops or hangs. Each watcher needs its own `INSTANCE_ID` and `HISTORY_PATH`, and all of them need the same `ELASTIC_ALERTS_INDEX` and the same lease settings. The key also needs `read`, `write` and `view_index_metadata` on the lease index (`ELASTIC_LEASE_INDEX`, default `soc-copilot-leases`), plus `create_index` unless the index already exists. A second watcher on the same machine can set its own two values in front of the command, because a variable that is already set wins over `.env`:

```bash
uv run soc-copilot --watch 60 --lease
INSTANCE_ID=desk-b HISTORY_PATH=data/history-b/investigations.jsonl uv run soc-copilot --watch 60 --lease
```

The [runbook](../deploy/RUNBOOK.md#running-standbys) covers the lease settings, how long a failover takes, and what a standby pages about.

## Analyst feedback and reports

`--sync-feedback` pulls analyst rulings back from TheHive into the copilot's memory, so prior sightings carry the human's verdict beside the copilot's own. `--scorecard` prints how often the copilot's verdict matches the analyst's ruling, with the agreement rate and the list of disagreements and analyst notes.

```bash
uv run soc-copilot --sync-feedback
uv run soc-copilot --scorecard
```

The morning digest lists the investigations in the window, the rulings that came back, and what needs a human first. A quiet window costs no API call. `--sync-feedback && --digest` is the intended morning cron.

```bash
uv run soc-copilot --digest 24
```

`--export-case` exports analyst-ruled investigations as labeled regression cases (all eligible ones, or one by ID). Replaying them against the live copilot checks its verdicts against the analyst's ruling:

```bash
uv run soc-copilot --export-case
uv run pytest tests/test_regression_cases.py -v
```

## Detections, coverage and inventory

`--import-rules` copies the detection rule inventory from Kibana into `data/rules/`, so coverage has definitions to diff against. It takes a snapshot on purpose: a map that changes because someone toggled a rule mid-run would be useless.

```bash
uv run soc-copilot --import-rules
```

`--coverage-report` shows what the estate watches for and what it only claims to watch for: four evidence states over the techniques that tracked groups use, plus the rules that have never fired. With no imported inventory it draws no map at all, because every technique would show as BLIND.

```bash
uv run soc-copilot --coverage-report
```

`--tuning-report` turns the ruling corpus back on the detections. It reports which rules spend analyst attention on nothing, which confirmed compromises arrived ranked as routine, and, where a rule's own history supports it, the one entity an exception can safely be scoped to. The optional window is in days; the safety checks always read the whole store.

```bash
uv run soc-copilot --tuning-report
uv run soc-copilot --tuning-report 30
```

`--propose-inventory` lists environment context the record supports: entities that keep turning up in alerts a human dismissed, as evidence for inventory entries you write yourself. It writes nothing, and it leaves the role field to the operator on purpose.

```bash
uv run soc-copilot --propose-inventory
uv run soc-copilot --propose-inventory 90
```

## Shared memory and retention

`--memory-status` shows which memory this instance is talking to, how much is in it, and, when the memory is shared, which other instances have written to it. It also provisions the shared index, and it refuses an index whose mapping would eventually start dropping writes.

```bash
uv run soc-copilot --memory-status
```

`--migrate-memory` copies a local JSONL history into shared memory (`HISTORY_BACKEND=elastic`). It is idempotent, so after any failure you can run it again and it imports nothing twice.

```bash
uv run soc-copilot --migrate-memory --dry-run
uv run soc-copilot --migrate-memory
```

`--rotate-history` moves old records into a timestamped archive and never deletes anything. Analyst rulings and the TheHive provenance ledger are held back unless you pass `--include-human-records`; [History rotation](design/memory.md#history-rotation) explains why, and the [runbook](../deploy/RUNBOOK.md) has the operating details.

```text
soc-copilot --rotate-history [DAYS] [--dry-run] [--include-human-records]
```

## Tests and evals

The free suite needs no API key and no network, and it is fast and deterministic. CI runs it on every push to main and on every pull request.

```bash
uv run pytest tests/ -m "not live" -q
```

The live tests make real API calls and cost money. The eval harness runs 23 alerts in both modes, and the campaign scenario runs 3 coupled alerts in both modes:

```bash
uv run pytest tests/test_investigations.py -v
uv run pytest tests/test_campaign_scenario.py -v
uv run pytest tests/ -m live -q
```

Calibration runs and model A/B comparisons are covered in [Calibration and recorded dependencies](design/calibration.md).
