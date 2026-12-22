[Documentation index](README.md)

# Limitations

Where this project's claims stop, and what a production deployment would still need.

- [A small alert set](#a-small-alert-set)
- [Correlation is heuristic](#correlation-is-heuristic)
- [Coverage is only as complete as the import](#coverage-is-only-as-complete-as-the-import)
- [Shallow tool coverage and a borrowed sandbox](#shallow-tool-coverage-and-a-borrowed-sandbox)
- [The report is read-only](#the-report-is-read-only)
- [Elastic is verified on a dev stack only](#elastic-is-verified-on-a-dev-stack-only)
- [LLM costs](#llm-costs)
- [Prompt-injection defense is best-effort](#prompt-injection-defense-is-best-effort)

## A small alert set

There are twenty-three labeled samples, two of them ECS-shaped raw Elastic hits. They span most of the kill chain:

- Initial access: a phishing attachment, a credential-phishing link, a header-analyzed credential-harvest mail, and a QR-only quishing lure.
- Credential access: SSH and RDP brute force.
- Execution and defense evasion: an adversarial encoded-PowerShell injection alert.
- Lateral movement: WMIC remote process creation.
- Persistence: a scheduled task from an unsigned AppData binary.
- Cloud identity abuse: CloudTrail IAM privilege escalation and an OAuth consent grant.
- Account compromise: an impossible-travel login.
- C2 and exfiltration: DNS tunneling.
- Web attack: a WAF-detected SQL injection.
- Impact: ransomware shadow-copy deletion.

Eight of the samples are benign counterparts: a credentialed vulnerability scan, its ECS-shaped Nessus twin, SCCM-scheduled encoded PowerShell, sanctioned backup shadow-copy pruning, legitimate ESP bulk mail with an unaligned envelope, a sanctioned OAuth consent, a WAF SQL-injection false positive, and the QR enrollment twin. Real SOC environments have dozens of alert classes, and this set is nothing like the variety of a production queue.

## Correlation is heuristic

The copilot remembers past investigations, surfaces prior sightings, clusters related alerts into campaigns, and feeds that context back into the escalation decision (`AlertHistoryStore`). The correlation itself is deterministic and rule-based (a shared IOC, /24 or host within a window); nothing is learned.

With `HISTORY_BACKEND=elastic` the memory is shared across a desk, and with `--lease` so is an alert queue. Every watcher of the queue runs with the flag, one of them works the queue, and the others stand by and take over when it dies, stops or hangs. That gives failover and makes a second watcher started by mistake harmless, and it gives no extra throughput, because one watcher works at a time. It leaves some things as they were. After a failover the new active watcher pays for its own first copy of a noisy detection under `--dedup`, because dedup never borrows another instance's verdict. Without shared memory, an analyst ruling on an alert another watcher worked is not applied until that watcher is active again, because a sync trusts a ruling only for an alert its own records show it handled. One-shot `--from-elastic` runs ignore the lease, and so does a watcher started without the flag, which works the queue alongside the active one exactly as two watchers did before. The rest is in [the known limits of leasing](design/operations.md#known-limits).

## Coverage is only as complete as the import

`--coverage-report` speaks about the rules Kibana's detection engine returns to the key it is given, measured over the 492 techniques that tracked adversary groups have used. A detection that lives somewhere else, such as a correlation search in another product, a scheduled query or a human's saved filter, is invisible to it. At best it shows up as a firing detection the inventory does not know about. The report says which of those it is looking at and keeps them apart. BLIND always means that nothing this import can see claims the technique; something outside the import may still be watching.

## Shallow tool coverage and a borrowed sandbox

The tools are three external threat-intel sources (IP, hash and domain), VirusTotal's sandbox behaviour for hashes it already knows, an opt-in live URL scan, a local MITRE ATT&CK Groups lookup, and internal log search over a thirteen-field ECS allowlist.

The behaviour evidence is real but second-hand. It describes what a file did in VirusTotal's sandboxes, and the file you most need detonated, the one nobody has submitted yet, has no report there. Detonating the alert's own payload, richer reputation feeds, and a wider probe surface than those thirteen fields are still production work.

## The report is read-only

`--report` renders a self-contained HTML investigation an analyst can read and triage from. It is a static document with no queue, no case actions and no click-to-pivot. The JSON is still the integration surface, and the report is the human surface.

## Elastic is verified on a dev stack only

The ECS normalization and the HTTP layer are unit-tested against recorded-style documents. The full loop (pull, watch, auto-close, ruling annotation and the dashboard) has run for days against a local single-node 9.3.0 stack. A production deployment may still need adjustment for custom pipelines, different ECS versions, or the Kibana signals-status API in place of direct index writes. The regression corpus (`--export-case`) grows the labeled set from real analyst rulings, which is how the small-alert-set limitation erodes over time.

## LLM costs

Every investigation records its own cost; see [Cost telemetry](design/autonomy.md#cost-telemetry). On Sonnet, phase one runs about $0.04 and agentic about $0.13 on live alerts. At SOC volumes of thousands of alerts a day, that is thousands of dollars a month.

Both cost controls that volume calls for have shipped. [Near-duplicate suppression](design/autonomy.md#near-duplicate-suppression) (`--dedup`) skips repeats before the LLM spends anything, and [tiered model routing](design/autonomy.md#tiered-model-routing) (`--tiered`) gives the first look to a cheap model and promotes only the alerts that need the strong one. How to tune the cheap and strong split in production depends on the environment. Because every run records its cost, that trade-off can be argued from recorded numbers.

## Prompt-injection defense is best-effort

Every untrusted span is treated as hostile. A deterministic scanner flags injection attempts in alert content, tool outputs and titles replayed from memory, both prompts carry an untrusted-input rule, and two adversarial evals check that the copilot resists: one for a poisoned alert and one for an instruction planted in a tool response. See [Treating alert content as hostile](design/safety.md#treating-alert-content-as-hostile) and [Hardening autonomous closure](design/safety.md#hardening-autonomous-closure).

Pattern-based detection can still be evaded by novel phrasings, and prompt-level defenses are mitigations that prove nothing on their own. Production would still want input isolation and output validation on top.
