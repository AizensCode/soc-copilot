[Documentation index](../README.md)

# Queue handling, escalation and cost

This page covers how the copilot orders its queue, where its findings go (TheHive and a paging webhook), how it avoids paying twice for the same alert, and how it records and controls what an investigation costs.

- [Queue priority](#queue-priority)
- [Opening TheHive alerts](#opening-thehive-alerts)
- [Paging a human](#paging-a-human)
- [Near-duplicate suppression](#near-duplicate-suppression)
- [Tiered model routing](#tiered-model-routing)
- [Cost telemetry](#cost-telemetry)

## Queue priority

Watch mode fetches up to ten open alerts a cycle. At first it worked them in whatever order Elastic returned. That is fine when the queue is short and wrong during a backlog, which is exactly when ordering matters: a critical campaign-linked alert should not wait behind low-severity noise.

The signals to order them like a human lead already exist before any model call is spent: the alert's own severity, whether it shares an indicator with a past true positive, and a pre-investigation correlation pass. `soc_copilot/triage.py` scores those into a priority the loop sorts on, highest first, with ties keeping Elastic's recency order.

The weighting says what the SOC cares about. A coordinated campaign outranks everything, a recurring true positive outranks raw severity, and severity breaks the rest.

The one subtlety is that the scorer is ruling-aware, like everything else in the memory layer. "Recurring true positive" uses the effective verdict. An analyst who overturned a past call (copilot said true positive, human ruled false positive) correctly keeps that alert from jumping the queue, while a confirmed true positive the copilot had only hedged on does jump it.

The scorer is a pure function of already-computed signals, with no API and no store access, so the ordering is tested without a live copilot. The watch heartbeat prints each alert's priority reason so the reordering is never a black box:

`[priority: severity=high, campaign-correlated, recurs a true positive (OLD-1)]`

## Opening TheHive alerts

An investigation that stops at a JSON blob or a dashboard row is still homework. `--case` pushes it into TheHive, where SOC work gets owned. The write-up becomes the alert description, the alert's own indicators become typed observables, and verdict, techniques, groups, campaign and injection status become filterable tags.

Two details are deliberate:

- Observables are marked `ioc: true` only when the copilot concluded true positive. Flagging indicators from a false positive would poison the shared IOC store, which is a worse outcome than under-tagging.
- The copilot creates alerts and never cases. An alert is TheHive's triage inbox, so a human still decides what becomes a case. That is the same restraint the closure policy applies from the other end.

### The case policy

`should_open_case` is the mirror image of `should_auto_close`, and deliberately not its negation. Closure asks "can this be dropped without a human?" and this asks "must a human own this?". An inconclusive, medium-confidence alert answers no to both, so it stays a queue item in Elastic without generating case-management noise. In watch mode the two compose: auto-closed alerts never reach TheHive, and everything else is offered to the case policy.

### What is verified, including live

The payload mapping and HTTP layer are tested the way `elastic.py` was. A pure `investigation → alert` function is checked field by field against TheHive 5's OpenAPI spec (v5.7.5: `POST /api/v1/alert`, Bearer auth, required `type`/`source`/`sourceRef`/`title`/`description`, integer severity 1 to 4, `observables[].dataType`). MockTransport tests cover auth headers, the optional `X-Organisation` header, and error surfacing.

It has also been shaken out against a live TheHive 5.7.5 server. `scripts/thehive_dev_up.sh` stands one up as a single Docker container on the embedded BerkeleyDB/Lucene backend. That setup is for dev only, and production TheHive wants Cassandra and Elasticsearch.

- A saved real investigation pushed through `TheHiveClient` landed with every checked field intact: `type`, `sourceRef`, title, severity, tags, observable count, and the hypothesis and escalation draft inside the description.
- A full `--case` CLI run then opened a second alert end-to-end from a fresh investigation.
- Re-pushing the same investigation was rejected by the server (`CreateError: ... already exists in organisation soc`) and surfaced as the intended `RuntimeError`. That confirms `sourceRef` dedupe where it matters, on the server and not just in the mocks.

`--case` stays opt-in and never fatal. A TheHive outage prints a warning and leaves the investigation intact.

### Why TheHive

TheHive was chosen over DFIR-IRIS on one engineering point, after reading both APIs' official docs. TheHive's payload uses stable, self-describing values (`severity: 3`, `dataType: "ip"`). DFIR-IRIS requires per-installation integer foreign keys (`alert_customer_id`, `ioc_type_id: 76`) that differ between deployments. Hardcoding those would be unverifiable magic numbers in a project whose whole argument is that claims should be checkable.

## Paging a human

Case creation and dashboard rows are pull channels: they wait to be looked at. An escalation or campaign that lands at 03:00 during an unattended `--watch --auto-close` run therefore sits until shift start, which is exactly when it matters least. `--notify` adds the push channel: a webhook POST (`WEBHOOK_URL`, Slack, Mattermost or any generic incoming hook) fired the moment a page-worthy finding is investigated.

### The policy

The policy is the whole game. `should_notify` pages on escalations and campaigns and nothing else. That is deliberately narrower than `should_open_case`, which also fires on any true positive. A true positive the copilot did not escalate is worth a case in the morning, but not worth waking someone. A channel that pages on routine findings becomes the noise it exists to cut, gets muted, and then misses the one that mattered.

Auto-closed alerts never page by construction, since a high-confidence false positive fails every `should_notify` gate anyway.

### The payload

The payload carries a human-readable `text` that renders in a Slack channel out of the box: headline, verdict, techniques, the escalation draft, and a deep link to the TheHive alert when `--case` opened one. It also carries the same facts as structured fields for a programmatic consumer.

### Verification

This channel was built and verified like the other outputs. `build_notification` is a pure function tested field by field, and the HTTP layer is MockTransport-tested (including a 500 surfacing as the `RuntimeError` the never-fatal caller swallows). The whole path was also shaken out end-to-end against a real local listener: a genuine socket POST carrying an escalated-and-campaign investigation arrived with both reasons named, and the draft and case link intact.

`--notify` is opt-in and fails fast at startup if `WEBHOOK_URL` is unset. Like `--case`, it is never fatal: a webhook outage prints a warning and leaves the investigation and its acknowledgement untouched.

## Near-duplicate suppression

SOC volume is a handful of genuinely new situations plus the same detections firing again and again: the nightly scanner burst, the recurring brute-force from an already-blocked IP, the scheduled job that trips the same rule every morning. Every repeat was costing a full LLM investigation.

`--watch --dedup [WINDOW_H]` closes that hole deterministically, before any model call. An incoming alert is fingerprinted over its stable identity: source, severity, title, host and the sorted indicator set, with counts, timestamps and IDs excluded. "847 failures at 03:14" and "912 failures at 04:10" from the same IP against the same host therefore match. If the copilot already investigated that fingerprint recently, the earlier conclusion is reused at zero marginal cost, with the reuse reason written into the record.

### Why the fingerprint is content-aware

The fingerprint is the whole safety argument, and getting it wrong is subtle. A three-lens review caught my first version doing exactly the dangerous thing. That design hashed only the identity fields (source, severity, title, host, IOCs) and nothing from the raw log. The night a brute force finally succeeded, the alert would have fired with the same title, host and source IP as the thousands of failed attempts, collided with the benign failed-login anchor, and been suppressed unexamined. That is the precise distance between "brute force attempted" and "brute force succeeded", the thing the whole internal-log-search capability exists to detect, erased by the optimization meant to save money.

So the fingerprint is now content-aware. It hashes the identity fields plus a signature of the raw log's semantic leaves: every string and boolean value (outcome, username, process, command line, action). It drops what genuinely varies between identical repeats: numeric leaves (counts, byte totals, ports), timestamps, and the digits inside free-text message fields. "241 failed attempts" and "212 failed attempts" match, but "241 failed" and "1 accepted" do not. An outcome flip, a new process, a different user or an escalated severity all break the match, and a changed attempt-count does not.

### The gates

Suppression is an autonomous decision to not look, so it gets the same treatment as autonomous closure: a pure, gate-heavy policy, opt-in at the CLI.

- A conclusion may only be borrowed from an anchor the copilot could have acted on alone: a high-confidence false positive with no escalation and no injection flags.
- A fingerprint an analyst has overturned anywhere in its history is never borrowed from, whether the correction landed on the original anchor or on a suppressed copy the analyst happened to work.
- The new alert must itself be clean. The injection scan runs before the fingerprint is even consulted, so hostile content never rides past the pipeline inside a duplicate-shaped alert.
- An alert whose own id already has a real investigation on record is never suppressed. A retry after a failed push re-investigates and does not discard the verdict it already paid for.

### Two more safeguards

- Suppressed records never serve as anchors. The window is measured from the last real investigation, so a repeat is re-examined at full depth at least once per window and copies cannot chain.
- The volume backstop is a hard suppression cap. After 25 consecutive reuses of one fingerprint, the next repeat gets a real investigation regardless. That bound does not depend on the alert's own (attacker-influenceable) timestamps, as a correlation-based backstop would. An earlier version leaned on the campaign correlator for this, and the review showed it was both self-defeating (a recurring benign family correlates with itself and looks like a campaign) and timestamp-spoofable. The cap is the honest replacement.

### Tests and bookkeeping

The corpus guard in `tests/test_dedup.py` pins the property the whole design leans on: no two labeled fixtures share a fingerprint. Above all, an attack must never fingerprint-match its calibrated benign twin.

The digest and the Elastic doc both keep the books honest:

- Suppressed duplicates are flagged and bucketed separately. Their genuine $0.00 would otherwise drag the mean cost a tiering decision reads, in the daily digest and in Kibana alike.
- Savings are estimated as the sum of the specific anchors' recorded costs, meaning what re-running them would have spent. They are never a made-up average.
- Suppressed copies are kept out of the accuracy scorecard and the eval-case export, since a borrowed verdict is not a judgment the model made.

### Verified live

A real investigation of the benign scanner FP cost $0.0357. A mutated repeat forty minutes later (new counts, new timestamps) was suppressed at $0.0000 with the anchor named in the reason. A crafted variant of the same alert whose outcome flipped to `auth_success` correctly broke the fingerprint and got a full investigation instead of the benign verdict.

## Tiered model routing

Dedup stops paying for a repeat. The other half of volume economics is not overpaying for the first look. Most of what a SOC queue holds is unambiguous, a scanner burst or a sanctioned scheduled job, and a cheaper, faster model disposes of it correctly.

`--tiered` runs a first pass on a cheap model (Haiku by default, `TIER_CHEAP_MODEL`) and promotes to the strong model only the alerts where the verdict is in doubt. `soc_copilot/routing.py` is the gate, and it is deliberately the same "clean" bar as autonomous closure. The cheap tier may finalize only a high-confidence false positive with no escalation, no injection flags and no campaign signal, on a below-critical alert. Every true positive, every hedge to inconclusive, every escalation, every whiff of adversarial content and every critical-severity alert is promoted, whatever the cheap model concluded.

### The risk of a miss

The risk this design has to own is a miss. A cheap model that confidently mislabels a subtle attack as a benign false positive is believed, and the strong model never sees it. That is the fundamental tiering tradeoff, and it is stated plainly here. It is bounded four ways:

1. The cheap tier never gets the last word on a critical.
2. It is promoted on any non-clean signal it did surface.
3. If an analyst has ever overturned the copilot on an indicator this alert shares, the strong model always weighs in. The routing gate reuses closure's exact overturned-precedent check, so the finalize bar is a true superset of the auto-close bar.
4. A live calibration gate (`tests/test_tiered_routing_live.py`) asserts that no attack-labeled fixture is ever finalized by the cheap tier, the exact analogue of the auto-close safety eval. This is the bound the others rest on.

The overturned-precedent gate is there because the three-lens review caught its absence. The gate had originally dropped it, which would have let a confident cheap "false positive" finalize an indicator the copilot has a documented history of getting wrong, which is the case that must never be trusted to the cheap model.

Calibration before pinning bore out the rest. Across three runs of every attack fixture (33 runs), the cheap model finalized zero of them. It called every attack `true_positive` / `high`, so promotion was driven by the model's own verdict and not only by the backstops. All four benign twins finalized cheap on every run, so the savings land.

### Accounting

When an alert is promoted, the recorded cost is the sum of both tiers: the cheap triage plus the full strong investigation. A promoted alert really did cost both, and the telemetry's `routing` field names which model finalized and why. On the phase-one path, a promotion reuses the cheap pass's enrichment and does not pay the external tool lookups twice.

`--tiered` composes with `--dedup`. Dedup suppresses repeats first, then the cheap tier takes the first look at whatever is genuinely new.

### Verified live

The benign scanner FP finalized on Haiku at $0.0071, against about $0.036 on the strong model. The clean-FP class dominates real volume, and it gets about 5× cheaper. The SSH brute force promoted to the strong model at $0.1465 total, and its routing note recorded the `haiku → sonnet` path and the reason.

## Cost telemetry

This project's README used to say "≈$0.03 to $0.05 per investigation", an estimate someone did once with a calculator. Every investigation now records what it really cost. `Investigation.telemetry` carries input and output tokens straight from the API's own `usage` blocks, wall-clock duration, API round-trips, tool calls and retries. The copilot fills it deterministically and the model never does.

Cost comes from a small committed price table (`soc_copilot/pricing.py`) and not a live lookup, because a recorded cost shouldn't change when a network call fails.

### Limits of the measurement

The measurement is honest about its own limits. It is a list-price upper bound, with no prompt-cache discounts and no negotiated rates. An unknown model prices at "unpriced" and never at zero, because a wrong price silently pollutes the averages a future tiering decision would be made from.

The same discipline runs through the rollups. The digest's spend section counts measured and unmeasured investigations separately and refuses to average a record with no telemetry in as $0.00. On the first live digest, that read as "2 of 4 investigations measured, totaling $0.1638, the other 2 are unmeasured, window cost is a partial estimate, not a total."

### What measurement bought

The first thing measurement bought was a number nobody had: agentic mode costs 3.3× phase one on real alerts, $0.1257 versus $0.0381. The reason is visible in the token counts. Agentic used 21,221 input tokens across 3 round-trips, against 5,049 in one for phase one, because each agentic turn replays a growing conversation. That ratio is what the [roadmap](../roadmap.md)'s tiered-model work has to be argued against, and it existed only as a hunch until the copilot started counting.

Telemetry rides into the history store and the Elastic docs as flattened fields (`cost_usd`, `duration_seconds`, `input_tokens`, `tool_calls`). Cost per verdict class and latency over time are therefore chartable on the analyst console without parsing a nested document.
