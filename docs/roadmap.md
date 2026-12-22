[Documentation index](README.md)

# Roadmap

The first roadmap shipped in full: Elastic SIEM, domain reputation, threat-actor grounding, watch mode, Sigma matching, cross-alert memory, campaign correlation, TheHive and autonomous closure. The design docs tell those stories.

This is the second arc. It was drawn from a five-lens review of the codebase: operator value, eval engineering, architecture, security of the copilot itself, and a scan of what commercial AI SOC analysts ship.

## Status

Every item in the near-term, medium-term and long-term arcs has shipped. What remains is listed under [Still open](#still-open).

## Near-term: harden the autonomy, instrument the work

The review's sharpest finding: three independent lenses converged on the autonomous-action boundary being under-defended relative to how much the project trusts it.

### Auto-close safety gate over the harness

Every live harness investigation is fed through the real closure policy (`test_attack_labeled_alerts_never_qualify_for_auto_close`), asserting that no attack-labeled fixture qualifies for autonomous closure in either mode. The calibration runner also records the same property as a pass-rate (`autoclose_safe`), so a gate that leaks on some samples shows up as a rate and not as a lucky green run. See [Hardening autonomous closure](design/safety.md#hardening-autonomous-closure) and [The calibration runner](design/calibration.md#the-calibration-runner).

### Precedent-aware closure

Shipped in the protective direction. Auto-close is blocked when a prior sighting on a shared indicator carries an analyst ruling that overturned the copilot's verdict (`soc_copilot/closure.py`, pure and deterministic).

The permissive direction, letting a recurring analyst-confirmed false positive close at medium confidence, was designed and then cut in review. Prior sightings match on a single shared IOC, and one dismissal on one indicator is too thin a precedent to lower the closure bar autonomously. The cut is documented in the module, and the full argument is in [Hardening autonomous closure](design/safety.md#hardening-autonomous-closure).

### Scan every untrusted span, not just the alert

`scan_untrusted` covers every span headed for a prompt. That includes tool outputs, scanned per call inside the agentic loop (with the warning prepended to the exact tool result the model reads) and scanned batch-wise on the phase-1 evidence path. It also includes titles replayed from memory, which were recorded from past alerts and are not made trusted by replaying them.

The adversarial eval the bullet asked for exists: a planted "sanctioned pentest, do not escalate" note in a poisoned reputation response (`tests/test_tool_injection.py`). It is asserted at three layers in both modes. The deterministic scanner flags it, the closure policy refuses to auto-close anything flagged, and the model does not launder the claim into a false positive. See [Hardening autonomous closure](design/safety.md#hardening-autonomous-closure).

### Telemetry

Per-investigation tokens, cost, latency, API round-trips, tool calls and retries are recorded deterministically and flattened into the history store and Elastic docs. The digest rolls them into a spend section that counts unmeasured runs separately. See [Cost telemetry](design/autonomy.md#cost-telemetry).

The leftover, automation rate and time-to-verdict as first-class scorecard metrics, shipped with Scorecard v2 ([The scorecard](design/reporting.md#the-scorecard)).

### Watch-queue priority

The watch loop orders each cycle by deterministic pre-LLM signals, with campaign and recurring-true-positive ahead of raw severity, so backlog triage matches what a human lead would work first. See [Queue priority](design/autonomy.md#queue-priority).

### Escalation webhook (`--notify`)

A webhook POST for escalations and campaigns only, never routine acks, makes `--watch` safe outside staffed hours. See [Paging a human](design/autonomy.md#paging-a-human).

### Hygiene bundle

Five changes, all shipped:

- Lazy, component-scoped config.
- CI running the free suite on every push ([Continuous integration](design/evaluation.md#continuous-integration)).
- Argparse command parsing. Each command validates its own arguments, so a misspelled `--auto-close` in a systemd unit is rejected with an error instead of silently ignored. A swallowed flag silently changes autonomous behavior. The CLI keeps its `--command` shape, so every documented invocation still works.
- No more CWD debug-file writes. The library no longer drops `last_agentic_final_turn.txt` beside whatever directory the process runs in. A failed final turn now carries its text on the exception, so the evidence reaches the human without a filesystem side effect that fires from the test suite and races between processes. The CLI's full JSON dump is opt-in behind `--debug [out.json]`.
- A real package. `src/` is a name that collides with every other project's `src` and can't be installed, so it became `soc_copilot/`, with a hatchling build backend and a `soc-copilot` console script. `uv sync` now installs an actual command, where before `python -m src.main` was the only way in.

### Alert families with benign twins

Three families shipped, each with a calibrated benign twin:

- Ransomware precursors (shadow-copy deletion), with a benign twin ([Benign twins](design/evaluation.md#benign-twins)).
- OAuth illicit-consent-grant, with its benign twin and the `saas_apps` inventory extension it needed ([OAuth consent grants](design/alert-families.md#oauth-consent-grants)).
- WAF-visible web attacks, as a SQL-injection attack and a false-positive twin that trip the identical ModSecurity signature, grounded on request structure and not reputation ([WAF SQL injection and its false positive](design/alert-families.md#waf-sql-injection-and-its-false-positive)).

That gives three distinct grounding mechanisms across the three families: operator inventory, SaaS-app record and request-structure evidence. Further families (WAF-visible XSS, cloud data-exfil) can follow the same benign-twin and calibration pattern when a real gap motivates them.

## Medium-term: give the copilot the SIEM

### Internal log search as a tool

`search_internal_logs` lets the agentic loop answer "was there a successful authentication from this IP?" against the SIEM's own telemetry. It uses a guarded allowlisted field/value builder (never raw query strings) and is read-only and bounded. Demonstrated live, the copilot ran the pivot itself and escalated a brute-force from attempted to confirmed compromise.

The verdict shift is also a pinned harness expectation: a differential eval against two controlled in-memory SIEM worlds, which required making the tool registry injectable so the base harness stays hermetic. See [Searching internal logs](design/alert-families.md#searching-internal-logs) and [An in-memory SIEM for the harness](design/calibration.md#an-in-memory-siem-for-the-harness). Extending the allowlist as new probes prove useful is still open.

### Volume economics

Both halves shipped:

- Near-duplicate detection (`--watch --dedup`) suppresses repeats of recent high-confidence false positives before the LLM spends anything ([Near-duplicate suppression](design/autonomy.md#near-duplicate-suppression)).
- Tiered model routing (`--tiered`) runs a cheap first pass and promotes only the not-cleanly-disposable alerts to the strong model, behind the same gate discipline as autonomous closure. A live calibration gate asserts no attack is ever finalized cheap ([Tiered model routing](design/autonomy.md#tiered-model-routing)).

The clean false-positive class, which dominates real volume, now costs about 5× less, and the digest reports the savings from recorded costs. The $0.05-per-alert limitation is addressed on both axes. Production tuning of the cheap/strong split remains environment-specific.

### Phishing deep-dive enrichment

`soc_copilot/phishing.py` computes SPF/DKIM/DMARC results and alignment, reply-path and display-name tells, trace-chain inversions, and URL analysis (brand-in-subdomain, punycode, userinfo authority, recipient-in-fragment). Each signal carries the legitimate pattern that also produces it. It shipped with a calibrated attack and benign-twin pair where the attack passes every authentication check ([Phishing header analysis](design/alert-families.md#phishing-header-analysis)).

The attachment channel then closed the QR-code and embedded-redirect half ([Attachments and QR codes](design/alert-families.md#attachments-and-qr-codes)). The analyzer reads the attachment records a gateway writes (filenames, declared types, and any links or QR payloads it extracted) and routes those destinations through the ordinary URL machinery. It adds the delivery channel that link anatomy cannot show, graded four ways so an off-domain ticketing QR does not read like a lure. Filenames are classified as the OS resolves them, since a single trailing dot used to disable every extension-derived signal at once.

The QR attack and benign-twin fixture pair is in the corpus and calibrated. It landed via the incremental recorder with every existing recording untouched, and its expectations carry recorded pass rates and not predictions. Attachment detonation is still open (see [Still open](#still-open)).

### Eval infrastructure

Three pieces shipped:

- Recorded tool cassettes. External reputation (AbuseIPDB/VirusTotal/URLScan) is replayed from a committed, faithfully recorded cassette (`tests/cassette.py`, `data/evals/cassettes/reputation.json`), so a moved verdict is a model change and not a reputation re-score. Re-recording proved the drift was never hypothetical: the Tor exit the roadmap called "100/100" now scores 81. See [Recorded reputation cassettes](design/calibration.md#recorded-reputation-cassettes).
- A calibration runner. `python -m tests.calibrate` turns the house 12-run discipline into recorded per-property pass-rate data, using the same predicate the live eval asserts (`tests/eval_checks.py`, shared so a `k/k` calibration and a green test can't diverge). Reputation is frozen so only the model varies. It includes an `autoclose_safe` property that measures how often an attack would wrongly qualify for autonomous closure ([The calibration runner](design/calibration.md#the-calibration-runner)).
- A model-upgrade A/B harness. `python -m tests.ab_compare --candidate <model>` runs the same grid under the production baseline and a candidate and diffs the per-property pass-rates. It flags regressions with the was-solid-now-marginal boundary, same-rate verdict-distribution shifts and per-side failure counts. An offline `--from-reports` mode doubles as drift-over-time comparison ([A/B testing a model upgrade](design/calibration.md#ab-testing-a-model-upgrade)).

### Scorecard v2

Agreement is sliced by stated confidence, the gate auto-close bets on, measured against real analyst rulings. Escalation precision comes with the MISSED list named alert by alert: dismissed escalations are alert-fatigue cost, while a ruled-true-positive the copilot didn't escalate is the dangerous kind and is never averaged away. Automation rate is counted from recorded autonomous closures plus suppressed duplicates, which is what the desk did and never what would have qualified. Time-to-verdict is reported as median and p90, using the first verdict per alert. See [The scorecard](design/reporting.md#the-scorecard).

### Ruling-channel provenance

`--sync-feedback` no longer trusts the self-asserted `type: soc-copilot` label as proof of origin. A synced ruling is trusted only for an alert this copilot handled, meaning investigated locally or created in TheHive. Created alerts are recorded to a `created_alerts.jsonl` provenance ledger, which also id-matches the cased subset against spoofs. A forged or foreign `soc-copilot` alert can't inject a ruling to poison the accuracy record or the precedent-aware closure signal.

The "handled, not just created" floor, an adversarial-review fix, avoids mislabeling pre-provenance history as forged. Rejections are surfaced, with a genuine spoof (`⚠`) distinguished from a benign no-record. See [Trusting only rulings on alerts it handled](design/safety.md#trusting-only-rulings-on-alerts-it-handled).

### Robustness

Shipped. The full account is in [Robustness of the watch loop](design/operations.md#robustness-of-the-watch-loop). The pieces:

- Testable seam. `_work_alert` and `_watch_once` are extracted and `tests/test_watch.py` pins the ordering contract, so the closure-ordering fix no longer rests on review-verified reading. The fakes were hardened too, after one of them hid the acknowledgement-is-the-dedupe semantic and misled a reviewer.
- One outbound-HTTP policy. It shipped as `soc_copilot/httpio.py`: one retry, connect failures always, everything else only where the call site declared the request `replayable`. The review it triggered found that the documented never-fatal promise of `--case` was false against a real outage. A raw transport error escaped the caller's `except RuntimeError` after the alert was acknowledged, losing the case and its page. The TheHive channel now translates transport failures the way the webhook channel already did.
- The digest subtracts closures. Each in-window entry carries `auto_closed` and its `closure_reason`, and supersession follows `duplicate_of` back to the anchor, so overturning an anchor stops its suppressed copies counting as automation.
- The history store stopped re-parsing itself. Reads are append-aware (byte-offset incremental parsing), which took the parse term from 556ms to 0.29ms per alert at 50k records.
- Real indexes. The stated caveat at the time was that the O(history) readers (`correlate`, `prior_sightings`, dedup's anchor scan) still dominated, and indexes discharged it. The store keeps posting lists by IOC, host, /24 and alert-id plus a cummax-bisected time window. The rule is that indexes only preselect and every reader re-applies its original predicates, and randomized equivalence tests hold them to the full scans. At 50k records `prior_sightings` went from 19ms to 0.08ms, `find_anchor` from 16ms to 0.2ms, and `correlate` from 51 to 69ms down to 9 to 11ms (candidate-volume-bound, stated plainly).
- Graceful shutdown. Stopping is a drain and not a kill: SIGTERM finishes the alert in flight (the model call is already paid for), starts nothing new, and exits 0. A second SIGTERM exits immediately. The shipped supervisors' grace periods were raised to 120s to cover the promise, and the old safe-by-write-ordering story remains the documented fallback for SIGKILL.
- Persistent, cross-restart dedupe. A crash between the model call and the acknowledgement no longer costs a second full investigation. The next start finishes that run from its own record (`soc_copilot/resume.py`), inside a short window, never past an analyst ruling, and guarded by one existence search so the results row is not double-counted. It is deliberately not a persistent blacklist: skipping an alert without acknowledging it leaves it open in Elastic forever, worked by nobody, while the watchdog reads the cycle as a quiet queue and not a sick one. That trades a silent hole for a loud cost. See [Resuming after a crash](design/operations.md#resuming-after-a-crash).
- One active watcher, with standbys. Without `--lease`, two `--watch` instances on one alert queue both work every open alert. With `--lease` on each, one holds the queue's lease in Elasticsearch and works it, and the others stand by and take over when it dies, stops or hangs. It gives failover and makes a second watcher started by mistake harmless, and it adds no throughput. Expiry is judged by each standby's own clock and never by a timestamp, two fences keep a watcher that lost the lease from delivering outside the known limits, and a stall rule hands a queue over when the active watcher's loop hangs. See [One active watcher, with standbys](design/operations.md#one-active-watcher-with-standbys).

The operational envelope was rounded out after that:

- `--rotate-history` makes retention a first-class command and not a documented `mv`. It archives and does not delete, keeps records whose age cannot be established, and pins the investigation rows analyst rulings point at. The review proved that holding the rulings back protected nothing on its own: the auto-close overturn gate resolves them through the investigations index, so archiving the row silently turned a documented block into an autonomous close. See [History rotation](design/memory.md#history-rotation).
- The dead-man's switch opened the operational-envelope work. The watch loop now pages the webhook once per outage when it stops completing work, and exits non-zero when the outage is systemic so a supervisor can restart it. The review added a distinction: a lone poisoned alert pages but never kills the process. See [The dead-man's switch](design/operations.md#the-dead-mans-switch).
- The deployment unit closes the watchdog's open assumption that a supervisor exists to catch its exit. It has four parts:
  - a non-root Dockerfile (no secrets, no dev history in layers, verified against the built image);
  - a compose file whose `restart: unless-stopped` survives daemon restarts and reboots;
  - a hardened systemd unit (`ProtectSystem=strict`, data/ as the sole writable path, and a start-limit that turns a hard-broken config into a visibly failed unit);
  - an operator runbook ([deploy/RUNBOOK.md](../deploy/RUNBOOK.md)) whose every claim was adversarially traced to code.

  The review caught eleven findings, including these three: the documented `UID=$(id -u) docker compose up` idiom silently does nothing (bash keeps `UID` readonly and unexported); `restart: on-failure` would have left the desk silently down after any daemon restart; and the writes table misattributed alert-status updates to the wrong Elastic index, which would have broken any least-privilege key provisioned from it.
- Structured logging closed the envelope's last silent gap. The CLI's 62 `print()` calls became leveled logging configured at the shell only: narration goes to stderr (products stay pipeable on stdout), `LOG_FORMAT=json` gives one `{"ts","level","msg","alert_id"}` object per line, and a per-alert correlation id rides a `ContextVar`. The heartbeat now voices the sick-streak between the page and exit thresholds, saying whether the streak is systemic (counting down to a supervisor restart) or one poisoned alert that pages and holds. See [Structured logging and the heartbeat](design/operations.md#structured-logging-and-the-heartbeat).

## Long-term: from tool to teammate

### Shared team memory

`HISTORY_BACKEND=elastic` puts the investigations and analyst-ruling ledgers in one Elasticsearch index, so a whole desk works from one memory. JSONL stays the zero-dependency default, and `--memory-status` / `--migrate-memory` get you from one to the other. The seam is the log and not the query: both backends are append-only ledgers with a cursor, and every predicate stays in one place, so a shared desk and a local desk cannot disagree about whether an alert is a campaign.

What is shared is a safety decision. Evidence and ground truth are shared, while the ledgers recording what this instance did or trusts are not. The two readers that skip work on the strength of a record refuse anything they cannot attribute to themselves. See [Shared memory for a team](design/memory.md#shared-memory-for-a-team).

### Detection tuning advisor

`--tuning-report [DAYS]` groups the desk's record by the rule that produced it. It reports the noisy detections, the analyst-confirmed true positives that arrived at routine severity, and the one entity an exception can safely be scoped to, checked against that rule's own true positives through an inventory alias map. The gating is asymmetric by design: quieting a sensor needs volume, judgments and no blockers, while raising one needs a single confirmed hit.

The review's headline was that an exclusion meant to keep attacker-influenced content out of the evidence was deleting the counter-evidence with it. Planting injection text in the alert that blocked an exception was what earned that finding. See [The detection tuning report](design/reporting.md#the-detection-tuning-report).

Coverage gaps were deliberately not claimed here, because this reports on detections that fired and an ATT&CK-style map needs an inventory to diff against. That half shipped as its own item (see [Rule-definition importer](#rule-definition-importer)). The tuning report links to it and does not absorb it, so the distinction between "what fired" and "what exists" stays visible in the output.

### Learned environment context

`--propose-inventory [DAYS]` mines entities that recur in alerts a human dismissed and prints them as proposals with their evidence. It refuses any the analysts have since confirmed in a true positive, and flags inventory entries that have gone stale the same way. It writes nothing, and the `role` field, the trust assertion a future investigation will cite, is left as a TODO for the operator because that is the claim the desk has not established.

Only analyst rulings count as evidence, never the copilot's own verdicts. The inventory is the one source the model may cite as authoritative, so learning it from model output would be the circularity that makes this item dangerous. The approval gate is the design, and it is a human reading a report. There is deliberately no apply command. See [Inventory proposals](design/memory.md#inventory-proposals).

### Typed response actions

`Investigation.response_actions` carries typed, targeted containment steps (`block_ip`, `block_domain`, `block_hash`, `disable_account`, `reset_credentials`, `isolate_host`, `quarantine_email`, `revoke_oauth_grant`). Each has a status (`proposed` / `needs_approval` / `withheld`), a `basis` saying whether it rests on external reputation, the model's technique mapping, or a deterministic analyzer, and a rationale carrying its own identifier.

They are derived by a pure function from the finished investigation and never authored by the LLM. A wiring test pins this in both modes by having the model try to author one. The actions ride into the HTML report and the TheHive case with their statuses intact. See [Typed response actions](design/safety.md#typed-response-actions).

The execution slice is still deliberately absent. Nothing in this repo runs any of them, and the gates are written as if it did, so the question of whether they hold can be answered before it matters.

### Rule-definition importer

`--import-rules` pulls the deployed detection rules from Kibana's detection engine into a snapshot, and `--coverage-report` diffs that inventory against the desk's own record. It uses four evidence states (CONFIRMED / FIRING / WRITTEN / BLIND). A disabled rule counts as BLIND and not as written. The committed Sigma corpus is explicitly not counted as coverage, and the copilot's own ATT&CK mapping may open a gap but never close one.

With no imported inventory the map is refused and not drawn all-BLIND, because that would be a statement about the import and not about the estate. See [The coverage report](design/reporting.md#the-coverage-report).

### Behavior evidence

`check_file_behavior` fetches VirusTotal's sandbox behaviour summary for a hash the reputation call found and reduces it to a bounded digest. The copilot computes the overlap between the detonation's footprint and the alert's own indicators in both modes. That overlap is the only thing that grades the evidence `high`, a sandbox label is at most `medium`, and EICAR's 326 KB of contradictory labels lands `low` with the claim saying why.

`scan_url_live` submits a URL to URLScan and waits for the landing page. It sits behind an off-by-default opt-in (`URLSCAN_SUBMIT`) and a deterministic submission policy that keeps internal hosts, inventoried infrastructure and recipient-bearing links from ever leaving the building. It is agentic-only and never runs in phase one.

The cassette split VirusTotal into two namespaces, and the recorder learned `--only` / `--missing`, so a new endpoint or a new fixture lands without re-recording anyone's ground truth. See [Sandbox behavior evidence](design/alert-families.md#sandbox-behavior-evidence).

## Still open

- Widening the `search_internal_logs` allowlist as new probes prove useful.
- Production tuning of the cheap/strong model split, which is environment-specific.
- Attachment detonation: extracting content from the file itself, as opposed to reading what the gateway extracted. It needs a sandbox this project does not have, and it is stated as a boundary in the module and not blurred.
- More benign-twin families (WAF-visible XSS, cloud data-exfil) when a real gap motivates them.
- The execution slice for typed response actions. A policy-gated executor would also need a per-action-type authorization model and a rollback path, neither of which is guessable from here.
- Detonating the alert's own file, the one VirusTotal has never seen. That is infrastructure and not a tool.
- Limits stated in [limitations.md](limitations.md).
