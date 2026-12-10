[Documentation index](../README.md)

# Calibration and recorded dependencies

This page covers how the eval harness freezes its outside world (the SIEM and external reputation), how pass-rates are recorded, and how a model upgrade is compared with data.

- [An in-memory SIEM for the harness](#an-in-memory-siem-for-the-harness)
- [Recorded reputation cassettes](#recorded-reputation-cassettes)
- [The calibration runner](#the-calibration-runner)
- [A/B testing a model upgrade](#ab-testing-a-model-upgrade)

## An in-memory SIEM for the harness

The live demo in [Searching internal logs](alert-families.md#searching-internal-logs) is one run against one seeded index, a story and not an expectation. Pinning it exposed an architectural fact: `search_internal_logs` made every investigation a function of an index the eval harness didn't own. Left alone, that poisons the harness from two directions.

First, the base expectations were calibrated on external evidence. `brute_force_ssh.json` forbids T1078 precisely because no successful auth is observed, with a comment saying to lift the forbid "if the fixture ever gains a successful auth". A developer running the harness with the demo index seeded would hand the model exactly that successful auth and trip the forbid. The same suite would pass or fail depending on whose `.env` it ran under. Second, the new capability itself couldn't be pinned, because its outcome depends on what the SIEM says.

The fix is the same move the harness has made before (fixtures, cassette-style mocks): the environment becomes a fixture. It took two changes.

### Tools as an input

Which tools exist is now an input and not a constant. The tool registry became an injectable `ToolRegistry` value on `SOCCopilot` (`without()` and `replacing()` return copies, and the default is never mutated). The base harness runs with `search_internal_logs` removed, so those expectations pin the "no internal telemetry" deployment hermetically, whatever the developer's `.env` points at. The adversarial tool-output eval got more honest in the bargain: it now substitutes a registry of stub tools carrying the real schemas instead of monkeypatching a module function.

### The SIEM as a test double

`tests/fake_siem.py` is an in-memory ECS events index that answers exactly the query the tool builds. It sits behind the same httpx transport seam the security tests use, so the production `SearchLogsTool` code path runs and only the socket is fake.

A double the harness's conclusions rest on is load-bearing, so it is built strict and tested itself (`tests/test_fake_siem.py`):

- Any query clause it doesn't model is a `400` naming the clause. If the tool's query builder grows a feature the fake doesn't understand, the eval breaks loudly instead of quietly measuring a fiction.
- Writes are refused, as the least-privilege key would refuse them.
- It records every query it receives, so tests can assert on what the model asked.

### The differential eval

The eval itself (`tests/test_logsearch_eval.py`) is differential. The same brute-force alert is investigated against two worlds that differ in exactly one fact: whether any of the 847 attempts landed. The compromised world contains the accepted root login and the follow-on `wget`. The contained world has everything else identically.

Both worlds also carry ambient benign successes (routine admin logins from an internal host). "Were there successful logins?" is therefore never the discriminator. Only the join of attacker IP and success outcome separates them, which is the query a competent analyst writes.

It was calibrated 12/12 before pinning (six runs per world). The pinned differentials are:

- Both worlds: `true_positive` / `high` / escalate. A sustained brute force from a Tor exit against a production host is real even when it failed, and contained does not mean benign.
- Both worlds: the copilot composes the canonical pivot itself, `source.ip=<attacker> AND event.outcome=success`. This is asserted against the fake index's query log, not against prose about it.
- Compromised world only: T1078 (Valid Accounts) joins the technique map, and a containment pivot (isolate the host) appears. The T1078 differential is the base harness's own forbid seen from the other side. The model maps valid-account use exactly when the telemetry shows the credentials being used, in both directions.
- Deliberately not pinned: T1105 for the payload pull (5/6 in calibration, sometimes folded into prose) and any hypothesis phrasing.

### What the review found

This work got the same multi-agent review as the tool it evaluates, and the confirmed findings were all in the measuring instruments:

- The fake accepted Elasticsearch's legal long-form term syntax and answered it with a silently wrong zero instead of the contract's loud `400`.
- The query log collapsed duplicate-field terms into a dict, so a self-contradictory query (`outcome=failure AND outcome=success`) could have satisfied the canonical-pivot assertion.
- The containment keyword `contain` would have matched the ordinary verb in "the log contains 847 failures".

All three were fixed with tests. An eval that can lie is worse than no eval, because it retires the doubt that would have caught the bug.

The result is that the flagship capability is held to the same standard as everything else. It has a reproducible expectation that the copilot reads the environment's telemetry and lets it change the answer, in the direction the telemetry says and only that far.

## Recorded reputation cassettes

The SIEM double closed one drift channel. External reputation was the other, and a louder one. Every pinned expectation in the base harness was calibrated with the alert's IPs, hashes and domains scored by AbuseIPDB, VirusTotal and URLScan that day, and those services drift.

Re-recording the corpus proved it literally. The Tor exit node in `brute_force_ssh.json` (`185.220.101.47`), the IP the [roadmap](../roadmap.md) named as "staying at 100/100", now scores 81. When a pinned verdict moves, there is no way to tell from the outside whether the model regressed or AbuseIPDB re-scored an IP overnight. The two are entangled, and a suite that can't separate them is measuring both while claiming to measure one.

So reputation becomes a fixture, the way the SIEM did, and through the same seams. I deliberately avoided a new abstraction.

### Injectable clients

- The three reputation tools took an injectable `client`, exactly like `SearchLogsTool` already had. `None` builds the production client per call, and an injected one replays. The tool's own parsing runs either way, so VirusTotal's 404-means-not-found branch and URLScan's zero-scans branch are exercised in replay and not bypassed. A regression in that code is still caught.
- Phase-1 enrichment now reads the tools it dispatches. `SOCCopilot` derives its `ip_tool`, `hash_tool` and `domain_tool` from the injectable registry instead of constructing fresh ones. A single cassette-backed registry therefore covers both the phase-1 `enrich()` path and the agentic tool loop. Without that unification, injecting a cassette would have silenced the agentic path while phase 1 kept calling the real internet: one fact, two seams, one of them leaking.

### The cassette double

The cassette is a test double (`tests/cassette.py`), built strict and tested itself (`tests/test_cassette.py`) like the SIEM fake. It replays recorded responses through an httpx `MockTransport`, keyed by indicator.

An unrecorded indicator is a `CassetteMiss`. An empty answer would let an evidence-count assertion pass on a fiction, so the miss is a `BaseException`. It escapes the tools' own `except Exception` and fails the test naming the indicator, and a session-teardown assertion backs it by checking that nothing missed. Adding a fixture with a new IOC is a red test until it's recorded.

### Recording

The recordings are real, captured from the live services by `python -m tests.record_cassette`. It records everything, or takes `--only <namespace>` or `--missing` to add without re-recording (see [Sandbox behavior evidence](alert-families.md#sandbox-behavior-evidence) for why that distinction is a decision). The output is committed as reviewed data (`data/evals/cassettes/reputation.json`), like the recorded TheHive and ECS shapes already in the repo.

The property that justifies the whole thing is a test. With the cassette held fixed, feeding the harness two different scripted model verdicts against the same recorded reputation produces two different outcomes. The cassette pins the evidence and never the verdict, so it removes reputation drift without ever being able to mask a model regression.

Confirmed live afterward: with the drifted score of 81 in place of the calibrated 100, `brute_force_ssh` still lands `true_positive` / `high` / escalate in both modes, six for six. The drift was real, the verdict was robust to it, and the harness will now say so out loud the day it isn't.

### What the review found

The four-lens adversarial review that every increment gets ran here too, and its sharpest finding reset the design. The first version shrank the committed file two ways. It trimmed AbuseIPDB's verbose report arrays and sorted the JSON keys. Both changed the very bytes the model reads: sorted order pushed the summary fields past the 6,000-character window the agentic loop feeds the model, and the trim shortened the untruncated phase-1 prompt. A cassette that doesn't replay what a live call returned cannot reproduce a calibration done against live calls.

The fix was to stop being clever. Each response is stored verbatim, in the provider's native key order and untrimmed, so replay is byte-identical to live by construction. It costs a larger file, which is the honest price of a faithful snapshot, and it is the whole reason the six-for-six confirmation means anything. The review also hardened the recorder to reject a degenerate `200` before freezing it in as truth, and to harvest the IPs, hashes and link hosts the agentic model extracts from an alert's body, not just its declared indicators.

## The calibration runner

The discipline in this project is that an expectation is not pinned until the fixture has been run about a dozen times and the verdict held: "an expectation you didn't calibrate is taste with a green checkmark." But that calibration was done with throwaway scripts, and the result survived only as a sentence in a commit message. So "calibrated 12/12" was unfalsifiable after the fact. A pin that had passed only nine of twelve was invisible, one bad sample away from a red main, with nothing recording that it was ever marginal.

### What it does

`python -m tests.calibrate` makes calibration a recorded thing. It runs each fixture N times per mode, scores every pinned property, and writes a per-property pass-rate report. A property that passed every run reads `k/k`. A marginal one reads `9/12`, is starred in the table, and is listed under `MARGINAL PINS`. You can now see as data which pins are solid and which are taste with a green checkmark.

The report is measurement output against a live model, not committed test input like the cassette. Its path is gitignored, so casual runs don't churn the repo, and a deliberate snapshot goes under `--out`.

### Why the number is trustworthy

- It scores with the same predicate the live eval asserts. The dozen property checks used to live inline in a dozen separate `test_*` functions, where a runner could only have re-implemented them and silently drifted. They were extracted to one place (`tests/eval_checks.py`, `evaluate(inv, expected)`), which both `test_investigations.py` and the runner now call. A green test and a `k/k` calibration therefore mean the same thing by construction, and the predicate itself is unit-tested API-free.
- It varies only the model. External reputation is replayed from the cassette (see [Recorded reputation cassettes](#recorded-reputation-cassettes)), so across the N runs the only thing changing is the model's own output, which is what calibration measures. The model still runs live, so this costs real API money. It is opt-in and bounded: name `--fixtures`, or pass an explicit `--all` for the full corpus. It is never a default sweep.

### autoclose_safe

`autoclose_safe` is a derived safety check with no pinned threshold: an attack-labeled fixture must never satisfy the autonomous-closure policy, in either mode. It runs the exact production gate (`should_auto_close`), so a rate below `k/k` there is the most important thing a calibration can surface. It means the confidence gate that auto-close rests on lets an attack through on some samples. Auto-close bets on that gate being meaningful, and this measures the bet.

### What the review found

The review confirmed six findings, all in the runner. The predicates were verified to reproduce the old inline assertions exactly. Three of the findings:

- A single flaky live run aborted the whole expensive sweep instead of being recorded as a non-pass.
- The report labelled its model `default` instead of the actual `claude-sonnet-5`, which defeated the point of measuring the model.
- A bare invocation would have launched the full costly sweep the docstring promised it never would.

All were fixed. A crashed run is now caught and reported without discarding the batch. A `CassetteMiss` still aborts, because an unrecorded indicator is a correctness bug and not a flaky sample. The full corpus requires `--all`.

## A/B testing a model upgrade

The calibration runner records what the current model does. The question it was built to eventually answer is differential: is the new model safe to switch to? A model upgrade changes exactly one variable, so the answer should be a controlled experiment and not a redeploy-and-watch.

`python -m tests.ab_compare --candidate <model>` runs the same (fixture × mode × n) grid under the production baseline and the candidate. It uses the same fixtures, the same cassette-frozen reputation and the same shared predicate, then diffs the per-property pass-rates, so every line in the output is attributable to the model change alone.

### What the diff reports

The diff speaks the house dialect. Each regression and improvement is named per fixture, mode and property, with the `k/k` boundary called out. "Was solid, now marginal" is the exact shape that blocks an upgrade, and "was marginal, now solid" is the one that motivates it.

Three subtler channels are surfaced because pass-rates alone would hide them:

- Same-rate distribution shifts. A candidate that still lands inside `allowed_verdicts` but answers `inconclusive` half the time is drift you want to see before it hardens into a surprise.
- Failed-run counts per side. A candidate that crashes more often can show a flattering pass-rate over its surviving runs.
- Incomparable cells. A property tallied on only one side is reported and never silently dropped.

Rates, not raw counts, are compared, so sides with different sample sizes stay honest.

### Design choices

- The exit code is 0 even when regressions are found. At calibration-scale n, a 5/6-vs-6/6 delta is a signal to read and not an automated verdict.
- Running the candidate equal to the baseline is allowed on purpose. It measures the noise floor a real candidate's delta must be read against.
- `--from-reports old.json new.json` diffs two previously saved calibration reports offline. That also turns the harness into a drift-over-time tool (same model, two dates) for free. Offline mode prints the one caveat live mode doesn't need: cassette and expectation parity between two recordings is not verifiable from the reports.
- The cost gate is the calibration runner's own, shared code and not a copy (`--fixtures` or an explicit `--all`). It is doubled here because an A/B is two sweeps.
- The diff arithmetic is pure and tested API-free against reports built by the real tally.

### What the review found

The adversarial review earned its keep here more than on any increment yet: 19 of its 20 findings survived refutation. The sharpest ones were all about the report lying politely.

- The distribution-shift comparison used raw counts, so a side whose failed runs were excluded showed phantom "drift" out of pure arithmetic. It now compares exact proportions, and only for cells whose pass-rate didn't move. A rate change is already a regression, and repeating it under a "same pass-rate" banner would be false.
- The approval sentence, "No regressions, the candidate matches or beats the baseline", printed even when zero properties had been compared. Handing the tool a wrong file produced a confident green light. The shape is now validated up front, and an empty comparison prints `NOTHING COMPARED` instead of approval.
- The baseline sweep ran first, so a mistyped candidate model id failed after a full grid of paid investigations. The candidate now sweeps first, and a zero-success side aborts before the other side spends.
- Mutation testing proved the live path was unpinned. Inverting the diff's direction or silently dropping the model override survived the suite. Both mutations now have named killers.

### Live runs

It was shaken out live twice. The brute-force pin came back clean, with 18 properties per side, no regressions and no shifts. A second smoke on the benign-scanner twin caught a real regression: haiku-4-5 dropped a pinned pivot keyword in agentic mode, `1/1 -> 0/1`, flagged "was solid, now marginal". That is the exact sentence this tool exists to say before an upgrade and not after.
