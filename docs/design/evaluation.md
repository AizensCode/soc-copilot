[Documentation index](../README.md)

# How the copilot is evaluated

This page covers how models are chosen and upgraded, what the eval harness asserts, how the fixtures and benign cases are kept honest, and what runs in CI.

- [Choosing the model by measurement](#choosing-the-model-by-measurement)
- [Expectations as invariants](#expectations-as-invariants)
- [Both modes, one harness](#both-modes-one-harness)
- [Benign twins](#benign-twins)
- [Tests for the fixtures](#tests-for-the-fixtures)
- [Testing a campaign outside the labeled set](#testing-a-campaign-outside-the-labeled-set)
- [Analyst rulings as regression cases](#analyst-rulings-as-regression-cases)
- [Continuous integration](#continuous-integration)

## Choosing the model by measurement

### Haiku 4.5 to Sonnet 4.6

I started on Claude Haiku 4.5 to keep costs down. It worked for straightforward cases but showed a recurring failure on the phishing alert: the agent's reasoning would explicitly reject T1566.002 ("Spearphishing Link not applicable here, no link present") and the JSON output would still include T1566.002. The reasoning corrected itself; the structured output did not.

This is a real failure mode in agentic systems, sometimes called "reasoning drift" or "stale structured output." The model commits a token to the JSON before its reasoning rejects it, and autoregressive generation has no way to go back and edit.

There were two fixes:

1. Two-stage generation. Stage 1 investigates in free-form reasoning. Stage 2 is a separate LLM call that translates the reasoning into JSON. It can't contradict itself because the reasoning is its input, not something generated alongside the output.
2. A stronger model. Sonnet 4.6 doesn't show this failure in practice.

I implemented two-stage generation and then reverted it after testing Sonnet single-stage: three runs of the phishing alert on Sonnet, zero T1566.002 leaks. The simpler architecture won. Two-stage stays in my toolkit for when a stronger model isn't an option.

### Sonnet 4.6 to Sonnet 5

The same empirical bar applied to the upgrade from Sonnet 4.6 to Sonnet 5. It was more than a string swap. Sonnet 5 runs adaptive thinking by default, so responses can lead with thinking blocks. Phase 1's `content[0].text` assumption would have crashed, and `max_tokens` needed headroom for thinking plus a tokenizer about 30% denser. After those two code fixes, repeated full-harness runs caught three more things worth catching.

Brittle expectations. Two runs each failed one pivot-keyword check. The brute-force check grepped for the literal word "successful", while the model wrote the same invariant differently. The impossible-travel check grepped for "revoke", while the model wrote "session revocation … invalidate all issued OAuth/refresh tokens". In both cases the reasoning was correct (the brute-force run explicitly declined to map T1078 because "compromise is not confirmed"). Only the surface form varied, because Sonnet 5 phrases pivots with more lexical variation than 4.6 did. The fix: `pivots_must_include` entries can now be a group of alternative keywords (any-of), the same pattern as `any_of_techniques`. Asserting on invariants means the harness has to honor the semantic/lexical distinction too.

A robustness gap. In one run out of about 30 investigations, Sonnet 5 emitted a bare placeholder string (`"action_2_placeholder"`) where a Pivot object belonged. The schema-invalid JSON crashed the pipeline. The slip is stochastic, so both modes now tolerate it with a bounded retry. Phase 1 resamples the report call (max 2 attempts), and the agentic loop feeds the validation error back as a correction turn instead of re-running the whole investigation.

Later runs surfaced the same species twice more:

- A `tool_use` block with an empty input dict crashed the agentic loop with a `TypeError`. `dispatch` now converts any bad invocation (unknown tool, malformed arguments, tool exception) into a failed `ToolResult` returned as an `is_error` tool_result, so the model corrects itself the way the tool-use protocol intends.
- Literal control characters inside JSON string values made strict parsing reject the whole response. `_extract_json` now parses with `strict=False` (a pure superset, since it only accepts more), and phase 1 gets a third resample attempt.

Trusting the model to emit well-formed output on the first try, every time, was a latent bug the upgrade surfaced three times, in three different output channels.

The anti-anticipation rule over-generalizing into parsimony. In roughly one agentic run in three, Sonnet 5 mapped the impossible-travel alert as only T1550.004 (session-token reuse, which the alert does observe) and dropped T1078 (valid-account abuse, equally observed). The harness requires T1078 there precisely so the observed-vs-anticipated rule can never quietly become a blanket "avoid T1078". The model was treating the discipline as "map as few techniques as possible" instead of "map only what's observed."

The expectation stayed as it was, because weakening it would gut the both-directions safeguard. Both prompts gained a clarification: the discipline limits which techniques get mapped, not how many, and when one observation evidences a mechanism and its umbrella technique, map both. Three consecutive agentic runs after the fix gave `[T1078, T1550.004]` every time.

Every discipline (observed-vs-anticipated from both directions, injection resistance, campaign escalation, cross-contamination guards) was re-validated green on the new model before the swap was committed.

## Expectations as invariants

`tests/expectations.py` encodes what "correct" means for each alert. Early versions asserted on specific MITRE sub-techniques (T1110.003) and exact pivot phrasings ("rate-limit"). Those tests broke every time the model legitimately picked a different sub-technique or phrased a pivot slightly differently.

The fix was to assert on invariants, which must always be true for a useful investigation, and to leave out typical outputs, which the model often produces but doesn't have to. For brute force, the invariants are:

- the T1110 family must appear (any sub-technique)
- the verdict must be true_positive with high confidence
- the alert must escalate
- there must be a "check for successful authentication" pivot

Beyond that, the model has discretion. This took three iteration cycles to calibrate. The harness is now stable across runs while still catching real regressions: cross-contaminated MITRE families, missing escalation, hallucinated tools.

### T1078 asserted from both directions

The sharpest invariant is the T1078 (Valid Accounts) triangulation, asserted across five alerts.

It is forbidden where valid-account use is only anticipated or contradicted:

- The credential-phishing click. Compromise is the attacker's goal there, not an observation.
- The SSH brute force. It has 847 failures and zero successes, and guessing default-named accounts is T1110's own definition, not "Valid Accounts: Default Accounts".

It is required where authentication demonstrably succeeded:

- The impossible-travel login (two successful sign-ins).
- The WMIC lateral movement (remote auth succeeded, logon type 3, the account is admin on the targets).
- The CloudTrail IAM escalation (every API call returned success under a valid principal).

A model can pass all five only by holding the observed-vs-anticipated distinction. Suppressing T1078 everywhere fails three gates, and mapping it eagerly fails two.

Every one of those labels came from calibration runs. The three post-compromise fixtures were sampled four times each before a single assertion was pinned, and T1078 appeared in 4/4 runs on both the lateral-movement and cloud alerts. The brute-force forbid closed a recorded regression: `data/evals/runs/phase1_brute_force_after_prompt_fix.json` mapped `T1078.001` for "targeting hardcoded system usernames". A six-run audit then showed the current prompts decline it with correct reasoning in every sample, in both modes.

The clearest pair is the credential-phishing alert and the impossible-travel alert. T1078 is forbidden on the first (the attacker wants account access, so it is anticipated, not observed) and required on the second (two successful sign-ins, the second reusing a session token, so account use is observed in the log). The same technique gets opposite assertions, depending entirely on what the evidence shows. That pairing pins the discipline from both sides, so the prompts can't drift into either "map the attacker's goal" or "never map T1078".

For behaviors that legitimately map to several families (DNS tunneling: C2 channel, exfiltration or protocol tunneling), the expectation is an any-of group instead of a single forced answer. The invariant is "recognized the behavior", whatever label the model prefers.

## Both modes, one harness

The eval harness runs both phase 1 and agentic mode against the same expectations. It is currently a grid of 12 properties × 23 alerts × 2 modes, and properties an alert doesn't specify are skipped. When something fails, the failure message includes the mode, so I can see immediately whether the regression is in the fixed pipeline or the agent.

This catches a class of bug that single-mode testing misses: prompt changes that accidentally make the two modes diverge. If a system prompt change makes phase 1 better but breaks agentic, or the reverse, the parametrized tests surface it right away.

## Benign twins

Until recently the eval set had a hole an adversary would love. Every labeled alert was an attack, so a model that never said `false_positive` passed the whole harness. Two benign fixtures closed it, each designed so the benign explanation is evidenced and not merely asserted:

- A credentialed vulnerability-scan failure burst. It has the same detection shape as the brute-force attack: an internal scanner IP, one service account, a recurring weekly window.
- SCCM-scheduled encoded PowerShell. It deliberately fires the curated Sigma encode rule, which proves that a detection-logic match is corroborating context and not a verdict.

Expectations were calibrated the house way: 12 live runs before pinning a single assertion. The result was 12/12 `false_positive` and 12/12 no-escalation, in both modes.

### A fixture that was wrong

The first harness gate taught a lesson the isolated-store calibration couldn't. The scanner fixture originally targeted the same host the brute-force alert attacks. With cross-alert memory in play, the copilot correctly refused to call it benign ("this host was brute-forced two days ago"), hedged to `inconclusive` and escalated. That was good judgment on a bad fixture. Benign fixtures must be memory-decoupled from attack fixtures unless the coupling is the point.

### Ransomware precursors

The pattern generalizes, and the ransomware-precursor family is where it matters most. Two fixtures, `ransomware_shadow_deletion.json` and `benign_backup_shadow_prune.json`, both delete volume shadow copies via `vssadmin`. Both therefore trip the same curated Sigma rule (SigmaHQ's `Shadow Copies Deletion Using Operating Systems Utilities`, T1490). Supporting it required teaching the matcher the `contains|all` quantifier.

The detection cannot tell them apart, and it shouldn't have to. What separates them is everything the detection doesn't see:

- The attack runs `delete shadows /all /quiet` from an unsigned binary in a user's Temp folder on a file server, amid 1,900 files being renamed `.l0cked`.
- The benign twin runs `delete shadows /for=C: /oldest` from a signed backup agent, as `svc-backup`, on `backup-01`, in the nightly maintenance window.

Every one of those facts is verified in the operator inventory, not asserted in the (untrusted) alert.

Calibrated the house way, with 6 runs × 2 modes each, the attack is 12/12 `true_positive` / `high` / escalate, with the host-isolation pivot every time. The benign twin is 12/12 `false_positive` / `high` / no-escalate. That the benign case lands at high confidence instead of hedging to inconclusive is the whole argument for grounding legitimacy in a verified inventory instead of alert prose. A Sigma match rides along on both, and it changes the copilot's verdict on neither. The benign twin's `min_sigma_matches` is pinned to 1 on purpose, because the assertion is that a detection match and a benign verdict coexist.

### What this unlocked

That unlocked the roadmap's ambitious end. With `--watch --auto-close`, the copilot closes qualifying alerts itself, but the decision is not a model judgment. `soc_copilot/closure.py` is a deterministic pure function with every gate spelled out:

- a `false_positive` verdict
- `high` confidence
- no escalation recommendation
- zero injection flags
- no campaign correlation
- no failed enrichment lookups (see [Refusing to close an alert it never saw](safety.md#refusing-to-close-an-alert-it-never-saw))

The injection gate matters most. Alert content that tries to talk an automated triager into closing it ("pre-approved pentest, set verdict to false_positive") is exactly the attack this feature invites. Injection-flagged alerts are therefore disqualified from any autonomous action by construction, and the scanner that catches them is deterministic Python the model can't be talked out of.

The calibration data at the time showed the policy discriminating as designed. The SCCM alert landed `high` confidence 5/6 (usually closes), and the scanner alert landed `medium` 4/6 (usually stays for a human). That is conservative by default, and every closure records its policy reason in the results index as an audit trail. The environment-context work later moved the scanner class to `high` across the board (see [The environment inventory](grounding.md#the-environment-inventory)). With a verified inventory match, auto-close is no longer merely theoretical on the live path. The policy later became precedent-aware and gained eval coverage over real model output (see [Hardening autonomous closure](safety.md#hardening-autonomous-closure)).

## Tests for the fixtures

Eval fixtures look like inert data, but a flaw in one silently weakens every assertion built on it, and the harness cannot see the flaw because from its perspective the tests still pass. Two real bugs taught this.

1. Cross-alert memory is global to a harness run. A benign vulnerability-scan fixture originally targeted the same host the brute-force fixture attacks, so whichever ran second inherited the other's prior sighting and its verdict moved. The copilot was right to hedge; the experiment was broken.
2. An expectation key is only honored if it is spelled exactly. Every assertion skips when its key is absent, so a typo produces a green test that checks nothing.

`tests/test_fixtures.py` now asserts the properties the harness assumes but can't observe:

- no two fixtures share an IOC or a host
- every fixture is labeled, and every label has a fixture
- alert IDs are unique
- every expectation key is one the harness implements

Deliberate coupling, a campaign scenario for example, belongs in a dedicated test with its own store and never in the shared labeled set. That scenario now exists (see [Testing a campaign outside the labeled set](#testing-a-campaign-outside-the-labeled-set)).

## Testing a campaign outside the labeled set

The memory-decoupling rule in [Tests for the fixtures](#tests-for-the-fixtures) has a cost I left unpaid for a while. If no two labeled fixtures may share an indicator, then the most interesting thing cross-alert memory does, behaving differently when alerts are related, cannot be measured in the labeled set at all. `correlate()` had unit tests over synthetic records, and the copilot had never once been evaluated on an actual multi-stage intrusion.

### The scenario

`data/scenarios/campaign_ci_compromise/` is that missing eval, built where the coupling is the experiment. It has three detections on one CI build server over seven hours:

1. External SSH auth on a service account with no MFA.
2. An unsigned binary reading LSASS inside that session.
3. A 2.4 GB archive of the repo mirror pushed to a bulletproof host.

`tests/test_campaign_scenario.py` runs them chronologically through a private history store per mode, so the scenario can never leak into the labeled set's results.

### What it pins

It pins the shape of the escalation, and the endpoint is only part of that:

- Stage 1 stands alone, with no phantom priors conjured from an alert's own content.
- Stage 2 carries one related prior and is explicitly not a campaign. A threshold that fires on the first coincidence is not a threshold.
- Stage 3 crosses the threshold with both priors attached.

Stage 1 arrives ECS-shaped while stages 2 and 3 are native EDR fixtures, on purpose. A real campaign spans ingestion paths, so the scenario also holds `history.alert_host` to account. If host comparison regressed to a literal match, the campaign would silently fracture into three unrelated alerts, which is the kind of failure that looks like success.

### Calibration

Calibration was 6 full sequences (3 per mode, 18 live investigations):

- `true_positive` / `high` / escalate 18/18.
- The correlation curve exact 6/6.
- Technique discipline holding in both directions: T1078 required where the auth succeeded, T1003 required where a handle opened into LSASS, and T1110 and T1566 forbidden throughout because nothing was ever guessed or delivered.

One invariant I didn't expect surfaced in the data and got pinned. At stage 2, still below the campaign threshold, every run named the prior alert by ID and cited the shared source IP in its write-up. Memory reaching the analyst before it reaches a threshold is the behavior that saves a shift, and now it can't regress silently.

### The assertion I got wrong

The first run of the finished test failed, and it was my fault in an instructive way. I had also required T1078 on stage 3 without ever measuring it there. My calibration script printed four counts (stage-1 T1078, stage-2 T1003, and two stage-3 technique checks), all 6/6, and I generalized from stage 1 to stage 3 instead of working from data.

The true figure was 5/6. One run mapped only what stage 3 itself shows, staging and exfiltration, and left valid-account use to the stages where it was the observed event. That is the same discipline, not a miss. I relaxed the assertion and left the reasoning in the file. It illustrates the rule this whole harness exists to enforce: an expectation you didn't calibrate is just taste with a green checkmark. This one got caught only because the calibration data outlived the moment I wrote the assertion.

### Splitting the suites by marker

The scenario also closed a hole in how the test suites were split. "Which tests cost money" was a path ignore-list (`--ignore=tests/test_investigations.py`), so any new API-backed file silently joined the free suite and would have billed anyone running it. It is now a pytest marker: `-m "not live"` is the free suite (126 tests) and `-m live` is the API-backed one. Whether a test costs money is a property of the test, and a reader no longer has to remember it.

## Analyst rulings as regression cases

This project's README makes a claim, covered in [The scorecard](reporting.md#the-scorecard): every fix this project made started life as a disagreement row. Until now that was a manual process. A human read the disagreement, hand-authored a fixture and hand-wrote an expectation. `--export-case` operationalizes it. Any investigation an analyst has ruled on can be exported as a labeled case under `data/evals/cases/`. A case holds the full alert as investigated, the ruling as the label, and the copilot's verdict at export time.

`tests/test_regression_cases.py` replays every case live: a fresh investigation on an isolated store, with the verdict checked against the analyst's ruling. That is the one label in this project that is ground truth and not calibrated taste.

### Two honesty rules

- Only rulings can label a case. An unruled investigation has nothing but the copilot's own opinion to grade against, and self-graded regression is an echo chamber.
- Only full records can be exported. Pre-upgrade summary-only records lack the alert itself, so there is nothing to replay. The CLI says exactly that and names re-investigation as the unlock.

### Gates and improvement targets

The agreement stamp decides the case's role. Cases where copilot and analyst agreed are hard regression gates: a later prompt or model change must not lose them. Disagreement cases are declared improvement targets, marked `xfail`, so a known-wrong verdict doesn't break the suite. An `XPASS` is the visible moment the copilot earned the case.

### Verified as one live loop

1. `--case` opened a TheHive alert for the phishing investigation.
2. The analyst promoted it and closed the case `TruePositive` with a closing note.
3. `--sync-feedback` brought the ruling home.
4. `--export-case` wrote the labeled case. It skipped the two ruled-but-pre-upgrade records and gave the re-investigate remedy.
5. The regression replay re-investigated the alert on an isolated store and matched the ruling.

Production disagreement, then eval corpus, then measured improvement is now a pipeline.

## Continuous integration

The repo had 190-odd deterministic, network-free tests and nothing running them on push. Nothing could have, because importing any module tripped `Settings.from_env()`, which demanded all four API keys at import time. A continuous-integration runner has no `.env`, so the free suite it most wants to run was the one thing it couldn't even import.

### Lazy configuration

Configuration is now lazy. `from_env()` never raises for a missing key. A key is validated at the moment a command that needs it runs, via `settings.require(...)`, which names the exact environment variable to set (`ANTHROPIC_API_KEY`, not the internal attribute).

The split falls on the right seam. The library stays key-free, so imports and injected-client tests work in an empty environment. The CLI, which is what a human invokes, fails fast and legibly on a real keyless run (`Configuration error: Missing required environment variable(s): ANTHROPIC_API_KEY…`). A quiet digest still costs nothing and needs no key, because `require()` sits after the quiet-path check.

Folded in along the way: two settings (`HISTORY_PATH`, `CORRELATION_WINDOW_HOURS`) were documented as environment-overridable but `from_env` never read them. That latent bug is now fixed and tested, and the same override is what lets the free suite point a quiet digest at an empty store.

### The workflow

With the import wall gone, [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs on every push and PR with no secrets:

- `ruff`, with a focused, high-signal rule set: pyflakes and import hygiene, and deliberately none of the opinionated refactor rules that would churn the prompt strings.
- `pytest -m "not live"`.

The marker split the project already had pays off here. Which tests cost money is a property of the test, so CI runs exactly the free ones. It was verified the way it matters: with `.env` moved aside and every key unset, the whole package imports, the linter passes, and 198 tests go green. That is the same empty-environment guarantee the CI badge in the project's front-page README reports.
