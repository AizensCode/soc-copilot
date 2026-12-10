[Documentation index](../README.md)

# Keeping the verdict grounded

This page covers how the copilot keeps its claims tied to evidence it can point at: tool outputs, deterministic matchers and operator-owned data. It also covers the surfaces that let an analyst check those claims: follow-up questions and the HTML report.

- [Every claim points at a tool output](#every-claim-points-at-a-tool-output)
- [The EICAR finding: behavior versus payload](#the-eicar-finding-behavior-versus-payload)
- [Threat-actor attribution computed in code](#threat-actor-attribution-computed-in-code)
- [A grounding component is correct or refuses to run](#a-grounding-component-is-correct-or-refuses-to-run)
- [Explaining why the detection fires](#explaining-why-the-detection-fires)
- [Letting context change the verdict](#letting-context-change-the-verdict)
- [The environment inventory](#the-environment-inventory)
- [Asking follow-up questions about a verdict](#asking-follow-up-questions-about-a-verdict)
- [The HTML report for analysts](#the-html-report-for-analysts)

## Every claim points at a tool output

The `Evidence` Pydantic model is the contract. When the model wants to make a factual claim ("this IP was flagged for SSH brute-force on April 17"), there has to be an `Evidence` entry pointing at the tool output that supports it. The system prompt enforces "evidence before conclusions": if the model lacks evidence, it must say so or call a tool instead of confabulating.

I verified this by inspecting raw tool outputs alongside the final investigation. The brute force run cited specific dates from specific abuse reports, and every quoted date matched the AbuseIPDB response in `data/evals/runs/phase1_brute_force_after_prompt_fix.json`. Not one fabricated detail.

## The EICAR finding: behavior versus payload

Early phishing tests used the EICAR antivirus test file as the payload. EICAR is benign by design: every AV vendor flags it, but it is not malware. The first run produced `verdict: false_positive, no attack techniques apply` because the model anchored on payload identity.

That was wrong. The *delivery* was textbook spearphishing: a typosquatted sender domain, urgency language, an executable in the Outlook temp directory, and user execution within 4 minutes of email receipt. A real attacker swapping EICAR for actual malware would have succeeded. The detection correctly identified suspicious behavior, and the payload happened to be benign.

I added a "behavior vs payload" principle to the system prompt: evaluate attack behavior separately from payload verdict, and a benign payload through a malicious delivery channel is still a security event. The verdict flipped to `true_positive`, the MITRE techniques showed up correctly (T1566.001 + T1204.002 + T1036.005), and escalation fired.

Before and after artifacts: `data/evals/runs/phase1_phishing_payload_anchoring.json` and `phase1_phishing_after_prompt_fix.json`.

## Threat-actor attribution computed in code

Threat-actor context is where the "every claim ties back to a source" rule is easiest to violate. Ask an LLM "which groups use these techniques" and it will name APTs from memory, some real, some subtly wrong, all unsourced. That is the confabulation the rest of the project guards against.

So attribution happens outside the model. `scripts/build_group_map.py` extracts the group-to-technique `uses` relationships from the official MITRE ATT&CK STIX bundle into a small committed lookup (`data/mitre/technique_groups.json`). The `associated_groups` field on every investigation is filled *deterministically in Python* from the final `attack_techniques`, in both modes, so each group name traces back to MITRE and never to the model's memory.

The agentic model still gets a `lookup_threat_actors` tool, but its job there is to *reason* about the overlap (fold it into the hypothesis and escalation call). It does not author the structured field. The prompt says plainly that technique overlap is suggestive context and not attribution. The harness enforces the grounding: `test_associated_groups` asserts that every group's `matched_techniques` come from the investigation's own techniques, so a matcher regression can't silently invent overlap.

This also shows the two-mode philosophy at its cleanest. Threat-actor lookup operates on the investigation's *output* (techniques the LLM produced), not its *input* (alert indicators), so it can't be a pre-enrichment step like the IOC tools. Phase 1 annotates after the fact, and agentic mode can also reason mid-loop. Both end up with the same grounded field.

## A grounding component is correct or refuses to run

Adding the WMIC lateral-movement rule surfaced the worst kind of bug in a grounding component. SigmaHQ's rule uses a *chained* modifier, `CommandLine|contains|windash`, which matches `/node:` but also `-node:` and the unicode dashes attackers substitute. The matcher split field names on the first `|` only, so the modifier came out as the string `"contains|windash"`, matched no known modifier, and silently fell through to equality. That compared an entire command line against the literal `/node:`. The rule would have loaded cleanly, matched nothing ever, and reported that as "no detection logic recognizes this behavior."

The fix is chain support plus a rule that matters more: unsupported modifiers now raise at load time, so the matcher refuses to curate a rule it cannot evaluate faithfully. The check is eager because Sigma conditions short-circuit. A check at match time could leave an unevaluable field unexercised until some future alert happened to reach it.

A grounding claim is worth exactly what its weakest silent failure is worth. So the component either evaluates a rule correctly or declines to load it. The matcher itself is described in [Explaining why the detection fires](#explaining-why-the-detection-fires).

## Explaining why the detection fires

`push_investigation` tells you *what* the copilot concluded. The Sigma layer tells you *why detection logic exists for this behavior in the first place*. `soc_copilot/sigma.py` evaluates the alert's raw log against real SigmaHQ rules committed under `data/sigma/`, unmodified, with their original ids, authors and references as the attribution trail. A match means "this exact behavior is a documented, community-recognized attack pattern," and it reaches the model as grounded context: computed in Python, injected into the prompt, impossible to hallucinate. It is the same grounding-by-construction pattern as the [MITRE group map](#threat-actor-attribution-computed-in-code).

Two decisions set the Sigma layer's scope:

- The matcher implements the Sigma subset the curated rules use: map/list selections, contains/startswith/endswith modifiers, wildcard equality, and `and`/`or`/`not`/`N of pattern*` conditions. A field-mapping table stands in for a pySigma pipeline. It is an event matcher, not a full engine.
- Curation follows expressibility. SSH brute-force thresholds and DNS query-rate tunneling are absent because event-level Sigma cannot express aggregation, and SigmaHQ itself parks those rules under `unsupported/`. A rule earns its place in `data/sigma/` only if its logic can fire on event-shaped alert data.

The deterministic harness assertions (`min_sigma_matches`) are exact because the matcher is. Why the matcher refuses rules it cannot evaluate is covered in [A grounding component is correct or refuses to run](#a-grounding-component-is-correct-or-refuses-to-run).

## Letting context change the verdict

Three features supply context for a verdict: [threat-actor overlap](#threat-actor-attribution-computed-in-code), prior sightings ([Cross-alert memory](memory.md#cross-alert-memory)) and [Campaign correlation](memory.md#campaign-correlation). Each is worth only as much as its effect on the verdict. Knowing that an alert is part of a campaign has to change what the copilot recommends, or the copilot is only listing facts.

So the memory context is fed to the model before it decides, and both system prompts carry an escalation principle: *if the context shows a coordinated campaign or a shared indicator with a prior true-positive, treat that as a strong escalation signal.* An alert that might read as medium-severity in isolation escalates hard once the copilot sees it is the third hit from the same /24 on the same host in an hour.

The timing works because relatedness rests on *alert-level* signals (IOC, /24, host, time) that exist before investigation. So `correlate()` runs once up front to inform the decision, and again afterward, enriched with the final technique mapping, for the recorded `correlation` field.

The escalation principle is written to be inert when no such context is present (it says "when no such context is present, this does not apply"). Isolated alerts, and the empty-store eval harness, behave exactly as before. The result is a copilot whose accumulated memory bends its conclusions, which is the reason to give it a memory.

## The environment inventory

The first live closed-loop demo produced a result that was correct and useless. The benign scanner alert, ingested from Elastic, landed `inconclusive` at low confidence and recommended escalation, while its native-fixture twin calibrates `false_positive` 12/12. The model's own hypothesis named the gap better than I could have: *"the 'authorized vuln scanner' framing comes only from the raw log message text itself, not from a verified asset inventory, scan schedule, or..."*.

That hedge is the injection-defense discipline ([Treating alert content as hostile](safety.md#treating-alert-content-as-hostile)) working as designed. Alert content is attacker-influenced, so a prose claim of legitimacy counts for nothing. But it left the copilot with no legitimate way to ever conclude "this is sanctioned." A real SOC analyst has that way, because they know their environment.

### The inventory and its matcher

`data/asset_context.json` and `soc_copilot/assets.py` are that knowledge as data: an operator-owned inventory (scanner appliances, service accounts with their sanctioned sources and schedule windows) and a deterministic matcher that surfaces entries whose identifiers appear in the alert. It has the same grounding-by-construction contract as the [Sigma matcher](#explaining-why-the-detection-fires) and the [group map](#threat-actor-attribution-computed-in-code): computed in Python, citable by the model, impossible to invent.

The trust argument is provenance. The operator writes the inventory and the attacker influences the alert, so the same claim ("this is an authorized scanner") is worthless in one place and verified in the other. The prompts teach the asymmetry in both directions:

- Observed activity that matches what is expected justifies a *confident* false positive, since hedging stops being honest once corroboration is verified.
- Deviation, such as the right account from the wrong source or hour, is evidence of abuse of legitimate infrastructure.
- A legitimacy claim in alert prose with no inventory entry gets flagged as exactly what it is, unverified.

The spot-checks showed both edges cutting. The scanner fixtures rose to `high`-confidence false positives. The lateral-movement alert, whose `svc-helpdesk` account IS inventoried (for password resets from the helpdesk console during business hours), stayed `true_positive`/`high`. The copilot read the WMIC fan-out at 03:11 against the sanctioned role and called the mismatch corroboration.

### Fixtures for the ingestion path

The underlying eval hole was bigger than one alert. Every earlier fixture bypassed `soc_copilot/elastic.py` entirely, so the production ingestion path, normalization included, had zero eval coverage, and that unmeasured seam is where the live divergence lived.

Two ECS-shaped fixtures now cover it. They are raw Elastic hits loaded through the real `normalize_hit`: a benign Nessus scan burst and an external RDP brute force, with identifiers fully decoupled from every other fixture and the attacker IP a real Tor-infrastructure address verified at 100/100 on AbuseIPDB. They were calibrated the house way ([The calibration runner](calibration.md#the-calibration-runner)) before pinning: 6/6 `false_positive`/`high`/no-escalation, and 6/6 `true_positive`/`high`/escalate. The ingestion path now reaches confident verdicts in both directions.

Two supporting fixes came with them. `normalize_hit` carries ECS's `labels`/`tags` custom-metadata fields through (structured benign-evidence arrives there), and the history store compares hosts across both raw-log shapes, so memory doesn't depend on which path an alert arrived by.

### A stale entry is worse than a missing one

One hazard surfaced during the build and earned a permanent warning in the inventory file itself. My first SCCM entry said the inventory cycle runs 06:00 to 07:00 UTC while the fixtures say 04:00. An inventory error doesn't just miss, it actively misleads, turning routine activity into "deviation from sanctioned schedule." A stale entry that blesses a decommissioned scanner is an attacker's best friend. The inventory is load-bearing data, like the fixtures ([Tests for the fixtures](evaluation.md#tests-for-the-fixtures)), so edits to it deserve the same care as expectation changes.

## Asking follow-up questions about a verdict

A verdict that can't be questioned is write-only: the copilot hands the analyst a report and can't be asked about it. Real assistants are defined by the follow-up (*why do you think that? what did the reputation lookup actually say? has anyone confirmed your call?*), so `--ask` adds that surface. It runs one-shot for scripting (`--ask ALRT-2026-0419-001 "why true positive?"`), or as an interactive session when you give no question argument. Later questions ride the same conversation, so "and who should I hand this to next?" works because the model still has the previous answer in front of it.

### Grounding follow-ups in the stored record

What made this possible was a memory fix. The history store recorded only conclusions (verdict, IOCs, techniques), which meant the copilot could not remember its own reasoning. Records now carry the full alert and investigation dumps, and follow-up grounding is the stored record itself, assembled deterministically by `build_grounding()`:

- the alert as investigated, behind a freshly-run injection scan, because the raw log is still attacker-influenced data even in replay;
- the complete report: hypothesis, evidence claims *and* their raw tool data, pivots, and the reasoning transcript;
- the analyst's current ruling, rendered loudly when present and stated explicitly when absent, because "has anyone ruled on this?" deserves a grounded *no* and not a guess.

No new tool calls happen in follow-up mode. The model can cite the record or say the record doesn't answer, and the system prompt requires it to name where each claim comes from and what concrete step would fill a gap it can't. An alert the store never investigated is refused outright (the CLI lists what it *has* investigated), because there is nothing to interrogate and answering anyway would be pure confabulation.

### Older records and spot-checks

Records written before full-report storage degrade honestly. Their grounding is the summary fields plus an explicit caveat, so the model bounds its answers by what was kept.

I spot-checked all four paths live:

- The grounded *why* cited the record's specifics (the Tor-exit reputation, 88 reports, the prior sighting) and volunteered that success-confirmation was never collected.
- The honesty probe ("what did EDR show?") answered "there's no EDR telemetry in this record" and named the exact query that would get it.
- The riding follow-up stayed in context.
- The degraded probe on a pre-upgrade record labeled its scanner inference as a hint and not evidence, cited the analyst's confirming ruling with its source, and suggested re-investigating to regenerate a full report.

## The HTML report for analysts

The investigation is a rich object: verdict, evidence, MITRE mapping, threat groups, prior sightings, campaign correlation, injection flags and an escalation draft. Handing an analyst that as JSON is handing them homework. `soc_copilot/report.py` renders it as a single self-contained HTML file (`--report`) with no external CSS, fonts or scripts, so it opens anywhere and can be attached to a ticket as-is.

The design follows the domain and not a template. It reads like a SOC console. The ground is deep slate, and machine data (IOCs, T-codes, timestamps, the escalation draft) is set in mono the way every SIEM renders it. *Semantic* status color is kept separate from the accent: a verdict pill and severity rail in red / amber / green so the decision reads at a glance, with a red banner when injection was resisted and an amber one when the alert is part of a campaign. Summary sits at the top and detail below, the way a tool is scanned and not the way a document is read.

The report includes attacker-controlled text (alert fields, injection excerpts), so every dynamic value is HTML-escaped. The report must never become the injection vector the rest of the system defends against. `tests/test_report.py` asserts that directly by rendering a `<script>`-laden investigation and checking it comes out inert, alongside self-containment (no external references) and the conditional banners. All of it runs without the API.
