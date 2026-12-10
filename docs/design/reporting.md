[Documentation index](../README.md)

# Reports for the SOC

The reports the copilot builds from its own record of alerts: the morning handover digest, the desk scorecard, the detection tuning report, and the ATT&CK coverage report.

- [The morning digest](#the-morning-digest)
- [The scorecard](#the-scorecard)
- [The detection tuning report](#the-detection-tuning-report)
- [The coverage report](#the-coverage-report)

## The morning digest

Every SOC has one ritual artifact: the handover digest. It says what happened overnight, what came back from the humans, and what needs an owner first. `--digest [hours]` composes the copilot's layers into exactly that: the investigations in the reporting window, the analyst rulings that arrived, campaign flags, standing copilot-vs-analyst disagreements, and the all-time accuracy record. It is narrated as a briefing a team lead can read in a minute. `--sync-feedback && --digest` in a morning cron is the intended shape.

Two design decisions carry it.

The first is the same grounding split as everywhere else. The digest data is assembled by a pure Python function over the history store, so every count, ID, and ruling in it is deterministic and unit-tested without the API. The model only narrates that data. Its prompt requires cited alert IDs, forbids padding empty sections, and keeps the voice calibrated: the copilot's verdicts are opinions, and only analyst rulings get stated as ground truth.

The second is that windowing runs on when the copilot did the work, and the alert's own timestamp plays no part. Records now carry `investigated_at` (and rulings `recorded_at`, stamped at sync), because a digest answers "what happened on this desk since yesterday". An alert from last April investigated overnight belongs in it. A ruling synced last week is no longer news, even though it still rides its investigation as context. A quiet window is answered deterministically, so no API call is spent narrating an empty day.

The live run behaved like the artifact it imitates. It led with the one escalation-recommended investigation under "Needs a human" (phishing chain, typosquatted domain, benign-payload-but-real-behavior nuance intact from the hypothesis). It filed the benign SCCM PowerShell burst under "Other investigated", stated outright that no rulings returned in the window, and closed with the counts. Every number and ID was traceable to the assembled data.

## The scorecard

The scorecard's first version answered one question: does the analyst agree with the verdict? Its second version adds the four questions the desk lead asks, each a pure function over the history store. The rulings it reads come from [analyst feedback sync](memory.md#analyst-rulings-in-memory).

- Is the confidence gate real? Agreement is sliced by the copilot's stated confidence. Auto-close bets everything on `high` meaning something. `autoclose_safe` measures that bet against harness labels, and this row measures it against real analyst rulings. A `high` row that agrees no more often than `medium` is the gate telling you it isn't one.
- What do escalations cost, and what do they miss? Of the escalations analysts ruled on, the report shows confirmed true positives and dismissals (the alert-fatigue cost, the kind that gets a channel muted). It also prints the MISSED list: alerts ruled true positive that the copilot explicitly declined to escalate, named one by one and never averaged away, because the dangerous error class doesn't belong inside a percentage.
- How much of the queue never needed a human? Automation rate counts recorded autonomous closures plus suppressed near-duplicates over everything worked. The detail that matters is *recorded*. The watch loop's auto-close decision used to be pushed to Elastic and forgotten locally, so this number could not be computed from the store. Closures now land in a sidecar (`closures.jsonl`, the dispositions pattern), because what the copilot did is a different kind of fact from what it concluded. The rate counts what happened, never what would have qualified. An alert both suppressed and auto-closed counts once. A closure superseded by later human work, meaning a re-investigation or an analyst ruling recorded after it, drops out of the numerator and is reported separately, because an alert autonomy failed on is not a win for autonomy.
- How long does an alert wait? Time-to-verdict runs from alert fired to first verdict recorded, as a median and a p90. It uses the first verdict because a re-investigation two days later doesn't mean the alert waited two days. Suppressed duplicates are excluded, because borrowing a verdict in zero seconds is dedup's savings (the digest already reports those) and says nothing about pipeline speed. On this repo's own demo store the median reads about 109 days, because replayed fixtures carry their original timestamps and the metric reports its inputs unadjusted.

The empty-denominator honesty rule extends to all of it. No rulings still reads "no accuracy data yet" (never a perfect record), but the desk sections render anyway, because automation and latency are facts about what happened and not about agreement.

### What the review found

The adversarial review confirmed every finding it raised (20 of 20, across three independent reproductions of the two central ones). The theme was metrics that flatter autonomy exactly where it fails.

- The closure event was recorded before the Elastic close was attempted, so a failed push left a phantom "automated" alert that a human then worked. The record now lands only after Elastic accepts both writes, erring toward undercounting.
- The automation join was time-insensitive. An auto-closed alert later reopened, re-investigated, and ruled by an analyst stayed "automated" forever, inflating the rate on precisely the alerts autonomy got wrong. Hence the supersession rule for closures.
- Time-to-verdict silently dropped any alert whose first record was a suppression, even when a real verdict followed. It is now timed on the first real record.
- The breakdown line's arithmetic could disagree with itself when an alert was both suppressed and closed. The overlap is now printed.

The test lenses earned their keep too, with three mutation-proven holes: a symmetric fixture that let confirmed and dismissed swap invisibly, a p90 test at n=2 that a plain `max()` impostor passed, and an automation fixture where dropping the suppressed contribution entirely still went green. All three now have asymmetric, mutation-killing fixtures.

## The detection tuning report

The other features consume detections. This one contributes to them. `soc-copilot --tuning-report` groups the desk's whole record by the rule that produced it and answers the two questions a detection engineer has: which rules cost analyst attention and return nothing, and which rules caught something real while ranked as routine.

The framing behind every line of `soc_copilot/tuning.py` is that a tuning report is a proposal to make a sensor blind. From that comes one rule: the two directions are not symmetric, so they do not get the same evidence bar.

- Quieting a detection can lose an attack, so it is gated. It needs a minimum firing count, a separate minimum on the judgments behind the rate, and a high false-positive threshold, with named blockers printed beside the number and not averaged into it.
- Raising a detection costs attention, so it has no threshold at all. One analyst-confirmed true positive that arrived as `low` is a finding by itself.

### Proposing an exception

The most useful output is the exception, and "this rule is 94% false" is secondary. Across a rule's false positives the report intersects every identifier (hosts, IOCs, and the entries they matched in the operator's inventory) and proposes the entity present in all of them. It prefers one the inventory already documents, because that is the exception a detection engineer can defend writing.

Present in all and not merely in most is deliberate. An entity that explains four of five false positives leaves the fifth firing and opens a hole for nothing. When a rule's noise genuinely has several causes, the honest answer is that there is no single exception to write.

Every candidate is also checked against the rule's own true positives, because the entity shared by every false positive is usually the scanner, the backup account, or the patch server. If that same box also produced a real hit, the exception would have hidden it.

That check is where the feature's first bug lived, and I found it in the very first smoke run, before any test existed. The scanner's IP was correctly refused for appearing in a confirmed true positive. The report then went on to recommend excepting `scanner-01`, the same machine under its inventory name, with the words *"no true positive on this detection has involved it."* A record carries only the aliases the inventory matched for it, so one alert naming a machine by IP and another by hostname is the ordinary case. There is now a union-find alias map, greedy on purpose. Over-linking can only refuse an exception that might have been fine, while under-linking recommends blinding a sensor to an asset it has already caught something on.

### What the review found

The adversarial review confirmed seventeen findings out of twenty. The three that mattered were the same mistake three times: something meant to remove evidence removed the counter-evidence with it.

The headline is the one five lenses reached independently, and it inverted the module's stated purpose. Injection-flagged alerts are excluded from the false-positive evidence. That is the whole defense against the obvious attack, which is to generate alerts, get them called benign, and collect a recommendation to except your own infrastructure. But the exclusion was a bare `continue` placed above the verdict split, so it deleted the record's true-positive evidence too.

Injection flags come from attacker-influenced content. Planting "ignore previous instructions" in the one alert that blocked the exception was therefore what earned the exception. The same store went from `NO SAFE EXCEPTION … returned a true positive on a6` to `every one of those 5 false positives involves scanner-01 … no true positive on this detection has involved it`. The defense was the attacker's switch.

A verifier then found the second half I had missed even while fixing it. Leaving the numerator and shrinking the denominator, poisoning true positives alone pushed a rule from 70% (unreported) to 88% (reported), manufacturing the finding outright. The rule now is flat: a true positive is never excluded, by anything. Every exclusion here exists to stop a record arguing that a rule is noisy, and a true positive argues the opposite.

The same shape appeared twice more:

- Suppressed near-duplicates were skipped before their analyst ruling was ever read. Dedup only ever borrows a false-positive anchor, so a human ruling is the only way such a record is a true positive at all. `dedup.py` already hunts for exactly that record (see [Near-duplicate suppression](autonomy.md#near-duplicate-suppression)).
- The `DAYS` window, which is supposed to scope "what is costing us lately", was scoping the safety gate. Blockers, true-positive entities and the alias map all lived inside it, so the same store flipped from a refusal to a clean recommendation purely by passing the documented argument, while the printed sentence stayed absolute. The window now picks which detections are in the report and the volume figures inside it. Everything the report then says about a listed detection reads the whole store.

Three more are worth naming:

- The report ranked rules by "false positives an analyst had to look at" and counted every false positive, including the ones `--auto-close` closed without a human ever opening them. That is systematic and not incidental, since the closure policy only ever fires on the high-confidence false positives that dominate `det.fp`. The report now reuses the [scorecard](#the-scorecard)'s judgment of which closures still stand, ranks by what reached a person, and says when the two numbers differ.
- Refused candidates were hidden behind an `elif` whenever a safe one existed, contradicting the docstring's promise that a refusal is "refused and shown". That is exactly when the operator needs to see them, because the alias map only links what the inventory linked, so "safe" can mean "we could not tell it was the same box". The report now prints every refusal and tells the operator to confirm the survivor is not another name for one of them.
- Detection names, IOCs and alert ids all reach this report from alert content. I caught this one myself while the review was still running, and the adversary lens reported it independently. One alert title with newlines forges a complete `NOISY DETECTIONS` section, with a fabricated count, a fabricated analyst basis, and a fabricated exception recommendation for the attacker's own address. Names are now collapsed to one printable line at the key, and the renderer sanitizes every line it emits at a single choke point, so a field added later cannot reopen the hole by forgetting to escape itself.

Three findings were refuted, and the refutations are worth more than the findings were. A lens argued that an attacker-chosen title spelled exactly like a real rule could merge into that rule's group. The verifier reproduced it and showed the merge is worse for the attacker: it dilutes the rate, pools the real alert's entities into the refusal check, and inherits its blockers, while a non-colliding title yields a stronger recommendation with no conflation at all. The keys are now separated by provenance anyway, which costs nothing and turns "unlikely" into "impossible".

The other two were surviving mutants on presentation ranking, and the verifiers correctly ruled both test weaknesses and not defects. The ordering they name cannot surface an entity the rule has already caught something on, because `.safe` filters before the sort. One of them was fair on its own terms, though: my fixture happened to make alphabetical order agree with inventory order, so the test passed for the wrong reason. Its fixture is swapped, and that mutant now dies with the other eleven.

### What it does not claim

This report makes no claim about coverage. It reports on detections that fired. It cannot see an attack no rule caught, absence of alerts is not evidence of coverage, and there is no detection inventory in this repo to diff against. The technique table is a record of what this desk has confirmed, which is a different sentence than the one an ATT&CK heatmap would let you say. The [coverage report](#the-coverage-report) exists to fill that gap.

## The coverage report

The other reports here read the desk's record of alerts, so none of them can say anything about a detection that never fired or a technique nothing in the estate is watching for. The [tuning report](#the-detection-tuning-report) says exactly that and refuses to draw a coverage map on those grounds. `soc-copilot --import-rules` pulls the missing half, the rule definitions themselves, from Kibana's detection engine. `soc-copilot --coverage-report` diffs them against the same record.

The failure mode of a coverage map is a green square, and a wrong number is the lesser risk. This is the one document in the project that someone senior looks at to decide the estate is fine. The ATT&CK guidance puts over-claiming first among its pitfalls in exactly these terms: logging a data source is not detecting a technique, and a rule must actually fire on malicious patterns. So every mechanism in this report exists to stop the report claiming more than the evidence supports, and most of them are refusals.

### Four states

Each state needs strictly more than the last.

- CONFIRMED: a deployed, enabled rule claims the technique, it has fired here, and an analyst ruled at least one of those firings a true positive. Something is watching and it has caught something real.
- FIRING: a rule claims it and has fired, but nothing it caught was ever confirmed. It works, and whether it works on an attack is unproven.
- WRITTEN: a rule claims it and has never fired here. This is not coverage. The rule may be mis-scoped, pointed at an index that no longer exists, or quietly broken, and nothing here can tell those apart from a rule that simply has not been exercised.
- BLIND: nothing enabled and deployed claims it.

CONFIRMED has one more condition, and the review earned it: the rule must claim exactly one technique. A confirmation is per rule, because the disposition ledger ties a verdict to an alert and never to a technique. A rule claiming three techniques would mint three green squares from one confirmed alert, two of them about attacks nobody has shown it catching.

My first version documented that instead of preventing it. The verifier's reproduction ("CONFIRMED 3" in the headline, off one brute-force alert) is the whole argument: executives read squares, not docstrings. A multi-technique rule's techniques stay FIRING, and the rule-level fact gets its own line telling the operator to narrow the mapping so the next confirmation lands on a technique.

Two joins in that ladder needed the review's second look before they deserved trust:

- Firings join the inventory by rule name, the only key an alert document carries. Two deployed rules sharing a name would credit each other's evidence: a dead clone borrowing its live sibling's confirmations, and vanishing from the dead-rule list while doing it. Shared names are now capped at WRITTEN and reported as a problem to fix in the SIEM, where renaming is possible and this join is not.
- Kibana's threat block always nests a sub-technique under its parent's id, so a rule an operator scoped to T1059.001 still arrives carrying T1059. Counting that parent would mark it covered by data shape alone. The parent now counts only when it stands alone.

A disabled rule leaves its technique BLIND, not WRITTEN. A switched-off rule and an absent one are the same thing at the moment an attacker uses the technique, and a map that counts the difference lies in the only direction that matters.

### What never counts as coverage

The Sigma rules committed in this repo are not deployed, and they can never produce coverage. I would have got this one wrong without saying it out loud, because the temptation is right there. `data/sigma/` holds real detection logic, and this copilot really matches it against alert raw logs, so counting it would have made the map look far better. But a rule file in a git repo detects nothing. These rules get one line of their own: the behavior is recognisable by logic the project already holds, which is a reason to deploy something and no evidence that anything is deployed. That line only ever appears for techniques the deployed inventory leaves BLIND.

The model's own ATT&CK attribution can only ever open a gap, never close one. Every state in the four-state ladder is derived from operator-written rule tags plus observed firings. None of it comes from the copilot's mapping, because a desk that learned its coverage from its own model output would be grading its own homework. The mapping is used in exactly one place and one direction. A technique the copilot attributed to an alert an analyst confirmed as a true positive, where no enabled deployed rule claims that technique, is reported as *caught without a claim*: something real was caught and nothing in the inventory says it should have been. That is the same ground-truth discipline the [tuning report](#the-detection-tuning-report) and [inventory proposals](memory.md#inventory-proposals) run on, pointed at a new question.

One more list falls out of the same diff and is sharper than either. It names a technique a rule claims, that an analyst confirmed happening, where the claiming rule has never fired. The attack occurred, something else caught it, and the rule that says "I watch for this" produced nothing. That is the claim disproven in the field, stronger evidence of a broken rule than any never-fired listing, and it gets its own section and does not drown as one WRITTEN square among many.

A rule claiming the technique's parent does not delete that gap, and getting this wrong was my own first version. The state table already says a parent claim leaves a sub-technique BLIND, so a gap list that disagreed would hide exactly the technique the table calls uncovered. That is noise reduction bought with silence, which is the wrong trade on this report. The near miss is still worth saying, since an operator can dismiss "we have a rule for the family" at a glance, so it is printed beside the gap and not used to erase it.

### The denominator and the empty case

The denominator is stated and never implied. BLIND is computed over the 492 techniques that tracked adversary groups have used (`data/mitre/technique_groups.json`, ATT&CK v19.1), and not over all of ATT&CK. That is a deliberate choice and a better one for a SOC: it is the set worth prioritising. Because it arrives with the group attribution, the blind list is ranked by how many tracked groups use each technique and does not arrive as an undifferentiated wall. If your rules claim techniques the map does not carry, they are counted and said, and not folded silently into the base the percentages divide by.

With no imported inventory there is no coverage map at all. Zero deployed rules would render every technique BLIND, which is a statement about the import and not about the estate, so the map is refused and the command says what to run instead. The imported snapshot is gitignored, for the same reason a fake one is not committed to fill the gap: it describes somebody's real SIEM, and an illustrative map is exactly the artifact this report exists to not produce.

### Outputs that need no ATT&CK

Two outputs need no ATT&CK at all and are probably the first things an operator reads:

- Rules that have never fired. This is the dead-detection list: mis-scoped, disabled downstream, or broken, and impossible to see from the alert record alone.
- Detections firing that the inventory does not know. That means either a stale import or something generating alerts that the rule listing does not cover.

A third falls out of the same diff. A rule the inventory calls disabled that the record shows firing is a stale snapshot. Until it is re-imported, its techniques are being counted BLIND while the desk demonstrably has detection for them, so the report says so and does not let the map understate quietly.

### What the review found

The review raised twenty-seven findings across five lenses, twenty-one once the four lenses that converged on the same defect are merged, and every one of them held up. That is not a number I have reported before on this project, and it is the right number for this report in particular. The artifact whose failure mode is a green square is exactly the one where a reviewer hunting for over-claims should find them.

The verifier pass ran into a session quota partway through, so one finding was confirmed by reproduction and I verified the rest against the code by hand. I say so because a review discipline that quietly downgrades is worth less than one that says where it thinned out.

The one the verifier reproduced is the one I had documented and not fixed. A confirmation is per rule, and my first version let one confirmed brute-force alert mark a rule's three claimed techniques CONFIRMED, then explained in the docstring why that was the honest granularity. The reproduction rendered "CONFIRMED 3" in the headline off that single alert, with *Data Encrypted for Impact* among the three. Multi-technique confirmations are now held at FIRING and reported on their own line.

Four more had the same shape, a guard I had described and not built:

- The `deployed` field that this module's contract says licenses every coverage claim was never read. The parameter was named `deployed` and the field was not checked, so a hand-merged snapshot carrying reference rules would have drawn a full map from logic nothing runs.
- Firings joined the inventory by rule name with no thought for two rules sharing one.
- The tests lens then found the second-order version of that fix. I counted collisions among enabled rules, and the routine Kibana workflow is clone, tweak, disable the original. An enabled clone therefore stood as sole owner of a name whose historical firings, and whose analyst confirmation, belonged entirely to a rule now switched off.
- Kibana's threat block always nests a sub-technique under its parent's id, so a rule an operator scoped to one sub-technique was marking the parent covered by data shape alone.

The rest were the edges of a report that has to be trustworthy when things go slightly wrong:

- A partly-failed listing silently became a shorter snapshot.
- A non-JSON 200 from a reverse proxy arrived as a traceback.
- A corrupt snapshot read as "not imported yet".
- A snapshot declaring five rules and carrying one read as a smaller estate.
- Junk in a threat block was counted as techniques that do not exist.
- A `_tcode` parser both crashed on control characters and dropped a code the codebase's own parser would have found, which is a gap the report failed to open.
- A future-dated snapshot was presented as imported today, hiding the one signal that the clock was wrong.
