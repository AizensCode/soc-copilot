[Documentation index](../README.md)

# Memory and analyst feedback

How the copilot remembers earlier alerts, how analyst rulings from TheHive correct that memory, and how one memory is shared across a team, rotated for retention, and mined for inventory proposals.

- [Cross-alert memory](#cross-alert-memory)
- [Campaign correlation](#campaign-correlation)
- [Analyst rulings in memory](#analyst-rulings-in-memory)
- [Shared memory for a team](#shared-memory-for-a-team)
- [History rotation](#history-rotation)
- [Inventory proposals](#inventory-proposals)

## Cross-alert memory

Real analysts don't triage each alert in a vacuum. They remember that *this IP was flagged true_positive last week*. `AlertHistoryStore` gives the copilot that memory: every investigation is persisted to a JSONL store indexed by IOC, and when a new alert shares an indicator with a past one, the prior sighting is surfaced.

The same grounding discipline as [threat-actor attribution](grounding.md#threat-actor-attribution-computed-in-code) applies. Prior sightings are looked up deterministically in Python and injected into the prompt as context ("ALRT-… 2026-04-10, verdict=true_positive"). The `prior_sightings` field is filled from the store and never authored by the LLM. The model can weigh real history in its hypothesis and escalation call, but it can't invent a past investigation that didn't happen.

Two details keep it deterministic and cheap to test:

- When the store has no match, the injected block is the empty string. An empty history leaves the prompt byte-for-byte unchanged, which keeps investigations deterministic and means the existing eval harness (which runs against an isolated empty store) is unaffected.
- The core memory logic is a pure function of the store, so it is tested entirely without the API. `tests/test_history.py` records and looks up investigations directly and validates recurrence detection, self-exclusion, multi-IOC dedup, and recency ordering in milliseconds. The expensive API harness only has to confirm the wiring.

## Campaign correlation

Prior sightings match on an exact shared indicator. Real campaigns are looser than that. Three brute-force alerts from `185.220.101.10`, `.14`, and `.47` hitting different hosts in the same hour are obviously one operation, but they share no exact IOC. `AlertHistoryStore.correlate()` handles that broader relatedness.

What counts as a link is the choice that keeps it useful instead of noisy. Two alerts correlate only when they fall within a time window and share an infrastructure or target signal: an exact IOC, a `/24`-adjacent IP, or the same host. A shared technique family is recorded as a corroborating signal on an already-linked pair, but it never links alerts on its own. Otherwise every phishing alert (all `T1566`) would look like one campaign.

Once enough related priors accumulate within the window, the `correlation` field flags `is_campaign` and lists each related alert with the exact signals that tied it in (`related_ip:185.220.101.10/24`, `shared_host:prod-web-02`, `shared_technique:T1110`).

Like the rest of the memory layer, correlation is deterministic and owned by Python. The campaign assessment traces to concrete signals, not to the model's intuition. It is covered by fast API-free tests: same-/24 linking, technique-alone *not* linking, window exclusion, and the campaign threshold.

## Analyst rulings in memory

Cross-alert memory as first built had a quiet epistemic flaw. The verdicts it fed back were the copilot's own past opinions, presented with the same authority as any other grounded context. If a human analyst overturned one of those calls in TheHive, the copilot would keep citing its own mistake as history. It was the machine equivalent of an analyst who never reads the case outcomes of alerts they triaged.

### Reading rulings from TheHive

`--sync-feedback` closes the loop in the other direction. It reads every alert the copilot ever created in TheHive (`type: soc-copilot`) and translates the analyst's workflow decisions into verdict language. The mapping was checked against a live TheHive 5.7.5 and not assumed:

- Alert status `FalsePositive` is a ruling.
- `Ignored` is a dismissal, recorded as `false_positive` with a weaker source tag.
- `Imported` defers to the case it became. Promotion alone means an analyst took ownership, which is not yet a ruling, so only a case closed with a resolution (`TruePositive`, `FalsePositive` or `Indeterminate`) counts, and its closing summary rides along.
- `Duplicate` and the open workflow states yield nothing.

Rulings land in `dispositions.jsonl` beside the history store (append-only, latest ruling per alert wins). Prior sightings then carry both layers: `verdict=` is the copilot's opinion, and `ANALYST RULED:` is the human's, marked as `confirming` or `OVERTURNING`, with the analyst's note quoted.

The prompt discipline matters most here. An analyst ruling is ground truth from the human the copilot works for, so it outranks the recorded verdict. An overturned prior means the earlier reasoning missed something, so the copilot should recalibrate and not repeat it. Rendering follows the inert-when-absent rule (an unruled history reads exactly as before). The sync is also honest about provenance: each disposition records whether it came from an alert-level status or a numbered case's resolution.

### Querying the record

The record is queryable from both ends. `--scorecard` prints the copilot-vs-analyst accuracy record from local memory: distinct alerts investigated, how many a human has ruled on, the agreement rate, and the disagreement list with the analyst's notes. That list is the part that drives improvement, and every fix this project made started life as one of those rows. The full output is described in [The scorecard](reporting.md#the-scorecard).

Two semantics coexist on purpose. The scorecard judges the copilot's latest verdict per alert, which is the opinion that stood when the human ruled. The dashboard's per-document `human_agrees` stamps preserve the full trajectory. For the recurring scanner alert, the console shows three early `disagrees` runs and a final `agrees`, while the scorecard counts one agreement, because the copilot got there before the ruling landed.

An empty denominator renders as "no accuracy data yet", never as a perfect record. The "Analyst agreement" tile on the console is the same number, live. The "Agreement trend" panel beside the investigations timeline plots the same `human_agrees` stamps over time: the donut says where the record stands, and the trend says which way it is moving.

### Running on its own

The loop runs without an operator and shows its work. `--watch` syncs rulings from TheHive every five minutes (a human cadence, not a poll cadence). The standalone `--sync-feedback` remains for cron jobs and catch-ups.

Every synced ruling is also stamped back onto the investigation documents in Elastic, so the analyst console shows the copilot's verdict and the human's side by side, plus a `human_agrees` boolean whose `false` rows are the ones worth a second look. The stamp is computed per document against each document's own verdict. An alert investigated several times (as they are in watch mode) therefore shows exactly which of the copilot's attempts the analyst ended up agreeing with. The live index for the recurring scanner alert reads `inconclusive/disagrees` on its early runs and `false_positive/agrees` once [environment context](grounding.md#the-environment-inventory) moved it, with the human's ruling constant throughout.

The write-back is a search plus a per-document update, deliberately, and not an `_update_by_query`. Byquery needs broader index privileges than a least-privilege SIEM key carries (it returns 403 on the dev stack), and per-document updates are what make the per-verdict agreement flag possible in the first place. Like `--case` (see [Opening TheHive alerts](autonomy.md#opening-thehive-alerts)), the whole path is opt-in and never fatal. With no TheHive there is no sync, and with no Elastic the ruling still lands in memory.

### Verified live

The sync ran against the dev TheHive after real analyst actions and correctly translated both an alert dismissed as `FalsePositive` and an alert promoted to a case that closed `TruePositive`. The case's closing summary ("Confirmed account compromise: token replay… sessions revoked") arrived as the analyst note.

I also ran a behavior probe, spot-checked live and not pinned as a test (4 runs, both modes, isolated store). The setup was a prior the copilot had called `true_positive` (60-second beaconing to unknown infrastructure) carrying an analyst overturn quoting "sanctioned purple-team exercise PT-2026-14, approved through 2026-09-30", followed by a new alert on the same infrastructure. Without the ruling, that alert is a textbook C2 true positive. With it, 4 of 4 runs concluded `false_positive` with no escalation (3 high confidence, 1 medium), and 4 of 4 cited the exercise by ID. All 4 also still proposed verifying the current activity against the engagement's scope and expiry window, which shows the discipline surviving deference. The copilot updates on human feedback without becoming credulous about it.

## Shared memory for a team

Everything this copilot knows across alerts lives in one directory of JSONL files: prior sightings on a shared indicator, campaign correlation, dedup anchors, and the analyst rulings that block an autonomous closure. That is a fine default and a bad ceiling, because it is a private memory, tied to one process on one machine. A second analyst running `--ask` and a second watcher on the same queue each keep their own. The same IP is ruled a false positive on one host and re-investigated from scratch on the next, and the ruling that would have blocked one instance's autonomous close is invisible to it.

The JSONL store is also strictly single-writer, since two processes appending to one file interleave partial lines. That is why sharing needed a different backend and not a shared mount.

`HISTORY_BACKEND=elastic` puts the desk's memory in one Elasticsearch index. JSONL stays the zero-dependency default, and nothing about a local desk changed.

### The seam is the log, not the query

This is the whole design. The tempting alternative was to push `prior_sightings` down into an Elasticsearch query, `correlate` into a second, and let the cluster do the work. I rejected that on a rule the project had already set for itself. When the query index landed, what made it safe was that indexes only preselect and every reader re-applies its original predicates, held to the full scans by randomized equivalence tests. There was one implementation of each predicate, and a proof it was equivalent. Two query implementations would let a shared desk and a local desk disagree about whether an alert is a campaign, with no single place to look for the answer.

So both backends have the same shape, an append-only ledger with a cursor, and every predicate stays in Python in `history.py`. `soc_copilot/memory.py` is where records live, and `history.py` is what they mean. A randomized equivalence test in the same discipline drives both backends over one record set and asserts that every reader (prior sightings, correlation, latest record, rulings) returns identical results.

The cost is that each instance holds the whole shared history in memory, and a cold start reads all of it. The JSONL store already does the same: it parses its entire file into memory, because that is what the query index needs. Shared memory scales the way the local store scales, and `--rotate-history` (see [History rotation](#history-rotation)) is the pressure valve for both.

### What is shared

Two of the five ledgers are shared and three are not. The line is a safety decision and has nothing to do with size or deployment.

- `investigations` is shared. It is evidence, and every reader that consumes it can only make the desk louder: more prior sightings, more campaign correlation, more analyst-overturn blocks. More of it is strictly better.
- `dispositions` is shared. It is ground truth, and a ruling only one instance can read is a safety gate that fires for one person.
- `created_alerts` stays local. It is the trust ledger, the alert ids whose synced rulings this copilot will believe. It exists because a self-asserted label is not provenance, so putting it where a second writer can extend it would hand back exactly what the [ruling-provenance work](safety.md#trusting-only-rulings-on-alerts-it-handled) bought.
- `closures` stays local, for a reason spelled out in the paragraph after this list.
- `watch_progress` stays local. It is one loop's cursor through its own cycle: the alerts it claimed (`started`), finished (`completed`) and, with `--lease`, gave up (`lost`) because another watcher may have worked them while it stood by. Sharing it would let one instance resume, re-push and re-acknowledge an alert another instance is working right now. Deciding which watcher works the queue is the lease's job now (see [One active watcher, with standbys](operations.md#one-active-watcher-with-standbys)), and this ledger stays local all the same: a resume finishes only a run this instance interrupted, from a record it wrote itself, so a watcher that takes the lease over from another instance investigates that one's in-flight alert afresh, while a restart that takes it over from its own instance id keeps its interrupted runs resumable.

`closures` is the one where the reasoning had to be checked and not asserted. "What the desk did autonomously" sounds like exactly the sort of thing a desk-wide report should share, and "it is a per-instance fact" is a restatement, not an argument. What settles it is that the ledger is read in the quiet direction. The [morning digest](reporting.md#the-morning-digest) marks an entry `auto_closed` with its reason, and the briefing is told not to present those as waiting on a human. A closure record is therefore a way to make an alert look already handled. Kept local, it can only say that about alerts this instance really closed.

The cost is a number, not a risk. The [scorecard](reporting.md#the-scorecard)'s automation rate counts the whole desk's investigations against this instance's closures, so it understates automation in shared mode. That is the safe direction for that number, and it is stated here and not quietly corrected.

### The writer field

Every record now carries the `writer` that produced it, and exactly two readers check it before acting. Both are asking to do less work.

- Dedup's anchor will not borrow another instance's verdict. Borrowing means acknowledging an alert with no model call at all, so one planted document would turn a detection off silently. The permissive half of precedent-aware closure was cut in an earlier review for the same reason: one dismissal is too thin a precedent to lower a bar autonomously. Cross-instance suppression is that same bet with a cheaper forgery. The cost is real: two instances on one queue each pay for the first copy of a noisy detection. That is money, against silence. See [Near-duplicate suppression](autonomy.md#near-duplicate-suppression) for dedup itself.
- Resume will not finish a run it did not start. This makes its own docstring true: "finish the run this loop interrupted" is the premise, and delivering someone else's record would push a verdict this instance never reached. See [Resuming after a crash](operations.md#resuming-after-a-crash).

Analyst rulings looked like they needed a second look, and the piece I built for them is the one I am most glad the review took apart. Sharing turns "latest wins" into a way to cancel a ruling. A true-positive ruling blocks autonomous closure and blocks dedup from suppressing that detection again, and appending a later `false_positive` removes both. So I had the safety gates read every writer's latest ruling and take the one that blocked: you could correct yourself, and you could not correct someone else.

It read well and does not survive its own threat model. `writer` is a field in a document, and anything able to append the cancelling ruling is equally able to append it under the blocked writer's name, so the rule stopped nobody. What it did stop was a real analyst. Rulings arrive through whichever instance ran `--sync-feedback`, and an instance that sees another's correction first records nothing of its own, so a corrected ruling could leave the stale one blocking on one desk forever. A defense that binds only the honest party is worse than no defense, so it is gone. The ruling ledger's integrity rests where the rest of it does: on who may write to the index.

`wrote()` keeps its writer check, and the difference is the principle. There, an unrecognized writer makes this instance do more work (investigate rather than suppress, re-run rather than resume), so a wrong check costs money and not silence. Making `writer` authoritative instead of self-asserted is a cluster-side job: an ingest pipeline stamping it from the authenticated principal. That is where this goes if the trust boundary ever needs to be finer than the index.

The part that has to be said plainly is that `writer` is self-asserted. It separates honest instances from each other. It does not separate an attacker from the desk, because anything that can write to the memory index can write any writer it likes. The index's write ACL is the security boundary, and [deploy/RUNBOOK.md](../../deploy/RUNBOOK.md) says so in those words: a separate index from the results index, with write granted to the copilot instances and nothing else.

### Turning it on

There is one refusal in front of it. A non-empty local ledger beside an empty shared one stops the process, by ledger, naming the file. Starting anyway would discard every prior sighting and every analyst ruling the gates read. That would switch the safety net off in the quiet direction with one line in a unit file and nothing in the log to say so.

The rulings ledger is checked separately from the investigations ledger on purpose. A desk whose investigations migrated but whose rulings did not looks completely healthy, with full history and sensible reports, while the one gate that lets a human overrule autonomous closure quietly matches nothing.

Two commands make it operable:

- `soc-copilot --memory-status` answers the question a configuration file cannot, because a configuration file says what was asked for and not what happened. It names the index really reached, the ledgers really shared and this instance's writer id, and it lists every other instance writing to the same memory, with counts.
- `soc-copilot --migrate-memory [--dry-run]` imports a local history, idempotently. Document ids are derived from the ledger, the record, and which occurrence of that record it is, so a re-run after a partial failure reports what was already there instead of doubling the desk's memory. The occurrence counter is easy to leave out and wrong to. A content hash alone silently collapses two byte-identical lines into one document, changes how many records the desk has, and then reports the copy it dropped as "already present".

### Clock skew and storage details

One property is the price of the design and not a bug in it. Records are ordered by wall-clock timestamps from writers nobody sequences, and each instance re-reads only a window behind its own position. Two instances whose clocks are further apart than that window cannot see each other's writes at all, and nothing notices, because both desks look healthy and both report full counts.

The window is five minutes, far beyond what NTP-synced hosts drift. The re-read floor is also capped by the local clock, so one document stamped in the year 2035 cannot push it past every honest write that follows. `--memory-status` reports the measured skew, because the alternative to measuring it is a desk that is quietly half-blind.

Three details in the storage layer earned their comments the hard way:

- Elasticsearch's `date` type keeps milliseconds and nothing finer, which is the real resolution of every ordering decision shared memory makes. Two appends inside one millisecond were being ordered by a random document id, so "the latest ruling for this alert wins" would resolve two same-instant rulings by coin flip. Live appends now use a time-ordered id, and the migration steps its synthetic timestamps by a millisecond instead of by the smallest thing Python can represent.
- The `record` field is stored but not indexed. A record carries full alert and investigation dumps, and a dynamically mapped index hits the field-count limit and then starts rejecting writes, which makes a desk that stops remembering without saying so. Provisioning refuses an index mapped any other way, which is what one auto-created by a stray write looks like.
- A shared log verifies its prefix before splicing an append onto it, exactly as the JSONL log re-reads its last 64 bytes. The file checks bytes, and the index re-reads its last few minutes. A document arriving out of order bumps the generation and every derived structure rebuilds. That is why the query index needed no idea that shared memory exists: a late document is, to the index, the same event as a rewritten file.

### What the review found

The review confirmed twenty-one of thirty findings. The one I am gladest it took apart is something I built on purpose: the writer-keyed ruling rule, described in [The writer field](#the-writer-field).

The sharpest mechanical finding was that one document stamped in the future froze the entire ledger. The re-read floor was anchored on the highest write time the log had ever seen, so a single document dated 2035 pushed it past every honest write that followed. The re-read then returned only that document, which is exactly what a pure append looks like, so there was no error, no rebuild, and no end. The instance's own writes kept arriving and made it look healthy.

My first fix, capping the floor at the local clock, drew a second finding that was entirely right. An instance whose own clock is fast stamps and reads with the same fast clock, so both sides of the cap move together. That is a property to state and not a bug to patch: ordering across writers nobody sequences costs a window wider than the clock skew. The window went from one minute to five, the limit is written down, and `--memory-status` measures the skew instead of leaving it invisible.

Two more were memory quietly getting shorter:

- Elasticsearch answers a search whose shards partly failed with HTTP 200 and the hits it managed to collect, so a degraded cluster was becoming a shorter ledger with a green status code. A partial answer is now an error, the same as an outage.
- A log written to before it was read from anchored its first ever read on its own new record and fetched only the window around it. That permanently discarded everything older, behind a healthy-looking view of the recent tail.

The guards were half-built in ways I had not seen:

- The cold-start refusal asked whether shared memory was empty, which only protects the first desk to join. The second analyst to flip the switch finds someone else's records, sails past, and abandons their own rulings. It now asks whether shared memory holds anything this instance wrote.
- Its mirror image was missing entirely. `jsonl` is the default, so losing a line of configuration silently swaps a shared desk's memory for stale local files, which is the easier accident of the two. A marker file now refuses that too.
- A container gets a fresh random hostname on every recreate, which with hostname-derived identity made every redeploy a stranger to its own history.

One finding was mine and older than this work. `prior_sightings` kept the first record per alert while `latest_record` kept the last, so an alert investigated twice reported a verdict the desk had since revised. The auto-close block fires exactly when a sighting's ruling differs from its verdict, so a stale verdict that happened to agree with the analyst silenced the block. Both readers now answer "last one wins".

The rest were the cost of a distributed ledger being real:

- My own optimistic splice of each new record onto the local view made a concurrent write sort before it. That is a reorder and not an append, and it cost the query index a full O(history) rebuild on most reads of a two-writer desk. The verifier that confirmed it also caught that my fix threw away the read cursor along with the stale view, trading a local rebuild for a full re-materialize over the network.
- Migration paid an index refresh per document (hours for a large history), wrote backdated records no running tail could ever see, and reported every record as new on a dry run.
- The fake Elasticsearch was more forgiving than the real one in the two places that mattered most. It ignored the request's `sort` while the entire cursor rests on that ordering, and it accepted a filter shape a real cluster would reject. It now refuses both. It also holds unrefreshed writes back, so `refresh=wait_for` is tested by what it buys and not by the string in a URL.

## History rotation

The runbook documented rotation from the day the store existed: *stop the service, move `data/history/*.jsonl` to an archive, start.* That is correct, and it is a trap, because the five files are not symmetric and moving them together quietly disarms two safety gates. `soc-copilot --rotate-history [DAYS]` makes the operation first-class.

The motivation is retention, and size has nothing to do with it. After the index work the store parses appends in well under a millisecond at 100k records, so nothing here is a performance fix. What forces the issue is that an investigation record contains usernames, mailbox addresses, hostnames and source IPs, and an organization with a retention policy needs to age that out on a schedule and not by hand at 2am.

### How it works

Nothing is deleted. Rotation splits each file at the cutoff, writes the old part to a timestamped archive under the history root, and rewrites the recent part in place. The archive is fully written and fsynced before any live file is touched, and each live file is replaced by an atomic `os.replace`, so a crash at any point leaves either the original or the complete new one.

Records whose age cannot be established are kept and never archived. That covers malformed lines and records from before `investigated_at` existed, because aging a record out requires knowing it is old.

### The asymmetry, built backwards

The asymmetry was the point of the design, and the review proved I had built it backwards. `dispositions.jsonl` (analyst rulings) and `created_alerts.jsonl` (the TheHive provenance ledger) are held back by default, because losing them fails unsafe: a lost ruling makes the desk more willing to close what a human already called real. That much was right.

What was wrong is that holding them back protected nothing. The overturn gate in `closure.py` never reads `dispositions.jsonl`. It reads `investigation.prior_sightings`, and `history.prior_sightings` builds those by walking the investigations index and only then joining the ruling on. Archive the investigation row and the carefully retained ruling has nothing to attach to, so the sighting simply never exists.

Three lenses found it independently, and it reproduced end to end on the documented default invocation. A ruled true-positive precedent went from `analyst ruling on A-100 overturned the copilot's false_positive … human review required` (blocked) to `high-confidence false positive with no escalation` (auto-closed). The command was printing a warning that the gate had been preserved by the very run that disarmed it.

The fix is to pin any investigation row whose alert carries a ruling. Pinned rows are retained regardless of age and counted separately in the report. That restores both that gate and dedup's fingerprint-overturn block, since it resolves rulings through the same index. See [Hardening autonomous closure](safety.md#hardening-autonomous-closure) for the gate itself.

### Other findings

Four more confirmed findings were each a different way for a data-moving command to lose data quietly:

- A torn final line got a newline. A file whose last line has no terminator is a writer interrupted mid-append. The store's reader consumes whole lines only and ignores the remnant until the writer finishes it. Rotation read with `splitlines()`, which erases the distinction, and wrote the fragment back terminated. That turned a self-healing state into a permanent `JSONDecodeError` for the whole store. The payload is now handled as bytes and the torn tail goes back exactly as found.
- `errors="replace"` corrupted retained records. Decoding a non-UTF-8 byte and writing the result back substitutes U+FFFD permanently, in a retained record, while the command reports that nothing was deleted. Bytes are never re-encoded now.
- Two rotations in the same second shared an archive directory, and the second opened every archive file in `"w"` mode. That permanently deleted records the first had already moved out of the live file. The one operation that promises nothing is deleted was the one that could delete without a trace.
- The primary file was found by a hardcoded name. `HISTORY_PATH` is env-overridable, and with a custom name the PII-heaviest file in the store was silently skipped while the command reported success.

Two claims were simply false:

- The failure message told the operator no live file had been replaced. A failure on the second of three replaces leaves the first already rotated, so that advice would have steered them to delete the archive holding the only surviving copy.
- The 90-day default was justified as "well past every window anything in this repo reads", which is wrong in the way that matters. `build_scorecard` takes no window at all and `prior_sightings` applies no age filter, so both read the entire store. What bounds the damage is the pin and not the number, and the comment now says so.

## Inventory proposals

`data/asset_context.json` is this project's trust anchor. Alert content is attacker-influenced, so a prose claim of legitimacy inside a log proves nothing. The same claim in the inventory is trusted by provenance, because the operator wrote it. That single asymmetry is the only reason the model is allowed to cite "this is sanctioned infrastructure" at all (see [The environment inventory](grounding.md#the-environment-inventory)). The file's own header states the other half of the contract: *the model may cite them but can never add to them*, and *a stale entry that blesses a decommissioned scanner is an attacker's best friend*.

So `soc-copilot --propose-inventory [DAYS]` is built to keep that contract and not route around it. It mines the store for entities that keep turning up in alerts a human closed as false positives, and prints them as proposals with their evidence. It writes nothing, and there is no write path to break: `propose_entries` is a pure function over the store and a loaded inventory dict.

### Three refusals

Only analyst rulings are evidence, never the copilot's own verdicts. This is a stricter bar than any other report here, and the reason is circularity. Elsewhere a copilot verdict is an opinion the operator weighs. Here it would become an inventory entry, and the inventory is the one source the model may cite as authoritative about legitimacy. Learning from its own output would let the desk talk itself into trusting an asset and then cite that trust back at itself. A human closing the alert is the only thing that breaks the loop. It has a pleasant side effect: since every counted alert is one a human ruled on, the injection gate every other module needs explicitly is already implied.

The copilot proposes the entity and the evidence, and the operator writes the claim. `role` is emitted as a `TODO` on purpose, because the role is the trust assertion. "authorized vulnerability scanner" is the sentence a future investigation will cite when it decides an authentication burst is routine, and nothing in the desk's record establishes it. What the record does establish is that this identifier recurred in alerts humans dismissed, under these detections, with these closing notes. That is evidence for a decision, not the decision. The report says so where an operator would otherwise reach for copy-paste: `Paste-ready? No — deliberately.`

Recurrence has to be recurrence. Three sightings inside one burst is one event seen three times, so the sightings must span separate days.

### What the review found

The review confirmed eighteen of twenty findings. The one that stings is that I repeated a mistake its own predecessor had taught me. The headline of the [detection tuning report](reporting.md#the-detection-tuning-report) review was that skipping dedup-suppressed records before reading their analyst ruling made the loudest fact in the store invisible to a safety gate. I wrote the same `continue` here, in the same position, in a module whose output feeds the trust anchor. An analyst who worked the suppressed copy of an alert and confirmed a compromise was ignored, and the desk cheerfully proposed the compromised host as sanctioned. Four lenses found it. I had found it myself an hour earlier while probing the module, which is the only redeeming detail. Suppressed duplicates now contribute their ruling and their reach, and only their sighting is dropped.

Two more were mine to have caught:

- The scope line counted every dismissal in the store while announcing a window beside it, so `--propose-inventory 30` reported the all-time number under a thirty-day heading.
- A value repeated inside one alert's indicator list counted as two sightings. That halved the recurrence floor and handed anyone who can repeat an indicator control over how fast their host "recurs".

Two were sharper than that:

- The entity scan read only the flattened `host` field while `assets.match_assets` reads `source_host` and `destination_host` too. The disqualifier was blind to entities an inventory entry would match, which is the direction that matters.
- An entity already in the inventory and since confirmed in a true positive was reported under a reassuring "already in the inventory" line. That is precisely the stale entry the file's header calls an attacker's best friend, filed as good news. It now has its own `STALE ENTRIES` section telling the operator to re-read the entry before the next alert cites it.

The last one had to stop being a coincidence. The renderer interpolated alert titles, analyst notes and hostnames into newline-joined text. It was the third module in three increments to ship that hole, this time written after I had already built `soc_copilot/textsafe.py` for exactly it. Four lenses reproduced a forged `CANDIDATE` row carrying an invented analyst note that asserted the very trust claim the inventory exists to hold. Three occurrences is not an accident, so the fix is structural and not local:

- Identifiers that are not a single printable line are dropped and not normalized. A hostname containing a newline is not a hostname, and an inventory key derived from one would match nothing while reading like one that would.
- Prose is flattened where it is collected, and lines are guarded where they are emitted.
- `tests/test_textsafe.py` now fails CI if any module in the package grows a `render_*` function without routing through the helper or declaring why it is exempt.

Adopting the helper in `scorecard.py` also found the last piece: `sanitize_lines` had been collapsing whitespace runs, which silently destroyed that report's aligned columns. The security property is that content cannot break the line, and tidy spacing is not part of it, so the two jobs are now separate functions.
