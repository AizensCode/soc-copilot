[Documentation index](../README.md)

# Running unattended

How the `--watch` loop is kept dull under stress when nobody is watching: its retry and failure behavior, the dead-man's switch, logging, finishing a run that a crash interrupted, and one active watcher with standbys that take over when it fails.

- [Robustness of the watch loop](#robustness-of-the-watch-loop)
- [The dead-man's switch](#the-dead-mans-switch)
- [Structured logging and the heartbeat](#structured-logging-and-the-heartbeat)
- [Resuming after a crash](#resuming-after-a-crash)
- [One active watcher, with standbys](#one-active-watcher-with-standbys)

## Robustness of the watch loop

`--watch` is the mode that runs with nobody watching, which makes its failure modes the ones least likely to be noticed and most likely to matter. The theme of this section is that the loop should be dull under stress. It covers a testable seam, one retry policy, a never-fatal contract, closures that can be revoked, a history cache that stops re-reading itself, indexes over the memory, and a clean drain on stop.

### A testable seam

The per-alert body came out of `_run_watch` into `_work_alert`, and the poll cycle into `_watch_once`. The extraction preserves behavior on purpose. The ordering contract the closure log depends on (push, status, record, seen, case/notify) is now pinned by tests, where the earlier fix had to be justified by review-verified reading. `tests/test_watch.py` holds it against fakes:

- a failed push leaves no phantom closure
- a crash between the status write and the record undercounts automation instead of overcounting it
- an auto-closed alert is offered to neither the case nor the notify policy
- one failing alert does not kill the cycle

The fakes themselves are held to a standard, because a dishonest fake is worse than none. `_FakeSource.fetch_alert_hits` originally returned every hit regardless of the `status` argument. That hid the loop's most load-bearing semantic: acknowledgement (not the in-memory `seen` set) is what keeps a worked alert out of the next cycle. A reviewer reading that fake concluded the loop reworks alerts it does not. The fake now filters on status the way the real source filters on `kibana.alert.workflow_status`, and a test drives two consecutive cycles with a fresh `seen` set each time to prove the alert is worked exactly once.

### One outbound-HTTP policy

Elastic, TheHive and the webhook each hand-rolled the same client handling with no retry anywhere, so every transient blip was expensive. A refused connection during an Elastic push costs a full re-investigation, even though the model call is the part that already succeeded.

For soc-copilot's own HTTP clients, `soc_copilot/httpio.py` is now the only answer to "how does this project retry?": one retry after a short fixed backoff. It is bounded by design, because an outage is the poll loop's problem. The rules:

- A connect failure always retries, since the request never reached the server and replaying it cannot double-apply anything.
- Anything that may have reached the server (429/502/503/504, a read timeout) retries only where the call site declared the request `replayable`.

That flag is named for what it asserts. Searches and fixed-value updates are replayable. Indexing a fresh `_doc` and creating a TheHive alert are not. The webhook page is not idempotent but is marked replayable anyway, because a duplicate page is an apology and a lost 03:00 page is the reason the channel exists.

Claude calls go through the Anthropic SDK, which keeps its own retries, two per call, and `soc_copilot/claude_client.py` bounds them. anthropic 2.17.0 waits as long as a Retry-After header asks, up to 4,294,967 seconds, outside the request timeout, so one long value could stall a watch cycle for weeks. Every client now comes from that module and waits at most 60 seconds before a retry, the threshold 0.96.0 used, so a call spends at most two minutes waiting on top of its read timeouts. The cap overrides a private SDK method, so its test drives the SDK's real retry loop through a mock transport and fails if an update renames the method.

### The never-fatal contract

`--case` is documented as surviving a TheHive outage. But an outage is a refused connection, not a status code, and `TheHiveClient` only translated `HTTPStatusError` into the `RuntimeError` its callers catch. A raw `httpx.ConnectError` sailed straight past `_maybe_open_case`'s `except RuntimeError` and aborted the alert at step 5. That happened after the alert had been acknowledged in Elastic and added to `seen`, so it could never come back, and it took the escalation page down with it under a log line that promised a retry.

The channel now turns every HTTP failure it can translate into a `RuntimeError`, status and transport alike, the way `notify.py` already did, and the callers show its text. Some failures still get out as another class: a 2xx that is not JSON or not the shape the code reads, an error answer whose text cannot be decoded, a port outside 0 to 65535 (which arrives as an ExceptionGroup), and a URL httpx cannot parse. So every never-fatal caller also catches any other exception and names only its class, because the text of an error that is not ours may quote the URL. An adversarial review caught this and got it half wrong in a useful way: it blamed the webhook channel, which was already correct, and only the parenthetical about case creation survived verification.

### Closures that stop standing

A suppressed duplicate is closed on its anchor's conclusion, never its own, so the anchor is where that justification can be revoked. Supersession keyed on `alert_id` alone, which meant overturning an anchor left every copy still counted as automation, with a closure reason the analyst had just invalidated. The scorecard now follows `duplicate_of` back to the anchor when deciding whether a closure still stands.

This matters because the digest reads that judgment. Each in-window entry is now flagged `auto_closed` (with its `closure_reason`), and the narrator is told those alerts are waiting on nobody. Without the fix, a digest could have narrated a copy of a detection an analyst had just confirmed as a real intrusion as work the desk finished by itself. For the scorecard and digest themselves, see [The scorecard](reporting.md#the-scorecard) and [The morning digest](reporting.md#the-morning-digest).

### The history cache stops re-reading itself

The history cache keyed on `(mtime, size)`, and the watch loop's last act on every alert is to append a record. So every alert invalidated the cache and re-parsed the entire history. The docstring claimed the cache was "the summary index that keeps a long-running watch from re-parsing its whole history", and it was doing the opposite. Measured at 50k records (72MB), parsing cost 556ms per alert. Reads are now append-aware: the cache tracks a byte offset and parses only what arrived since it last looked, which drops that term to 0.29ms.

The honest arithmetic at the time was 7x end to end, not the roughly 2000x the parse numbers suggest. The readers that walked every record were still O(history) and dominated what was left (`correlate` 61ms, `prior_sightings` 17ms, dedup's anchor scan 15ms). Those readers have since gotten their indexes (see [The history indexes](#the-history-indexes)). The cache's own job was only to stop the desk re-reading its own file.

Splicing new bytes onto an already-parsed prefix assumes the prefix has not changed. So the cache re-verifies the last bytes it consumed before trusting them, resets on a changed inode, and never parses past the final newline (a torn half-written line is invisible until its writer finishes). That prefix check turned out to subsume the truncation guard entirely. Mutation testing proved the explicit size comparison was dead code no test could distinguish, so it is gone.

The review caught a genuine regression in this one, and it is worth recording because the fix was one line and the bug was severe. Committing the new file state before parsing meant a single malformed line advanced the cache past a parse that never happened. The next read took the fast path and returned a silently truncated history instead of failing. A lost analyst ruling reading as "never overturned" is far worse than a loud error. State is now committed only after the parse succeeds, and two tests pin that a corrupt line fails identically on every call and never reports an empty store.

### The history indexes

The store now keeps posting lists over its records:

- IOC to rows
- host to rows
- IPv4 /24 to rows (correlate's `related_ip` signal needs neighbors, not equality)
- alert_id to rows
- a time array for dedup's window, bisected over the cumulative max of `investigated_at` so a clock step backwards can never hide a record before the window's start

The design rule that keeps this safe is that indexes only preselect candidate rows, and every reader re-applies its original per-record predicates. An index bug can therefore make a query incomplete, which is exactly what `tests/test_history_index.py` hunts. It holds indexed and brute-force full-scan results equal over randomized stores that mix well-formed records, raw pre-field lines, duplicates, clock steps and missing keys, then re-checks after appends, file replacement and truncation.

Maintenance rides the cache's own discipline: the cache announces a rebuild via a generation counter, and the index re-indexes only the appended tail otherwise. Fingerprints get the same treatment. Dedup memoizes each record's fingerprint on the index (a record's fingerprint never changes, and the memo dies with the generation), so the anchor scan stops re-fingerprinting the same day's tail on every alert.

Measured at 50k records against the pre-index commit on identical data:

| Reader | Before | After |
| --- | --- | --- |
| `prior_sightings` | 19ms | 0.08ms |
| `find_anchor` | 16ms | 0.2ms |
| `correlate` | 51 to 69ms | 9 to 11ms |

Correlate's residual is stated plainly: it is O(candidate rows), and the benchmark deliberately packs 2,000 IPs into eight /24s so thousands of rows qualify. A sparser environment pays proportionally less, and a denser one more. The index itself costs about 330 to 350ms to build once per process at that size. The review made that number honest: the first draft said about 150ms, which was the one figure the bench script never measured, and it was 2x off.

The adversarial review confirmed fourteen findings on the first draft, and the pattern is the lesson: every serious one lived exactly where the design rule was bent.

- The /24 check was the one predicate that got reimplemented instead of preselected, and its replacement quietly narrowed the input domain. `ipaddress.ip_address()` accepts integers, so a hand-imported record carrying a JSON-number IOC either vanished from correlate's candidates (the incompleteness the rule forbids) or crashed correlate outright on records the original scan handled. Verifiers reproduced both end to end.
- The string-only alert-id index broke a dict-lookup join the same way. An analyst overturn recorded against a numeric id silently stopped blocking suppression, which is a dedup-safety hole.
- The test tier had its own catches. The fingerprint memo's death on rotation was pinned by no test (deleting the clear passed the whole suite). A `/16`-widened network check was invisible because every test IP had a zero third octet. The anchor equivalence loop `break`-ed after one probe. Nothing asserted the equivalence ever matched anything at all.

All fixed and mutation-verified. The predicate domains are now exactly the readers', and the generator writes the awkward shapes.

### Stopping is a drain

`systemctl stop` and `docker stop` both deliver SIGTERM, and this used to cut down whatever alert was mid-investigation. That was safe by write ordering but wasteful, since the model call was already spent and the verdict discarded. The watch loop now drains:

- the alert in flight finishes (pushed, acknowledged, recorded)
- nothing new starts: the drain point sits between alerts, the poll sleep is interruptible so a stop never waits out the interval, and a stop that lands before a cycle skips even the Elastic fetch
- the process exits 0, which a supervisor reads as a stop and not a failure to restart
- a second signal stops immediately

The review took this one apart in four useful ways, three of them my own overclaiming.

- "120 seconds covers one alert's worst case" was false by 5 to 15x. The Anthropic client is built on the SDK defaults, a 600-second read timeout with 2 retries, and the agentic loop allows 15 iterations, so a single stalled call outlasts any sane grace. There is no bounded worst case to size against. The four places that claimed one now say what is true: 120s comfortably covers a typical alert (about 48s in this repo's own recorded agentic telemetry), and when the grace expires SIGKILL lands and the original write-ordering fallback carries it.
- The immediate-exit path told systemd the wrong thing. It called `os._exit(143)`, an exit code, which systemd classifies as a failure. An operator's force-stop would have left the unit failed or, outside a stop job, restarted the process they had just killed. It now dies by the signal (`SIG_DFL` then re-raise), which a supervisor already counts as a clean stop. The docstring's claim that "dashboards read both shapes alike" became true instead of aspirational.
- "Send it again" was not reachable the obvious way. Re-running `systemctl stop` sends no second signal, because the request merges into the pending stop job. The runbook (see the [runbook](../../deploy/RUNBOOK.md)) now names `systemctl kill` for systemd and a repeated `docker stop` for Docker, and the log line says so too.
- The claim that a handler bug "can never kill the test runner" was wrong. The test patched the exit only after the first signal, so a branch-swap mutant killed pytest outright. It proved itself the moment the die-by-signal fix landed: my own test run was terminated by my own handler. The death is a patchable seam now, the neutralization happens before any signal, and SIGUSR1 gets a benign disposition first, so those mutants fail as assertions and not as a dead runner.

One more catch was pure test design. The watchdog bypass `if stop is not None and stop.is_set()` could be mutated to `if stop is not None`, silently disarming the entire dead-man's switch, and the whole suite stayed green. Every existing wiring test passed `stop=None`, a shape production never runs. The drain point, the signal handler, the death seam, the interruptible sleep, the feedback-sync guard and the shipped grace values are all pinned now. The drain itself was verified on a real process: one SIGTERM lets the in-flight work finish and exits 0, and two produce wait status `-15`, death by SIGTERM, which a shell reports as 143.

### A systemd bug found by the platform's own validator

Running `systemd-analyze verify` on the unit, which I should have done when I shipped it, found a bug that had been there since the unit was written. It reported `Unknown key name 'StartLimitIntervalSec' in section 'Service', ignoring`. systemd reads that key only in `[Unit]`. In `[Service]` it is silently discarded, while its sibling `StartLimitBurst` is still accepted there for backward compatibility, which is what made the mistake invisible.

Discarded, the interval fell back to systemd's 10-second default. Since `RestartSec=60` spaces restarts a minute apart, ten starts inside ten seconds can never happen, so the start limit could never trip. The runbook's promise that a hard-broken config becomes a visibly failed unit instead of an infinite flap was false for as long as it had been written down. Both keys now live in `[Unit]`, and a test pins their placement. The review agents read the code, but only the platform's own validator knew what systemd would ignore.

Every fix in this section is mutation-verified: reverting each one turns a specific test red.

## The dead-man's switch

The watch loop's failure modes were the least likely to be noticed, because it is the mode that runs with nobody watching. An expired Anthropic key made every alert raise, the per-alert catch printed "FAILED (will retry next cycle)" to a terminal nobody reads, and the loop looked alive forever while doing no work. The webhook channel existed for exactly this shape of news and was never told.

### The judgment

`soc_copilot/watchdog.py` is the judgment, pure and pinned by tests. Every cycle reports what it accomplished (`worked`, `borrowed`, `failed` or `crashed`), and a desk that stops completing work escalates in two stages:

- It pages once per outage after 3 consecutive sick cycles. A latch is re-armed only by a real recovery, so a dead desk never becomes a pager storm.
- It exits non-zero after 30, so a supervisor can restart the process with fresh config.

Health pages fire whenever `WEBHOOK_URL` is configured, deliberately not gated on `--notify`. That flag gates per-alert noise, and the desk reporting itself down is the one message the channel exists for.

### What the review found

The adversarial review earned its keep here more than anywhere yet. Three of its findings were the feature failing its own one-line promise, "never silently dead".

- The page would never have arrived. The health payload had no top-level `text` key, which is the webhook channel's own rendering contract, and Slack and Mattermost reject such a payload with HTTP 400. In the documented deployment the switch's page would have been rejected, caught, and degraded to a line printed to the same unread terminal it exists to escape. My test had pinned the broken shape as correct.
- The switch could kill the loop it guards. `httpx.InvalidURL` (a typo'd `WEBHOOK_URL`, dormant because startup only checked truthiness) is not an `httpx.HTTPError`. It walked past the `RuntimeError`-only catch and crashed the entire watch process at the exact moment it first tried to page. The pager now catches everything, since it is the best-effort path of last resort, and the URL is validated at startup.
- A repeating benign family could mask a dead pipeline. Dedup-suppressed duplicates complete without a model call but counted as `worked`, so with the model down, one suppressed duplicate per cycle kept the desk formally healthy for as long as duplicates arrived. Borrowed conclusions are now counted separately and prove nothing about the pipeline.

A fourth finding reshaped the exit semantics. A single poisoned alert on an otherwise quiet night is indistinguishable from a total outage by counts alone (worked=0, failed=1, every cycle). Exiting over it would let one malformed record take down a desk that could work everything else, which inverts the containment promise the per-alert catch makes. The watchdog now distinguishes systemic sickness (a crashed cycle in the streak, or more than one distinct alert failing) from a lone stuck record. The lone record pages once, because the queue is stuck and a human should ack it, but it never kills the process.

### How the wiring is tested

The wiring is held to the same standard as the judgment. The supervised cycle is its own tested seam: a failed fetch must reach the watchdog as a crashed report, and the shell must act on the verdict, and both mutants that break this turn tests red. The production thresholds (3 and 30) are pinned so a mutant disabling paging cannot ship green. Ctrl+C was fixed along the way: on Python 3.12 the old `KeyboardInterrupt` handler was dead code inside `asyncio.run`, so the goodbye now lives at the CLI boundary where the exception arrives.

## Structured logging and the heartbeat

The CLI narrated through 62 `print()` calls and zero `logging` imports. That is fine for a human at a terminal and useless for the deployment the watch loop and the [dead-man's switch](#the-dead-mans-switch) were built for, where stdout is captured by journald or Docker and read back during an incident. The conversion (`soc_copilot/logsetup.py`) kept the property that made the prints defensible: the CLI shell is the only narrator. Library modules still compute, raise or return. Logging is configured in exactly one place (`cli()`), and there is deliberately no logging sprinkled through the library. The lease (`soc_copilot/lease.py`) has no logger of its own either: it speaks through the shell's voice, a callable the shell hands it, because its renewer thread has to be heard while the watch loop is hung.

### What the prints could never do

- A level. Progress is INFO, degraded-but-continuing is WARNING, and a failed alert or cycle is ERROR. So `journalctl -p warning -u soc-copilot-watch` shows an unattended night's problems without its progress.
- A machine format. `LOG_FORMAT=json` in `.env` emits one `{"ts","level","msg","alert_id"}` object per line for a log shipper. `json.dumps` escapes newlines, so the multi-line telemetry block cannot tear the stream and every line parses.
- A correlation id. Everything logged while one alert is being worked carries that alert's id, riding a `ContextVar` instead of threading a parameter through every helper. `jq 'select(.alert_id=="X")'` replays one alert's whole story out of an interleaved night.

### Two boundaries

A command's product (the investigation JSON, the scorecard, the digest) stays `print()` on stdout, and narration goes to stderr. So `soc-copilot alert.json | jq .verdict` works, while journald and docker capture both streams the same as before. And text mode (the default) formats a record as exactly the message, with no timestamp prefix. journald and Docker already stamp every line, and double timestamps are how logs become unreadable. The timestamp lives in the JSON format, where it is a field.

### The heartbeat

The same change gave the dead-man's switch a pulse. The page (at 3 sick cycles) and the exit (at 30) each announce themselves, but the 26 cycles between used to pass in silence. An operator reading the log mid-outage had per-cycle FAILED lines and no way to know how deep into the countdown the desk was, or whether the streak could even end in an exit.

Every actionless sick cycle now logs where the streak stands and which kind of sick it is: `systemic — exits for a supervisor restart at 30`, or `confined to ALRT-X — pages then holds; a lone failing alert never exits the desk`. Recovery is announced at the same WARNING level the sickness was, so a level-filtered view that saw the outage start also sees it end.

### What the review found

The review's headline catch was the `journalctl -p warning` filter from the list of levels, as an earlier draft described it. The docs promised `journalctl -p warning` as the problems-only view, but a Python log level is an in-process fact. journald stamps every captured stream line at the unit's default priority (info), so the documented filter would have returned zero application lines, and an operator mid-incident would have read an empty problems view as a quiet night.

The level now travels. When stderr is the journal socket (systemd's `$JOURNAL_STREAM`, verified against `fstat` so a terminal or `docker logs` never sees the tokens), every line gets the sd-daemon `<N>` priority prefix, which journald strips and records as the real per-line priority.

The same review also caught four smaller things:

- The health page over-promised "will exit for a supervisor restart" on a confined lone-alert streak that, by the watchdog's own design, never exits. The page now says the process stays up and names the stuck alert.
- The heartbeat called an already-fired page "pages at 3". It now says "paged at 3".
- A `python -m` invocation would have silently binned all INFO narration. The narrator logger is now pinned by name, not `__name__`.
- Two runbook rows still directed operators to stdout for causes this change had moved to stderr.

## Resuming after a crash

Acknowledgement in Elastic is the copilot's real dedupe: a worked alert leaves the `status:open` query, so the next poll never sees it. The watch loop's in-memory `seen` set is only a second guard for the sliver of time before a status write is visible, and it dies with the process. That left one durable gap, and it was the expensive one.

### The gap

`_work_alert` writes in a deliberate order, and the history record is written inside the investigate call, before any Elastic write. So a crash, a SIGKILL after the drain grace expires, or the watchdog's own `exit(2)` can land after the model was paid for and before the alert was acknowledged. The alert is still open and the verdict is already on disk. The next start re-fetched it and bought the same conclusion a second time. If the push had landed, it also indexed a second results row that double-counted that investigation's cost in every dashboard.

### Why not a persistent blacklist

The fix is deliberately not a persistent blacklist. "Never work an alert_id twice" would trade a costly failure for a silent one. The copilot would skip the alert without acknowledging it, so nothing would ever move it out of `status:open`. It would be re-fetched and re-skipped every poll for as long as it stayed among the ten most recent open alerts, then age out of the query and sit open in Elastic forever, worked by nobody. The desk would report itself healthy the whole time, because a cycle that skips every alert records no failures, and the watchdog counts a cycle with nothing completed and nothing failed as a quiet queue.

I wrote the opposite in the first draft of this section: that the blacklist would starve the queue into a watchdog restart loop. I checked it against `CycleReport.sick` before the review did. It requires `failed > 0`, so the restart loop does not exist. The real failure mode is quieter and worse. A duplicate investigation at least announces itself in the cost telemetry, while an alert nobody worked and nobody was told about does not.

What an interrupted run needs is to be finished, not suppressed: replay the Elastic writes it never delivered, using the conclusion already on disk, and let the alert leave the queue the normal way.

### A completion, with every gate failing toward a fresh investigation

`soc_copilot/resume.py` is a completion and not a suppression. Every gate fails toward a fresh investigation, because the two mistakes are not symmetric. Refusing to resume costs one model call. Resuming when it should not have answers an analyst's deliberate re-open with a stale verdict.

The main gate is a progress ledger. The loop writes `started` before it commits to an alert and `completed` once every effect has landed. Only an alert whose latest entry is `started` is resumed, and only from the record that same attempt wrote. That is the durable twin of the in-memory `seen` set, which the roadmap item (see [the roadmap](../roadmap.md)) was asking for, and it makes "this run was interrupted" a recorded fact instead of an inference.

The first version did infer it, from "there is a recent record and the alert is still open", and that inference was false in two directions the review found and reproduced. A one-shot `--from-elastic` run records investigations without ever touching alert status, so the service would later commit that dry run's verdicts and log a crash that never happened. And a completed alert that an analyst re-opens looks identical to one that never finished. The second is the one that mattered (see the review findings below).

A claim on its own turned out not to be enough. A `started` with no `completed` proves an attempt was interrupted. It does not prove that attempt got as far as recording, and when it dies first, the latest record is an older one. Both cases above came back through that gap. An analyst re-opens a worked alert, the fresh look claims it and fails before recording, and the next cycle resumed the original verdict. A dry run records, the loop claims the alert and fails the same way, and the next cycle resumed the dry run's verdict. Both reproduced. So every attempt now carries an id, written on its `started` entry and on the record its investigation writes, and a resume needs the latest claim and the latest record to carry the same one. A resume claims the alert again under the interrupted attempt's id, so a crash in the middle of a resume is still resumable. Lines written before attempt ids existed match nothing, which costs one extra investigation for each alert that was interrupted before the upgrade.

Leasing added a third entry, `lost`, and the tenure rule that writes it (see [One active watcher, with standbys](#one-active-watcher-with-standbys)). A watcher's ledger is its own, and it may hold interrupted runs. While the watcher stood by, another one may have worked the queue and finished those alerts, and an analyst may since have re-opened one, so resuming it would answer the re-open with a stale verdict. So before a standby writes the lease under its own name, by creating it or by taking it over from a holder other than its own instance id (a holder it cannot read included), it appends `lost` for every alert whose latest entry is `started`. A `lost` ends a claim the way `completed` does, and any of those alerts that is still open gets a fresh investigation. If the appends fail, the standby does not take the lease. It counts the failure in its health report and tries again at its next read. Marking runs lost and then losing the race for the lease costs nothing but those fresh investigations.

A takeover from this instance's own id skips the rule. The lease names this instance only after one of its processes wrote it, and that process applied the rule before its first write, or itself took the lease over from this instance's id. So nobody else has held the lease since the rule last ran, and the interrupted runs left in the ledger are this instance's own to finish, which is how a lone watcher restarted after a crash still resumes. Running the rule before the write is what makes that true. Run after it, a process that died between its takeover and the rule would leave the lease naming this instance with the rule never applied, and the next restart would skip it.

On top of the ledger sit these gates:

- Only within `RESUME_WINDOW_MINUTES` (default 30, `0` disables it). This bounds how stale a delivered conclusion may be. It cannot tell a crash from a re-open, and leaning on it for that was the original mistake.
- Never once an analyst has ruled on it. A human touching the record is exactly the signal that their judgment, and no longer the interrupted machine's, is what matters now, even seconds later and even when they agreed.
- Never a suppressed record. A `duplicate_of` record is a pointer to an anchor, not a conclusion this copilot reached. Replaying it would re-borrow the anchor's verdict while skipping every gate dedup applies to that borrow, above all the fingerprint-overturn block.
- Never a record that will not reconstruct into the `Investigation` that produced it, and never one whose investigation names a different alert.
- Never against a stepped clock. A record stamped ahead of `now` (beyond a 60s skew tolerance) means the clock moved, and no run just finished.

One thing is deliberately not frozen. The conclusion is the crashed run's, but its `prior_sightings` are recomputed at delivery time, because `should_auto_close` reads the analyst-overturn signal off them, and a snapshot taken before the outage cannot carry a ruling that arrived during it.

### Details that carry more weight than their size

A resume writes no new history record. The record already exists, and appending another would double-count that investigation's cost and duration in the digest, the scorecard and every eval that reads the store. The log line is the resume's only trace, which is the honest amount, because nothing new was concluded.

The push is guarded by a single existence search, because `/_doc` mints a new id per call and an unconditional re-push would index a second row for one investigation. That search runs only on the resume path. Asking it per alert would add a round trip to every investigation to answer a question only an interrupted run can raise. It would also silently dedupe genuine re-investigations, which are supposed to produce several rows so `annotate_disposition` can show which of the copilot's attempts the analyst agreed with.

The watchdog counts resumes as `resumed`, never as `worked`, the same treatment dedup-borrowed conclusions get and for the same reason. A resume proves the Elastic writes work and says nothing about the model pipeline. Resumes also cluster in exactly the first cycle after a crash-restart, which is the worst possible moment to report health the desk has not yet demonstrated.

### What the review found

The adversarial review confirmed eight findings, and the three that mattered all attacked the same thing: I had asserted a safety property instead of establishing one.

The first was the docstring's claim that `steps 3–5 cannot have run in a resumable state — if step 2 had completed, the alert would not be in the open queue.` That inverts the implication. Step 2 completing means the alert left the queue then, not that it cannot be back in it now, and any `workflow_status` reset puts a fully worked alert right back. The reproduction was ugly: a resume undid an analyst's re-open, opened a second TheHive case, paged twice and appended a duplicate closure record. Three lenses found it independently, and my own test encoded the same false premise in its docstring. The progress ledger exists because of that finding.

The second was subtler and worse in a quieter way. A resumed `Investigation` is replayed verbatim, including its `prior_sightings`, the snapshot `should_auto_close` reads the analyst-overturn signal from. That snapshot is taken inside the interrupted investigate call, so it structurally cannot carry a ruling that arrived during the outage. The watch loop syncs dispositions before its first poll, so the copilot would hold the analyst's correction in hand and auto-close on the verdict they had just rejected. The reviewer noted this is structurally the same bug `dedup.py`'s docstring already records as a prior review catch ("without this the closure gate is VACUOUS on the whole dedup path"), reintroduced on a new path. The same replay let a suppressed record resume, re-borrowing an anchor's verdict while skipping the fingerprint-overturn block that `try_suppress` would have applied at that very instant. My test `test_a_suppressed_record_is_resumable` had pinned that as intended. It is now `test_a_suppressed_record_is_never_resumed`.

Third, the existence check I added to avoid double-counting cost was wrong in both directions. It asked "does this alert have any results doc?" while the caller needed "did this run already push?" Those are the same question only for an alert investigated exactly once. On a re-investigated alert it would match a day-old row, skip the push, and acknowledge the alert out of the queue with the new verdict never reaching the index. That is unrecoverable, and strictly worse than the duplicate row it was protecting against. It is now bounded by the record's `investigated_at`.

It was also the one gate that failed toward a stuck alert instead of toward a fresh investigation. A 404 on a results index that `/_doc` had never auto-created, or a least-privilege key with write but not read, raised out of `_work_alert`. Because a failed resume preserves exactly the state that triggers a resume, every resumable alert would fail on every cycle for the whole window, reaching the watchdog's page at 3 cycles and `exit(2)` at 30. It now degrades to "assume not indexed."

The most embarrassing finding needed no code fix at all: the single line wiring `RESUME_WINDOW_MINUTES` into the loop had no test. Mutating it to `0`, or just dropping the keyword argument since the parameter defaults to off, left all 643 tests green while the feature was dead in production, still cheerfully logging `resume window 30m` at startup. That is precisely the shell-wiring hole that the cycle section of `tests/test_watchdog.py` was created for (see [The dead-man's switch](#the-dead-mans-switch)), reopened by me in the same file.

## One active watcher, with standbys

Two `--watch` instances polling one alerts index both pick up the same open alert. Both pay for the model call, both push a results row, both write the alert's status, and both offer it to the case and notify policies, so an escalation is paged twice. Only the case is spared, because TheHive refuses a second alert with the same `sourceRef`, which is the alert's id (see [Opening TheHive alerts](autonomy.md#opening-thehive-alerts)). Until leasing, the only safe shapes were one watcher or a queue split by hand, and one watcher has no failover.

`--lease` puts one watcher in charge of a queue at a time. The active watcher holds the queue's lease, one small document in Elasticsearch, and works the queue. Every other watcher started with `--lease` stands by: it fetches nothing, syncs nothing and investigates nothing, and it takes the lease over when the active watcher dies, stops or hangs. That buys failover, and it makes a second watcher started by mistake harmless. It buys no throughput. Per-alert leases would have let several watchers share the work, at the cost of a few requests per alert and far more machinery, and the smaller design came first. Every watcher of a queue has to run with `--lease`. One started without it ignores the lease and works the queue alongside the active watcher, and nothing can detect that.

### The lease

The lease lives in an index of its own, `ELASTIC_LEASE_INDEX` (default `soc-copilot-leases`), one document per alerts queue. The document's id is the SHA-256 of the `ELASTIC_ALERTS_INDEX` string, so several queues can share a lease index without holding each other up. It holds:

- `holder`, the watcher's instance id: `INSTANCE_ID`, or the hostname, the same identity shared memory writes as `writer`;
- `token`, a random id that every process makes afresh;
- `released` and `released_reason`, whether the holder has let go and why: `stop` for a clean stop, `watchdog` for the watchdog's exit, `stall` for the stall rule below, and `error` for anything else;
- the alerts index and two timestamps, which are there for people and decide nothing.

The mapping is strict, and nothing ever deletes the document. A release keeps the holder and the token, so the next holder can say who had the lease before it and why it was let go.

Ownership is the token, not the name. Two processes under one `INSTANCE_ID`, whether by mistake or because a restart overlaps the process it replaces, still exclude each other, because their tokens differ. The name matters in one place only, the tenure rule described under [Resuming after a crash](#resuming-after-a-crash).

Every write over an existing lease names the version it expects (Elasticsearch's `_seq_no` and `_primary_term`) and is refused if the document has moved on, so of two writers on one version only one goes through. A create is refused where the document already exists. That settles a race between two standbys, and between a takeover and a late renewal, with no lock across machines. Every lease request is also safe to send twice, which is what lets it ride httpio's one retry. When a first try landed and only its answer was lost, the retry is refused, the watcher reads the lease, and the token says whether the write that landed was its own. That is also why leasing sends its own requests. The alert source folds every refusal into one `RuntimeError`, and leasing has to tell another watcher moving first, an everyday answer, from an error.

No timestamp decides anything. A single future-dated document once froze shared memory (see [What the review found](memory.md#what-the-review-found) in the memory notes), and the clocks of two machines need not agree.

### How a standby decides

Every watcher starts as a standby. It reads the lease every 10 seconds, or every poll interval if that is shorter, and acts on what it reads:

| The read shows | The standby |
| --- | --- |
| no lease | makes sure the lease index exists with its strict mapping, applies the tenure rule, and creates the lease |
| a released lease | applies the tenure rule unless the lease names its own instance id, and takes the lease over at once, except a lease its own instance released on a watchdog exit or an error, which it leaves alone for 20 seconds first |
| its own token, not released | is active again: a write of its own landed with the answer lost, or its release did not land |
| a lease held by another process, or one it cannot read | keeps watching, and takes the lease over once the same version and token have stood for a full TTL by its own clock, applying the tenure rule first unless the holder is its own instance id |

The one release a standby does not take at once is its own instance's after a watchdog exit or an error. That exit is how a sick active watcher hands the queue over, and a supervisor that restarts at once, as docker compose's `restart: unless-stopped` does, brings the process back within seconds under the same instance id. Taken back at the restarted process's first read, the queue would go straight back to the watcher that was sick, while a healthy standby that reads every 10 seconds waited its turn. So the restarted process leaves that release alone for 20 seconds by its own clock, outages excluded, which is two reads of any standby, and says so once at INFO. A release for a stop or a stall it still takes back at once.

Expiry is judged by the standby's own monotonic clock, never by the times written in the lease. The active watcher renews every third of the TTL, and every renewal changes the version, so a version and token that stood unchanged for a full TTL belong to a holder that stopped renewing. The takeover is conditional on exactly that version, so a renewal that lands first makes it fail, and two standbys racing cannot both win. The clocks of two hosts need only run at about the same rate. A standby that restarts has forgotten what it saw and waits a full TTL from its first read, which is the safe direction.

That reasoning holds only while the holder could renew. Nobody renews through an Elasticsearch outage, and a standby that kept counting would take over a live active watcher the moment the cluster came back. So a standby keeps an outage clock, from the sending of the first read that failed to the return of the next read that worked, and that time does not count toward expiry.

A document that does not read as a lease, with a field missing or of the wrong type, is not an error. A standby treats it as a holder it cannot identify and writes over it after a TTL, so a damaged document cannot stop the desk. To the active watcher it means the lease is no longer its own.

Making sure of the index before every create gives a deleted lease index its strict mapping back when a standby is the first to notice. When the active watcher's next renewal comes first, Elasticsearch may create the index for that write, with a dynamic mapping, before it refuses the write. That is harmless, because a lease is only ever read by its id and written whole.

A standby that cannot do its job says so. Once per poll interval it hands a watchdog of its own a report, quiet when a read worked and nothing it tried failed, and crashed otherwise. A standby that cannot read the lease, or can read it and cannot take it over (a key that lost its lease privileges, an index made read-only by a disk watermark, a deleted index its key may not create again), therefore pages after three intervals and exits 2 after thirty, like a watcher whose fetch fails. Its page says it is a standby that could not have taken over, names the step that failed, and names the lease index only when a lease request was what failed. It also says that if no watcher holds the lease, nobody is working the queue, because in an outage that outlasts the active watcher's exit, or at a start into one, every watcher is a standby. An interval in which it takes the lease counts as quiet. A healthy standby logs one line when it starts standing by and one whenever the holder or the token changes, and nothing in between. A stop ends it at once with exit 0, even in the middle of an outage, because it holds nothing.

### Keeping the lease

A tenure starts when a standby gets the lease. Before it works any alert, the watcher starts the tenure's renewer, logs a WARNING naming the previous holder and how the lease was got (created, released by its holder with the reason, or left unrenewed for so many seconds), and switches to the active role's watchdog. Each role has a watchdog of its own, and the role decides the wording of every health line, so a standby never speaks of completing work. The active role's watchdog keeps its streak through a spell of up to twice the TTL standing by, so two sick watchers that keep trading the lease, about a TTL apart, still reach a page. After a longer spell it starts afresh, so a streak from a tenure long past cannot turn one sick cycle into a page or an exit. With TheHive configured, every tenure also starts with a feedback sync, because a standby syncs nothing, and its first alerts should be worked with the rulings that came back while it stood by.

The renewer is a daemon thread that belongs to one tenure and is never joined, so a stop never waits for it. It renews every third of the TTL on the monotonic clock, counted from the start of the tenure, so a slow renewal delays the next one without shifting the schedule. A failed renewal is tried again after 5 seconds, with a WARNING the first time and then once per TTL while they keep failing. A renewal that finds the lease is no longer this watcher's marks it lost and ends the thread. Nothing that goes wrong inside a pass ends the thread, and once its tenure has ended it makes no further requests.

It is a thread and not a task on the event loop because the history store's shared-memory transport is synchronous (`soc_copilot/httpio.py` explains why). It blocks the loop for as long as a request takes, up to about 41 seconds, and one investigation can make several such reads in a row. Renewals on the loop would wait behind them, and a watcher that was only busy could lose its lease. The renewer is the watch loop's one piece of concurrent work. Every lease request runs off the event loop's thread, the loop's in worker threads and the renewer's on its own, and one lock lets one request out at a time, so lease traffic never blocks the loop and a blocked loop never delays a renewal.

A renewer that renewed no matter what would let a hung loop hold the queue for as long as its process lived while every standby waited, and one hung watcher would silence the whole desk instead of only itself. So the loop stamps its progress when its tenure starts, at the start of each cycle, before and after the feedback sync, before and after each alert, and at each fence. When the loop has made no progress for `LEASE_STALL_SECONDS` (an hour by default), the renewer logs an ERROR saying how long the loop has been silent, gives the lease up and releases it with the reason `stall`. It never renews a lease it has given up. It wakes at the moment the limit is reached instead of at its next scheduled renewal, and it tries a release that failed again every few seconds, until the release lands or a read shows the lease is no longer this tenure's. A standby sees the release within seconds, takes over and pages, naming the watcher whose loop stopped making progress. That page is how a hung loop reaches a human. If the hung loop ever moves again, its next fence or check finds the lease given up, so it delivers nothing the new holder may deliver too, and it goes back to standing by.

The renewer reads the stamp only while it holds the lock that serializes lease requests, and a fence stamps again once its write has landed, before it lets that lock go. So a stall release can never land between a fence and the effect behind it. Either the release comes first and the fence finds the lease given up, or the effect has a full stall limit to finish in. The fence's first stamp, made before its request, also means that a loop which keeps trying through a long outage is not taken for a stalled one.

If the loop finds the renewer dead while its tenure is still held, something got past the renewer's catch-all, and nothing would renew the lease between the loop's own checks. The loop logs an ERROR, releases the lease with the reason `error`, and exits 2, so the supervisor starts it afresh.

### The checks and the fences

The hold check renews the lease right now. It runs at the start of each cycle, before the fetch, and before each alert, so no model call starts on a lease that could not be confirmed a moment earlier. It costs one lease write per cycle and one per alert.

`_work_alert` takes a fence, a callable that makes the same renewal right before an effect, and calls it twice:

1. once the conclusion is in hand and the auto-close decision is made, right before the push and before a resume's search for a row its interrupted run may have pushed, so it guards the fresh, resumed and borrowed paths alike;
2. right before the status write.

A check or a fence that finds the lease lost or given up raises `LeaseLost`, and one whose renewal could not be confirmed raises `LeaseError`. Either one ends the cycle, and neither is an alert's failure: put in `failed_ids`, it would send the operator to fix an alert in Elastic that has nothing wrong with it. A cycle that ended on `LeaseError` with no alert worked is crashed, so three in a row page and thirty exit like any systemic streak, and the pages name the lease index. Borrowed and resumed alerts do not excuse it, for the reason the watchdog already gives: they prove nothing about the pipeline. A cycle that ended with the lease lost is shown to no watchdog, the way a drained cycle is not.

Two fences are enough. A fence that passes has written a new version of the lease. A standby first sees that version no earlier than the moment the fence's request was sent, and takes over no earlier than a full TTL after that, so the effect the fence guards has a full TTL to finish. The TTL's floor of 150 seconds is sized for the slowest case. One lease request can take about 41 seconds (a 20 second timeout, one retry and its one second backoff), so the first fence's request, a resume's existence search and the push come to about 123 seconds, and the second fence and the status write to about 82. A lease lost at the first fence therefore means nothing of the alert was delivered, and one lost at the second means only its results row was. After the status write nothing asks for the lease again. The status is written with `refresh=true` and only open alerts are fetched, so a watcher that takes over no longer sees the alert, and nobody else would record its closure, mark it `completed`, open its case or send its page. Those steps need no fence of their own.

That argument holds only while watchers alone write the lease document (see [Known limits](#known-limits)).

### Settings and the startup check

The three settings come from `.env` like the rest, and they are checked at startup when `--lease` is given. A setting that breaks a rule exits 1 with one line naming it, before the copilot is built, so before anything reaches the cluster.

- `LEASE_TTL_SECONDS` (default 300) is at least 150, for the arithmetic of the fences above, and so that a holder can lose a whole renewal and still renew in time.
- `LEASE_STALL_SECONDS` (default 3600) is at least twice the TTL and at least twice the poll interval, so a loop that is only sleeping between cycles is never taken for a stalled one.
- With resuming on, the TTL is under half of `RESUME_WINDOW_MINUTES` in seconds. A watcher restarted after a crash waits a full TTL before it can take back the lease its crashed process left, and it must still be inside the resume window when it gets back to the interrupted alert.
- `ELASTIC_LEASE_INDEX` is not spelled like the alerts, results, events or memory index. That is a comparison of names, which cannot see through an alias, so the runbook also tells operators to keep the lease index apart.

Then the watcher tries everything leasing will ask of its key. It makes sure the lease index exists, creating it with the strict mapping if it is missing, and it writes, reads and rewrites a probe document whose id comes from its instance id, so restarts leave nothing behind. A key that may not do all of that fails here and not at the first failover: the watcher exits 1, naming the index and the privileges it needs (`read`, `write` and `view_index_metadata`, plus `create_index` unless an admin creates the index). An `ELASTIC_URL` that cannot be used, or one that answers with something other than Elasticsearch, exits 1 here too. A cluster that cannot be reached does not, because an outage is not a configuration problem. The systemd unit stops restarting after ten failed starts in an hour, so a cluster that came up later than its watchers would have left every watcher a failed unit that pages nobody. The watcher logs a WARNING instead and starts standing by, and its failed reads page and exit like any outage. With `HISTORY_BACKEND=elastic` the shared memory index is checked first, while the copilot is built, and an outage there still exits 1 (see [Known limits](#known-limits)).

The startup line gains the lease index, the first eight characters of the lease's id, the TTL, the stall limit, the holder and the first eight characters of the token, so watchers of one queue that do not share a lease can be found by comparing those lines.

### Crashes, stops, hangs and outages

- The active watcher crashes. A standby takes over a TTL after the dead watcher's last renewal, and up to one read later. It marks its own interrupted runs lost and investigates the dead watcher's in-flight alert afresh, because it cannot resume another watcher's run. That costs one extra model call, and then the effects happen once. If the dead watcher had pushed but not written the status, a second results row follows. If it had written the status, the alert is no longer open and nobody works it again, so a case or page it had not sent yet is never sent. Both are among the known limits.
- The active watcher crashes and its supervisor restarts it, with no standby around or before any standby moves. The restarted process has the same `INSTANCE_ID` and `HISTORY_PATH` and a new token. It waits a full TTL like anyone else, takes over a lease whose holder is its own instance id, keeps its interrupted runs resumable, and finishes them from its own records if it is still inside `RESUME_WINDOW_MINUTES`. A lone watcher run with `--lease` therefore works again about a TTL after it comes back up, five minutes with the default.
- The active watcher is stopped cleanly, or exits on the watchdog. It drains as before, releases the lease, and a standby takes over within about ten seconds. The release does not land when the cluster is down, or when a drain outlasts the supervisor's stop grace of 120 seconds and SIGKILL arrives first. The lease then lapses a TTL after its last renewal. Restarted, the watcher stands by, or takes its own released lease back when nobody else took it: at once after a clean stop, and 20 seconds after its first read after a watchdog exit, so that a standby gets the queue first.
- The active watcher's loop hangs. After `LEASE_STALL_SECONDS` without progress the renewer releases the lease, and a standby takes over within about ten seconds and pages. The hung process, if it ever moves again, is stopped by its next fence or check and stands by. If the release cannot land, the lease lapses a TTL after the last renewal and the takeover does not page. A lone watcher has nobody to take over, so once its loop moves again it takes its own released lease back, and the page then names it as both the old holder and the new one.
- The active watcher is cut off from Elasticsearch. Its cycles crash, because no hold check can be confirmed, and its renewals fail. A standby that can still reach the cluster takes over a TTL after the last renewal it saw. The cut-off watcher learns that it lost the lease at its next lease request that gets an answer, and stands by. A standby cut off as well counts the outage and does not take over a live holder when the cluster comes back.
- An analyst re-opens a completed alert. The active watcher investigates it afresh, unless its own process completed it, because the in-memory `seen` set keeps a completed alert out until the process restarts, which predates leasing. The attempt id keeps an older record from being resumed if that fresh look is interrupted.

### Known limits

- There is no throughput gain. One watcher works the queue at a time. A queue that one watcher cannot keep up with needs per-alert leases, which could later use the same lease index.
- A sick active watcher keeps the lease while a healthy standby idles. One whose cycles keep running and complete no work, say because the model key on its host expired, pages after three cycles and exits after thirty when the streak is systemic, and only then does its release hand the queue over. A supervisor's restart does not take the queue back, because the restarted watcher leaves that release to the standbys for 20 seconds. A streak confined to one failing alert never exits, and a standby would fail on that alert too. Handing the lease over automatically on a page was considered and declined, because two watchers that share a broken key would then trade the lease and page in turn. The runbook tells whoever gets that page while a standby is healthy to stop the active watcher, which hands over within seconds.
- A second results row. When the active watcher pushed its result and then died, or was cut off or refused for a full TTL, before it wrote the status, and a different watcher took over, that watcher cannot see the first one's record and investigates again.
- An alert without its case and page. When the active watcher dies after writing the status and before opening the case and sending the page, no watcher comes back to the alert, because only open alerts are fetched. An alert closed automatically can lose its closure record the same way. One watcher has always had this gap, and leasing does not close it.
- A watcher held up for longer than a TTL after a fence can still deliver after a takeover. A stopped VM or a debugger does that, and so does a server that sends its answer a few bytes at a time, because httpx applies the 20 second timeout to each read and not to the whole request. After the first fence that is a second results row. After the second it is a second status write and a second page, while TheHive refuses the second case. The fence narrows the window to one request. Closing it would need conditional writes on the alert documents, which Kibana-managed alert indices do not offer.
- The TTL margin behind the fences holds only while watchers alone change the lease document. Deleting the document or its index, or setting `released` by hand, while a watcher runs lets a standby act at once, and an alert the old holder was delivering at that moment can be delivered twice. Deleting the index can cost more. A new index numbers its writes from zero again, and a conditional write compares nothing but that number and the primary term. If the new holder's latest write happens to carry the pair the old holder last saw, the old holder's next renewal is accepted. It then has the lease back without knowing it was gone, and it goes on with the alerts left in its cycle, including any the new holder has already worked. The new index has to reach the old one's count before that renewal, which normally comes within a third of a TTL, so this can happen while a lease index is young and practically not after. The runbook says to force a handover by stopping the active watcher, and to stop every watcher before touching the lease index.
- A cluster where renewals fail for a full TTL while reads still work can hand the lease to a standby while the active watcher lives. The fences keep the old holder from writing the status, opening the case or sending the page. The cost is a repeated investigation, and a second results row when the failures began between an alert's two fences.
- An alert that takes longer than `LEASE_STALL_SECONDS` on every watcher is handed from watcher to watcher and never completes. Each handover spends another model call, the fences stop each delivery, and each handover logs an ERROR and pages when its release lands. When only some watchers are that slow, the alert waits until a handover happens to reach one that is not, because the first standby to read the release takes the lease. With TheHive configured, a feedback sync that takes that long on every watcher holds up the whole queue in the same way, because every tenure starts with a sync. A sync can take that long: it reads one TheHive case for every alert of the copilot's that was promoted to a case, changed or not, and makes Elasticsearch requests for each ruling that changed, and each request can take about 41 seconds. The runbook says to raise the limit if investigations or syncs can run that long.
- A stall release that cannot land, because the cluster refuses the holder's writes for a full TTL, lets the lease lapse instead, and a takeover by lapse does not page. The stalled watcher's ERROR line is then the only trace of the hang.
- With `HISTORY_BACKEND=elastic`, a cluster that cannot be reached at startup still exits 1 before the lease's startup check, because the shared memory index is checked first. That predates leasing, and the runbook already says so.
- After a failover, the new active watcher pays for its own first copy of a noisy detection under `--dedup`, because dedup never borrows another instance's verdict.
- Analyst rulings follow the watcher that worked the alert, unless memory is shared. A sync applies a ruling only when this watcher's own records show that it handled the alert. Two watchers without a lease each sync, and each applies the rulings on its own alerts. With `--lease` only the active watcher syncs, so a ruling on an alert another watcher worked stays unapplied. Every sync, five minutes apart, lists it in a WARNING, and the alert's results row goes without the analyst's verdict. The ruling is applied once the watcher that worked the alert is active again, or when `--sync-feedback` runs on that watcher's history. With `HISTORY_BACKEND=elastic` the active watcher sees every instance's investigations and applies the rulings on all of them, and the runbook recommends that to a desk that syncs rulings.
- The tenure rule is conservative. When another watcher held the lease in between, every interrupted run in this watcher's ledger gets a fresh investigation, including runs nobody else touched. Turning `--lease` on for the first time costs the same, because the lease is then created with no previous holder.
- Watchers of one queue can be given different TTLs. A standby with a shorter TTL than the active watcher's can take the lease from a live holder: with no fault at all when its TTL is less than a third of the holder's, and after one renewal that runs into its full timeout and a slow retry when it is somewhat longer, as 150 seconds is against 300. The TTL floor binds every watcher, so the fences still stop a second delivery, and the cost is one handover and one repeated investigation. The runbook asks for the same lease settings on every watcher, and the startup line prints them.
- A lone watcher run with `--lease` waits a TTL after a crash before it works again. Taking back a lease held under its own instance id at once would be faster, but two processes sharing an `INSTANCE_ID` would then both work the queue. After its own watchdog exit or an error it also waits 20 seconds before it takes its released lease back, a wait that is there to let a standby go first.
- Mixed fleets, alert indices spelled differently, and two watchers sharing one `INSTANCE_ID` cannot be detected. The first two bring back the double work leasing exists to prevent. The third can make a watcher take the twin's lease for its own, skip the tenure rule, and resume its own interrupted run on an alert the twin has since finished, if an analyst has re-opened that alert. The runbook requires `--lease`, the same `ELASTIC_ALERTS_INDEX`, the same lease settings and a unique `INSTANCE_ID` on every watcher, and the startup line makes them easy to compare.
- The lease index is a dependency of the whole desk. While it cannot be read or written, no watcher works alerts, and they page and exit as they do for any outage.

### What the review found

Every task of this feature had a reviewer, and the tasks whose mistakes the tests were most likely to miss also had a breaker, a second reviewer who tried to break the code in a copy of it. The breakers found the worst of it, and every finding of theirs that changed the code lived in the time a request is out.

- A release whose last try landed, with only its answer lost, was reported as a failure. The log said the lease would lapse a TTL later, when it had been released. A release now reads the lease once more after a second refusal and lets the token settle what happened.
- A renewer whose tenure ended while its renewal was out carried on. A refused renewal read the lease and wrote a renewal on the version it read, so a stop's release waited behind up to two more requests, about 82 seconds on a slow cluster. A renewal of a tenure that has ended now stops before either.
- A takeover whose write landed, with its answer and the answer to its retry both lost, came back at the next read as a lease this process had simply kept, with no reason attached. The tenure line named nobody, and a takeover after a stall release never paged, although that page is how a hung loop reaches a human. The standby now remembers what it was attempting when the answer went missing.
- A stop that landed while the hold check before an alert was out still started that alert: the claim, the model call, both fences, the push and the status write. Before leasing, nothing yielded between the drain check and the claim. The hold check put a request there, and I never looked at the stop again after it. The loop now looks after every check, the one before the fetch included.

The task reviews themselves caught mostly words: docstrings, comments and log lines that claimed more than the code did. Task 2's caught more. A key with a newline at its end makes every lease request fail before anything is sent, and that read as an outage, with the key in the traceback that a logged error prints. It now exits 1 at startup with one line that names `ELASTIC_API_KEY` and quotes nothing.

The review of the whole branch found one thing that defeated the purpose of the feature. A sick active watcher that exits 2 on its watchdog releases the lease, and that release is the one automatic way it hands the queue to a healthy standby. But a released lease was taken at once by whichever watcher read it first, and docker compose's `restart: unless-stopped` brings the sick process back at once. Its first read came a few seconds after the release, it found a release under its own instance id, and it took the lease straight back, usually before the standby's next read, which comes every 10 seconds. Still sick, it held the queue for another thirty cycles, and then again, while the documents promised a handover after about thirty minutes. The standby won a round only when its next read happened to come before the restarted watcher's first. I did not measure how often that is; with a restart of a few seconds and reads 10 seconds apart, I would guess about one round in three. Under the systemd unit, with `RestartSec=60`, the standby wins, so only an immediate restart was affected. The design said two things at once here: that a released lease is taken at once, and that a sick watcher's exit hands the queue over. I kept the second, because it is the purpose and the first is only a means. A standby now leaves a lease that its own instance released on a watchdog exit or an error alone for 20 seconds by its own clock, and says so once (see [How a standby decides](#how-a-standby-decides)). A release for a stop or a stall is still taken back at once. The cost is 20 seconds for a lone watcher after such an exit, and for an operator who presses Ctrl+C and starts the watcher again straight away, because a Ctrl+C releases with `error`.

The second finding was what the pages say when nobody works the queue. In an outage longer than the active watcher's thirty cycles, the active watcher exits 2 and comes back standing by, so every watcher of the queue is a standby whose reads fail. The same is true of watchers started into an outage, and of a lone watcher restarted in one. The only pages then were standby pages, which said that this standby could not have taken over from the active watcher, and the runbook told the reader that such a page says nothing about the queue. There was no active watcher, and nobody was working the queue. The pages now say that if no watcher holds the lease, nobody is working the queue, and the runbook says when every watcher is a standby.

The third I had seen and put off. Task 2's review found that a 404 from something in front of the cluster, such as a proxy's "Not Found" page, read as Elasticsearch saying that there was no lease or no document. I called that safe, because the index check before every create refuses the same page, and left it for later. The final review showed where it was not. A proxy that answered 404 for a moment made the active watcher's next check read a deleted lease, which ends a live tenure, and made a standby's read start its count toward expiry over, check the index, try a create and possibly mark its interrupted runs lost. A 404 now has to be one of Elasticsearch's own, a document with `found: false` or an error object, and anything else is a failed request, as a page that answers 200 already was.

The tests had two holes that mattered, both first raised in Task 10's review and confirmed by the final one. No test held the progress stamp a fence takes before it asks for the request lock, and with that line deleted all 1475 tests passed. Without the stamp, after a model call as long as the stall limit, the renewer can take the lock ahead of the fence, see a silence of a full stall limit, and give the lease up under an alert whose verdict is already paid for, with a page saying the loop hung. And the harness that runs two real watch loops on one clock rejected only loops that raised an `Exception`. A `SystemExit` is not one, so a watcher that exited 2 where the design says it stands by passed for one that stood by, and two scenario tests stayed green under exactly that break. Each scenario now declares how each of its loops ends, and a loop that ends any other way fails it.

The re-review of those fixes found that one of them did not work. Task 2's review had found that a host name Python refuses to look up, such as one with two dots in a row, ended the start in a traceback, and I fixed it with the final review's findings. The fix was tested only with errors made up to look like Python's, and with a real client Python 3.12 raises a different one, so the error fell through to the key's message, which blamed `ELASTIC_API_KEY` for a bad `ELASTIC_URL`. The host is now told apart by the name of Python's idna codec in the error's text or in a note added to it, and a test tries two such hosts with a real client. Its own review then found that a proxy host Python refuses, from `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`, got the `ELASTIC_URL` message, so the message now names `ELASTIC_URL` only when its own host is the one refused, and the proxy settings otherwise. The review of that change found that it judged the host as httpx displays it, which differs from the name the socket layer is handed when a part starts with `xn--`, so a punycode part over 63 characters got the proxy message, and one that httpx cannot decode got the key's message or a traceback. The check now judges the name the socket layer is handed, and also names `ELASTIC_URL` when httpx cannot decode a part of that name or the URL has no host.

There are two windows I accepted and did not close. In the first, a Ctrl+C lands while the lease is being taken, before the request's worker has the lock: the release finds nothing to release, the acquisition then wins, and nobody releases it. In the second, the write that takes the lease lands but its answer and the answer to its retry are both lost, and a clean stop comes before the next read could show this process the lease it won. Either way the process exits without releasing a lease it holds, and the lease lapses a TTL later instead of being released, so failover takes five minutes with the default TTL instead of seconds. No alert is lost or worked twice, and a second SIGTERM, a SIGKILL or a crash already ends the same way. Closing them means letting a stopping process find out whether the acquisition it abandoned won, and release the lease if it did, in the most concurrent code of `soc_copilot/lease.py`, `soc_copilot/standby.py` and `soc_copilot/main.py`. Both were my calls, and the project's owner can overturn either one.
