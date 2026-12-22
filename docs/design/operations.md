[Documentation index](../README.md)

# Running unattended

How the `--watch` loop is kept dull under stress when nobody is watching: its retry and failure behavior, the dead-man's switch, logging, and finishing a run that a crash interrupted.

- [Robustness of the watch loop](#robustness-of-the-watch-loop)
- [The dead-man's switch](#the-dead-mans-switch)
- [Structured logging and the heartbeat](#structured-logging-and-the-heartbeat)
- [Resuming after a crash](#resuming-after-a-crash)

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

The channel now leaves every HTTP failure as a `RuntimeError`, status and transport alike, the way `notify.py` already did. The exception type is the contract. An adversarial review caught this and got it half wrong in a useful way: it blamed the webhook channel, which was already correct, and only the parenthetical about case creation survived verification.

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

The CLI narrated through 62 `print()` calls and zero `logging` imports. That is fine for a human at a terminal and useless for the deployment the watch loop and the [dead-man's switch](#the-dead-mans-switch) were built for, where stdout is captured by journald or Docker and read back during an incident. The conversion (`soc_copilot/logsetup.py`) kept the property that made the prints defensible: the CLI shell is the only narrator. Library modules still compute, raise or return. Logging is configured in exactly one place (`cli()`), and there is deliberately no logging sprinkled through the library.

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

The main gate is a progress ledger. The loop writes `started` before it commits to an alert and `completed` once every effect has landed, and only a `started` with no `completed` is resumed, and only from the record that same attempt wrote. That is the durable twin of the in-memory `seen` set, which the roadmap item (see [the roadmap](../roadmap.md)) was asking for, and it makes "this run was interrupted" a recorded fact instead of an inference.

The first version did infer it, from "there is a recent record and the alert is still open", and that inference was false in two directions the review found and reproduced. A one-shot `--from-elastic` run records investigations without ever touching alert status, so the service would later commit that dry run's verdicts and log a crash that never happened. And a completed alert that an analyst re-opens looks identical to one that never finished. The second is the one that mattered (see the review findings below).

A claim on its own turned out not to be enough. A `started` with no `completed` proves an attempt was interrupted. It does not prove that attempt got as far as recording, and when it dies first, the latest record is an older one. Both cases above came back through that gap. An analyst re-opens a worked alert, the fresh look claims it and fails before recording, and the next cycle resumed the original verdict. A dry run records, the loop claims the alert and fails the same way, and the next cycle resumed the dry run's verdict. Both reproduced. So every attempt now carries an id, written on its `started` entry and on the record its investigation writes, and a resume needs the latest claim and the latest record to carry the same one. A resume claims the alert again under the interrupted attempt's id, so a crash in the middle of a resume is still resumable. Lines written before attempt ids existed match nothing, which costs one extra investigation for each alert that was interrupted before the upgrade.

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
