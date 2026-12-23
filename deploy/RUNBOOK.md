# SOC Copilot — operator runbook

What the unattended deployment does, what it touches, and what to do
when it makes noise. This document covers the `--watch` service; the
one-shot CLI commands (`--scorecard`, `--digest`, `--sync-feedback`,
`--tuning-report`, `--propose-inventory`, `--memory-status`,
`--migrate-memory`, `--import-rules`, `--coverage-report`, single-alert
runs) need nothing beyond a shell in the same directory.

## What the process is

One Python process polling Elastic for open alerts, investigating each
with the Anthropic API, and writing results back. Its policy flags are
the operator's decisions, not defaults: `--auto-close` (autonomous
closure of high-confidence false positives behind a deterministic
gate), `--notify` (webhook pages for escalations), `--case` (TheHive
alerts), `--dedup` (suppress near-duplicate repeats), `--tiered`
(cheap-model first pass), `--agentic` (tool-using investigations),
`--lease` (several watchers on one queue, one working while the others
stand by; see [Running standbys](#running-standbys)).
Start with none of them; add each after it earns trust (the
[calibration notes](../docs/design/calibration.md) are the evidence trail).

## Everything it writes

| Where | What | Nature |
|---|---|---|
| `data/history/investigations.jsonl` | every investigation record | append-only JSONL |
| `data/history/dispositions.jsonl` | analyst rulings synced from TheHive | append-only |
| `data/history/closures.jsonl` | autonomous closures the desk performed | append-only |
| `data/history/created_alerts.jsonl` | provenance ledger of TheHive alerts it opened | append-only |
| `data/history/watch_progress.jsonl` | the watch loop claiming (`started`) and finishing (`completed`) each alert, and with `--lease` giving up (`lost`) the claims it left unfinished before it takes the lease from another instance or creates it | append-only |
| `data/history/archive/<stamp>/` | records aged out by `--rotate-history` | written only by that command |
| `data/rules/elastic_rules.json` | the imported detection-rule inventory | written only by `--import-rules`; gitignored |
| Elastic memory index (shared memory only) | investigation records and analyst rulings, when `HISTORY_BACKEND=elastic` | remote; replaces the first two rows above |
| Elastic results index | investigation docs, analyst-ruling annotations | remote |
| Elastic **alerts** index | status updates (acknowledged/closed) on worked alerts | remote |
| Elastic **lease** index (with `--lease`; `ELASTIC_LEASE_INDEX`, default `soc-copilot-leases`) | one lease document per alerts index, rewritten in place, and one probe document per instance, rewritten at every start | remote |
| TheHive (with `--case`) | alert objects for escalations | remote |
| Webhook (with `--notify`, and health pages) | JSON POSTs | remote |

A least-privilege Elastic key therefore needs **read and write on both
indices**. Write: results (index docs) and alerts (update status) —
granting only the results index makes every acknowledgement 403 *after*
the paid investigation succeeded, which the watchdog will eventually
report as a systemic outage. Read: the alerts index is searched every
poll cycle, and the results index is searched twice — by
`--sync-feedback` to stamp analyst rulings onto the docs it annotates,
and by the resume path to check whether an interrupted run had already
indexed its result. Elastic's `write` privilege does not imply `read`,
so a write-only key fails both, and the resume failure surfaces as a
failed alert on the first cycle after a crash-restart.

With `--lease` the key also needs `read`, `write` and
`view_index_metadata` on the lease index, plus `create_index` unless an
admin creates that index once beforehand: Elasticsearch's `write` covers
documents and does not allow creating an index. At startup the watcher
tries all of it that the start needs, `create_index` only when the index
is missing, and a key that falls short exits 1, naming the index and
these privileges.

Nothing else. No temp files, no log files on disk — the process's
streams are the log, and `journalctl`/`docker logs` capture both:
narration (progress, failures, health) goes to **stderr** with a level;
a command's product (an investigation JSON, the scorecard) goes to
**stdout**, pipeable. No writes outside `data/`. The systemd unit
enforces that with `ProtectSystem=strict`.

## Sharing one memory across the desk

By default the desk's memory is a directory of JSONL files: one process,
one machine, filesystem permissions as the whole access-control story.
That is also strictly single-writer — two processes appending to one file
interleave partial lines — so a second analyst running `--ask`, or a
second watcher, gets a *different* memory rather than a shared one. The
same IP is ruled a false positive on one host and re-investigated from
scratch on the next, and the analyst ruling that would have blocked an
autonomous closure is invisible to the instance about to make it.

`HISTORY_BACKEND=elastic` puts the two ledgers that are facts about the
world into one Elasticsearch index instead.

```bash
# .env
HISTORY_BACKEND=elastic
ELASTIC_URL=https://elastic.internal:9200
ELASTIC_API_KEY=...
ELASTIC_MEMORY_INDEX=soc-copilot-memory      # default
INSTANCE_ID=soc-desk-01                      # default: this host's name
```

**Set `INSTANCE_ID` explicitly.** It defaults to the hostname, which is
right on bare metal and wrong in a container: Docker assigns a fresh
random hostname on every recreate, so a redeploy makes the desk a
stranger to its own history — the guard below refuses to start, and once
past it, dedup and resume stop recognising records the same deployment
wrote yesterday. The shipped compose file pins `hostname:` for the same
reason. Two instances on ONE host need two values here *and* two
`HISTORY_PATH` directories, because the three local ledgers are
single-writer files.

```bash
soc-copilot --memory-status          # provisions the index, reports what it finds
soc-copilot --migrate-memory --dry-run
soc-copilot --migrate-memory         # idempotent; re-run it after any failure
soc-copilot --memory-status          # confirm the counts before moving the local files aside
```

`--memory-status` is the command that answers "am I actually sharing?",
which the configuration cannot: it says what was *asked for*. The status
names the index really reached, the ledgers really shared, this
instance's writer id, and every other instance writing to the same
memory, with counts. It also reports two things that are invisible
everywhere else:

- **Clock skew.** Records are ordered by wall-clock timestamps from
  writers nobody sequences, and each instance re-reads only a window
  behind its own position (5 minutes). Two instances whose clocks are
  further apart than that window **cannot see each other's writes at
  all**, and nothing else notices: both desks look healthy and both
  report full counts. The status prints how far the newest shared record
  is from this host's clock and warns past the window. Run NTP.
- **A half-finished import.** The start-up guard below asks only whether
  this instance is represented at all, so a migration that died a third
  of the way through disarms it with its first record. The status
  compares the local ledgers against what this instance actually put in
  shared memory and says so. Re-run `--migrate-memory`; it imports
  nothing twice.

Migrating while an instance is already running does **not** reach it:
imported records keep their original write times, which are older than
any running tail's window. `--migrate-memory` says so; restart the
watchers.

**Turning it on while a local ledger holds records shared memory has
never seen from this instance is refused**, by ledger, naming the file.
The test is "shared memory holds nothing this instance wrote", not "the
shared index is empty" — emptiness only protects the first desk to join,
and the second analyst to flip the switch would find someone else's
records, sail past, and abandon their own rulings. Starting anyway would discard
every prior sighting and every analyst ruling the safety gates read —
the quiet direction, from one line in a unit file. Either run
`--migrate-memory` or move the local file aside to join without it.

**Going back is guarded too**, and it is the easier accident: `jsonl` is
the DEFAULT, so losing a line of a unit file — or starting the process
from a shell that never read it — would silently swap the desk's memory
for whatever stale local files are still sitting there. A desk that has
run on shared memory leaves a `data/history/.shared-memory` marker;
delete it to go back to local memory on purpose. The rulings ledger is checked separately from the
investigations ledger for a reason: a desk whose investigations migrated
but whose rulings did not looks completely healthy — full history,
sensible reports — while the one gate that lets a human overrule
autonomous closure quietly matches nothing.

### What is shared, and what deliberately is not

| Ledger | Where | Why |
|---|---|---|
| `investigations` | **shared** | evidence; every reader that consumes it can only make the desk louder |
| `dispositions` | **shared** | ground truth, and the thing a second analyst most needs to see |
| `created_alerts` | local | a *trust* ledger — the alert ids whose synced rulings this copilot believes |
| `closures` | local | what *this* instance did autonomously; not evidence about the world |
| `watch_progress` | local | one loop's cursor through its own cycle |

Sharing `watch_progress` would let one instance resume — and re-push, and
re-acknowledge — an alert another instance is working right now. Sharing
`created_alerts` would hand back the property the ruling-provenance work
bought, since it exists precisely because a self-asserted label is not
provenance. Sharing `closures` would let one instance's record make an
alert look already handled in another's morning digest, which is why it
stays local even though it costs a metric: **in shared mode the
scorecard's automation rate understates automation**, counting the whole
desk's investigations against this instance's closures. Read it per
instance, or sum them.

### What sharing changes about safety

Every record now carries the `writer` that produced it, and two readers
check it before acting. Both are asking to do **less** work:

- **dedup's anchor** (`--dedup`) will not borrow a verdict from another
  instance. Borrowing means acknowledging an alert with no model call at
  all, on the strength of one record — one document in an index, and a
  detection is silently off. Two instances on one queue therefore each
  pay for the first copy of a noisy detection. That is a cost in money,
  against a risk of silence.
- **resume** will not finish a run it did not start. "Finish the run
  this loop interrupted" is the premise; delivering someone else's
  record would push a verdict this instance never reached.

A record with **no** writer is not this instance's in shared mode, so it
is cited freely and never borrowed. `--memory-status` counts them.

Analyst rulings are **latest-wins**, in the reports and in the safety
gates alike — one answer to "what did the analyst decide". A shared
ledger does make that a way to *cancel* a block (a later
`false_positive` on an alert ruled a true positive removes both the
autonomous-close block and dedup's fingerprint-wide refusal), and there
was a per-writer rule here to stop it. It was removed: `writer` is a
field in a document, so anything able to append the cancelling ruling
can append it under the blocked writer's name, while a real analyst's
correction could be left unable to land. Which means the ruling ledger's
integrity is the index ACL below, and nothing else.

One consequence to accept deliberately: `--sync-feedback` trusts a ruling
for an alert **this desk handled**, and with shared memory "this desk"
becomes every instance writing to the index, not just this process. Two
things follow, and both are worth knowing before you turn it on. The
trusted set of alert ids grows to everything any instance ever
investigated. And for the alerts this instance did not itself open a
TheHive case for, there is no `created_alerts` entry to id-match the
incoming ruling against, so those rulings are trusted on the alert id
alone — the same footing as rulings on investigations that predate the
provenance ledger. Whoever can post into your TheHive feed can therefore
claim a ruling on any alert the desk has ever worked. That is what
sharing a memory means; it is also why the next paragraph is the
important one.

### The index's write ACL is the security boundary

`writer` is self-asserted. It separates honest instances from each other;
it does not separate an attacker from the desk, because anything that can
write to the memory index can write any `writer` it likes. Provision the
key accordingly:

- The copilot instances need **read and write** on the memory index.
- **Nothing else should have write on it.** A dashboard, an ingest
  pipeline or a shared "elastic admin" key with write here is a way to
  plant a prior sighting, a ruling, or an anchor.
- Keep it a **separate index** from the results index. That one is a
  dashboard surface whose documents other things may map and mutate;
  this one is the desk's memory and its mapping is load-bearing.

That mapping matters more than it looks. `record` is stored but **not
indexed** (`"enabled": false`), because a record carries full alert and
investigation dumps and a dynamically mapped index hits
`index.mapping.total_fields.limit` and then starts *rejecting* writes —
a desk that stops remembering without saying so. `--memory-status`
refuses to use an index whose `record` is mapped any other way, which is
what an index auto-created by a stray write looks like.

### Retention, and two watchers

`--rotate-history` splits local JSONL files, so in shared mode it rotates
the local ledgers and **holds the shared ones back**, saying so. Retention
on the memory index is the cluster's job — an ILM policy or a scoped
delete-by-query — and it must pin the same rows this command pins: the
investigation row an analyst ruling points at. Archive that row and the
carefully retained ruling has nothing to attach to, the prior sighting
never exists, and a documented block on autonomous closure silently
becomes an auto-close.

Shared memory shares **memory, not work assignment**. Two `--watch`
instances polling the same alert index both pick up the same open alert
and both pay for it, unless every watcher of that index runs with
`--lease`: then one works the queue and the others stand by.
[Running standbys](#running-standbys) below says how.

Finally: a memory outage **fails loudly**. A store that answered "no
prior sightings" because the cluster was unreachable would turn every
gate that rests on memory off at exactly the moment nobody is watching,
so a read that cannot reach the index raises, the cycle is marked sick,
and the dead-man's switch above takes it from there.

## Running standbys

With `--lease`, several watchers share one alert queue. One of them,
the active watcher, holds the queue's lease, a small document in
Elasticsearch, and works the queue as the rest of this runbook
describes. The others stand by: they fetch nothing, investigate nothing
and sync nothing, and they read the lease every 10 seconds, or every
poll interval if that is shorter. When the active watcher dies, stops
or hangs, one of them takes the lease over and starts working. That
gives failover, and it makes a second watcher started by mistake
harmless. It gives no extra throughput, because one watcher works at a
time. The design and its reasons are in
[One active watcher, with standbys](../docs/design/operations.md#one-active-watcher-with-standbys).

### What every watcher needs

- **`--lease`.** A watcher started without it ignores the lease and
  works the queue alongside the active one, and nothing can tell.
- **The same `ELASTIC_ALERTS_INDEX`, spelled the same way.** The lease
  belongs to the index name as written, so an alias on one watcher and
  its backing index on another make two leases, and both watchers work
  every alert.
- **The same lease settings**: `ELASTIC_LEASE_INDEX`,
  `LEASE_TTL_SECONDS` and `LEASE_STALL_SECONDS`. A standby with a
  shorter TTL than the active watcher's can take the lease from it while
  it is alive.
- **Its own `INSTANCE_ID`.** The lease names its holder by it, and a
  watcher that finds its own id on the lease treats the interrupted runs
  in its ledger as its own to finish. Two watchers under one id can take
  each other for themselves, and one can then resume its own interrupted
  run on an alert the other has since finished, once an analyst
  re-opens it.
- **Its own `HISTORY_PATH`**, with or without shared memory, because the
  three local ledgers beside it are single-writer files.
- **A key with the lease privileges** listed under
  [Everything it writes](#everything-it-writes).

That is why `docker compose up --scale watch=2` will not do: the shipped
compose file pins one `hostname:` and mounts one `./data`, so every
replica would get the same instance id and the same ledgers. A standby
is a deployment of its own, best on another host, where it also survives
whatever takes the first host down. On one host, add a second compose
service or a second systemd unit and give it its own `INSTANCE_ID`, and
a `HISTORY_PATH` in a directory of its own under `data/`, such as
`data/history-b/investigations.jsonl`, since the shipped unit lets it
write nowhere else and compose keeps nothing else. Set both in compose
under `environment:`, which wins over `env_file:`, and in systemd with
`Environment=` lines, which `.env` does not override. Add `--lease` to
every watcher's command.

### The lease settings

| Setting | Default | Meaning |
|---|---|---|
| `ELASTIC_LEASE_INDEX` | `soc-copilot-leases` | where the lease lives |
| `LEASE_TTL_SECONDS` | 300 | how long the lease may go unrenewed before a standby takes it; also about how long the queue waits after the active watcher crashes |
| `LEASE_STALL_SECONDS` | 3600 | how long the active watcher's loop may make no progress before it hands the lease over |

The watcher checks them at startup, and a setting that breaks a rule
exits 1 with one line, `--lease: ...`, naming the setting, its value and
the limit:

- `LEASE_TTL_SECONDS` is at least 150.
- `LEASE_STALL_SECONDS` is at least twice the TTL, and at least twice
  the poll interval.
- With resuming on, `RESUME_WINDOW_MINUTES` is more than twice the TTL,
  counted in seconds: at least 11 with the default TTL, and at least 6
  with the smallest TTL allowed. A watcher restarted after a crash waits
  a TTL before it works again, and it must still be inside the window
  when it gets back to the interrupted alert. The default of 30 passes,
  and 0 (resuming off) always does. A window of 1 to 10 minutes with the
  default TTL does not, and the watcher refuses to start.
- `ELASTIC_LEASE_INDEX` is not the alerts, results, events or memory
  index. The check compares names only, so it cannot see through an
  alias, and the lease, a document rewritten in place, would then land
  among another index's data. Make the lease index a concrete index of
  its own, never an alias of another.

A cluster that cannot be reached at startup is not a configuration
problem and does not exit 1: the watcher logs a WARNING and starts
standing by, and its failed reads page and exit like any outage. With
`HISTORY_BACKEND=elastic` the memory index is checked first, and an
outage there still exits 1 (see
[Exit codes and restarts](#exit-codes-and-restarts)).

### Shared memory, if the desk syncs rulings

Only the active watcher syncs rulings from TheHive, and a sync applies
a ruling only to an alert its own records show it handled. With local
memory, a ruling on an alert another watcher worked is therefore not
applied: every sync, five minutes apart, lists it in a WARNING among
the rulings not applied, and the alert's results row goes without the
analyst's verdict until the watcher that worked the alert is active
again, or until `--sync-feedback` runs on that watcher's history. With
`HISTORY_BACKEND=elastic` the active watcher sees every instance's
investigations and applies all their rulings. A desk that syncs rulings
should share memory.

### How long a failover takes

- **A crash** (or SIGKILL, a second SIGTERM, or a drain that outlasts
  the stop grace) leaves the lease behind. A standby takes it over a TTL
  after the last renewal it saw, plus up to ten seconds. The active
  watcher renews at least every third of a TTL, so with the default TTL
  the queue waits between about three and five minutes. The new active
  watcher investigates the alert that was in flight afresh, because it
  cannot finish another watcher's run.
- **A clean stop** finishes the alert in flight and then releases the
  lease, and so does an exit 2 from the watchdog or from a dead renewer,
  which comes between alerts. A standby takes the lease over within
  about ten seconds of the release. When the cluster is down at that
  moment the release cannot land, and the lease lapses a TTL after its
  last renewal instead. A watcher restarted at once after an exit 2
  leaves that release to the standbys for 20 seconds before it takes
  it back itself.
- **A hang.** Once the active watcher's loop has made no progress for
  `LEASE_STALL_SECONDS` (an hour by default), it logs an ERROR, `The
  watch loop has made no progress for ...`, and releases the lease. A
  standby takes over within about ten seconds and pages (see
  [Health pages](#health-pages)). If the release cannot land, the lease
  lapses a TTL after its last renewal, and that takeover does not page.
- **The active watcher cut off from Elasticsearch.** Its cycles fail
  and page as for any outage, a standby that can still reach the
  cluster takes over a TTL after the last renewal it saw, and the
  cut-off watcher stands by once it hears from the cluster again. A
  standby that is cut off too does not count the outage against the
  holder, so it never takes the lease from a live watcher the moment
  the cluster returns.

After a failover under `--dedup`, the new active watcher pays for its
own first copy of a noisy detection, because dedup never borrows
another instance's verdict.

To see which watcher is active, read a standby's log: it says `Standing
by: <holder> holds the lease on <alerts index> (token ...)` when it
starts and whenever the holder or the token changes. The watcher that
takes the lease logs `Took the lease on <alerts index>: ...` at WARNING,
saying how it got it. Every watcher's startup line carries its lease
settings, for example `lease soc-copilot-leases/1a2b3c4d, TTL 300s,
stall limit 3600s, holder soc-desk-01, token 9f8e7d6c`. Compare those
lines across the watchers of a queue: the eight characters after the
index name identify the queue's lease, and they and the settings must
match on every watcher, while the holders differ.

### Handing over, and leaving the lease alone

To force a handover, stop the active watcher: `systemctl stop` its unit,
or `docker compose stop` its service, naming only that one. It drains,
releases the lease, and a standby takes over within seconds. Wait for
the standby's `Took the lease on ...` line, then start the old one
again, and it comes back as a standby. Do not use `systemctl restart` or
`docker compose restart` for this: the restarted watcher can take its
own `stop` release straight back before any standby has read it.

Stop **every** watcher before you touch the lease document or the lease
index, and never edit or delete either to force a handover. Deleting the
document or the index, or setting `released` by hand, under a running
watcher lets a standby take over at once, and an alert the old holder
was delivering at that moment can be delivered twice, with a second
results row, a second status write and a second page. Deleting the index
can cost more. A new index numbers its writes from zero again, so the
old holder's next renewal can be accepted on a version the new holder
wrote. The old holder then has the lease back without knowing it was
gone, and it goes on working the rest of its cycle beside the new
holder, including alerts the new holder has already worked.

### When the active watcher pages and a standby is healthy

Stop the active watcher. A sick active watcher keeps the lease: one
whose cycles keep running and complete no work (the model key on its
host expired, say) pages after three cycles and hands over only when it
exits after thirty, and a streak confined to one failing alert never
exits at all. When it does exit and a supervisor restarts it at once,
the restarted watcher does not take the queue back: it logs `Standing
by: this instance, <id>, released the lease on <alerts index>
(watchdog), ...` and leaves the release to the standby for 20 seconds.
Stopping it hands the queue to the standby within seconds, and its own
problem can be fixed while it is out of the way.
If the page names one alert that fails cycle after cycle, acknowledge
or fix that alert in Elastic instead: a standby would fail on it too.

### When to raise `LEASE_STALL_SECONDS`

When one investigation, or one feedback sync from TheHive, can run
longer than it. A single model call, or a sync that reads a TheHive case
for every alert promoted to one, makes no progress the stall rule can
see while it runs. With too low a limit that alert passes from watcher
to watcher, each handover paying for another model call, logging an
ERROR and paging, and if it is that slow on every watcher it never
completes. A sync that slow on every watcher holds up the whole queue
the same way, because a watcher syncs as soon as it takes the lease.

### Known limits you can meet

- **A second results row.** A watcher that loses the lease between an
  alert's two writes, after pushing the result and before writing the
  status (killed, cut off, or refused for a full TTL), leaves the alert
  open, and a different watcher that takes over investigates it again
  and pushes a second row. A restart under the same instance id resumes
  the run instead, and pushes nothing twice.
- **An alert without its case and page.** An active watcher killed right
  after writing the status leaves the alert acknowledged or closed and
  never opens its case or sends its page. Only open alerts are fetched,
  so nobody comes back to it. An automatic closure can lose its closure
  record the same way. One watcher without `--lease` has the same gap.
- **A lapse that does not page.** When a stall release cannot land, the
  lease lapses a TTL later and the standby that takes it does not page.
  The stalled watcher's ERROR line is then the only trace of the hang.
- **A fresh look at every interrupted run.** A watcher that takes the
  lease after another instance held it marks every run it left
  interrupted `lost`, including runs nobody else touched, and
  investigates those alerts afresh if they are still open. Turning
  `--lease` on for the first time costs the same.

The whole list, with the reasons, is under
[Known limits](../docs/design/operations.md#known-limits) in the design
notes.

## Reading the log

Two knobs in `.env`, validated loudly at startup:

- `LOG_FORMAT=json` emits one `{"ts","level","msg","alert_id"}` object
  per line (`ts` is UTC ISO-8601; `alert_id` is present on every line
  logged while that alert was being worked, so
  `jq 'select(.alert_id=="X")'` replays one alert's story). The default
  `text` is the same prose as always, message-only — journald and
  docker already stamp timestamps, so the copilot doesn't double them.
- `LOG_LEVEL` (default `INFO`): progress is INFO, degraded-but-
  continuing (a failed webhook page, a TheHive outage, a feedback-sync
  miss) is WARNING, a failed alert or cycle is ERROR. `journalctl -p
  warning` is the "problems only" view of an unattended night — health
  lines are WARNING and up, so that view never hides them.

Under the systemd unit the `journalctl -p` filter works because the
copilot detects that stderr is the journal socket (`$JOURNAL_STREAM`)
and prefixes each line with the sd-daemon `<N>` priority token, which
journald strips and records as the line's real priority. Without that,
every captured line would sit at the unit default (info) and the
filtered view would be empty. The prefix appears ONLY when stderr is
the journal — terminals, pipes, and Docker never see it. `docker logs`
has no priority filter at all: there, use `LOG_FORMAT=json` and filter
with `jq 'select(.level != "INFO")'`.

A line saying that a key or setting "starts or ends with a space, tab or
line break", "has a character outside ASCII" or "has a control character
in it" names a value that no HTTP header can carry. Nothing was sent, and
the copilot does not print the value. Remove the character (most often a
newline at the end of a key copied from a file) and restart.

A line saying that `no_proxy` lists an entry "which the Anthropic client
cannot read" or "which the HTTP client cannot read" names a host in the
list of hosts to reach without a proxy. The Claude client reads that list
when it is built and cannot read a punycode host name (one with `xn--`) or
a host name with a letter outside ASCII, and the HTTP client for
Elasticsearch, Kibana, TheHive and the webhook cannot read the second
kind, so the client was not built and nothing was sent. An entry written
as a URL is named only when the part between `://` and the next `/` holds
a `*`, and no entry is named in a list that holds a bare `*`. The line
spells the variable as it is set (`no_proxy`, `NO_PROXY` or another case),
shows a character that cannot be printed, such as a line break, as an
escape like `\n`, and only describes an entry with an `@` in it, which can
hold a password. Remove that entry from it wherever soc-copilot runs
(`.env`, a compose `environment:` entry, a systemd `Environment=` line or
the shell) and restart. Any other proxy value the clients cannot read,
such as a raw `/` in a password in `HTTPS_PROXY`, stops soc-copilot with
one line that names the error and the settings that are set in their
usual spellings (such as `HTTPS_PROXY` and `https_proxy`), or all of them
when none of those is set, and none of their values, when a client built
at startup cannot read it. For a proxy URL whose scheme the clients do
not know, such as `ftp://`, that line names only the proxy URL settings,
by the same rule. Anthropic's client may also print an
`Exception ignored in: <function AsyncHttpxClientWrapper.__del__ ...>`
block that ends in `has no attribute '_state'`. It holds no value and
needs no action. Under `--watch`, a value only the HTTP client refuses,
such as `http://xn--x.example` in `no_proxy`, stops soc-copilot this way
only with `--lease` or `HISTORY_BACKEND=elastic`, which build an HTTP
client before the `Watching ...` line. Without either, the watch starts
and each poll cycle logs the same one line after
`Poll cycle failed (retrying in ...):`. If `WEBHOOK_URL` is set, the
watchdog's pages fail with it too
(`HEALTH: could not page webhook (...)`), so nobody is paged. The loop
runs until the watchdog ends it with `Watch loop exiting: ...` and exit
code 2. Check each setting the line names in those same places and
restart.

**The history files are the copilot's memory.** Losing them loses
prior-sighting context, dedup anchors, the scorecard's evidence, and
the provenance ledger that lets analyst rulings be trusted. Back up
`data/history/` like you back up any small append-only database — and
with shared memory, back up the memory index too and keep backing up
`data/history/`, which still holds the three local ledgers. And beside
them, the two operator-owned inputs a rebuild cannot regenerate:
`data/asset_context.json` (your tuned inventory, the false-positive
discriminator) and `.env` (secrets — store it wherever you keep
secrets, not with the data).

## Exit codes and restarts

| Code | Meaning | Right response |
|---|---|---|
| 0 | clean end: one-shot commands, and a **drained stop** of `--watch` (SIGTERM finished the in-flight alert and exited) | none |
| 1 | configuration error (missing/invalid key, bad `WEBHOOK_URL`) — printed as one line, at startup. With `HISTORY_BACKEND=elastic`, a memory index that cannot be reached at startup lands here too: the desk refuses to begin with no memory rather than begin with a blank one. With `--lease`, so do a lease setting that breaks a rule and a lease index the key may not use, each on a line beginning `--lease:`. For the lease, a cluster that cannot be reached is an outage and not a configuration error: the watcher starts standing by and pages as in any outage. `--from-elastic` also exits 1 with one line when it cannot fetch from Elasticsearch, httpx refuses `ELASTIC_URL`, or a push fails; check that Elasticsearch is running and that `ELASTIC_URL` is right | fix `.env`, start again. If the message names the memory index, the cluster is the problem — the supervisor will keep retrying until the start limit turns it into a failed unit. If it names the lease index, give the key the privileges it lists, or fix the setting it names: `ELASTIC_URL`, `ELASTIC_API_KEY` or a proxy variable |
| 2 | four causes, told apart by what comes just before the exit: an **instant** exit 2 with a usage message is argparse rejecting a flag (fix the command); `Watch loop exiting: ...` after ~30 minutes is **the watchdog giving up** on systemic failure (fetch crashing, 2+ distinct alerts all failing, or a lease it cannot confirm); `Standby exiting: ...` after thirty poll intervals is **a standby giving up**, because in none of them could it have taken over; and `The lease renewer is not running ...`, found at the active watcher's next check of the lease, is **a renewer that died**, after which the lease is released for a standby | typo: fix the flag. The others: the supervisor restarts it; if it exits 2 again, read the log (stderr — `journalctl`/`docker logs` capture it): the active watcher prints its cause every cycle, and a standby names its cause in the `What failed:` sentence of its heartbeat and its `Standby exiting: ...` line. A renewer that died is a bug: keep that log |
| 130 | operator Ctrl+C | none |
| 143 | SIGTERM outside a drain: a **second** signal during a watch drain (immediate stop on request), a signal arriving during watch *startup* before the drain handler is installed, or a signal to a one-shot command. In each case the process dies **by** the signal, which systemd counts as a clean stop (no `SuccessExitStatus=` needed) | none — this is what an impatient (or non-watch) stop looks like |

Both shipped supervisors (`restart: unless-stopped` in compose,
`Restart=on-failure` in the unit) catch exit 2. Only the systemd path
re-reads `.env` on restart; a compose policy restart reuses the env the
container was CREATED with, so after editing `.env` run
`docker compose up -d` (compose sees the changed env file and
recreates). The systemd unit stops
retrying after 10 failures in an hour so a hard-broken config becomes a
visibly failed unit instead of an infinite flap.

## Health pages

If `WEBHOOK_URL` is set, the loop pages **about itself** — even without
`--notify` (that flag gates per-alert noise; the desk being down is the
one message the channel exists for):

- after ~3 minutes of completing no work: one page per outage **per
  process lifetime** — under a supervisor, a persistent systemic outage
  therefore re-pages each restart round, roughly twice an hour, which is
  a deliberate reminder cadence rather than a pager storm; text
  beginning `🤒 soc-copilot watch loop is unhealthy` (systemic — the
  exit countdown is real) or `🤒 soc-copilot watch loop is stuck`
  (one poisoned alert; the page says the process stays up, because it
  does) — check the log (stderr) for the per-cycle cause
  (`FAILED (will retry next cycle): ...` or
  `Poll cycle failed (retrying in Ns): ...`);
- just before an exit-2: a goodbye page saying it is handing over to
  the supervisor.

A page that names ONE alert id failing repeatedly with a quiet queue is
a poisoned record, not an outage: the process deliberately stays up.
Acknowledge or fix that alert in Elastic and the loop moves on.

Every sick cycle that takes no action itself — from the first, and
through the stretch between the page (3) and the exit (30) — the log
carries a heartbeat at WARNING: `HEALTH: sick streak at N consecutive
cycle(s), pages at 3 ...` (or `paged at 3` once it has), saying which
kind of sick the desk is — `systemic — exits for a supervisor restart
at 30`, or `confined to <alert id> — pages then holds` (the
lone-poisoned-record case above, which never exits). Recovery is
announced the same way (`HEALTH: recovered — work is completing again
after N sick cycle(s)`), at WARNING too, so a `journalctl -p warning`
view that saw the outage start also sees it end.

### Pages with `--lease`

**The active watcher** pages as above. When it cannot confirm its lease,
the cycle ends there with an ERROR, `Could not confirm the lease in
<lease index>, so this cycle ends here (no alert is at fault): ...`, and
a cycle that ends this way before it has completed an investigation
counts like a failed fetch. That failure names no alert, so the
unhealthy page and the goodbye page end with a sentence saying what
failed, for example `What failed: confirming the lease in
soc-copilot-leases (HTTP 503).` Its heartbeat and its `Watch loop
exiting: ...` line do not carry that sentence, and a streak of failing
alerts keeps the wording above.

**A standby** pages about whether it could take over if it had to. It
reports once per poll interval, and an interval is sick when no read of
the lease worked in it or a step it tried failed. After three sick
intervals in a row it pages `🤒 soc-copilot standby is unhealthy: N
intervals in a row it could not have taken over. What failed: ... If no
watcher holds the lease, nobody is working the queue. Still trying;
...`, and after thirty it pages `🤒 soc-copilot standby is exiting ...`,
with the same two sentences, and exits 2. The `Standby exiting: ...`
line and its heartbeat, `HEALTH: standby sick streak at N consecutive
interval(s), pages at 3, exits at 30.`, end with the `What failed:`
sentence, and its recovery says `HEALTH: recovered:
this standby can take over again after N sick interval(s).` The steps
the sentence can name are reading the lease, checking the lease index,
creating the lease and taking it over, each with the lease index's
name, and marking interrupted runs lost in the local ledger. Each comes
with a short reason in parentheses, such as `no answer` or `HTTP 403`,
and the first time a step fails the log has its whole error in a
WARNING beginning `While standing by, ...`. A sick standby cannot tell
whether the queue is worked, because an active watcher on another host
may be working it well. But every watcher starts as a standby, and so
does one restarted into an outage. So when no watcher holds the lease,
after the active watcher's exit in an outage that outlasts it, at a
start into an outage, or with a lone watcher, these standby pages are
the outage pages, and nobody is working the queue, as they say.

**A standby that took over after a hang** pages `🤒 soc-copilot: <new
holder> took the alert queue over from <old holder>, whose watch loop
stopped making progress. Check <old holder>.` The hung watcher cannot
page for itself: its lease renewer, which runs on a thread of its own,
only logs the ERROR `The watch loop has made no progress for ...` and
releases the lease. Look in the old holder's log for what it was doing
when its loop stopped. If that was one investigation or one feedback
sync that runs long, see [When to raise
`LEASE_STALL_SECONDS`](#when-to-raise-lease_stall_seconds). A loop that
moves again finds the lease given up and goes back to standing by on its
own, and one that never moves again needs a restart, after which it
stands by too. A lone watcher with `--lease` has no standby to take
over, so once its loop moves again it takes its own lease back, and the
page names it twice: `host-a took the alert queue over from host-a,
whose watch loop stopped making progress. Check host-a.`

## Stopping, restarting, upgrading

Stopping is `docker compose down` / `systemctl stop soc-copilot-watch`.
Both deliver SIGTERM, and SIGTERM is a **drain**: the loop finishes the
alert in flight (its model call is already paid for; the verdict is
pushed, the alert acknowledged/closed, the record written), starts
nothing new, and exits 0. Unstarted alerts stay open in Elastic for the
next start.

A **second SIGTERM** stops immediately — the operator saying "now".
How to send it depends on the supervisor, and the obvious move is not
always right:

- **Docker**: run `docker stop` (or `docker compose down`) again; the
  second invocation delivers a second SIGTERM.
- **systemd**: `systemctl kill soc-copilot-watch`. Re-running
  `systemctl stop` does **not** send a second signal — the request
  merges into the pending stop job and you simply wait out the grace.

Both shipped supervisors give the drain 120 seconds
(`stop_grace_period` / `TimeoutStopSec`). That comfortably covers a
*typical* alert (this repo's recorded agentic telemetry is ~48s end to
end) — it is deliberately **not** claimed to cover the worst case,
because there is no bounded one: the Anthropic client uses the SDK
defaults (600s read timeout, 2 retries) and the agentic loop allows 15
iterations, so one stalled model call can outlast any sane grace. Raise
both values if your alerts are slower than your patience. When the
grace does run out, SIGKILL lands and the fallback contract holds — the
store records a closure only after both Elastic writes succeed, so a
kill can undercount automation but never invent a closure, and the
interrupted alert is still open next start.

That still-open alert is picked up on the next start and **finished**,
not re-investigated: the verdict was recorded before any Elastic write,
so the loop replays the writes that never landed rather than paying for
the same conclusion twice (`soc_copilot/resume.py`). You will see one
WARNING per resumed alert naming the original investigation time and
verdict.

What makes an alert resumable is the progress ledger, not guesswork: the
loop writes `started` before it commits to an alert and `completed` once
every effect has landed, and only an alert whose latest entry is
`started` is resumed. The record it resumes must come from that same
attempt: each attempt's id is written on its `started` line and on the
investigation record it produces, and the two must match. Two
consequences worth knowing:

- **Re-opening an alert in Elastic to demand a second look always
  works.** A completed alert that comes back is investigated afresh, at
  any interval — the ledger says it finished, so it is not mistaken for
  a crash. If that fresh look itself fails before recording anything,
  the record on disk is still the earlier attempt's, so the next cycle
  investigates the alert afresh again. (This was the review's sharpest
  catch: an earlier version inferred interruption from "recent record +
  still open", which silently answered an analyst's re-open with the
  stale verdict, opened a second TheHive case and paged twice.)
- **A one-shot `soc-copilot --from-elastic` run never seeds a resume.**
  It records investigations without touching alert status, writes no
  progress ledger entry, and stamps no attempt id on its records, so the
  watch service will not later commit that dry run's verdicts, even when
  the watch loop's own attempt on the same alert fails before recording.

With `--lease` the ledger has a third entry, `lost`. Right before a
watcher writes the lease under its own name, by creating it or by taking
it over from any holder but its own instance id, it appends `lost` for
every alert whose latest entry is `started` and logs a WARNING, `Marked
N interrupted run(s) lost, because this standby is about to take the
lease on ...`. Another watcher may have worked those alerts while this
one stood by, so none of them is resumed, and any still open gets a
fresh investigation. A watcher that cannot write those lines does not
take the lease and tries again at its next read. Taking the lease over
from its own instance id, as after a restart of its own, skips this, so
a lone watcher still finishes what a crash interrupted.

Resuming is additionally bounded to `RESUME_WINDOW_MINUTES` of the
original investigation (default 30; set `RESUME_WINDOW_MINUTES=0` in
`.env` to disable it) and never happens once an analyst has ruled on the
alert. The watch loop's startup line reports which window is in force.

A resume adds no investigation record — it concludes nothing new, so it
records nothing new, and the cost telemetry is not double-counted. It
does write the ledger's `completed` line, and (if the resumed verdict
qualifies under `--auto-close`) a closure record and the case/page the
interrupted run still owed.

With `--lease`, stopping the active watcher also hands the queue over:
once its drain is over it releases the lease, and a standby takes it
over within about ten seconds when the release lands. A crash, a second
SIGTERM or the SIGKILL at the end of the grace leaves the lease
unreleased, and a standby takes it over a TTL after the last renewal
instead (see [How long a failover takes](#how-long-a-failover-takes)). A
standby has nothing in flight, so it stops at once and exits 0, though
it logs the same `Stopped cleanly: drained in-flight work; ...` line as
a watcher that drained.

A lone watcher with `--lease` that is restarted after a crash finds its
last process's lease unreleased, under a token it does not know, and
waits a full TTL from its first read before it takes the lease back:
about five minutes with the default TTL, on top of the unit's own
`RestartSec=60` under systemd. Then it resumes the interrupted run as
above, if the run is still inside `RESUME_WINDOW_MINUTES`, and the
window rule under [The lease settings](#the-lease-settings) makes room
for this wait. After a clean stop it finds the lease released under its
own instance id and takes it back at once. After an exit 2 from the
watchdog or a dead renewer, or anything else that releases with `error`,
such as a Ctrl+C to a watcher you started by hand in a terminal, it logs
`Standing by: this instance, <id>, released the lease on ...` and waits
20 seconds first, which is there to let a standby go before the watcher
that was sick.

Upgrades
are: stop, pull/rebuild, start; there are no migrations — the history
files are append-only JSONL that new code reads as-is (records from
before a field existed are handled explicitly, see the store's tests).
One visible effect of upgrading to a version that stamps attempt ids: an
alert whose run was interrupted before the upgrade gets a fresh
investigation instead of a resume, because its ledger line and record
carry no attempt id.

With standbys, upgrade the standbys first, one at a time, and the
active watcher last. Each standby comes back as a standby, and stopping
the active watcher then hands the queue to an upgraded watcher within
seconds of its drain, so the queue changes hands only once.

## Rotating the history

Retention, not size. After the index work the store parses appends in
well under a millisecond at 100k records and the memory scans run in
fractions of one, so nothing here is a performance fix. What forces the
issue is that an investigation record contains usernames, mailbox
addresses, hostnames and source IPs, and a retention policy needs a way
to age that out on a schedule.

    soc-copilot --rotate-history [DAYS] [--dry-run] [--include-human-records]

Default 90 days. **Stop the service first.** Records older than the
cutoff are moved to `data/history/archive/<UTC-timestamp>/`; nothing is
deleted, so a rotation you regret is a `cat` away from being undone.
Start with `--dry-run`, which plans through exactly the same code path
and changes nothing.

**Two files are held back on purpose, and the investigation rows their
rulings point at are pinned with them.** The command says so every time
it runs, and reports the pinned count:

- `dispositions.jsonl` — analyst rulings. `closure.py` reads these to
  REFUSE an autonomous close when a human has overturned the copilot on
  a related indicator. Archive them and the desk becomes *more* willing
  to close what a human already called real.
- `created_alerts.jsonl` — the provenance ledger that lets a synced
  TheHive ruling be trusted at all. Archive it and later rulings on
  those cases arrive un-provenanced and are rejected.

Both grow at human speed rather than alert speed, so there is no
operational reason to trim them. `--include-human-records` rotates them
anyway if a retention obligation leaves you no choice — take the safety
cost knowingly.

Holding those two files back is not enough on its own, which is worth
knowing if you ever reason about this yourself: the auto-close gate does
not read `dispositions.jsonl`. It reads the *prior sightings* attached to
an investigation, and those are built by walking the **investigations**
index and only then joining the ruling on. Archive the investigation row
and the retained ruling has nothing to attach to. So any investigation
row whose alert has a ruling is **pinned** — retained regardless of age —
and the report counts them separately from the unclassifiable ones.

What rotating the rest costs, all in the safe direction: prior sightings
and dedup anchors for *unruled* alerts older than the cutoff disappear,
so a repeat that would have been suppressed is investigated afresh (you
pay for a look you could have skipped); the scorecard's automation rate
stops counting the archived closures, and note the scorecard reads the
whole store with no window of its own, so its historical numbers shrink
with the retention you choose; and `watch_progress.jsonl` entries going
away simply means nothing from before the cutoff is resumable.

Records whose age cannot be established — malformed lines, or records
from before `investigated_at` existed — are **kept**, never archived,
and the report counts them. Aging a record out requires knowing it is
old.

**With shared memory this command only rotates what is still local.**
The investigations and rulings ledgers live in the memory index, which
this command cannot split; it lists them as held back and points at the
cluster. Everything above about pinning applies just as hard there — an
ILM policy or delete-by-query that ages out an investigation row whose
alert carries a ruling turns a documented block on autonomous closure
into an auto-close, and no warning will be printed by anything. The
three local ledgers are still rotated normally, which matters because
`watch_progress.jsonl` grows two lines per alert whatever the backend
is.

If the watch loop is running, rotation aborts with exit 1 and changes
nothing: every file's size is re-checked before any of them is replaced,
so a loop appending mid-rotation is detected rather than silently losing
those records. Detection is not avoidance — stop the service.

## Response actions in the output

Every true-positive investigation carries a `response_actions` list —
typed containment steps derived deterministically from its own findings
(`soc_copilot/actions.py`). They appear in the JSON, in the HTML report,
in the TheHive case description, and as a narration block on stderr.

**Nothing in this repo executes them.** They are proposals. Read the
status before acting:

| Status | Means |
|---|---|
| `proposed` | Nothing the desk knows argues against it. |
| `needs_approval` | The target is operator-inventoried infrastructure (owner named), or shared infrastructure such as a widely-scanned domain. Get the owner's agreement first. |
| `withheld` | The desk considered it and refused. The rationale says why — read these, or you will make the same call by hand without the reason. |

The `basis` field is not cosmetic. `reputation` means external ground
truth about the target itself and holds whatever this alert turns out to
be. `technique` means the investigation's ATT&CK mapping — a model
judgment about *this* alert. `analysis` means a deterministic analyzer's
finding. Weigh a `technique`-grounded `disable_account` differently from
a `reputation`-grounded `block_ip`.

Two limits worth knowing before you work the list in bulk:

- **The inventory gate reaches only what the asset matcher matched** —
  IPs, hosts, service accounts and SaaS apps, from *this* alert. An
  entity your inventory documents but the matcher did not match on this
  alert cannot be gated by it. Keeping `data/asset_context.json` current
  is what makes `needs_approval` fire.
- **A `block_ip` is a perimeter change and the desk does not know your
  topology.** It refuses non-routable addresses and AbuseIPDB-whitelisted
  ones; it cannot know that a given address is your own egress NAT.

## Keeping the inventory current

    soc-copilot --propose-inventory [DAYS]

Read-only, no API calls, safe to run while the watch loop is running.
**It writes nothing to `data/asset_context.json`** — it prints evidence
for entries you write by hand.

`data/asset_context.json` is the trust anchor: it is the one source the
copilot may cite for "this is sanctioned infrastructure", and its own
header warns that a stale entry blessing a decommissioned scanner is an
attacker's best friend. Keeping it current is an operator job, and this
command is the input to it.

What it prints:

- **CANDIDATES** — identifiers that recurred in 3+ alerts *analysts
  dismissed*, across 2+ days, and are not already in the inventory. Only
  analyst rulings count; the copilot's own false-positive verdicts are
  never evidence here, because an entry learned from model output would
  let the desk cite its own opinion back at itself as authority.
- **REFUSED** — recurred, but an analyst has since confirmed a true
  positive on the same entity. Do not write these.
- **STALE ENTRIES** — already in your inventory, *and* since confirmed in
  a true positive. This is the dangerous row: an entry that is currently
  telling every investigation the asset is sanctioned, on an asset the
  desk has been wrong about. Re-read it.
- A JSON fragment with `role`, `owner` and `notes` left as **TODO**. It
  is deliberately not paste-ready. `role` is the sentence a future
  investigation will cite to call activity routine; the desk has shown
  the identifier recurs in dismissed alerts, which is not the same claim.

Read the caveats on individual rows. A `service_accounts` proposal only
means the identifier arrived in a `user.name` field — a **person's**
account recurring in dismissed alerts is a case for training or a
detection change, not an entry that blesses it as automation. An `ips`
entry is only a pointer to a `hosts` entry and grants the bare role
"inventoried asset" on its own.

`DAYS` bounds the evidence, never the refusals: an entity an analyst has
ever confirmed is refused whatever window you pass, because an inventory
entry does not expire the way a report does.

## Knowing what you are not watching

`--tuning-report` reads detections that fired. It cannot see a rule that
never fired or a technique nothing is watching, and it says so. These two
commands are the other half.

    soc-copilot --import-rules          # needs KIBANA_URL + ELASTIC_API_KEY
    soc-copilot --coverage-report

The import reads Kibana's detection engine — **Kibana, not
Elasticsearch**: detection rules are saved objects behind Kibana's API,
not documents in an index, so `KIBANA_URL` is its own setting and usually
a different host from `ELASTIC_URL`. The key needs read on the detection
engine (`securitySolution` read is enough); nothing here writes to
Kibana.

It writes a snapshot to `data/rules/elastic_rules.json` rather than
querying live on every report, for the same reason the reputation
cassette exists: a coverage map that changes because somebody toggled a
rule between two runs is a document nobody can act on. The snapshot
records when it was taken and the report prints that date. **Re-import
before you act on the map**; there is deliberately no expiry that would
quietly refuse to run.

The snapshot is gitignored. It describes your SIEM — rule names, index
patterns, Kibana object ids — and it is environment state, not source.

### Reading the report

Four states, and the second and third are the ones to read carefully:

| State | Means |
|---|---|
| CONFIRMED | a deployed, enabled rule claiming exactly this ONE technique has fired here, and an analyst ruled one of those firings a true positive |
| FIRING | a rule claims it and has fired, but nothing it caught was ever confirmed |
| WRITTEN | a rule claims it and has **never fired here** — not coverage |
| BLIND | nothing enabled and deployed claims it |

A **disabled** rule counts BLIND, not WRITTEN: switched off and absent
are the same thing at the moment an attacker uses the technique.

**WRITTEN is the number to act on.** A rule that has never fired may be
mis-scoped, pointed at an index that no longer exists, or quietly broken,
and nothing here can tell those apart from one that has simply never been
exercised. The `RULES THAT HAVE NEVER FIRED` list names them.

`CONFIRMED AT RULE LEVEL ONLY` lists techniques held at FIRING although
their claiming rule caught something an analyst confirmed — the rule
claims several techniques, and a confirmation is per alert, so the
record cannot say which claim it validated. Narrow the rule's ATT&CK
mapping in Kibana and the next confirmation lands on a technique.

`AMBIGUOUS NAMES` lists enabled rules whose display name is shared with
any other deployed rule — enabled or not, because a disabled original's
historical firings still sit under the name its enabled clone now
carries. Alerts carry only the name, so firings under a shared one
cannot be attributed to a specific rule; their techniques are capped at
WRITTEN until the rules are renamed in Kibana — which is where this is
fixable.

`CLAIM DISPROVEN IN THE FIELD` is the sharpest line in the report: a
rule claims the technique, an analyst confirmed the technique actually
happening, and the claiming rule never fired. The attack occurred and
something else caught it. Fix that rule first.

`FIRING, NOT INVENTORIED` means alerts are arriving from a detection the
import does not know. Either the snapshot is stale, or something outside
the detection engine is generating alerts — a correlation search in
another product, a scheduled query — and that detection is invisible to
every state above.

`CAUGHT WITHOUT A CLAIM` is the desk finding its own gaps: techniques the
copilot mapped onto alerts an **analyst** confirmed, where nothing
deployed claims the technique. It is the only place the model's ATT&CK
mapping is used at all, and it can only open a gap, never close one.

### What the map does not say

- **BLIND means "nothing this import can see claims it"**, not "nothing
  is watching". A detection living outside the detection engine does not
  appear.
- The denominator is the 492 techniques tracked adversary groups have
  used, not all of ATT&CK. The report prints this above the percentages.
- The Sigma rules in `data/sigma/` are **not deployed** and never count
  as coverage. Where they matched real alerts on techniques the estate is
  blind to, they appear as `RECOGNISABLE, NOT DEPLOYED` — a shortlist of
  detections already written and known to fire on your data, which is a
  reason to deploy something rather than evidence that anything is.
- With no snapshot imported, **no map is drawn at all**. Every technique
  would read BLIND, which is a fact about the import.

## Evidence from somewhere else

Two tools bring in what a file or a link did when someone *else* ran
it. Neither is your sandbox, and the output says so every time.

**Sandbox behaviour for a known hash.** For every hash VirusTotal's
reputation lookup finds, the copilot now also fetches the sandbox
behaviour summary and records a second evidence entry
(`check_file_behavior`). Read its grade before its contents:

| Grade | Means |
|---|---|
| high | the detonation reached an address or host THIS alert names, or dropped a file this alert saw (`alert_overlap`) — the file's behaviour is tied to this host |
| medium | the sandboxes were confident the file is malicious, or an IDS signature fired on its traffic — the file is bad; whether it ran here is still the question |
| low | a report with nothing tying it here (EICAR looks like this: contradictory labels at confidence 5), or no report at all — which is **not** a clean bill |

The hosts and addresses listed are what the sandbox reached, and that
includes the sandbox's own operating system phoning home; the lists are
capped and say how much was cut (`hosts_total`). The ATT&CK techniques
in the digest are sandbox signature heuristics about the file, not
observations from your environment — the copilot is told the same
thing, and the coverage map never counts them.

Quota: this doubles VirusTotal calls per known hash (the free tier is 4
per minute, 500 per day). A hash the reputation call could not find is
not looked up again. A behaviour lookup that FAILS (rate limit, 5xx) is
recorded as an unanswered lookup, and an unanswered lookup blocks
autonomous closure like any other — an alert with a known hash then
waits for a human, which is the intended direction.

**Live URL scans.** `scan_url_live` asks URLScan to fetch a URL now and
waits for the landing page. It is OFF by default because it acts on the
internet: URLScan's fetch tells whoever built the link that it was
opened, the result is published, and quota is spent. To enable it:

    URLSCAN_SUBMIT=true
    URLSCAN_VISIBILITY=unlisted     # public | unlisted | private

With it on, the agentic mode may spend up to two minutes of one turn
waiting for a scan; phase one never submits anything. A deterministic
policy runs before every submission and refuses, with the rule named in
the output (`submitted: false`, `rule: ...`):

| Rule | Refuses |
|---|---|
| scheme / too_long / malformed | not an http(s) URL anyone could have sent |
| userinfo | `user@host` in the authority — a credential or an identity handed to a third party |
| internal | `.internal`, `.corp`, `.local`, a bare hostname, a private / loopback / link-local address |
| inventoried | a host or IP in `data/asset_context.json` (hosts, sanctioned mail senders and their relays) — check it internally instead |
| recipient_token | an email address in the URL, plain, percent-encoded or base64 — opening it confirms a live mailbox and burns the link |

An opaque per-recipient token (`?id=8f3a9c…`) is indistinguishable from
a session id and is NOT caught. Turning the tool on accepts that. A
refusal is an answer, not a failure: it does not mark the investigation
blind. URLScan's own "DNS error" (the host does not resolve) is reported
the same way — it is a fact about the URL.

Neither tool ever becomes a containment action: the sandbox's contacted
hosts and the scanned page's IP are evidence to read, and `actions.py`
skips both tools by name however their payload is shaped.

## Tuning the detections

    soc-copilot --tuning-report [DAYS]

Read-only, no API calls, safe to run while the watch loop is running.
Without `DAYS` it reads all recorded history; with it, the window bounds
which detections appear and their volume figures — **not** the safety
checks, which always read the whole store (see below).

What it prints, and what each part is worth:

- **NOISY DETECTIONS** — 80%+ false positive over at least 5 firings and
  at least 2 judged alerts. Both floors matter: firings count every
  alert the rule raised including near-duplicates the desk suppressed
  without judging, so without the second floor a rule with 39 suppressed
  repeats of one investigated alert reads as "100% false over 40
  firings" on the strength of a single verdict.
- The rate line says how much of it a **human** confirmed. The rest is
  the copilot's opinion. Do not tune a production sensor on an unruled
  rate without reading the alerts.
- Lines beginning `!` are **blockers** — this rule has caught
  analyst-confirmed true positives, or its false-positive calls have
  been overturned. They are printed beside the rate, never averaged in.
- `->` is the actionable half: the entity present in **every** one of
  that rule's false positives, preferring one your asset inventory
  documents. **Scope an exception to that entity — do not disable the
  rule.** If the report says NO SAFE EXCEPTION, the entity you would
  have excepted is one this same rule already caught something on, and
  it names the alert.
- **ALSO CONSIDERED AND REFUSED** appears when a safe candidate exists
  alongside refused ones. Read it. The alias map only links identifiers
  your inventory linked, so a host and its own address are unrelated
  strings to it: "safe" can mean "we could not tell it was the same
  box". Confirm before you write the exception.
- **UNDER-RANKED** is the opposite direction and has no volume
  threshold — one analyst-confirmed true positive that arrived as
  `low`/`medium` is a finding. Raising a detection costs attention;
  quieting one can cost you an attack.

Two scoping rules worth knowing before you act on it:

- **The window never scopes the safety.** Blockers, the true positives
  an exception is checked against, the alias map and the technique table
  all read the whole store regardless of `DAYS`. An exception is a
  permanent change to a sensor and must not get easier to recommend
  because you typed a smaller number.
- **Rotation shrinks the evidence.** `--rotate-history` archives
  investigation rows, and this report reads them. After a rotation a
  rule's firing counts and its true-positive blockers both cover only
  what remains — rulings are pinned, but an old true positive on an
  unruled alert is not. Run the tuning report *before* a rotation if you
  are about to act on it.

Detections are keyed by the rule name the source recorded
(`kibana.alert.rule.name` and the other shapes in `_RULE_PATHS`), and by
the alert title when the source named no rule. Title-keyed rows are
marked `[key derived from title]` and never share a row with a
rule-keyed one. A templated title (Kibana's `reason`) splits one rule
across many rows, so each lands under the floor and nothing is
recommended — noise hidden rather than invented, which is the direction
to fail in.

## Docker specifics

One-time setup, then build and run:

    echo "HOST_UID=$(id -u)" >> .env
    echo "HOST_GID=$(id -g)" >> .env
    docker compose up -d --build
    docker compose logs -f watch

(Not a `UID=... docker compose up` prefix: bash keeps `UID` readonly
and unexported, so that command prints a warning, passes nothing, and
the container silently runs as the fallback uid — on any host that
isn't uid 1000, every history write then fails after the paid model
call. Setting `HOST_UID`/`HOST_GID` once in `.env` is read by compose
on every invocation.)

Snap-installed Docker cannot bind-mount paths outside your home
directory (a `/tmp` checkout mounts as an empty root-owned dir and every
history write fails with `PermissionError`) — keep the checkout under
`$HOME`, or install Docker from the official repositories.

`.env` is read at start via `env_file:` and is never in the image
(`.dockerignore` keeps it, and any local `data/history/`, out of the
build context). With `HOST_UID`/`HOST_GID` set, the container runs as the host
user so the bind-mounted `data/` stays writable on both sides. One-shot commands reuse the same
image:

    docker compose run --rm watch --scorecard
