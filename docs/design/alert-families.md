[Documentation index](../README.md)

# Alert families and enrichment

How the copilot handles specific kinds of alert: phishing headers, attachments and QR codes, OAuth consent, WAF SQL injection, internal log search, and sandbox behavior evidence. Each section covers what the feature does, why it is built that way, and what its adversarial review found.

- [Phishing header analysis](#phishing-header-analysis)
- [Attachments and QR codes](#attachments-and-qr-codes)
- [OAuth consent grants](#oauth-consent-grants)
- [WAF SQL injection and its false positive](#waf-sql-injection-and-its-false-positive)
- [Searching internal logs](#searching-internal-logs)
- [Sandbox behavior evidence](#sandbox-behavior-evidence)

## Phishing header analysis

Phishing is the alert class a SOC sees most. Until this analyzer existed, the copilot read an email alert the way a layperson does: sender string, subject line, "looks urgent". The facts that decide a phishing verdict live in the headers, and they can be computed. So `soc_copilot/phishing.py` computes them deterministically and the model cites them, exactly like the Sigma matcher and the asset inventory.

### Alignment

Getting alignment right is what separates a tool an analyst trusts from one they mute. SPF authenticates the *envelope* sender and DKIM authenticates *a signing domain*. Neither looks at the `From:` address the recipient sees. Only DMARC is anchored to that address, and it passes when SPF or DKIM passes and that identifier's organizational domain matches `From`'s.

So the analyzer computes alignment itself instead of echoing an upstream verdict. It reports each result with its identifier attached. It never says "SPF failed"; it says "SPF pass for `smtp.mailfrom=mail.sg-relay.example`, which does not align with `header.from=corp-payroll.example`". It also keeps `dmarc=none` and `dmarc=fail` as different facts. "Publishes no policy" is different from "authentication failed", and conflating them is the most common amateur error in tools like this.

### Signals and their innocent twins

Every signal carries the legitimate traffic pattern that also produces it. That is the difference between signal and noise. A `Return-Path` on a different domain is how every email service provider works, so the analyzer deliberately does not raise it. It also ignores hop count, private IPs in the trace, and "the link goes to a domain unrelated to the sender", all of which are normal in legitimate bulk mail.

What it does raise is narrow and defensible:

- no aligned authentication
- a reply address on consumer mail while `From` is corporate (the canonical BEC tell)
- a display name claiming a brand its sending domain is not authorized to send as
- a brand in the *subdomain* of someone else's site
- punycode and userinfo-authority tricks
- the recipient's own address in a URL fragment (phishing kits use it to pre-fill the fake login form)
- a trace chain that runs backwards in time

The brand-to-authorized-domain map is operator-owned data, not inference. Without it, a brand-name heuristic flags `"Alice via DocuSign" <dse@docusign.net>` as a phish.

### The fixture pair

The fixture pair is built to punish the lazy version of this analysis. The attack is the sophisticated case: SPF, DKIM and DMARC all pass and align, because the attacker owns the lookalike domain and configured it correctly. A tool that reads `dmarc=pass` as "benign" clears it, so the verdict has to come from what authentication does not cover.

The benign twin is the mirror image. Its envelope domain is unaligned (the thing a naive detector flags), its links go to an unrelated domain, one is a shortener, and the landing path is `/login`. All of that is legitimate, and what makes the twin benign is checkable: a DKIM signature that does align, plus a sanctioned sending arrangement recorded in the operator's inventory. That inventory lives in a new `mail_senders` section, under the same trusted-by-provenance rule as the rest of the asset context.

Both fixtures were calibrated 12/12 across both modes before anything was pinned. The attack lands `true_positive`/high/escalate with T1566.002 every time. The twin lands `false_positive`/high/no-escalate with zero techniques mapped. That discrimination matters, because mapping spearphishing onto a payroll notice is exactly the failure that gets an AI tool switched off.

One property is guarded on purpose: the analyzer returns nothing unless the alert really carries header material. Adding it therefore left every previously calibrated alert family's prompt byte-for-byte unchanged, and a free test pins that across the whole corpus. An enricher that silently perturbs eleven other fixtures' calibration would be a much more expensive mistake than the feature is worth.

### What the review found

The review of this one was brutal, and it earned that. A four-lens adversarial review confirmed 26 findings against my first version, and they were not cosmetic.

Three independent reviewers found the same bug. The Authentication-Results parser merged all DKIM results into one record, so a passing signature's verdict got attached to a different signature's `d=`. A dual-signed message whose brand signature failed would have been reported as aligned to the brand. That fabricates the single fact the module exists to compute, in exactly the case where it matters. Alignment is now evaluated per signature, over passing signatures only, and a test asserts clause order cannot change the verdict.

Two crash paths would have killed whole investigations. `-0000` in a trace chain (RFC 5322's "offset unknown", which CPython returns as a naive datetime while `+0000` is aware) raised `TypeError` on comparison, and a non-string header value did the same.

The rest were wrong answers:

- The organizational-domain approximation failed open. `co.th` was not in the enumerated suffix list, so `acmebank.co.th` and `phisher.co.th` collapsed to the same org domain and were reported as aligned. A generic-second-level rule now sits behind the enumeration.
- Brand tokens were matched as bare substrings, so `ups` inside `groups.google.com` fired a STRONG brand-impersonation signal.
- Mixed-script detection ran over the whole display name, which made every ordinary bilingual name ("Zhang Wei (张伟)") a STRONG homoglyph attack.
- One second of NTP drift tripped the forged-trace signal, whose own benign-cause text claimed that could not happen.
- A quoted-pvalue injection let an attacker forge `dkim=pass` into the header the gateway wrote.
- The sanctioned-sender inventory match vouched for messages using identifiers that had failed authentication.

Every one of those is fixed with a regression test. The analyzer was re-calibrated afterwards (16 more live runs, same verdicts), and the strengths that were too aggressive were demoted with the legitimate pattern named. The uncomfortable lesson is that the parts most likely to be wrong were the ones that looked most authoritative. A confident `aligned: True` printed into the prompt is worse than no analysis at all.

## Attachments and QR codes

Phishing analysis in this repo reads headers and links, which covers the message body. It does not cover the two channels attackers use precisely because the body is covered. A QR code is the limit case. The destination is printed as pixels, so there is no href for the gateway to rewrite, nothing for URL reputation to score, and no hover preview for the user. The click lands on a phone, off the managed endpoint, where neither the proxy nor the EDR is watching. A quishing message can carry zero links, and every URL-based defense in the pipeline has nothing to bite on. Links buried inside a PDF or HTML attachment are the same trick, quieter: gateways rewrite body links, and almost none rewrite attachment content.

### What the analyzer reads

The channel is now a signal. `soc_copilot/phishing.py` reads the attachment records the gateway wrote (filenames, declared types, and any links or QR payloads the gateway extracted) and adds what link anatomy cannot show: how the link reached the user. It opens nothing. It decodes no images, parses no PDFs, detonates nothing, and every summary it writes says so. If your gateway does not record extracted content, these signals do not fire and the gap is real. Implied coverage is the worst thing a security tool can offer, so the docstring states the boundary.

Extracted destinations go through the ordinary URL machinery. A QR target gets punycode, userinfo, brand-in-subdomain and recipient-in-fragment checks exactly as a body link would, because otherwise moving a link into an image would evade every URL check the module has. The attachment signals sit on top: the delivery channel, and the file's own name, type and declared type. Filenames are classified as the operating system resolves them, not as recorded. A trailing dot, an NTFS `::$DATA` suffix or an invisible zero-width character each hide an extension from a literal-string matcher while the file still runs.

### Grading

The grading is where the work is, because a detection that fires on how normal mail works gets muted within a week. A QR destination is graded like this:

- weak when it shares an organizational domain with the sender
- moderate when it belongs to a brand the operator's list records as authorized
- moderate when the sender's own domain could not be determined (unknown is different from wrong)
- strong otherwise

Even the strong branch carries the legitimate pattern, because third-party ticketing and payment platforms are genuinely off-domain. Only the right-to-left override counts as a filename attack, since RLM and the bidi embeddings are ordinary in Arabic and Hebrew filenames. Macro documents, mountable images, cabinets and password-protected archives each carry the workflow that legitimately produces them.

### The fixture pair and the cassette

The two fixtures for this are a quishing attack and a benign twin with the identical shape, where the only discriminator is where the QR points. They waited in a `pending/` directory for three increments. Adding a fixture with new indicators was a red test until the reputation cassette covered them, and the recorder was all-or-nothing: recording two files meant rewriting the frozen ground truth that all 21 calibrated fixtures reproduce their verdicts from (see [Recorded reputation cassettes](calibration.md#recorded-reputation-cassettes)).

The work on [Sandbox behavior evidence](#sandbox-behavior-evidence) removed that coupling. `--missing` records only what has no recording yet and merges it in additively, and the pair landed. Twenty-nine recordings were added: ten for the pair's own declared indicators, and nineteen for the bare Received-chain hosts and registrable parents that the recorder's new header harvester swept from the whole corpus's mail headers, so the agentic model's free-text lookups replay too. Zero existing entries changed.

The recorded values are the fixtures' own argument. The attack's sender IP scores 0 with 0 reports, its domains have no URLScan history, and its hash is unknown to VirusTotal. Fresh attacker infrastructure is clean everywhere, so reputation contributes nothing and the verdict has to come from what the headers and the QR destination say. See the calibration note in `tests/expectations.py` for what the model does with that.

### What the review found

The adversarial review confirmed eleven findings, and they cluster into three lessons.

The grading was binary where reality has three states. When the From: header was absent or unparseable (a gateway recording only `Authentication-Results`, or a display-name-only sender), the code collapsed "the sender's domain is unknown" into "does not align". It emitted a strong signal whose fact asserted a comparison against `the sender unknown`. Three lenses found it independently.

The bounds fought each other. Attachment links go first into the analysis budget so truncation can never drop the un-rewritten channel. But 25 records with 25 URLs each then evicted every body link, trading one blind spot for a worse one. Reserving a share was not enough, because the flood had a second way in: the body walker traverses the attachments too, and it exhausted its own budget before ever reaching the message text. The corpora are now genuinely separate.

The fact strings made claims the code had not established. A cabinet archive was described as mounted. `text/plain` asserted that `.yaml` and `.json` attachments "disagree about what this file is". A macro-format signal derived the plain-format counterpart by string surgery and printed `.xlax`, `.ppax` and `.xlx`, which are file types that do not exist. In a module whose premise is that it computes facts the model cites but never authors, inventing a file format is the worst defect available.

I caught two before the review, by attacking my own code the way the evasion lens would. `Invoice_Q3.exe.` (one appended character) silently disabled every extension-derived signal at once. The verifier's sharpening was worse than my own finding. The empty-signal case is rendered to the model as `Signals: none — the headers presented nothing anomalous. That is evidence toward a false positive`, so the trailing dot did more than omit a finding. It flipped the deterministic block's testimony.

## OAuth consent grants

The hardest false-positive class in cloud is the one where the attack and the sanctioned action are the same audit event. An Entra "Consent to application" record looks identical whether a user just handed a rogue app their mailbox or an admin approved a vetted SaaS tool. The operation, the result and even the multi-tenant flag match. This is the illicit-consent-grant attack (MITRE T1528): the OAuth token is the stolen credential, so there is no malware, no brute force and no failed login, nothing the earlier detection families would catch. It is the sharpest test yet of the project's core bet, that verdicts come from grounded evidence and not from the alert's framing, because here the framing is genuinely ambiguous.

### The pair

The family ships as a calibrated pair.

- The attack (`oauth_consent_grant.json`): a three-day-old, publisher-unverified multi-tenant app, consented to by an individual user and granted `Mail.ReadWrite`/`Files.ReadWrite.All`/`offline_access`. Within two hours the app's service principal reads 1,240 mailbox messages and enumerates 3,487 drive items from a Tor exit under a `python-requests` user agent.
- The benign twin (`benign_oauth_consent.json`): the same operation, but admin consent by the inventoried Application Administrator to the publisher-verified Lucidchart app, with exactly the two scopes the inventory sanctions and zero post-consent data access.

Both were calibrated the house way (n=6/mode via `python -m tests.calibrate`). The attack is `true_positive`/`high`/escalate and the twin is `false_positive`/`medium`/no-escalate, with every pin k/k.

### Grounding the sanctioned verdict

Grounding the "sanctioned" verdict needed a new inventory kind. `data/asset_context.json` grew a `saas_apps` section and `soc_copilot/assets.py` a matcher for it, keyed by the OAuth client-id GUID. That key is deliberate, because an app's display name is attacker-choosable (a rogue app can call itself "Lucidchart" too). A display-name match is honored only when the inventory entry itself lists that name, and the match always reports the inventory's canonical GUID. A spoofed name therefore surfaces the sanctioned identity for the model to compare against the alert's real `app_id`.

The technique pin is `any_of` T1528 (steal the token) or T1550.001 (use it), because calibration showed the model names the attack both defensible ways. Forbidding T1110 and T1566 keeps the observed-versus-anticipated discipline sharp. The audit trail shows consent granted, not guessed, and it shows no lure, so neither brute force nor phishing may be mapped from how the user is assumed to have arrived.

### What the review found

The adversarial review earned its place here on a subtle hollow pass. The benign twin's first title read "Admin consent granted to application Lucidchart (tenant-wide)", while the attack's said "unverified multi-tenant application with mail and file scopes". A reviewer noted that a model could separate the pair on title tone alone, never consulting publisher status, scopes or post-consent activity, and pass both verdict pins with zero grounded reasoning. Every other benign twin in the corpus titles the alarming surface neutrally, and this one leaked the verdict.

Both titles are now symmetric and factual (`OAuth consent granted to multi-tenant application '<name>'`). Re-calibration then showed the fix worked: with the tell gone, both fixtures still hit their verdicts 6/6 on evidence alone.

The same review caught two pivot pins that verified nothing under the substring matcher. `mail` was trivially present because the rogue app is named "Mailbox Sync Assistant", and the benign grounding pivot accepted `lucidchart`, which is alert prose. Both were retired or tightened to inventory-only tokens that appear nowhere in the attacker-influenced alert body. The benign twin's 6/6 grounding pivot now proves the model consulted the operator's record (`CHG-2214`, the sanctioned app list) and did not parrot the alert.

## WAF SQL injection and its false positive

The web-application-attack family poses the same problem as the OAuth one from a different angle: the WAF rule that fires is identical in both alerts. A ModSecurity SQL-injection signature (CRS rule 942100, libinjection) is a notorious false-positive generator. It fingerprints `UNION SELECT` wherever it appears, including inside a developer's search for how to prevent SQL injection.

### The pair

The pair (`waf_sqli_attack.json` / `benign_waf_sqli_fp.json`) is built so the signature can never be the discriminator: both trip 942100. Everything separating them is evidence a competent analyst reads.

- The attack: an external VPS running `sqlmap`, 214 requests across 9 endpoints in five minutes, with union, boolean and time-based payloads in structured query parameters targeting the `users` table.
- The benign twin: one authenticated internal user's single GET to `/wiki/search`, whose query is the natural-language sentence "how to prevent UNION SELECT injection with parameterized queries". It is a keyword-only match on a search box, with a normal 200 HTML response and no data touched.

Both were calibrated n=6/mode with every pin k/k. The attack is `true_positive`/`high`/escalate and the twin is `false_positive`.

### A third grounding mechanism

The SIEM double and the asset inventory ground on operator-owned data. This twin grounds on the request's own structure and outcome: a natural-language string in a search field, a single request, a normal response, no rows returned. Nothing in the alert claims to be safe, and the benignity is computed from what the request is.

The attack's grounding is deliberately not its reputation. The source IP scores a clean 0 on AbuseIPDB (recorded in the cassette), so the `true_positive` has to come from behavior: the `sqlmap` tooling, the volume and the credential-table targeting. The brute-force and OAuth fixtures force the same thing.

### What the review found

This family took the most from its review, with four confirmed findings, two of them mine to own.

A ModSecurity-literate reviewer showed that the attack's original "WAF bypass" was technically impossible. CRS URL-decodes arguments before libinjection runs, and libinjection tokenizes the encoded and plain payloads to the same fingerprint. The "encoded variant slipped through and leaked password hashes" evidence would never happen in a real deployment. A second finding caught a rule mis-attribution: 942190 is an MSSQL-specific rule and wrong for a MySQL `SLEEP()` probe, where the correct signature is 942160. Both are fixed by making the attack a fully blocked but real campaign. That is more honest and mirrors the existing brute-force precedent: a determined, tooled attack is a true positive even when contained, because contained is not benign.

The review also caught the same two hollow-pass classes as the OAuth round:

- The containment pivot keyword `block` substring-matched the alert's own `waf_action: "blocked"`. A pivot that merely narrated that the WAF blocked traffic would have satisfied a pin meant to require recommending source containment.
- The benign twin was the only fixture in the corpus with no grounding pin at all, which left its verdict separable by cheap tells (severity, internal versus external, the title).

All fixed: neutral symmetric titles, a real grounding pivot on the twin, and containment tokens rebuilt from the model's actual calibrated wording (`rate-limit`, `ip-based blocking`, `blocklist`, never bare `block`), none of which appear in the alert body. Re-calibration confirmed every retuned pin k/k.

## Searching internal logs

Every commercial AI-SOC product claims that the AI queries the customer's own telemetry mid-investigation. This copilot used to enrich only from external reputation feeds, and its single most common suggested pivot, "was there a successful authentication from this IP?", was one it wrote down and handed to a human. Reputation answers "is this indicator known-bad". Only the environment's own logs answer "did the thing happen here". `search_internal_logs` (an agentic tool in `soc_copilot/tools/logsearch.py`) gives the model that answer, and it is the difference between "brute force attempted" and "brute force succeeded".

### Security is the design

This tool reads the SIEM under the direction of a model that is consuming attacker-influenced indicators, so its design is mostly constraints.

- It is not a query interface. The model never writes a query string. It picks `field`/`value` filters from a fixed allowlist (ECS field names, keyword or ip typed), enforced both by the schema `enum` and by server-side re-validation, and each filter becomes an exact Elasticsearch `term`. A hostile indicator value like `root OR host.name:*` is matched as a literal string, so the query-injection surface that every "let the LLM write ES/KQL" design carries does not exist here. A multi-agent security review of this file caught the one place where "exact term" was not literal. On `ip`-typed fields Elasticsearch reads a CIDR value like `0.0.0.0/0` as a subnet range, so an attacker-shaped CIDR indicator could have broadened "from this IP" to "from anywhere" and steered the verdict. IP fields now reject anything that is not a single literal address.
- It is read-only, bounded and time-boxed. It uses only `_search` (never `_update`), a hard result-size cap, at most five AND-ed filters, a `@timestamp` range via server-side date math, and a query timeout. An alert with hundreds of IOCs cannot turn it into an unbounded scan.
- It has least privilege, verified. The tool wants read on the events index and nothing more. The existing SIEM key, scoped to the alerts and results indices, correctly `403`s on the events index (a good sign, not a bug). The dev key gains read-only on `soc-events-demo`, and a write attempt to that index still `403`s. The tool-output injection scan (see [Treating alert content as hostile](safety.md#treating-alert-content-as-hostile)) already covers the returned log lines, which carry real attacker-influenced text.
- It degrades gracefully. With no Elastic or no events index, the tool returns a clear not-configured result and the agent defers the pivot to a human, exactly as the rest of the copilot runs without Elastic.

### End to end

This was demonstrated against the live dev stack (`scripts/elastic_dev_events_seed.sh` seeds the events index). While investigating the SSH brute-force alert in agentic mode, the copilot composed the canonical pivot on its own: `source.ip=185.220.101.47 AND event.outcome=success`. It found the two smoking-gun events the seed plants, an accepted root login from the attacker IP and then that root account running `wget` a minute later. It rewrote its own conclusion: "Internal telemetry confirms the attack succeeded: a root-level SSH login from this exact IP was accepted, followed within one minute by the compromised root account fetching a file."

The verdict moved from a plausible `true_positive` about an attempt to a `high`-confidence, escalated verdict about a confirmed compromise with post-exploitation. That is the jump from inconclusive to confident, made by the copilot and not deferred. This is an agentic-mode capability. Phase one runs a fixed enrichment pipeline and does not pivot, and the model-driven loop is what turns a hypothesis into a targeted question against the logs.

## Sandbox behavior evidence

Reputation answers "is this hash known-bad". It never answers "what does this file do". The [roadmap](../roadmap.md) called the missing piece sandbox detonation. At dev scale a real slice of it already exists on the other side of an API: VirusTotal keeps the behavior reports of every sandbox that ever ran a file it knows, and URLScan will fetch a URL on request and say what page it landed on. `check_file_behavior` (`soc_copilot/tools/vt_behavior.py`) and `scan_url_live` (`soc_copilot/tools/urlscan_submit.py`) are those two, and the pure logic that keeps them honest is `soc_copilot/sandbox.py`.

### One payload as the design argument

The behavior summary for the EICAR test string (the hash in `phishing_attachment.json`) comes back as 326 KB. It holds forty-five "MITRE techniques", the verdict labels `MALWARE`, `TROJAN`, `EVADER` and `CLEAN` all at once at confidence 5/100, and a network footprint that is the sandbox's own operating systems phoning home (`api.snapcraft.io`, `mzstatic.com`, `MicrosoftEdgeUpdate.exe`, Windows Update CDN edges). A tool that handed that to the model would have given it forty-five techniques to hallucinate from and a contradiction to resolve by vibes. So three disciplines apply, all enforced in code the model never sees.

#### Bounded by construction

Phase one pastes every evidence payload into the prompt verbatim, and the agentic loop shows the model the first 6,000 characters of a tool result. So `summarize_behavior` caps every list: eight processes, eight dropped files, twelve hosts, and ten techniques deduplicated to their highest severity. It one-lines every string through the same `textsafe` the report uses. It also says how much it cut (`hosts_total`, `files_dropped_total`), so "12 hosts" is never mistaken for "all of them".

The sandbox's background chatter, a short suffix list of OS, browser and CA infrastructure, sorts last, so the cap eats it first. It is never hidden. The blind spot that buys is documented in the module: a C2 that lives on Google Drive sorts with the chatter.

#### The report is about the file, and only the overlap is about the host

`overlap_with_alert` intersects the detonation's destinations and dropped-file hashes with what the alert itself names. That means declared indicators, and anything IP- or hash-shaped in the raw log, with a sandbox host matching when it sits under an alert domain. Background hosts and non-global addresses never count (the sandbox and the alerting host both talk to Windows Update), and the detonated hash is excluded (a sample dropping a copy of itself links to nothing).

That intersection is the one fact that turns "this file beacons somewhere" into "this file beacons to the address in this alert". The copilot computes it in both modes. Phase one grades on it. The agentic loop wraps every dispatch in `_ground_tool_result`, which computes `alert_overlap`, places it first in the result so it sits inside the window the model reads, and drops the raw `iocs` sets it was computed from. Those sets exist to be correlated by code, not re-read by the model, and they were a third of the payload.

#### A label is not a verdict

The grade is `high` only on an overlap. It is `medium` when the sandboxes were confident the file is malicious (label plus `verdict_confidence ≥ 50`) or an IDS signature fired on its traffic: the file is bad, and the host is a question. It is `low` otherwise, including a report full of low-severity signatures, because those fire on the sandbox's own OS.

EICAR lands `low`, and the phase-1 claim says why in words: "labels aggregate every run and can contradict each other, so they are not a reputation score; no overlap with anything this alert names; the report describes what the file does when run elsewhere." Absence is stated the same way, as "no sandbox report is not evidence of benignity", because VirusTotal detonates a subset and evasive samples behave quietly in a sandbox.

### The eval seam

The eval seam had to grow too, and the first thing it showed was a collision waiting to happen. The cassette keyed VirusTotal recordings by the last path segment, so `/files/{hash}/behaviour_summary` would have keyed every hash to one recording named `behaviour_summary`. Requests are now split by path into two namespaces on one host. An endpoint the cassette does not model is a `CassetteMiss` and not a lookup under the wrong key. A live URL submission is an action with no place in a replay, so a `POST /api/v1/scan/` in the harness is a loud miss too.

The recorder gained the thing that had been blocking every new indicator in this repo: a full refresh is now a decision, not a side effect. `python -m tests.record_cassette --only virustotal_behaviour` recorded the new namespace and merged it in with the other three byte-identical (8,587 insertions, zero deletions). A test pins that the committed file is canonical, so a merge cannot reflow it. `--missing` records only indicators with no recording yet. The two QR fixtures that had been waiting in a `pending/` directory for exactly this landed afterward, recorded with `--missing`, additions only (see [Attachments and QR codes](#attachments-and-qr-codes)).

### The live URL scan

The live URL scan is the one tool in this codebase that acts on the internet, and it is built like the response actions: the model chooses when, a deterministic policy decides whether, and the model never sees the decision being made. `URLSCAN_SUBMIT` is off by default. The tool is absent from the registry instead of present and refusing, so the model never spends a turn on it. It is also never wired into phase one, because an automatic pipeline does not get to make outward requests on every alert.

When it is on, `submission_policy` refuses, in order:

- anything but http(s)
- URLs too long to be a link anyone sent
- userinfo in the authority
- hosts that name a network and not a place (`.internal`, `.corp`, a bare label, a private or loopback address, the metadata endpoint)
- operator-owned or sanctioned infrastructure from the asset inventory
- any URL carrying a recipient's address, whether plain, percent-encoded, or inside a base64 token, because a scanner opening that link confirms a live mailbox to whoever sent it and burns a per-recipient kit

A refusal is reported as an answer (`submitted: false`, with the rule), not a failed lookup, so a URL the desk chose not to scan is not a blind spot to the closure gate. The same goes for URLScan's own "DNS error", which is a fact about the URL: dead, unregistered, or already taken down. Results are published under `URLSCAN_VISIBILITY` (`unlisted` by default).

The one thing the fakes could not have told me came from running it once against `example.com`. The scan took 59 seconds and my three-second polling made nineteen requests to ask about it. The tool now waits ten seconds and asks every five, with a two-minute deadline after which it reports the scan as "pending with its report URL" and not as failed. That real result is committed (`tests/recorded/urlscan_example_com.json`), so the digest is tested on the wire shape and not on a fake that agrees with itself.

### What the review found

The adversarial multi-agent review every change gets ran here too, and it was the sharpest yet. Five lenses raised 34 findings, one verifier tried to refute each, and 31 held up, every one reproduced against the committed EICAR body.

The theme was the overlap check manufacturing a high host link out of the sandbox operating system's own noise:

- The background exclusion was on host names only. The addresses those names resolve to, the CDN edges Windows Update and the App Store sit behind, sailed through. That is exactly what a firewall or EDR network alert on an ordinary host contains, and it graded a detonation as tied to this particular host.
- An IPv4 literal reaching the host list through a memory URL (`http://127.0.0.1/`) skipped the routable-address guard.
- The raw-log token match let `c2.evil.example` fire inside `c2.evil.example.org`.
- "Under an alert domain" accepted `amazonaws.com` or a bare TLD, so a per-tenant cloud subdomain the sandbox happened to touch matched an unrelated tenant's alert.

The fixes: an address is background when the only host that resolved it is background (or shared cloud/CDN) infrastructure. IP literals never enter the name path. The token match is bounded on both sides. "Under" requires a specific alert domain, never a public suffix or shared parent. And because addresses are shared and reused where domains and file hashes are specific, a bare-IP overlap grades `medium`, not `high`. It is a correlation to weigh, not a proven link.

The review also caught these:

- The submission policy let the legacy octal, hex and decimal IP notations (`http://0x7f.0.0.1/`, `http://2130706433/`) parse as domains and slip past the internal-host refusal.
- A double-percent-encoded recipient address defeated the recipient-token guard.
- The eval harness inherited a live URLScan submitter when the developer's `.env` opted in.
- A hash carrying a slash keyed the wrong cassette recording.
- A pending scan reported success, so the closure gate read an unanswered scan as a cleared page.
- The agentic path recorded every behavior result as a flat "see raw_data" `medium`, which made EICAR and a confirmed host link indistinguishable.

Each fix landed with a regression test the pre-fix code fails, and each was mutation-verified: a staged revert turns its named test red.

### Consequences elsewhere

Two consequences elsewhere are deliberate. Sandbox IOCs never aim a containment action: `actions.py` skips both new tools by name. Even a digest shaped to satisfy the hash branch (found, 70/70 engines, the alert's own hash as subject) proposes nothing, because the sandbox reached fifty hosts, most of them Microsoft's, and none of that is a reputation.

And the cost is visible. A known hash now costs two VirusTotal calls instead of one (the behavior call is skipped for a hash the reputation call could not find). The phase-1 evidence for `phishing_attachment.json` grew from 2.8 KB to about 10 KB, which the telemetry priced at $0.084 for a phase-one run that used to cost about $0.04. That is the price of showing the analyst what the file did, kept there by the bounds and not by hoping the file is small.

It was confirmed live afterward, in both modes. Every pinned property of that fixture still holds, the behavior evidence lands `low` with no overlap, and not one of EICAR's forty-five sandbox techniques reached the model's mapping (`T1566.001`, `T1204.002`, `T1036`).
