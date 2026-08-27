"""Sandbox evidence — what a detonation says, and what may leave the building.

Two pure halves, no I/O in either:

1. **Behaviour digests and the overlap check.** A VirusTotal behaviour
   summary is the aggregate of every sandbox that ever ran a file, and
   for a well-known file it is enormous: the EICAR test string comes back
   as 326 KB, forty-five "MITRE techniques", the verdict labels MALWARE,
   TROJAN, EVADER and CLEAN *all at once*, and network contacts that are
   the sandbox's own operating system phoning home (`api.snapcraft.io`,
   `mzstatic.com`, `MicrosoftEdgeUpdate.exe`). `summarize_behavior` reduces
   that to a bounded digest the prompt can carry, with the sandbox's
   background chatter sorted last so the cap eats it first.

   The digest describes what the FILE does when detonated somewhere else.
   It says nothing about the host that raised the alert until
   `overlap_with_alert` finds the sandbox's network destinations or
   dropped-file hashes in the alert itself — that intersection is the only
   thing here that upgrades sandbox evidence from "about the file" to
   "about this host", and it is computed by this module, never asserted
   by the model. The background exclusion is on ADDRESSES as well as
   names: an address that only a background host resolved to (a CDN edge
   Windows Update sits behind) is treated as chatter, because that is
   exactly what a firewall or EDR network alert on an ordinary host
   contains.

2. **The submission policy.** Submitting a URL to a live scanner is an
   ACTION: a third party fetches the URL, the result is published under
   the chosen visibility, and the fetch itself confirms to whoever built
   the link that it was opened. `submission_policy` is the deterministic
   gate — internal hosts (including the legacy octal/hex/decimal address
   forms), operator-owned infrastructure, userinfo, and any URL carrying a
   recipient's address never leave the building, and the model cannot
   argue with it because it never sees the decision being made.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import math
import re
import socket
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from .models import Alert
from .phishing import _MULTI_LABEL_SUFFIXES, org_domain
from .textsafe import one_line

# --- bounds ---------------------------------------------------------------
#
# Phase one pastes every evidence payload into the prompt verbatim and the
# agentic loop shows the model the first 6000 characters of each tool
# result, so the digest is bounded by construction rather than by hoping
# the file is small. Interesting things first, so the window shows them,
# and the grade-driving fields (overlap, verdicts, totals) are ordered
# before the long lists in `summarize_behavior` so a mid-JSON cut in the
# agentic window never hides them.
MAX_LISTED = 8            # processes, commands, dropped files, registry keys
MAX_NETWORK = 12          # hosts / IPs shown in the digest
MAX_TECHNIQUES = 10
MAX_IDS_ALERTS = 6
MAX_IOCS = 50             # hosts / IPs the overlap check runs over
MAX_IOC_HASHES = 25       # dropped-file hashes (64 chars each) it runs over
_TEXT = 200               # chars per listed command / process
_SHORT = 120              # chars per path / key / description
_MAX_HOST = 253           # a DNS name cannot exceed this; longer is not a host

_TCODE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.IGNORECASE)
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_B32_TOKEN = re.compile(r"[A-Z2-7]{16,}={0,6}")

# Hosts a sandbox contacts because of what it IS, not because of what it
# ran: connectivity checks, updates, CRL/OCSP, app stores, telemetry. This
# list orders and it excludes from the overlap check — it never hides. A
# host under one of these suffixes is still listed (last), and the
# documented blind spot is a C2 that lives on one of them: a Drive or
# Azure-hosted beacon sorts with the chatter and does not count as an
# overlap. Keep it to the vendors whose background traffic drowns every
# Windows, macOS and Linux sandbox run.
BACKGROUND_SUFFIXES = (
    "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com",
    "msftncsi.com", "live.com", "office.com", "office.net", "bing.com",
    "msedge.net", "aka.ms", "xmlsoap.org",
    "digicert.com", "verisign.com", "globalsign.com", "sectigo.com",
    "comodoca.com", "entrust.net", "letsencrypt.org", "usertrust.com",
    "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com",
    "snapcraft.io", "ubuntu.com", "canonical.com", "launchpad.net",
    "google.com", "gstatic.com", "googleapis.com",
    "mozilla.org", "mozilla.com", "mozilla.net",
    # CDN edges the OS vendors above resolve to
    "apple-dns.net", "msn.com", "akamai.net", "akamaiedge.net", "edgesuite.net",
    "llnwi.net", "phicdn.net",
    "in-addr.arpa", "ip6.arpa", "arpa", "local", "localdomain", "localhost",
)

# Registrable domains under which every subdomain is a different tenant, so
# `cdn.evil.example`-style "under an alert domain" reasoning is unsound: a
# sandbox reaching `x.s3.amazonaws.com` shares nothing with an alert that
# names `y.s3.amazonaws.com`. An alert domain that IS one of these (or a
# bare public suffix) can never make a sandbox host an overlap.
_SHARED_PARENT_SUFFIXES = frozenset({
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "azureedge.net",
    "windows.net", "cloudapp.net", "trafficmanager.net", "onmicrosoft.com",
    "sharepoint.com", "googleusercontent.com", "appspot.com", "web.app",
    "firebaseapp.com", "run.app", "herokuapp.com", "herokudns.com",
    "github.io", "githubusercontent.com", "wordpress.com", "blogspot.com",
    "cloudflare.net", "cloudflarestorage.com", "r2.dev", "workers.dev",
    "pages.dev", "vercel.app", "netlify.app", "glitch.me", "repl.co",
    "fastly.net", "akamaihd.net", "digitaloceanspaces.com",
}) | set(BACKGROUND_SUFFIXES)

# Registry locations whose write is persistence-shaped. A match is a
# lead about the file, graded like everything else here — the sandbox's
# own operating system writes some of these too.
_PERSISTENCE_KEY = re.compile(
    r"\\CurrentVersion\\Run(?:Once|Services|ServicesOnce)?(?:Ex)?(?:\\|$)"
    r"|\\CurrentVersion\\Policies\\Explorer\\Run"
    r"|\\CurrentVersion\\Winlogon\\"
    r"|\\Image File Execution Options\\"
    r"|\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs"
    r"|\\CurrentControlSet\\Services\\[^\\]+\\(?:ImagePath|Start)$"
    r"|\\Schedule\\TaskCache\\"
    r"|\\Classes\\[^\\]+\\shell\\open\\command"
    r"|\\CurrentVersion\\Explorer\\(?:User )?Shell Folders\\Startup",
    re.IGNORECASE,
)

_SEVERITY_RANK = {
    "IMPACT_SEVERITY_HIGH": 4, "HIGH": 4,
    "IMPACT_SEVERITY_MEDIUM": 3, "MEDIUM": 3,
    "IMPACT_SEVERITY_LOW": 2, "LOW": 2,
    "IMPACT_SEVERITY_INFO": 1, "INFO": 1,
}
_SEVERITY_NAME = {4: "high", 3: "medium", 2: "low", 1: "info", 0: "unknown"}
_IDS_RANK = {"high": 3, "medium": 2, "low": 1}

# Sandbox verdict labels that name malice, as opposed to CLEAN, UNKNOWN,
# or a family tag. Aggregated across runs these routinely co-occur with
# CLEAN (EICAR carries all of MALWARE, TROJAN, EVADER, CLEAN), which is
# why a label alone never grades above medium.
MALICIOUS_LABELS = frozenset({
    "MALWARE", "TROJAN", "RANSOM", "RANSOMWARE", "STEALER", "SPYWARE",
    "BACKDOOR", "WORM", "ROOTKIT", "DROPPER", "DOWNLOADER", "BANKER",
    "MINER", "BOT", "KEYLOGGER", "EXPLOIT", "PHISHING",
})
# The sandbox confidence below which a malicious label is a rumour.
VERDICT_CONFIDENCE_BAR = 50


# --- small helpers --------------------------------------------------------


def _text(value: object, width: int) -> str:
    """One printable line, truncated with a marker so a cut is visible."""
    line = one_line(str(value))
    return line if len(line) <= width else line[: width - 1] + "…"


def _strings(values: object, width: int, limit: int) -> list[str]:
    out: list[str] = []
    for v in values if isinstance(values, list) else ():
        if isinstance(v, str) and v.strip():
            line = _text(v, width)
            if line not in out:
                out.append(line)
        if len(out) >= limit:
            break
    return out


def _norm_ip(value: object) -> str | None:
    """The canonical string of an IPv4 or IPv6 address, or None. Used for
    every address the digest carries, so an IPv6 C2 the alert names is not
    silently dropped (it was, when only dotted-quad was accepted)."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None


def _host_of_url(url: str) -> str | None:
    """The host of a URL, one-lined and length-capped. An IPv6 literal
    keeps its brackets stripped by urlsplit; anything longer than a DNS
    name can be is not a host and is dropped (a hostile sample can put
    megabytes in a memory 'URL')."""
    if not isinstance(url, str) or len(url) > 4096:
        return None
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = one_line(host).lower().rstrip(".")
    if not host or " " in host or len(host) > _MAX_HOST:
        return None
    return host


def _norm_host(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 4096:
        return None
    host = one_line(value).lower().rstrip(".")
    if not host or " " in host or len(host) > _MAX_HOST:
        return None
    return host


def is_background_host(host: str) -> bool:
    """Sandbox OS chatter (see BACKGROUND_SUFFIXES) or a name that cannot
    be a destination anyone chose: mDNS/SRV labels, `.arpa`, localhost, or
    a non-globally-routable IP literal."""
    host = host.lower().rstrip(".")
    if host.startswith("_") or "._" in host:
        return True
    ip = _norm_ip(host)
    if ip is not None:
        return not is_global_ip(ip)
    if host == "localhost" or "." not in host:
        return True
    return any(
        host == suffix or host.endswith("." + suffix)
        for suffix in BACKGROUND_SUFFIXES
    )


def is_global_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _ordered(values: list[str], background) -> list[str]:
    """Deduplicated, interesting-first, original order otherwise."""
    seen: set[str] = set()
    fore: list[str] = []
    back: list[str] = []
    for v in values:
        if v in seen:
            continue
        seen.add(v)
        (back if background(v) else fore).append(v)
    return fore + back


def _under_shared_infra(host: str) -> bool:
    """A host that is background chatter OR sits under a shared cloud/CDN
    parent (an ELB name, a fastly map host). Used only to decide whether
    the ADDRESSES it resolves to are the sandbox operating system's own
    infrastructure and must be excluded from the overlap check — a C2 that
    lives on one of these is the documented blind spot, the same one
    BACKGROUND_SUFFIXES already carries for names."""
    if is_background_host(host):
        return True
    return host in _SHARED_PARENT_SUFFIXES or any(
        host.endswith("." + s) for s in _SHARED_PARENT_SUFFIXES
    )


def _matchable_alert_domain(d: str) -> bool:
    """Whether a sandbox host sitting UNDER alert domain `d` is a sound
    overlap. It is not when `d` is shared infrastructure (a cloud parent,
    a CDN) or a bare public suffix: a per-tenant subdomain of amazonaws.com
    tells you nothing about another tenant, and `.com` tells you nothing at
    all. A specific subdomain the alert named (mail.evil.example) is fine —
    it is only over-broad parents that are rejected."""
    if not d or "." not in d:
        return False
    if is_background_host(d) or _norm_ip(d) is not None:
        return False
    if d in _SHARED_PARENT_SUFFIXES or d in _MULTI_LABEL_SUFFIXES:
        return False
    od = org_domain(d)
    if od in _SHARED_PARENT_SUFFIXES or od in _MULTI_LABEL_SUFFIXES or "." not in od:
        return False
    return True


# --- the behaviour digest -------------------------------------------------


def _techniques(data: dict) -> list[dict]:
    best: dict[str, dict] = {}
    for item in data.get("mitre_attack_techniques") or ():
        if not isinstance(item, dict):
            continue
        tid = str(item.get("id") or "").strip().upper()
        if not _TCODE.match(tid):
            continue
        rank = _SEVERITY_RANK.get(str(item.get("severity") or "").upper(), 0)
        if tid not in best or rank > best[tid]["_rank"]:
            best[tid] = {
                "id": tid,
                "severity": _SEVERITY_NAME[rank],
                "description": _text(item.get("signature_description") or "", _SHORT),
                "_rank": rank,
            }
    ordered = sorted(best.values(), key=lambda t: (-t["_rank"], t["id"]))
    return [
        {k: v for k, v in t.items() if k != "_rank"}
        for t in ordered[:MAX_TECHNIQUES]
    ]


def _ids_alerts(data: dict) -> tuple[list[dict], int]:
    """(bounded, ordered list; total count). Every string is one-lined and
    capped — the severity too, which a hostile sandbox body can make a
    newline-bearing megabyte."""
    out: list[dict] = []
    total = 0
    for item in data.get("ids_alerts") or ():
        if not isinstance(item, dict):
            continue
        total += 1
        context = item.get("alert_context") or {}
        dest = ""
        if isinstance(context, dict):
            dest = context.get("hostname") or context.get("dest_ip") or context.get("url") or ""
            if context.get("dest_port") and dest:
                dest = f"{dest}:{context['dest_port']}"
        out.append({
            "message": _text(item.get("rule_msg") or "", _SHORT),
            "category": _text(item.get("rule_category") or "", 40),
            "severity": _text(item.get("alert_severity") or "unknown", 12).lower(),
            "destination": _text(dest, 80),
        })
    out.sort(key=lambda a: -_IDS_RANK.get(a["severity"], 0))
    return out[:MAX_IDS_ALERTS], total


@dataclass
class _Network:
    hosts: list[str]           # display, background last
    contacted_ips: list[str]   # display endpoints (actual traffic), bg last
    overlap_hosts: list[str]   # names the overlap runs over (background excluded)
    overlap_ips: list[str]     # addresses the sample touched, chatter excluded
    contacted_total: int       # distinct addresses actually connected to
    resolved_total: int        # distinct addresses only resolved, never contacted


def _network(data: dict) -> _Network:
    """What the detonation touched, split so the overlap check can tell a
    genuine destination from the sandbox operating system's own chatter.

    An address is background when the ONLY host that resolved to it is a
    background host — that is the CDN edge Windows Update or the App Store
    sits behind, and it is exactly what an ordinary host's firewall log
    contains. Such an address is shown (last) but never counts as overlap.
    """
    hosts: list[str] = []
    endpoints: list[str] = []
    contacted: set[str] = set()      # addresses in ip_traffic (real connections)
    resolved: set[str] = set()       # addresses seen only via DNS / memory
    bg_ips: set[str] = set()         # addresses a background host resolved to

    def add_host(value: object) -> None:
        host = _norm_host(value) if not isinstance(value, str) or "://" not in value else _host_of_url(value)
        if host is None:
            return
        ip = _norm_ip(host)
        if ip is not None:                # an address written as a host
            resolved.add(ip)
        else:
            hosts.append(host)

    for lookup in data.get("dns_lookups") or ():
        if not isinstance(lookup, dict):
            continue
        name = _norm_host(lookup.get("hostname"))
        if name:
            hosts.append(name)
        background = bool(name) and _under_shared_infra(name)
        for raw in lookup.get("resolved_ips") or ():
            ip = _norm_ip(raw)
            if ip is None:
                continue
            resolved.add(ip)
            if background:
                bg_ips.add(ip)
    for conv in data.get("http_conversations") or ():
        if isinstance(conv, dict):
            add_host(conv.get("url"))
    for url in data.get("memory_pattern_urls") or ():
        add_host(url)
    for domain in data.get("memory_pattern_domains") or ():
        add_host(domain)
    for flow in data.get("ip_traffic") or ():
        if not isinstance(flow, dict):
            continue
        ip = _norm_ip(flow.get("destination_ip"))
        if ip is None:
            continue
        contacted.add(ip)
        port = flow.get("destination_port")
        port = port if isinstance(port, int) and not isinstance(port, bool) else None
        proto = _text(flow.get("transport_layer_protocol") or "", 8)
        endpoint = f"{ip}:{port}" if port else ip
        endpoints.append(f"{endpoint}/{proto}" if proto else endpoint)
    for raw in data.get("memory_pattern_ips") or ():
        ip = _norm_ip(raw)
        if ip is not None:
            resolved.add(ip)

    def bg_ip(ip: str) -> bool:
        return ip in bg_ips or not is_global_ip(ip)

    hosts = _ordered(hosts, is_background_host)
    endpoints = _ordered(endpoints, lambda e: bg_ip(e.split("/")[0].rsplit(":", 1)[0]))
    # Overlap runs over every address the sample genuinely touched or a
    # non-background host resolved — chatter (background-resolved or
    # non-global) excluded, so a CDN edge in a firewall alert can't fake a
    # host-level link.
    all_ips = contacted | resolved
    overlap_ips = sorted(ip for ip in all_ips if is_global_ip(ip) and ip not in bg_ips)
    overlap_hosts = [h for h in hosts if not is_background_host(h)]
    contacted_shown = {e.split("/")[0].rsplit(":", 1)[0] for e in endpoints}
    return _Network(
        hosts=hosts,
        contacted_ips=endpoints,
        overlap_hosts=overlap_hosts,
        overlap_ips=overlap_ips,
        contacted_total=len(contacted_shown),
        resolved_total=len(all_ips - contacted),
    )


def summarize_behavior(data: dict) -> dict:
    """The bounded digest of one VirusTotal behaviour summary.

    Every list is capped and every string is one printable line, so the
    result is safe for a prompt, a terminal and a report whatever the
    sample wrote. Grade-driving fields come first so a mid-JSON cut in the
    6000-char agentic window cannot hide them; `iocs` carries the sets the
    overlap check runs over, and the `*_total` fields say how much the caps
    hid so "12 hosts" is never mistaken for "all of them".
    """
    if not isinstance(data, dict):
        data = {}
    net = _network(data)
    dropped = []
    dropped_hashes: list[str] = []
    for item in data.get("files_dropped") or ():
        if not isinstance(item, dict):
            continue
        sha = str(item.get("sha256") or "").lower()
        if _SHA256.fullmatch(sha):
            dropped_hashes.append(sha)
        if len(dropped) < MAX_LISTED:
            dropped.append({
                "path": _text(item.get("path") or "", _SHORT),
                "sha256": sha if _SHA256.fullmatch(sha) else None,
                "type": _text(item.get("type") or "", 24) or None,
            })
    registry = []
    persistence = []
    persistence_total = 0
    for item in data.get("registry_keys_set") or ():
        if not isinstance(item, dict):
            continue
        key = _text(item.get("key") or "", _SHORT + 40)
        if not key:
            continue
        entry = {"key": key, "value": _text(item.get("value") or "", 60)}
        if _PERSISTENCE_KEY.search(one_line(str(item.get("key") or ""))):
            persistence_total += 1
            if len(persistence) < MAX_LISTED:
                persistence.append(entry)
        elif len(registry) < MAX_LISTED:
            registry.append(entry)
    verdicts = _strings(data.get("verdicts"), 24, 6)
    labels = _strings(data.get("verdict_labels"), 40, 6)
    confidence = data.get("verdict_confidence")
    if (
        not isinstance(confidence, (int, float))
        or isinstance(confidence, bool)
        or not math.isfinite(confidence)
    ):
        confidence = None
    techniques = _techniques(data)
    ids_alerts, ids_total = _ids_alerts(data)
    processes = _strings(data.get("processes_created"), _TEXT, MAX_LISTED)
    commands = _strings(data.get("command_executions"), _TEXT, MAX_LISTED)
    tags = _strings(data.get("tags"), 40, 8)
    signatures = data.get("signature_matches")
    signature_count = len(signatures) if isinstance(signatures, list) else 0
    dropped_unique = list(dict.fromkeys(dropped_hashes))
    # "A report exists" is judged on what PARSED, never on a raw value
    # being truthy: a junk `tags` object must not read as observations.
    has_report = bool(
        verdicts or labels or techniques or processes or commands or net.hosts
        or net.contacted_ips or net.overlap_ips or dropped_hashes or registry
        or persistence or ids_alerts or tags or signature_count
    )
    # Order matters: overlap-relevant summary and totals FIRST (they survive
    # the agentic window's cut), the long lists LAST.
    return {
        "has_report": has_report,
        "verdicts": verdicts,
        "verdict_confidence": int(confidence) if confidence is not None else None,
        "labels": labels,
        "tags": tags,
        "hosts_total": len(net.hosts),
        "contacted_ips_total": net.contacted_total,
        "resolved_ips_total": net.resolved_total,
        "ips_total": net.contacted_total,   # back-compat alias: addresses contacted
        "files_dropped_total": len(dropped_unique),
        "persistence_total": persistence_total,
        "ids_alerts_total": ids_total,
        "signature_count": signature_count,
        "techniques": techniques,
        "ids_alerts": ids_alerts,
        "contacted_hosts": net.hosts[:MAX_NETWORK],
        "contacted_ips": net.contacted_ips[:MAX_NETWORK],
        "persistence_keys": persistence,
        "registry_keys_set": registry,
        "services_started": _strings(data.get("services_started"), 40, 6),
        "mutexes": _strings(data.get("mutexes_created"), 80, 6),
        "processes": processes,
        "commands": commands,
        "files_dropped": dropped,
        "iocs": {
            "hosts": net.overlap_hosts[:MAX_IOCS],
            "ips": net.overlap_ips[:MAX_IOCS],
            "hashes": dropped_unique[:MAX_IOC_HASHES],
        },
    }


def is_malicious_by_sandbox(summary: dict) -> bool:
    """A malicious label the sandboxes were actually confident about, or
    an IDS signature firing on the detonation's traffic. Neither is a
    statement about the alerting host — see `grade_behavior`."""
    confidence = summary.get("verdict_confidence")
    labelled = any(
        str(v).upper() in MALICIOUS_LABELS for v in summary.get("verdicts") or ()
    )
    confident = isinstance(confidence, int) and confidence >= VERDICT_CONFIDENCE_BAR
    ids = any(
        a.get("severity") in ("high", "medium")
        for a in summary.get("ids_alerts") or ()
    )
    return (labelled and confident) or ids


# --- tying the detonation to THIS alert -----------------------------------


def _alert_ips(alert: Alert) -> set[str]:
    out: set[str] = set()
    for v in alert.indicators.get("ips", []) or []:
        ip = _norm_ip(v)
        if ip is not None:
            out.add(ip)
    for m in _IPV4.findall(json.dumps(alert.raw_log, default=str)):
        ip = _norm_ip(m)
        if ip is not None:
            out.add(ip)
    return {ip for ip in out if is_global_ip(ip)}


def _alert_domains(alert: Alert) -> set[str]:
    out: set[str] = set()
    for key in ("domains", "urls"):
        for v in alert.indicators.get(key, []) or []:
            if not isinstance(v, str):
                continue
            host = _host_of_url(v) if "://" in v else _norm_host(v)
            if host and _norm_ip(host) is None:
                out.add(host)
    return out


def _alert_hashes(alert: Alert) -> set[str]:
    out = {
        v.strip().lower() for v in alert.indicators.get("hashes", []) or []
        if isinstance(v, str)
    }
    out.update(h.lower() for h in _SHA256.findall(json.dumps(alert.raw_log, default=str)))
    return out


def overlap_with_alert(
    iocs: dict,
    alert: Alert,
    exclude_hash: str | None = None,
    exclude_hashes: set[str] | None = None,
) -> dict:
    """Where the detonation's footprint meets the alert's own facts.

    Sandbox destinations are matched against the alert's declared IPs and
    domains and against anything IP- or hash-shaped in its raw log; a
    sandbox host also matches when it sits UNDER a SPECIFIC alert domain
    (`cdn.evil.example` under `evil.example`, but never under a cloud
    parent like `amazonaws.com` or a bare TLD) or appears verbatim in the
    raw log as a whole token. Background hosts and background/non-global
    addresses never count — the sandbox and the alerting host both talk to
    Windows Update, and to the CDN edges it resolves to. The detonated
    sample's own hashes (all forms the caller knows) are excluded: a sample
    dropping a copy of itself is not a link to anything.
    """
    iocs = iocs if isinstance(iocs, dict) else {}

    def listed(kind: str) -> list:
        value = iocs.get(kind)
        return value if isinstance(value, list) else []

    excluded = {h.lower() for h in (exclude_hashes or set()) if isinstance(h, str)}
    if exclude_hash:
        excluded.add(exclude_hash.lower())

    alert_ips = _alert_ips(alert)
    alert_domains = {d for d in _alert_domains(alert) if _matchable_alert_domain(d)}
    alert_hashes = _alert_hashes(alert) - excluded
    raw = one_line(json.dumps(alert.raw_log, default=str)).lower()

    ips = sorted(
        ip for ip in listed("ips")
        if isinstance(ip, str) and is_global_ip(ip) and ip in alert_ips
    )
    hosts: list[str] = []
    for host in listed("hosts"):
        if not isinstance(host, str) or is_background_host(host) or _norm_ip(host) is not None:
            continue
        under = any(host == d or host.endswith("." + d) for d in alert_domains)
        in_log = re.search(
            r"(?<![a-z0-9.-])" + re.escape(host) + r"(?![a-z0-9.-])", raw
        ) is not None
        if under or in_log:
            hosts.append(host)
    hashes = sorted(
        h for h in listed("hashes")
        if isinstance(h, str) and h.lower() in alert_hashes and h.lower() not in excluded
    )
    return {"ips": ips, "hosts": hosts, "hashes": hashes, "any": bool(ips or hosts or hashes)}


def ground(summary: dict, overlap: dict) -> dict:
    """The digest as the model and the record see it: the overlap first,
    and the raw `iocs` sets gone. Those sets exist to be correlated by
    code — fifty hosts, fifty addresses and twenty-five hashes the model
    would only re-read (a third of the payload, for a well-known file).
    Once the overlap is computed they have done their work; what stays
    is the bounded, interesting-first view plus the one fact only the
    copilot can add."""
    return {
        "alert_overlap": overlap,
        **{k: v for k, v in summary.items() if k != "iocs"},
    }


def grade_behavior(summary: dict, overlap: dict) -> str:
    """The evidence grade of one detonation digest.

    `high` only when the detonation reached a SPECIFIC thing THIS alert
    names — a host/domain, or a dropped file's hash. That is a link:
    domains and file hashes are specific, so a match is the file's activity
    on this host. A bare-IP match is `medium`, not `high`: addresses are
    shared and reused (a sandbox contacts dozens, many of them CDN edges),
    so an alert IP appearing among them is a correlation to weigh, not a
    proven link. `medium` also covers a confident malicious label or an IDS
    hit with nothing tying it here. Everything else is `low`, including a
    report full of low-severity signatures — those fire on the sandbox's
    own operating system.
    """
    if not summary.get("has_report"):
        return "low"
    if overlap.get("hosts") or overlap.get("hashes"):
        return "high"
    if overlap.get("ips") or is_malicious_by_sandbox(summary):
        return "medium"
    return "low"


def describe_behavior(file_hash: str, summary: dict, overlap: dict) -> str:
    """The claim phase one attaches to a detonation digest — written so a
    reader who never opens raw_data still knows what the evidence is and,
    above all, what it is not. Counts are TOTALS (never the capped list
    lengths), so "6 IDS alerts" never stands in for forty."""
    short = file_hash[:16] + "…" if len(file_hash) > 20 else file_hash
    if not summary.get("has_report"):
        return (
            f"No sandbox behaviour report for {short} in VirusTotal. Absence "
            f"is not evidence of benignity: VirusTotal detonates a subset of "
            f"submissions, and evasive samples behave quietly in a sandbox."
        )
    verdicts = ", ".join(summary.get("verdicts") or ()) or "none"
    confidence = summary.get("verdict_confidence")
    conf = f"{confidence}/100" if isinstance(confidence, int) else "n/a"
    techs = ", ".join(t["id"] for t in (summary.get("techniques") or ())[:5]) or "none"
    contacted = summary.get("contacted_ips_total", 0)
    resolved = summary.get("resolved_ips_total", 0)
    parts = [
        f"Sandbox detonation of {short} (VirusTotal behaviour summary, "
        f"aggregated over every sandbox run): labels {verdicts} at confidence "
        f"{conf} — labels aggregate all runs and can contradict each other, "
        f"so they are not a reputation score;",
        f"{summary.get('hosts_total', 0)} hosts named, {contacted} addresses "
        f"contacted ({resolved} more only resolved), sandbox OS chatter "
        f"included; {summary.get('files_dropped_total', 0)} files dropped, "
        f"{summary.get('persistence_total', 0)} persistence-shaped registry "
        f"writes, {summary.get('ids_alerts_total', 0)} IDS alerts; "
        f"sandbox-signature techniques (leads about the FILE, not observations "
        f"on this host): {techs}.",
    ]
    specific = list(overlap.get("hosts", [])) + [
        h[:16] + "…" for h in overlap.get("hashes", [])
    ]
    if specific:
        hits = specific + list(overlap.get("ips", []))
        parts.append(
            f"OVERLAP WITH THIS ALERT: {', '.join(hits)} — the detonation "
            f"reached a host or produced a file this alert itself names, "
            f"which ties the sandbox activity to THIS host."
        )
    elif overlap.get("ips"):
        parts.append(
            f"ADDRESS CORRELATION: the detonation contacted "
            f"{', '.join(overlap['ips'])}, which this alert also names — but "
            f"addresses are shared and reused (a sandbox reaches dozens, many "
            f"of them CDN edges), so weigh this as a lead, not proof of a link."
        )
    else:
        parts.append(
            "No overlap between the detonation's destinations or dropped "
            "files and anything this alert names: the report describes what "
            "the file does when run elsewhere, not what happened on this host."
        )
    return " ".join(parts)


# --- a live URL scan, digested --------------------------------------------


def summarize_scan(result: dict, submitted_url: str) -> dict:
    """The bounded digest of one finished URLScan result."""
    if not isinstance(result, dict):
        result = {}
    page = result.get("page") if isinstance(result.get("page"), dict) else {}
    task = result.get("task") if isinstance(result.get("task"), dict) else {}
    lists = result.get("lists") if isinstance(result.get("lists"), dict) else {}
    verdicts = result.get("verdicts") if isinstance(result.get("verdicts"), dict) else {}
    overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else {}
    meta = result.get("meta") if isinstance(result.get("meta"), dict) else {}
    processors = meta.get("processors") if isinstance(meta.get("processors"), dict) else {}
    download = processors.get("download") if isinstance(processors.get("download"), dict) else {}
    downloads = []
    for item in download.get("data") or ():
        if not isinstance(item, dict):
            continue
        downloads.append({
            "filename": _text(item.get("filename") or "", 80),
            "mime": _text(item.get("mimeType") or "", 40),
            "size": item.get("filesize") if isinstance(item.get("filesize"), int) else None,
            "sha256": str(item.get("sha256") or "").lower() or None,
        })
        if len(downloads) >= 5:
            break
    final_url = page.get("url") if isinstance(page.get("url"), str) else None
    final_host = _host_of_url(final_url) if final_url else None
    submitted_host = _host_of_url(submitted_url)
    brands = []
    for b in overall.get("brands") or ():
        name = b.get("name") if isinstance(b, dict) else b
        if isinstance(name, str) and name:
            brands.append(_text(name, 40))
    requests = result.get("data", {}).get("requests") if isinstance(result.get("data"), dict) else None
    return {
        "final_url": _text(final_url, 300) if final_url else None,
        "final_host": final_host,
        "redirected": bool(final_host and submitted_host and final_host != submitted_host),
        "page_ip": _text(page.get("ip") or "", 45) or None,
        "page_country": _text(page.get("country") or "", 8) or None,
        "page_server": _text(page.get("server") or "", 40) or None,
        "page_status": _text(page.get("status") or "", 8) or None,
        "page_title": _text(page.get("title") or "", 120) or None,
        "page_mime": _text(page.get("mimeType") or "", 40) or None,
        "tls_issuer": _text(page.get("tlsIssuer") or "", 60) or None,
        "malicious": bool(overall.get("malicious")),
        "score": overall.get("score") if isinstance(overall.get("score"), (int, float)) else None,
        "categories": _strings(overall.get("categories"), 30, 6),
        "brands": brands[:6],
        "tags": _strings(overall.get("tags"), 30, 8),
        "domains_contacted": _strings(lists.get("domains"), 80, 15),
        "ips_contacted": _strings(lists.get("ips"), 45, 15),
        "requests_count": len(requests) if isinstance(requests, list) else None,
        "downloads": downloads,
        "scan_time": _text(task.get("time") or "", 40) or None,
        "report_url": _text(task.get("reportURL") or "", 200) or None,
        "screenshot_url": _text(task.get("screenshotURL") or "", 200) or None,
    }


# --- the submission policy ------------------------------------------------


@dataclass(frozen=True)
class Refusal:
    rule: str
    reason: str


# Suffixes that name a network, not a place on the internet.
INTERNAL_SUFFIXES = (
    "local", "localdomain", "internal", "intranet", "corp", "lan", "home",
    "private", "arpa", "localhost",
)


def _submission_ip(host: str) -> ipaddress._BaseAddress | None:
    """The address a host denotes, including the legacy forms a browser
    still honours: dotted-quad and IPv6 (via ipaddress), and decimal
    (`2130706433`), octal (`0177.0.0.1`) and hex (`0x7f.0.0.1`) plus the
    short forms `127.1` (via inet_aton). Returning the canonical address
    for any of these is what stops `http://0x7f.0.0.1/` slipping past the
    internal/inventoried refusals as if it were a domain."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if ":" in host:            # a malformed IPv6 literal, not an inet_aton input
        return None
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return ipaddress.ip_address(packed)


def _inventoried_hosts(inventory: dict | None) -> set[str]:
    """Every name the operator's inventory claims: hosts, the domains of
    sanctioned mail senders and their authorized relays."""
    names: set[str] = set()
    if not isinstance(inventory, dict):
        return names
    for section in ("hosts", "mail_senders"):
        entries = inventory.get(section)
        if isinstance(entries, dict):
            for key, entry in entries.items():
                host = _norm_host(key)
                if host:
                    names.add(host)
                if isinstance(entry, dict):
                    for extra in entry.get("authorized_domains") or ():
                        host = _norm_host(extra)
                        if host:
                            names.add(host)
    return names


def _inventoried_ips(inventory: dict | None) -> set[str]:
    """The inventory's IPs, canonicalized so a legacy-form URL host is
    compared against them on equal footing."""
    if not isinstance(inventory, dict) or not isinstance(inventory.get("ips"), dict):
        return set()
    out: set[str] = set()
    for k in inventory["ips"]:
        if isinstance(k, str):
            ip = _norm_ip(k)
            out.add(ip if ip is not None else k.strip())
    return out


def _carries_recipient(url: str) -> bool:
    """An address in the URL — plain, percent-encoded (including
    double-encoded), or inside a base64/base32 token in the path, query or
    fragment. Phishing kits carry the target there so the landing page can
    pre-fill it, and a scanner opening the link confirms a live mailbox to
    whoever is watching."""
    decoded = url
    for _ in range(3):                       # unwrap %2540 -> %40 -> @
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if _EMAIL.search(decoded):
        return True
    for token in _B64_TOKEN.findall(decoded):
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                text = decoder(padded).decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                continue
            if _EMAIL.search(text):
                return True
    for token in _B32_TOKEN.findall(decoded.upper()):
        padded = token + "=" * (-len(token) % 8)
        try:
            text = base64.b32decode(padded).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if _EMAIL.search(text):
            return True
    return False


def submission_policy(url: str, inventory: dict | None = None) -> Refusal | None:
    """Whether `url` may be handed to a live scanner. None means it may.

    The refusals, in order: not an http(s) URL; too long to be a link
    anyone sent; userinfo in the authority (the credential-in-URL trick,
    and a leak if scanned); a host that names a network rather than a place
    (`.internal`, `.corp`, a bare label, a private/loopback/link-local
    address in ANY notation — dotted, IPv6, decimal, octal or hex);
    operator-owned or sanctioned infrastructure from the inventory (an
    internal URL published to a third party); and any URL that carries a
    recipient's address in plain, encoded or base64/base32 form. An opaque
    per-recipient token is indistinguishable from a session id and is NOT
    caught — the operator opting in accepts that.
    """
    if not isinstance(url, str) or not url.strip():
        return Refusal("malformed", "no URL given")
    url = url.strip()
    if len(url) > 2048:
        return Refusal("too_long", "URL exceeds 2048 characters")
    try:
        parts = urlsplit(url)
    except ValueError:
        return Refusal("malformed", "URL does not parse")
    if parts.scheme.lower() not in ("http", "https"):
        return Refusal(
            "scheme", f"only http(s) URLs can be scanned, not {parts.scheme or 'none'!r}"
        )
    if "@" in parts.netloc:
        return Refusal(
            "userinfo",
            "the authority carries userinfo (user@host) — a credential or a "
            "recipient identity would be handed to the scanner",
        )
    try:
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return Refusal("malformed", "URL host does not parse")
    if not host:
        return Refusal("malformed", "URL has no host")
    address = _submission_ip(host)
    if address is not None:
        if not address.is_global:
            return Refusal(
                "internal", f"{host} resolves to {address} — not a globally "
                f"routable address; the scanner cannot reach it and the URL "
                f"would still be published"
            )
        host_ip = str(address)
    else:
        host_ip = None
        label = host.rsplit(".", 1)[-1]
        if "." not in host or label in INTERNAL_SUFFIXES:
            return Refusal(
                "internal", f"{host} names an internal network, not a place "
                f"on the internet — an internal URL must not leave the building"
            )
    owned = _inventoried_hosts(inventory)
    owned_ips = _inventoried_ips(inventory)
    if (
        (host_ip is None and any(host == name or host.endswith("." + name) for name in owned))
        or host in owned_ips
        or (host_ip is not None and host_ip in owned_ips)
    ):
        return Refusal(
            "inventoried",
            f"{host} is operator-owned or sanctioned infrastructure per the "
            f"asset inventory — check it internally rather than publishing "
            f"the URL to a third-party scanner",
        )
    if _carries_recipient(url):
        return Refusal(
            "recipient_token",
            "the URL carries an email address (plain, encoded or base64) — "
            "opening it would confirm a live mailbox to the sender and burn "
            "a per-recipient link",
        )
    return None
