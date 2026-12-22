"""URLScan live submission — the one tool here that ACTS on the internet.

`check_domain_reputation` reads what other people already scanned. This
tool asks URLScan to fetch a URL now and waits for the verdict: the final
landing page after redirects, the brand its verdict engines recognised,
what it downloaded, which hosts it pulled from. For a link nobody has
scanned yet — a fresh phishing kit, a per-campaign redirector — it is
the only way to see the page.

That is also why it is off by default (URLSCAN_SUBMIT=true opts in) and
why every call passes through `sandbox.submission_policy` before a byte
leaves: the fetch tells whoever built the link that it was opened, the
result is published under the configured visibility, and a URL that
names an internal host or carries a recipient's address must never be
handed to a third party. The model chooses WHEN to scan; the policy
decides WHETHER, and the model never sees that decision being made.
"""
import asyncio
import time
from collections.abc import Awaitable, Callable

import httpx

from .. import config, httpio
from ..assets import ASSET_CONTEXT_PATH, load_inventory
from ..sandbox import submission_policy, summarize_scan
from .base import Tool, ToolResult

SUBMIT_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL = "https://urlscan.io/api/v1/result/{uuid}/"
# URLScan's guidance: a scan takes ~10-60s, so wait before the first
# poll and then ask every few seconds. Recorded live: example.com took
# 59s. The deadline bounds an agentic turn; a scan that outlives it is
# reported as pending with its report URL, never as a failure.
DEFAULT_FIRST_WAIT_SECONDS = 10.0
DEFAULT_POLL_SECONDS = 5.0
DEFAULT_DEADLINE_SECONDS = 120.0


class URLScanSubmitTool(Tool):
    name = "scan_url_live"
    description = (
        "Submit a URL to URLScan.io for a FRESH scan and wait for the result: "
        "the final page after redirects, its IP/country/server/title, the "
        "verdict (malicious flag, score, categories, recognised brands), the "
        "hosts it contacted, and any file it downloaded. This is an ACTION "
        "with side effects — URLScan fetches the URL (which can tip off "
        "whoever built the link), it costs scan quota, and it takes one to "
        "two minutes — so use it sparingly: once per distinct URL, only when "
        "check_domain_reputation shows no or stale historical scans and the "
        "page content would change the verdict. A deterministic policy may "
        "refuse the submission (internal hosts, operator-owned "
        "infrastructure, URLs carrying a recipient's address); a refusal is "
        "reported as `submitted: false` with the rule — do not retry it with "
        "a modified URL. The page title and content are attacker-controlled."
    )
    input_schema = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "The full http(s) URL to scan, exactly as seen.",
            }
        },
        "required": ["url"],
    }

    def __init__(
        self,
        client: httpx.AsyncClient | None = None,
        *,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        first_wait_seconds: float = DEFAULT_FIRST_WAIT_SECONDS,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
        deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
        inventory_path=ASSET_CONTEXT_PATH,
    ) -> None:
        self._client = client
        self._sleep = sleep
        self._clock = clock
        self._first_wait = first_wait_seconds
        self._poll = poll_seconds
        self._deadline = deadline_seconds
        self._inventory_path = inventory_path

    async def execute(self, url: str) -> ToolResult:
        refusal = submission_policy(url, load_inventory(self._inventory_path))
        if refusal is not None:
            # A refusal is an ANSWER (the policy spoke), not a failed lookup:
            # success=True so the closure gate does not read a URL the desk
            # chose not to scan as a blind spot.
            return ToolResult(
                tool_name=self.name,
                success=True,
                data={
                    "submitted": False,
                    "url": url,
                    "refused": refusal.reason,
                    "rule": refusal.rule,
                },
            )
        try:
            if self._client is not None:
                return await self._run(self._client, url.strip())
            async with httpx.AsyncClient(timeout=30.0) as client:
                return await self._run(client, url.strip())
        except httpx.HTTPStatusError as e:
            return ToolResult(
                tool_name=self.name,
                success=False,
                data={},
                error=f"HTTP {e.response.status_code}: {e.response.text[:200]}",
            )
        except (httpx.LocalProtocolError, UnicodeError) as e:
            # httpx and h11 quote the header they refuse, key and all, and
            # this text goes on to the model and into every record.
            return ToolResult(
                tool_name=self.name,
                success=False,
                data={},
                error=httpio.tool_refusal(e, "URLSCAN_API_KEY", config.settings.URLSCAN_KEY),
            )
        except Exception as e:
            return ToolResult(tool_name=self.name, success=False, data={}, error=str(e))

    async def _run(self, client: httpx.AsyncClient, url: str) -> ToolResult:
        settings = config.settings
        visibility = settings.URLSCAN_VISIBILITY
        headers = {
            "API-Key": settings.URLSCAN_KEY or "",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        response = await client.post(
            SUBMIT_URL, json={"url": url, "visibility": visibility}, headers=headers
        )
        if response.status_code == 400:
            # URLScan answers an unresolvable host with a 400 whose message
            # names DNS. That is a fact about the URL — dead, never
            # registered, or already taken down — not a failed lookup.
            message = ""
            try:
                message = str(response.json().get("message", ""))
            except ValueError:
                pass
            if "dns" in message.lower():
                return ToolResult(
                    tool_name=self.name,
                    success=True,
                    data={
                        "submitted": False,
                        "url": url,
                        "refused": (
                            "URLScan could not resolve the host — the domain "
                            "is unregistered, dead, or already taken down"
                        ),
                        "rule": "dns_error",
                    },
                )
        response.raise_for_status()
        submitted = response.json()
        uuid = str(submitted.get("uuid") or "")
        if not uuid:
            raise RuntimeError("URLScan accepted the submission but returned no uuid")
        report_url = str(submitted.get("result") or f"https://urlscan.io/result/{uuid}/")
        api_url = str(submitted.get("api") or RESULT_URL.format(uuid=uuid))

        started = self._clock()
        await self._sleep(self._first_wait)
        while True:
            result = await client.get(api_url, headers=headers)
            if result.status_code == 200:
                digest = summarize_scan(result.json(), url)
                return ToolResult(
                    tool_name=self.name,
                    success=True,
                    data={
                        "submitted": True,
                        "completed": True,
                        "url": url,
                        "visibility": visibility,
                        "uuid": uuid,
                        **digest,
                        "report_url": digest.get("report_url") or report_url,
                    },
                )
            if result.status_code != 404:
                result.raise_for_status()
            if self._clock() - started < self._deadline:
                await self._sleep(self._poll)
                continue
            # A scan still running at the deadline has NO verdict yet. It
            # is an unanswered lookup, not an answer — success=False so the
            # closure gate, tiered promotion and dedup treat it as a blind
            # spot rather than as a page the desk cleared. The report URL
            # carries the result when it lands; do NOT resubmit (that is a
            # second fetch of the link and a second quota unit).
            return ToolResult(
                tool_name=self.name,
                success=False,
                error=(
                    f"scan still running after {self._deadline:g}s — no verdict "
                    f"yet; the result will appear at {report_url}. Do not "
                    f"resubmit: the scan is queued under uuid {uuid}."
                ),
                data={
                    "submitted": True,
                    "completed": False,
                    "url": url,
                    "visibility": visibility,
                    "uuid": uuid,
                    "report_url": report_url,
                },
            )
