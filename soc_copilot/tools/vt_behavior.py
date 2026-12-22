"""VirusTotal sandbox behaviour for a file hash — a slice of detonation.

`check_file_hash` says how many engines flag a file. This tool says what
the file DID when VirusTotal's sandboxes ran it: processes, commands,
files dropped, registry keys set, hosts and addresses contacted, IDS
signatures that fired on its traffic, and the ATT&CK techniques the
sandbox signatures inferred. It is the difference between "a known-bad
file was downloaded" and "a known-bad file that beacons to the address
this alert also saw".

Two disciplines, both enforced in soc_copilot/sandbox.py rather than
here: the raw summary is BOUNDED (a well-known file's report runs to
hundreds of KB and most of it is the sandbox's own operating system), and
the report is about the FILE — only the overlap check the copilot runs
against the alert's own indicators can make it about this host.
"""
import re

import httpx

from .. import httpio
from ..config import settings
from ..sandbox import summarize_behavior
from .base import Tool, ToolResult

_HASH_RE = re.compile(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}")


class VTBehaviorTool(Tool):
    name = "check_file_behavior"
    description = (
        "Fetch VirusTotal's sandbox behaviour summary for a file hash "
        "(MD5, SHA1, or SHA256): processes and commands the file ran, files "
        "it dropped, registry keys it set (persistence-shaped ones listed "
        "separately), hosts and IPs it contacted, IDS alerts on its traffic, "
        "and the ATT&CK techniques sandbox signatures inferred. Call it "
        "AFTER check_file_hash reports the hash as known. Read the result "
        "with care: it describes what the file does when detonated in a "
        "sandbox, NOT what happened on the alerting host; the verdict labels "
        "aggregate every sandbox run and can contradict each other (they are "
        "not a reputation score); the contacted hosts include the sandbox "
        "operating system's own background traffic; and the techniques are "
        "signature heuristics about the file, not observations from this "
        "alert — map a technique only when alert evidence shows it here. The "
        "`alert_overlap` field is computed deterministically by the copilot "
        "and is the only thing that ties the detonation to this host. Lists "
        "are capped; `hosts_total` / `ips_total` say how much was cut. "
        "'No report' is not evidence the file is benign."
    )
    input_schema = {
        "type": "object",
        "properties": {
            "file_hash": {
                "type": "string",
                "description": "MD5, SHA1, or SHA256 hash of the file",
            }
        },
        "required": ["file_hash"],
    }

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        # Injected client → the eval harness replays a recorded response
        # (tests/cassette.py); None → production builds its own per call.
        # The bounding in summarize_behavior runs on the replayed body too,
        # so a regression there is still caught in replay.
        self._client = client

    async def execute(self, file_hash: str) -> ToolResult:
        if not _HASH_RE.fullmatch((file_hash or "").strip()):
            # A file_hash carrying a slash would build a different path and,
            # in replay, key a different recording — refuse it here.
            return ToolResult(
                tool_name=self.name, success=False, data={}, model_error=True,
                error=f"{file_hash!r} is not an MD5/SHA1/SHA256 hash",
            )
        file_hash = file_hash.strip()
        try:
            async def do(client: httpx.AsyncClient) -> httpx.Response:
                return await client.get(
                    f"https://www.virustotal.com/api/v3/files/{file_hash}"
                    f"/behaviour_summary",
                    headers={
                        "x-apikey": settings.VIRUSTOTAL_KEY or "",
                        "Accept": "application/json",
                    },
                )

            if self._client is not None:
                response = await do(self._client)
            else:
                async with httpx.AsyncClient(timeout=20.0) as client:
                    response = await do(client)

            if response.status_code == 404:
                # Unknown hash, or a known file no sandbox has run — VirusTotal
                # answers both the same way, and neither is a clean bill.
                return ToolResult(
                    tool_name=self.name,
                    success=True,
                    data={"found": False, "hash": file_hash, "has_report": False},
                )

            response.raise_for_status()
            body = response.json()
            data = body.get("data") if isinstance(body, dict) else None
            summary = summarize_behavior(data if isinstance(data, dict) else {})
            return ToolResult(
                tool_name=self.name,
                success=True,
                data={"found": True, "hash": file_hash, **summary},
            )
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
                error=httpio.tool_refusal(e, "VIRUSTOTAL_API_KEY", settings.VIRUSTOTAL_KEY),
            )
        except Exception as e:
            return ToolResult(
                tool_name=self.name,
                success=False,
                data={},
                error=str(e),
            )
