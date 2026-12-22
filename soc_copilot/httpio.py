"""One outbound-HTTP policy for the copilot's side-effect channels.

Elastic, TheHive and the webhook each hand-rolled the same client
handling — owned-vs-injected client, raise_for_status, domain error
translation — with NO retry anywhere. For a loop meant to run unattended
that made every transient blip expensive: a refused connection during an
Elastic push costs a full re-investigation next cycle (the model call is
the expensive part, and it had already succeeded); a TheHive restart
loses a case; a webhook hiccup loses the one 03:00 page the channel
exists for. This module is the single place the outbound policy lives,
so "how does this project retry?" has exactly one answer.

The policy, deliberately small:

- ONE retry, after a short fixed backoff. Bounded by design — an outage
  is the poll loop's problem (it already retries whole cycles); this
  only papers over the single-blip failures where a second attempt a
  second later succeeds.
- A CONNECT failure (refused, unreachable, connect timeout) is ALWAYS
  retried: the request never reached the server, so replaying it cannot
  double-apply anything.
- Anything after the request may have reached the server — a 429/502/
  503/504 response, a read timeout — is retried only when the caller
  declared the request `replayable`. That flag is a per-call-site
  statement that applying the request twice is acceptable: searches and
  fixed-value updates are; indexing a fresh `_doc` (a duplicate results
  row) and creating a TheHive alert are not. Naming it `replayable`
  rather than `idempotent` is deliberate — the webhook page is not
  idempotent, but a duplicate page beats a lost one, and the flag says
  exactly that and no more.
- Response errors outside {429, 502, 503, 504} never retry: a 400 or a
  403 will not get better by asking again.

Callers keep their own error translation: this module raises the same
httpx exceptions single-shot code did, just after the policy is spent.

There are two transports, async and sync, because the copilot has two
kinds of caller: the investigation path is async, and the history store
(soc_copilot/memory.py) is synchronous — every one of its readers is
called from sync report commands as well as from inside the async loop,
and making the store async would have meant an await at ~40 call sites.
The sync transport therefore BLOCKS the event loop while a shared-memory
read is in flight. That costs nothing in throughput, because the watch
loop works one alert at a time and starts no concurrent tasks. The one
exception is the lease's renewer (soc_copilot/lease.py), and this
blocking is why it has a thread of its own: on the loop, its renewals
would wait behind these reads, several of which can come in a row, and
a watcher that is only busy could lose its lease. Still, the blocking is
not free: the graceful-shutdown handler runs on that loop, so a SIGTERM
arriving mid-read waits for the request (bounded by the 20s timeout plus
one backoff) before the drain begins. Stated rather than implied,
because "nothing else runs" was not quite true.

What must NOT fork is the POLICY, so the retry decision lives in one
pure function, `should_retry`, that both transports call. Tests table
the whole decision space three ways — against the function itself, and
through each transport — so "the sync path forgot the 429 case" is not a
bug this module can have.
"""
import asyncio
import os
import re
import time
from urllib.request import getproxies

import httpx

# One retry: enough for a blip, bounded for an outage.
RETRIES = 1
BACKOFF_SECONDS = 1.0
# The transient trio (gateway hiccups) plus explicit throttling. 500 is
# deliberately absent: an unhandled server error is not known-transient.
RETRYABLE_STATUS = frozenset({429, 502, 503, 504})


def should_retry(exc: Exception, replayable: bool) -> bool:
    """The whole policy, as one pure decision: given the failure that just
    happened and whether the caller declared the request replayable, may
    it be sent again?

    Both transports call this and nothing else decides. Extracted when the
    sync transport arrived: the branch structure had to exist twice, and
    two copies of a retry policy is how a channel quietly stops honoring
    the documented one.
    """
    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
        # Never reached the server: always safe to replay.
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return replayable and exc.response.status_code in RETRYABLE_STATUS
    if isinstance(exc, httpx.HTTPError):
        # Read timeout, dropped connection mid-response, protocol error:
        # the server may have processed the request.
        return replayable
    return False


async def request(
    method: str,
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    timeout: float = 20.0,
    replayable: bool = False,
    **kwargs,
) -> httpx.Response:
    """Send one HTTP request under the project's retry policy.

    `client=None` (production) opens and closes a client per call, as
    every channel already did; tests inject a MockTransport-backed
    client, which also bypasses `timeout` (the injected client's own
    config wins, matching the previous per-channel behavior).
    Raises httpx.HTTPStatusError on a non-2xx final answer, or the
    underlying httpx error when transport fails past the policy.
    """

    async def attempt(c: httpx.AsyncClient) -> httpx.Response:
        for tries_left in range(RETRIES, -1, -1):
            try:
                resp = await c.request(method, url, **kwargs)
                resp.raise_for_status()
                return resp
            except httpx.HTTPError as e:
                if not tries_left or not should_retry(e, replayable):
                    raise
            await asyncio.sleep(BACKOFF_SECONDS)
        raise AssertionError("unreachable: loop returns or raises")

    if client is not None:
        return await attempt(client)
    async with httpx.AsyncClient(timeout=timeout) as owned:
        return await attempt(owned)


def request_sync(
    method: str,
    url: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = 20.0,
    replayable: bool = False,
    **kwargs,
) -> httpx.Response:
    """The synchronous twin of `request`, under the identical policy.

    Exists for the shared-memory history backend, whose readers are
    called from synchronous code paths (report commands, the store's own
    accessors). Same signature, same exceptions, same `should_retry`.
    """

    def attempt(c: httpx.Client) -> httpx.Response:
        for tries_left in range(RETRIES, -1, -1):
            try:
                resp = c.request(method, url, **kwargs)
                resp.raise_for_status()
                return resp
            except httpx.HTTPError as e:
                if not tries_left or not should_retry(e, replayable):
                    raise
            time.sleep(BACKOFF_SECONDS)
        raise AssertionError("unreachable: loop returns or raises")

    if client is not None:
        return attempt(client)
    with httpx.Client(timeout=timeout) as owned:
        return attempt(owned)


# --- a value no header can carry -----------------------------------------------

# h11's rule for a header value (h11/_abnf.py, `field_value`), which is what
# stops a request after the connection is open. A BYTES pattern on purpose:
# in a str pattern `\s` also takes \x1c to \x1f, and httpx sends those.
_FIELD_VALUE = re.compile(rb"(?:[^\x00\s]+(?:[ \t]+[^\x00\s]+)*)?")
_BLANKS = " \t\n\r\x0b\x0c"

# The words for a refused host, which Python (and httpx on a punycode name)
# can refuse too, and which says nothing of any key. `{url_setting}` is the
# setting that holds the URL.
URL_FALLBACK = (
    "nothing was sent. Is the host name in {url_setting} or in a proxy "
    "variable such as HTTPS_PROXY one Python refuses, such as a name with "
    "two dots in a row?"
)


def header_problem(value: str | None) -> str | None:
    """None when httpx would send `value` in a header, else why not, in words
    that quote none of it. httpx's own errors quote it, and a key is the usual
    value."""
    if not value:
        return None
    if not value.isascii():
        return "has a character outside ASCII"
    if value != value.strip(_BLANKS):
        return "starts or ends with a space, tab or line break"
    if not _FIELD_VALUE.fullmatch(value.encode("ascii")):
        return "has a control character in it"
    return None


def unsendable(setting: str, value: str | None) -> str | None:
    """None when the value passes `header_problem`, else the sentence that
    names the setting."""
    problem = header_problem(value)
    if problem is None:
        return None
    return f"{setting} {problem}, which no HTTP header can carry, so nothing was sent"


def first_unsendable(*settings: tuple[str, str | None]) -> str | None:
    """The first of these (setting name, value) pairs that no header can carry,
    as `unsendable` words it."""
    for setting, value in settings:
        if (sentence := unsendable(setting, value)) is not None:
            return sentence
    return None


def tool_refusal(error: Exception, setting: str, key: str | None) -> str:
    """What a tool tells the model when httpx or Python refused to build its
    request. Never the text of a LocalProtocolError, which quotes the header
    and so the key. An idna refusal of a proxy host quotes only the host."""
    sentence = unsendable(setting, key)
    if sentence is not None:
        return sentence
    if isinstance(error, httpx.LocalProtocolError):
        return "the request could not be built, so nothing was sent"
    return str(error)


# --- a no_proxy entry a client cannot read -------------------------------------


def printable(text: str) -> str:
    """`text` with each character that str.isprintable() refuses written as
    repr() writes it, and every other character left as it is. A line break
    then shows as a backslash and an n, so it cannot split a log line or
    forge the next one, and a zero-width space or a byte order mark shows
    as its code. Python counts some characters that show nothing, such as
    U+3164 and U+2800, as printable, so those stay as they are."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def no_proxy_entry(*, punycode: bool) -> tuple[str, str] | None:
    """The variable and the first entry of the no_proxy list that an HTTP
    client may refuse while it is being built, or None.

    The list is getproxies()'s "no" key, which anthropic's reader and plain
    httpx's both read, so of no_proxy and NO_PROXY it is the one they use.
    They ignore the whole list when an entry is "*", so then none counts.
    They put a "*" in front of a host name, and the client then refuses the
    name when it has a letter outside ASCII or, with `punycode`, xn-- in
    upper or lower case (the Anthropic client refuses those, plain httpx
    does not). An entry with :// in it is used as it is, and counts only
    when the part between :// and the next / holds a "*".

    The variable is spelled as in os.environ, and is no_proxy when no
    variable holds that list.
    """
    value = getproxies().get("no", "")
    entries = [part.strip() for part in value.split(",")]
    if "*" in entries:
        return None
    for entry in entries:
        if "://" in entry:
            host = entry.split("://", 1)[1].split("/", 1)[0]
            if "*" not in host:
                continue
        if not entry.isascii() or (punycode and "xn--" in entry.lower()):
            spellings = [
                name for name in os.environ
                if name.lower() == "no_proxy" and os.environ[name] == value
            ]
            if spellings and "no_proxy" not in spellings:
                return spellings[0], entry
            return "no_proxy", entry
    return None
