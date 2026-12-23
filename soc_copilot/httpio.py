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
The exception is a client it cannot build because a setting holds a value
httpx cannot read: that is a RuntimeError with `build_refusal`'s line,
because httpx's own error can quote a proxy's password.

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
from typing import TypeVar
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
    underlying httpx error when transport fails past the policy. A client
    it cannot build because a setting holds a value httpx cannot read is a
    RuntimeError, as the module docstring says.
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
    async with build_client(httpx.AsyncClient, timeout=timeout) as owned:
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
    with build_client(httpx.Client, timeout=timeout) as owned:
        return attempt(owned)


_Client = TypeVar("_Client", httpx.Client, httpx.AsyncClient)


def build_client(client_class: type[_Client], **kwargs) -> _Client:
    """A plain httpx client of `client_class`, built with `kwargs`, where only
    the build is guarded: a setting the client cannot read becomes
    `build_refusal`'s line in a RuntimeError, and any other error goes out as
    it is. The caller enters the client, so its requests raise as they always
    did. Both transports build their own clients here, and so does the lease."""
    try:
        return client_class(**kwargs)
    except (ValueError, httpx.InvalidURL) as error:  # a UnicodeError is a ValueError
        line = build_refusal(error, anthropic=False)
        if line is None:
            raise
    # After the except block, so the RuntimeError holds nothing of the error,
    # whose text can quote a proxy's password.
    raise RuntimeError(line) from None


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
    repr() writes it, and every other character left as it is. A newline
    then shows as a backslash and an n, and every other line break as its
    own escape, so no line break can split a log line or forge the next one.
    A zero-width space or a byte order mark shows as its code. Python counts
    some characters that show nothing, such as U+3164 and U+2800, as
    printable, so those stay as they are."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def no_proxy_entry(*, punycode: bool) -> tuple[str, str] | None:
    """The variable and the first entry of the no_proxy list that this helper
    judges a client may refuse while it is being built, or None. An entry it
    does not judge, such as a URL entry with no "*", can still make the build
    fail, and the helper then gives another entry or None.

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


# --- a client that cannot be built --------------------------------------------

# The proxy URL settings, then the settings a line names, each in the order a
# line names them. Only the Anthropic client reads ANTHROPIC_BASE_URL.
PROXY_URL_SETTINGS = (
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
)
BUILD_SETTINGS = ("ANTHROPIC_BASE_URL", *PROXY_URL_SETTINGS, "NO_PROXY", "no_proxy")

# How httpx and httpx2 both begin the ValueError for a proxy URL whose scheme
# they do not know. The rest of it quotes the URL, user name and all (the
# password shows as [secure]).
UNKNOWN_PROXY_SCHEME = "Unknown scheme for proxy URL"


def build_refusal(error: Exception, *, anthropic: bool) -> str | None:
    """The one line for a client that could not be built because a setting it
    reads holds a value it cannot read, or None when `error` is another
    failure, which is then to go out as it is.

    `error` is what building the client raised: a UnicodeError, an InvalidURL
    of httpx or httpx2, or a ValueError, of which only the one for a proxy
    URL with an unknown scheme counts. `anthropic` is True for the Claude
    client, which also reads ANTHROPIC_BASE_URL and refuses a punycode
    no_proxy entry, and False for the plain httpx clients `build_client`
    builds.

    That ValueError says a proxy URL is the cause, so its line blames no
    entry of no_proxy: it names the error's class and each proxy URL setting
    that is set, or all six when none is. For the other errors the line names
    the variable and the entry `no_proxy_entry` gives. It quotes the entry
    through `printable`, unless the entry holds an "@", which can come before
    a password: then it says what the entry is and quotes none of it.
    Without such an entry the line names the error's class and each setting
    the client reads that is set, or all of them when none is. No line holds
    any other part of a value: the error's own text can quote a password.
    """
    if anthropic:
        reader, outcome = "the Anthropic client", "the Claude client could not be built"
    else:
        reader, outcome = "the HTTP client", "the request was not sent"
    if isinstance(error, ValueError) and not isinstance(error, UnicodeError):
        if not str(error).startswith(UNKNOWN_PROXY_SCHEME):
            return None
        settings = PROXY_URL_SETTINGS
    else:
        found = no_proxy_entry(punycode=anthropic)
        if found is not None:
            variable, entry = found
            return (
                f"{variable} lists {_shown_entry(entry)}, which {reader} cannot "
                f"read, so {outcome}. Remove that entry from {variable} where "
                "soc-copilot runs."
            )
        settings = BUILD_SETTINGS if anthropic else BUILD_SETTINGS[1:]
    named = [name for name in settings if os.environ.get(name)] or list(settings)
    listed = named[0] if len(named) == 1 else f"{', '.join(named[:-1])} and {named[-1]}"
    return (
        f"A setting {reader} reads holds a value it cannot read "
        f"({type(error).__name__}), so {outcome}. Check {listed} where "
        "soc-copilot runs."
    )


def _shown_entry(entry: str) -> str:
    """A no_proxy entry as a line shows it: quoted, with its kind, or, when
    it holds an "@", described without any part of it."""
    if "@" in entry:
        if "://" in entry:
            return "an entry written as a URL with an @ in it"
        return "an entry with an @ in it"
    kind = (
        "a punycode name (one with xn--)" if entry.isascii()
        else "a name with a letter outside ASCII"
    )
    return f"'{printable(entry)}', {kind}"
