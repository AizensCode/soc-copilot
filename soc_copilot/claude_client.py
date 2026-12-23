"""Builds the Anthropic client that every Claude call in soc-copilot uses.

When a retried response carries Retry-After (or retry-after-ms), anthropic
2.17.0 waits as long as the header asks, up to 4,294,967 seconds, and that
wait runs outside the request timeout. One long value could hold a watch
cycle, a digest or a follow-up for weeks. The client built here waits at
most MAX_RETRY_WAIT_SECONDS before each retry, the same 60-second threshold
anthropic 0.96.0 used. 0.96.0 ignored a longer value and retried after its
own short backoff; this client waits the full 60 seconds instead, so it
never retries sooner than the cap when the API asked for longer. With the
SDK's default of two retries, a call spends at most two minutes waiting,
on top of its read timeouts.

The cap overrides a private SDK method, so tests/test_claude_client.py
drives the SDK's real retry loop through a mock transport. If an SDK update
renames or reshapes that method, the test fails on the Dependabot pull
request instead of the cap silently going away.
"""
from typing import Any

import httpx
from anthropic import AsyncAnthropic

from . import httpio
from .config import settings

try:
    from httpx2 import InvalidURL as _Httpx2InvalidURL
except ImportError:  # httpx2 is anthropic's dependency, not ours
    _HTTPX2_INVALID_URL: tuple[type[Exception], ...] = ()
else:
    _HTTPX2_INVALID_URL = (_Httpx2InvalidURL,)

# The longest wait before one retry.
MAX_RETRY_WAIT_SECONDS = 60.0


class CappedRetryAnthropic(AsyncAnthropic):
    """AsyncAnthropic that waits at most MAX_RETRY_WAIT_SECONDS before a retry."""

    def _calculate_retry_timeout(self, *args: Any, **kwargs: Any) -> float:
        # Passing every argument through keeps the override working if the
        # SDK adds or renames a parameter; only the method name matters.
        return min(
            super()._calculate_retry_timeout(*args, **kwargs),
            MAX_RETRY_WAIT_SECONDS,
        )


def make_client() -> CappedRetryAnthropic:
    """A capped client, keyed from settings when it is built.

    The key is read at call time, so importing the package needs no .env,
    which the free suite and CI depend on.
    """
    # httpx refuses a key with a newline or a space at its end, or a letter
    # outside ASCII, and its error quotes the key, which the traceback of the
    # failed call would print.
    unusable = httpio.unsendable("ANTHROPIC_API_KEY", settings.ANTHROPIC_KEY)
    if unusable is not None:
        raise RuntimeError(unusable)
    try:
        return CappedRetryAnthropic(api_key=settings.ANTHROPIC_KEY)
    except (ValueError, httpx.InvalidURL, *_HTTPX2_INVALID_URL) as error:
        # anthropic 2.20.0 puts a "*" in front of a no_proxy host name
        # (anthropic/_utils/_httpx.py:61-62), and httpx2 2.18.1 parses the
        # pattern while the client is built (httpx2/_client.py:1524): idna
        # refuses a "*" in front of an xn-- name, and one in front of a name
        # with a letter outside ASCII is an InvalidURL. Neither error says
        # which setting to fix. A proxy URL, ANTHROPIC_BASE_URL or another
        # no_proxy entry can fail the build too, and that error can quote
        # part of the value: a raw "/" in a proxy password puts the head of
        # the password in an InvalidURL, and the ValueError for a scheme the
        # client does not know quotes the user name. (UnicodeError, which
        # idna raises, is a ValueError; any other ValueError goes out.)
        line = httpio.build_refusal(error, anthropic=True)
        if line is None:
            raise
    # After the except block, so the RuntimeError holds nothing of the error,
    # whose text can quote a proxy's password.
    raise RuntimeError(line) from None
