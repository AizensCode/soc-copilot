"""Unit tests for lazy configuration (no API, no network).

The contract these lock in: importing the package and running the free
suite must work with an empty environment (that is what lets CI run
without secrets), while a real command that needs a key fails fast and
names the exact variable to set. Plus the env-override bug fix — two
settings were documented as overridable but silently weren't.

    uv run pytest tests/test_config.py -v
"""
import pytest

from soc_copilot.config import Settings

_KEY_VARS = [
    "ANTHROPIC_API_KEY", "ABUSEIPDB_API_KEY",
    "VIRUSTOTAL_API_KEY", "URLSCAN_API_KEY",
]
_OTHER_VARS = [
    "ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_ALERTS_INDEX",
    "ELASTIC_RESULTS_INDEX", "THEHIVE_URL", "THEHIVE_API_KEY",
    "THEHIVE_ORGANISATION", "HISTORY_PATH", "MODEL",
    "CORRELATION_WINDOW_HOURS", "RESUME_WINDOW_MINUTES",
    "LOG_FORMAT", "LOG_LEVEL",
    "ELASTIC_LEASE_INDEX", "LEASE_TTL_SECONDS", "LEASE_STALL_SECONDS",
]


@pytest.fixture
def clean_env(monkeypatch):
    """An environment with every soc-copilot variable removed — the state
    CI runs in. .env values loaded at import are cleared here too."""
    for var in _KEY_VARS + _OTHER_VARS:
        monkeypatch.delenv(var, raising=False)
    return monkeypatch


def test_from_env_never_raises_on_missing_keys(clean_env):
    """The whole point: no keys, no crash — imports and the free suite
    must work in a secretless CI environment."""
    s = Settings.from_env()
    assert s.ANTHROPIC_KEY is None
    assert s.ABUSEIPDB_KEY is None
    # Non-secret defaults still populate.
    assert s.CORRELATION_WINDOW_HOURS == 72
    assert s.HISTORY_PATH == "data/history/investigations.jsonl"


def test_require_names_the_missing_env_vars(clean_env):
    s = Settings.from_env()
    with pytest.raises(RuntimeError) as exc:
        s.require("ANTHROPIC_KEY", "ABUSEIPDB_KEY")
    msg = str(exc.value)
    # Reports the env-var names a human sets, not the attribute names.
    assert "ANTHROPIC_API_KEY" in msg
    assert "ABUSEIPDB_API_KEY" in msg
    assert "ANTHROPIC_KEY" not in msg


def test_require_passes_when_present(clean_env):
    clean_env.setenv("ANTHROPIC_API_KEY", "sk-test")
    Settings.from_env().require("ANTHROPIC_KEY")  # no raise


def test_require_reports_only_the_missing_ones(clean_env):
    clean_env.setenv("ANTHROPIC_API_KEY", "sk-test")
    s = Settings.from_env()
    with pytest.raises(RuntimeError) as exc:
        s.require("ANTHROPIC_KEY", "URLSCAN_KEY")
    msg = str(exc.value)
    assert "URLSCAN_API_KEY" in msg
    assert "ANTHROPIC_API_KEY" not in msg  # the present one isn't named


def test_history_path_and_window_are_env_overridable(clean_env):
    """The bug fix: both were documented as overridable but from_env
    never read them, so the env var was silently ignored."""
    clean_env.setenv("HISTORY_PATH", "/tmp/custom/history.jsonl")
    clean_env.setenv("CORRELATION_WINDOW_HOURS", "48")
    s = Settings.from_env()
    assert s.HISTORY_PATH == "/tmp/custom/history.jsonl"
    assert s.CORRELATION_WINDOW_HOURS == 48


def test_log_format_and_level_are_env_overridable(clean_env):
    """Same bug class as HISTORY_PATH above: .env.example documents
    LOG_FORMAT=json as the way to turn on the shipper format, so a
    from_env that silently ignores it would strand every JSON deployment
    on prose logs with the suite green (review catch: the mutant
    removing these two names from the override tuple survived)."""
    clean_env.setenv("LOG_FORMAT", "json")
    clean_env.setenv("LOG_LEVEL", "DEBUG")
    s = Settings.from_env()
    assert (s.LOG_FORMAT, s.LOG_LEVEL) == ("json", "DEBUG")


def test_absent_overrides_keep_the_defaults(clean_env):
    s = Settings.from_env()
    assert s.HISTORY_PATH == "data/history/investigations.jsonl"
    assert s.MODEL == "claude-sonnet-5"
    assert s.ELASTIC_ALERTS_INDEX == ".alerts-security.alerts-default"


def test_non_integer_window_fails_loudly(clean_env):
    clean_env.setenv("CORRELATION_WINDOW_HOURS", "not-a-number")
    with pytest.raises(RuntimeError, match="must be an integer"):
        Settings.from_env()


def test_resume_window_is_env_overridable(clean_env):
    """The operator's only control over how long a crashed run stays
    resumable — and the documented off switch (0)."""
    assert Settings.from_env().RESUME_WINDOW_MINUTES == 30
    clean_env.setenv("RESUME_WINDOW_MINUTES", "5")
    assert Settings.from_env().RESUME_WINDOW_MINUTES == 5
    clean_env.setenv("RESUME_WINDOW_MINUTES", "0")
    assert Settings.from_env().RESUME_WINDOW_MINUTES == 0


def test_every_integer_setting_fails_loudly_on_a_typo(clean_env):
    """The loop that generalized this must keep naming the offending
    variable: a silent fallback to the default would run a DIFFERENT
    policy than the operator configured, which for a window means
    resuming (or not) for a length of time nobody chose."""
    for name in ("CORRELATION_WINDOW_HOURS", "RESUME_WINDOW_MINUTES"):
        clean_env.setenv(name, "30m")
        with pytest.raises(RuntimeError, match=f"{name} must be an integer"):
            Settings.from_env()
        clean_env.delenv(name)


def test_the_lease_settings_are_env_overridable(clean_env):
    s = Settings.from_env()
    assert (s.ELASTIC_LEASE_INDEX, s.LEASE_TTL_SECONDS, s.LEASE_STALL_SECONDS) == ("soc-copilot-leases", 300, 3600)
    clean_env.setenv("ELASTIC_LEASE_INDEX", "desk-leases")
    clean_env.setenv("LEASE_TTL_SECONDS", "150")
    clean_env.setenv("LEASE_STALL_SECONDS", "7200")
    s = Settings.from_env()
    assert (s.ELASTIC_LEASE_INDEX, s.LEASE_TTL_SECONDS, s.LEASE_STALL_SECONDS) == ("desk-leases", 150, 7200)


@pytest.mark.parametrize("name", ["LEASE_TTL_SECONDS", "LEASE_STALL_SECONDS"])
def test_a_typo_in_a_lease_setting_names_it(clean_env, name):
    clean_env.setenv(name, "5m")
    with pytest.raises(RuntimeError, match=name):
        Settings.from_env()
