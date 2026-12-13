"""The lease module on its own (no API, no network, no sleep).

    uv run pytest tests/test_lease.py -v
"""
import dataclasses

import pytest

from soc_copilot import httpio
from soc_copilot.config import Settings
from soc_copilot.lease import (
    settings_problem,
)


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(httpio, "BACKOFF_SECONDS", 0)


# --- the settings rules ------------------------------------------------------


def _cfg(**over):
    return dataclasses.replace(Settings(), **over)


@pytest.mark.parametrize("over, interval, names", [
    ({"LEASE_TTL_SECONDS": 149}, 60, "LEASE_TTL_SECONDS"),
    ({"LEASE_STALL_SECONDS": 599}, 60, "LEASE_STALL_SECONDS"),
    ({}, 1801, "LEASE_STALL_SECONDS"),
    ({"LEASE_TTL_SECONDS": 900}, 60, "RESUME_WINDOW_MINUTES"),
    ({"ELASTIC_LEASE_INDEX": " "}, 60, "ELASTIC_LEASE_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_ALERTS_INDEX}, 60, "ELASTIC_ALERTS_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_RESULTS_INDEX}, 60, "ELASTIC_RESULTS_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_EVENTS_INDEX}, 60, "ELASTIC_EVENTS_INDEX"),
    ({"ELASTIC_LEASE_INDEX": Settings.ELASTIC_MEMORY_INDEX}, 60, "ELASTIC_MEMORY_INDEX"),
])
def test_a_setting_that_would_break_the_lease_is_refused(over, interval, names):
    problem = settings_problem(_cfg(**over), interval=interval)
    assert names in problem and "\n" not in problem


@pytest.mark.parametrize("over, interval", [
    ({}, 60),
    ({"LEASE_TTL_SECONDS": 150, "LEASE_STALL_SECONDS": 300}, 150),
    ({"LEASE_TTL_SECONDS": 899}, 60),
    ({"LEASE_TTL_SECONDS": 1800, "RESUME_WINDOW_MINUTES": 0}, 60),
])
def test_settings_right_at_the_limits_are_accepted(over, interval):
    assert settings_problem(_cfg(**over), interval=interval) is None
