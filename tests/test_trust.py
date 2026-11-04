from wf_peering.protocol.entries import to_ts
from wf_peering.services import IdentityService, PeerService, StateService
from wf_peering.services import trust
from wf_peering.settings import settings
from datetime import datetime, timedelta, UTC
import pytest


def _peer(url: str, address: str, seen: timedelta, key_changed: timedelta | None = None) -> dict:
    now = datetime.now(UTC)
    return {
        "url": url, "status": "active", "sources": ["registered"], "key": f"key-{address}",
        "first_seen": to_ts(now - seen), "key_changed_at": to_ts(now - key_changed) if key_changed else None,
        "check": {"ok": True, "identity": "verified", "checked_at": to_ts(now), "comparison": {"status": "match"},
                  "dns": {"v4": [address]}, "tls": {"key": f"cert-{address}"}}
    }


@pytest.fixture
def population(monkeypatch):
    rows = []

    async def everyone(): return rows
    async def state(key, default=None): return default

    monkeypatch.setattr(PeerService, "all", everyone)
    monkeypatch.setattr(PeerService, "serialize", lambda row: row)
    monkeypatch.setattr(StateService, "get", state)
    monkeypatch.setattr(IdentityService, "public_key", lambda: "self-key")
    monkeypatch.setattr(settings, "role", "host")
    monkeypatch.setattr(settings, "origin", "https://host.example")
    monkeypatch.setattr(settings, "debug", False)
    monkeypatch.setattr(settings, "observer_tenure_hours", 24)
    return rows


async def test_an_observer_counts_as_independent_only_after_its_tenure(population):
    population.extend([_peer("https://old.example", "192.0.2.10", timedelta(days=3)),
                       _peer("https://new.example", "198.51.100.20", timedelta(hours=1))])
    result = await trust._population()

    assert result["verified"] == 2 and result["seasoning"] == 1
    assert result["independent"] == 1


async def test_a_changed_key_restarts_the_tenure(population):
    population.append(_peer("https://rotated.example", "192.0.2.30", timedelta(days=40), timedelta(hours=2)))
    result = await trust._population()

    assert result["seasoning"] == 1 and result["independent"] == 0


async def test_debug_and_a_zero_tenure_count_every_verified_observer(population, monkeypatch):
    population.append(_peer("https://new.example", "198.51.100.20", timedelta(minutes=5)))
    monkeypatch.setattr(settings, "observer_tenure_hours", 0)
    assert (await trust._population())["independent"] == 1

    monkeypatch.setattr(settings, "observer_tenure_hours", 24)
    monkeypatch.setattr(settings, "debug", True)
    assert (await trust._population())["independent"] == 1


@pytest.mark.parametrize("days, value", [(0, 0), (3, 10), (15, 50), (30, 100), (400, 100)])
def test_tenure_ramps_up_over_thirty_days(days, value):
    assert trust._tenure_value(days) == value
