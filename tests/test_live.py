from datetime import timedelta
from pathlib import Path
import json, pytest

from wf_peering.protocol import live, network, spread
from wf_peering.protocol.canonical import canonical_text
from wf_peering.vectors import build

VECTORS = Path(build.__file__).resolve().parent / "live.json"
DATA = json.loads(VECTORS.read_text(encoding="utf-8"))
NOW = network.parse_ts(DATA["now"])


def test_live_vectors_are_reproducible():
    assert VECTORS.read_bytes().replace(b"\r\n", b"\n").decode("utf-8") == build.render_live()


def test_live_vector_objects_verify_and_hash():
    for case in DATA["objects"]:
        item = case["object"]
        body, problem = live.check(item, DATA["ids"]["net"], NOW)
        assert problem is None, (case["name"], problem)
        assert f"{item['t']}\n{canonical_text(item['body'])}" == case["message"]
        assert live.message_id(item) == case["id"]


def test_live_vector_negatives():
    for case in DATA["negative"]:
        assert live.check(case["object"], DATA["ids"]["net"], NOW)[1] == case["expect"], case["name"]


def test_live_contexts_never_count_as_network_evidence():
    for case in DATA["objects"]:
        assert network.check(case["object"])[1] == "UNKNOWN_TYPE"
    assert not set(live.TYPES) & set(network.TYPES)


def test_freshness_window_is_symmetric():
    tick = next(case["object"] for case in DATA["objects"] if case["name"] == "tick")
    net = DATA["ids"]["net"]
    assert live.check(tick, net, NOW + timedelta(seconds=live.FRESHNESS))[1] is None
    assert live.check(tick, net, NOW - timedelta(seconds=live.FRESHNESS))[1] is None
    assert live.check(tick, net, NOW + timedelta(seconds=live.FRESHNESS + 1))[1] == "STALE_MESSAGE"


def test_authorization_by_role():
    from types import SimpleNamespace
    by_name = { case["name"]: case["object"] for case in DATA["objects"] }
    primary_key = DATA["genesis"]["key"]
    master = SimpleNamespace(role="master", revoked_at=None)
    peer = SimpleNamespace(role="peer", revoked_at=None)
    tick, work = by_name["tick"], by_name["work"]
    assert live.authorize(tick["t"], tick["body"], tick["key"], None, primary_key) is None
    redirect = by_name["redirect"]
    assert live.authorize(tick["t"], tick["body"], redirect["key"], master, primary_key) == "ROLE_NOT_ALLOWED"
    assert live.authorize(work["t"], work["body"], work["key"], None, primary_key) is None
    assert live.authorize(redirect["t"], redirect["body"], redirect["key"], master, primary_key) is None
    assert live.authorize(redirect["t"], redirect["body"], redirect["key"], peer, primary_key) == "ROLE_NOT_ALLOWED"
    assert live.authorize(redirect["t"], redirect["body"], redirect["key"], None, primary_key) == "NOT_A_MEMBER"
    ack = by_name["ack-peer"]
    assert live.authorize(ack["t"], ack["body"], ack["key"], master, primary_key) == "ROLE_MISMATCH"
    revoked = SimpleNamespace(role="peer", revoked_at="2026-01-01T00:00:00Z")
    assert live.authorize(ack["t"], ack["body"], ack["key"], revoked, primary_key) == "REVOKED"
    result = by_name["result"]
    assert live.authorize(result["t"], result["body"], result["key"], peer, primary_key) is None


def test_delivery_targets():
    assert live.delivered_to({ "to": live.EVERYONE }, "A" * 22, "peer")
    assert live.delivered_to({ "to": live.MASTERS }, "A" * 22, "master")
    assert not live.delivered_to({ "to": live.MASTERS }, "A" * 22, "app")
    assert live.delivered_to({ "to": "A" * 22 }, "A" * 22, "peer")
    assert not live.delivered_to({ "to": "B" * 22 }, "A" * 22, "master")


def test_seen_deduplicates_within_its_window_and_stays_bounded():
    seen = live.Seen(ttl=10, limit=3)
    assert seen.add("a", 0) and not seen.add("a", 5) and seen.add("a", 11)
    for name in ("b", "c", "d", "e"): seen.add(name, 12)
    assert len(seen) <= 3


def test_coarse_location_is_rounded_to_a_tenth_of_a_degree():
    assert spread.coarse(48.137, 11.575, "de") == DATA["location"]["coarse"]
    assert spread.coarse("52.52", "13.40", "Germany") == { "lat": 525, "lon": 134, "country": None }
    for lat, lon in ((91, 0), (0, 181), ("x", 1), (None, 1), (float("nan"), 1)):
        assert spread.coarse(lat, lon) is None
    assert live.valid_location(spread.coarse(-33.86, 151.21, "AU"))


def _master(node, lat, lon, occupancy=0, alive=True, available=True):
    return spread.Candidate(node, f"https://{node.lower()}.example", spread.coarse(lat, lon), alive, available,
                            occupancy)


def test_distance_is_the_first_signal():
    berlin = _master("B" * 22, 52.52, 13.40, occupancy=1)
    munich = _master("M" * 22, 48.14, 11.58, occupancy=5)
    decision = spread.choose(spread.coarse(48.10, 11.50), berlin, [munich], 300)
    assert decision.target.node == munich.node and decision.reason == "distance"
    assert round(decision.distance) == 7


def test_occupancy_decides_between_about_equally_far_masters():
    frankfurt = _master("F" * 22, 50.11, 8.68, occupancy=4)
    cologne = _master("K" * 22, 50.94, 6.96, occupancy=1)
    stuttgart = _master("S" * 22, 48.78, 9.18, occupancy=2)
    location = spread.coarse(50.36, 7.60)
    decision = spread.choose(location, frankfurt, [cologne, stuttgart], 300)
    assert decision.target.node == cologne.node and decision.reason == "occupancy"
    assert set(decision.band) == { frankfurt.node, cologne.node, stuttgart.node }
    frankfurt.occupancy = 2
    assert spread.choose(location, frankfurt, [cologne, stuttgart], 300).reason == "BALANCED"
    narrow = spread.choose(location, frankfurt, [cologne, stuttgart], 10)
    assert narrow.target.node == cologne.node and narrow.reason == "distance" and narrow.band == [cologne.node]


def test_overloaded_dead_or_unlocated_masters_are_never_targets():
    current = _master("C" * 22, 52.52, 13.40, occupancy=9)
    near = spread.coarse(48.14, 11.58)
    for option in (_master("M" * 22, 48.14, 11.58, available=False), _master("M" * 22, 48.14, 11.58, alive=False),
                   spread.Candidate("M" * 22, "https://m.example", None)):
        decision = spread.choose(near, current, [option], 300)
        assert decision.target is None and decision.reason == "NO_ALTERNATIVE"
    assert spread.choose(None, current, [], 300).reason == "NO_LOCATION"


def test_a_move_never_triggers_the_reverse_move():
    left = _master("L" * 22, 50.0, 8.0, occupancy=3)
    right = _master("R" * 22, 50.0, 8.5, occupancy=1)
    location = spread.coarse(50.0, 8.2)
    decision = spread.choose(location, left, [right], 300)
    assert decision.target.node == right.node
    left.occupancy, right.occupancy = 2, 2
    assert spread.choose(location, right, [left], 300).target is None


def test_load_state_reports_each_transition_once_with_hysteresis():
    state = spread.LoadState(90, 90)
    assert [state.update(50, 50), state.update(91, 50)] == [None, "cpu"]
    assert state.update(95, 95) is None and not state.available
    assert [state.update(85, 50), state.update(70, 50), state.update(79, 79), state.update(81, 50)] == [None] * 4
    assert [state.update(80, 80), state.update(80, 80)] == [None, None]
    assert state.update(80, 80) == "recovered" and state.available and state.seq == 2
    assert state.update(90, 90) is None
    assert state.update(None, 91) == "ram"
    assert spread.LoadState(90, 90).update(91, 92) == "cpu+ram"


def test_backoff_grows_to_its_cap_with_jitter():
    from wf_peering.utils.livesocket import Backoff
    backoff = Backoff(1.0, 8.0, rand=lambda: 1.0)
    assert [backoff.next() for _ in range(6)] == [1.0, 2.0, 4.0, 8.0, 8.0, 8.0]
    low = Backoff(1.0, 8.0, jitter=0.5, rand=lambda: 0.0)
    assert [low.next() for _ in range(3)] == [0.5, 1.0, 2.0]
    backoff.reset()
    assert backoff.next() == 1.0


def test_capacity_reads_container_limits(tmp_path, monkeypatch):
    from wf_peering.utils import capacity
    (tmp_path / "cpu.max").write_text("50000 100000\n")
    (tmp_path / "cpu.stat").write_text("usage_usec 1000000\nuser_usec 1\n")
    (tmp_path / "memory.max").write_text(str(512 * 1024 * 1024))
    (tmp_path / "memory.current").write_text(str(480 * 1024 * 1024))
    (tmp_path / "memory.stat").write_text(f"anon 1\ninactive_file {64 * 1024 * 1024}\n")
    monkeypatch.setattr(capacity, "CGROUP", tmp_path)
    monkeypatch.setattr(capacity.sys, "platform", "linux")
    clock = iter([100.0, 104.0])
    monkeypatch.setattr(capacity.time, "monotonic", lambda: next(clock))
    probe = capacity.CapacityProbe()
    assert probe.cpus == 0.5
    assert probe.sample() == (None, 81)
    (tmp_path / "cpu.stat").write_text("usage_usec 2800000\n")
    assert probe.sample() == (90, 81) and probe.source == "cgroup"
    (tmp_path / "memory.max").write_text("max")
    assert capacity._cgroup_memory() is None


async def test_location_lookup_sends_only_the_request_and_tolerates_failures(monkeypatch):
    from wf_peering.exceptions import CheckError
    from wf_peering.services import LocationService
    from wf_peering.settings import settings
    from wf_peering.utils import netcheck
    calls = []

    async def get(origin, path, max_bytes=None, *args, **kwargs):
        calls.append((origin, path, args, kwargs))
        if origin == "https://api.ipify.org": return { "status": 200, "body": b'{"ip":"8.8.8.8"}' }
        return { "status": 200, "body": b'{"latitude":"50.1136","longitude":"8.6797","country_code":"DE"}' }

    monkeypatch.setattr(netcheck, "get", get)
    monkeypatch.setattr(settings, "location", None)
    monkeypatch.setattr(settings, "location_ipv4_url", "https://api.ipify.org?format=json")
    monkeypatch.setattr(settings, "location_geo_url", "https://get.geojs.io/v1/ip/geo/{ip}.json")
    assert await LocationService.resolve() == { "lat": 501, "lon": 87, "country": "DE" }
    assert calls == [("https://api.ipify.org", "/?format=json", (), {}),
                     ("https://get.geojs.io", "/v1/ip/geo/8.8.8.8.json", (), {})]
    assert LocationService.source == "lookup"

    async def private(origin, path, *args, **kwargs): return { "status": 200, "body": b'{"ip":"10.0.0.1"}' }

    monkeypatch.setattr(netcheck, "get", private)
    assert await LocationService.resolve() is None and LocationService.error == "NO_PUBLIC_IPV4"

    async def down(origin, path, *args, **kwargs): raise CheckError("TIMEOUT")

    monkeypatch.setattr(netcheck, "get", down)
    assert await LocationService.resolve() is None and LocationService.source == "unavailable"
    monkeypatch.setattr(settings, "location", { "lat": 52.52, "lon": 13.4, "country": "de" })
    assert await LocationService.resolve() == { "lat": 525, "lon": 134, "country": "DE" }
    assert LocationService.source == "configured"
    monkeypatch.setattr(settings, "location", None)
    monkeypatch.setattr(settings, "location_geo_url", None)
    assert await LocationService.resolve() is None and LocationService.source == "disabled"


@pytest.mark.parametrize("url", ["ftp://example.org/x", "https://user:pw@example.org/x", "https:///x"])
def test_location_urls_are_validated(url):
    from wf_peering.exceptions import CheckError
    from wf_peering.services.location import _split
    with pytest.raises(CheckError):
        _split(url)
