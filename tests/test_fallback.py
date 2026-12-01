from datetime import datetime, timedelta, UTC
import hashlib, pytest

from wf_peering.protocol import evidence, fallback, live, network
from wf_peering.protocol.election import Coordinator
from wf_peering.protocol.signing import Signer

START = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
FALLBACK = { "after": 150, "collect": 60, "seal": 600 }


def signer(label: str) -> Signer:
    return Signer(hashlib.sha256(f"fallback-test\n{label}".encode()).digest())


class Network:
    def __init__(self, count: int = 4, peers: dict | None = None):
        self.primary = signer("primary")
        self.genesis = network.sign(self.primary, network.GENESIS_CONTEXT, {
            "name": "test", "primary": { "node": self.primary.fingerprint, "key": self.primary.public_key,
                                         "url": "https://primary.example" },
            "policy": dict(network.DEFAULT_POLICY), "created_at": "2026-10-01T00:00:00Z"
        })
        self.net = network.network_id(self.genesis["body"])
        self.signers = [signer(f"secondary-{index}") for index in range(count)]
        self.members = [network.sign(self.primary, network.MEMBER_CONTEXT, {
            "net": self.net, "member": { "node": item.fingerprint, "key": item.public_key, "role": "master",
                                         "url": f"https://s{index}.example", "app": None },
            "join": "1" * 64, "admitted_at": "2026-10-02T00:00:00Z"
        }) for index, item in enumerate(self.signers)]
        self.policy = network.sign(self.primary, network.POLICY_V3_CONTEXT, {
            "net": self.net, "seq": 1, "prev": network.ZERO, "inactive_days": 30, "attest_max_age": 26 * 3600,
            "min_groups": 2, "references": {}, "fallback": FALLBACK, "ts": "2026-10-03T00:00:00Z"
        })
        current, _, _ = network.policy(self.genesis["body"], [self.policy])
        self.nodes = { item.fingerprint: Coordinator(item, self.genesis["body"]) for item in self.signers }
        for index, (node, coordinator) in enumerate(self.nodes.items()):
            coordinator.align(current, list(self.nodes), list(self.nodes), START)
            coordinator.stats = { "peers": (peers or {}).get(index, index), "apps": 0, "cpu": 10, "ram": 10,
                                  "uptime": 86400, "available": True }
        self.records = {}
        self.events = []
        self.offline = set()
        self.seq = 0
        self.ticking = set()
        self.boot = "boot-primary-1"

    def tick(self, now: datetime, boot: str | None = None) -> dict:
        self.seq += 1
        return live.sign(self.primary, live.TICK_CONTEXT, { "net": self.net, "to": live.EVERYONE, "seq": self.seq,
                                                            "boot": boot or self.boot, "interval": 30,
                                                            "ts": network.now_ts(now) })

    def run(self, node: str, actions: list, now: datetime):
        queue = [(node, item) for item in actions]
        while queue:
            origin, action = queue.pop(0)
            self.events.append((origin, action[0]))
            if action[0] == "record":
                self.records[network.object_id(action[1])] = action[1]
            elif action[0] == "start": self.ticking.add(origin)
            elif action[0] == "stop": self.ticking.discard(origin)
            elif action[0] == "send":
                _, objects, targets = action
                for target in targets:
                    if target in self.offline or origin in self.offline: continue
                    for obj in objects:
                        self.nodes[origin].delivered_to(network.object_id(obj), target)
                        for item in self.nodes[target].receive(obj, now, origin): queue.append((target, item))

    def check(self, now: datetime):
        for node in sorted(self.nodes):
            if node not in self.offline: self.run(node, self.nodes[node].check(now), now)

    def primary_tick(self, tick: dict, now: datetime):
        for node in sorted(self.nodes):
            if node not in self.offline: self.run(node, self.nodes[node].primary_tick(tick, now), now)

    def fallback_tick(self, node: str, now: datetime, seq: int, outage: dict | None = None, **changes) -> dict:
        outage = outage or self.nodes[node].outage
        body = { "net": self.net, "to": live.EVERYONE, "seq": seq, "boot": "boot-fallback-1", "interval": 30,
                 "round": { "anchor": outage["anchor"], "n": outage["n"] }, "claim": outage["claim"],
                 "policy": self.nodes[node].config["policy"]["id"], "ts": network.now_ts(now) }
        return live.sign(self.nodes[node].signer, live.FALLBACK_TICK_CONTEXT, dict(body, **changes))

    def broadcast(self, tick: dict, now: datetime) -> dict:
        accepted = {}
        for node in sorted(self.nodes):
            if node in self.offline: continue
            actions, ok = self.nodes[node].fallback_tick(tick, now)
            accepted[node] = ok
            self.run(node, actions, now)
        return accepted

    def bundle(self) -> dict:
        return { "genesis": self.genesis, "policies": [self.policy], "members": self.members, "revocations": [],
                 "app": { "id": None }, "fallback": list(self.records.values()), "seals": [], "operators": [] }


def states(net: Network) -> dict:
    return { node: (coordinator.outage or {}).get("state", "normal") for node, coordinator in net.nodes.items() }


def test_score_prefers_free_capacity_then_uptime_then_reach_and_ties_break_by_node():
    base = { "peers": 0, "apps": 0, "cpu": 20, "ram": 30, "uptime": 86400, "available": True }
    assert fallback.score(base) == 3 * 70 + 2 * 100
    assert fallback.score(dict(base, cpu=None)) == 2 * 100
    assert fallback.score(dict(base, peers=30, apps=5)) == 3 * 70 + 2 * 100 + 100
    first = { "by": "B" * 22, "stats": base }
    second = { "by": "A" * 22, "stats": base }
    busy = { "by": "C" * 22, "stats": dict(base, available=False, cpu=0, ram=0) }
    assert fallback.elect([first, second, busy]) == ("A" * 22, 410)
    assert fallback.elect([first, second], ["A" * 22]) == ("B" * 22, 410)
    assert fallback.elect([busy]) == (None, None)
    assert fallback.quorum(0) == 1 and fallback.quorum(3) == 2 and fallback.quorum(4) == 3


def test_full_outage_election_deviation_rejection_reelection_and_return():
    net = Network(4, peers={ 0: 0, 1: 1, 2: 5, 3: 3 })
    now = START
    tick = net.tick(now)
    net.primary_tick(tick, now)
    net.check(now)
    assert set(states(net).values()) == { "normal" }

    now += timedelta(seconds=151)
    net.check(now)
    assert set(states(net).values()) == { "fallback", "following" }
    winner = next(node for node, state in states(net).items() if state == "fallback")
    assert winner == net.signers[2].fingerprint
    assert net.ticking == { winner }
    claim = net.nodes[winner].outage["claim"]
    for node, coordinator in net.nodes.items():
        if node != winner: assert coordinator.outage["claim"] == claim and coordinator.outage["fallback"] == winner

    now += timedelta(seconds=30)
    accepted = net.broadcast(net.fallback_tick(winner, now, 1), now)
    assert all(accepted[node] for node in net.nodes if node != winner)

    now += timedelta(seconds=30)
    deviating = net.fallback_tick(winner, now, 2, interval=5)
    accepted = net.broadcast(deviating, now)
    assert not any(accepted[node] for node in net.nodes if node != winner)
    assert winner not in net.ticking
    second = net.signers[3].fingerprint
    assert states(net)[second] == "fallback" and net.ticking == { second }
    for node, coordinator in net.nodes.items():
        assert coordinator.outage["n"] == 2 and winner in coordinator.outage["excluded"]

    now += timedelta(seconds=30)
    accepted = net.broadcast(net.fallback_tick(second, now, 1), now)
    assert all(accepted[node] for node in net.nodes if node not in (second, winner))

    result = evidence.evaluate(net.bundle(), None, None, now)["resilience"]
    assert result["status"] == "fallback"
    assert result["fallback"]["node"] == second and result["fallback"]["round"] == 2
    assert "FALLBACK_DEVIATED" in result["flags"] and "FALLBACK_REJECTED" in result["flags"]
    assert result["secondaries_at_outage"]["participants"] == 4

    now += timedelta(seconds=30)
    held = dict(net.nodes[second].outage)
    back = net.tick(now, "boot-primary-2")
    net.primary_tick(back, now)
    assert set(states(net).values()) == { "normal" } and not net.ticking
    result = evidence.evaluate(net.bundle(), None, None, now)["resilience"]
    assert result["status"] == "degraded" and result["primary"]["returned_at"] == back["body"]["ts"]
    assert result["fallback"]["end"] == "primary-returned"
    assert not result["config_changed_after_return"]

    now += timedelta(seconds=120)
    assert not any(net.broadcast(net.fallback_tick(second, now, 2, held), now).values())
    assert "STEP_DOWN_REFUSED" not in [obj["body"]["reason"] for obj in net.records.values()
                                       if obj["t"] == network.INCIDENT_CONTEXT]
    now += timedelta(seconds=60)
    refused = net.broadcast(net.fallback_tick(second, now, 3, held), now)
    assert not any(refused.values())
    kinds = [obj["body"]["reason"] for obj in net.records.values() if obj["t"] == network.INCIDENT_CONTEXT]
    assert "STEP_DOWN_REFUSED" in kinds


def test_a_minority_never_elects_and_a_silent_winner_is_replaced():
    net = Network(4)
    now = START
    net.primary_tick(net.tick(now), now)
    net.check(now)
    net.offline = { net.signers[1].fingerprint, net.signers[2].fingerprint, net.signers[3].fingerprint }
    now += timedelta(seconds=151)
    net.check(now)
    now += timedelta(seconds=61)
    net.check(now)
    assert states(net)[net.signers[0].fingerprint] == "isolated" and not net.ticking

    net = Network(4)
    now = START
    net.primary_tick(net.tick(now), now)
    net.check(now)
    now += timedelta(seconds=151)
    net.check(now)
    winner = next(node for node, state in states(net).items() if state == "fallback")
    net.offline = { winner }
    net.ticking.clear()
    now += timedelta(seconds=151)
    net.check(now)
    replacement = [node for node, state in states(net).items() if state == "fallback" and node != winner]
    assert len(replacement) == 1
    assert all(winner in coordinator.outage["excluded"] for node, coordinator in net.nodes.items() if node != winner)


def test_a_newer_anchor_converges_and_an_incomplete_round_waits_for_the_deadline():
    net = Network(3)
    now = START
    first = net.tick(now)
    net.primary_tick(first, now)
    net.check(now)
    later = net.tick(now + timedelta(seconds=30))
    lagging = net.signers[0].fingerprint
    for node in net.nodes:
        if node != lagging: net.run(node, net.nodes[node].primary_tick(later, now), now)
    now += timedelta(seconds=200)
    net.check(now)
    anchors = { coordinator.outage["anchor"] for coordinator in net.nodes.values() }
    assert anchors == { network.object_id(later) }
    assert sorted(states(net).values()) == ["fallback", "following", "following"]


def test_restore_keeps_the_round_and_a_restart_waits_before_declaring_loss():
    net = Network(2)
    now = START
    net.primary_tick(net.tick(now), now)
    net.check(now)
    node = net.signers[0].fingerprint
    copy = Coordinator(net.signers[0], net.genesis["body"])
    copy.restore(net.nodes[node].export())
    assert copy.config["last"] == net.nodes[node].config["last"]
    later = now + timedelta(hours=5)
    assert copy.check(later) == [] and copy.outage is None
    actions = copy.check(later + timedelta(seconds=151))
    assert copy.outage is not None and any(action[0] == "record" for action in actions)
    again = Coordinator(net.signers[0], net.genesis["body"])
    again.restore(copy.export())
    assert again.outage["anchor"] == copy.outage["anchor"] and again.records.keys() == copy.records.keys()


def test_resilience_without_fallback_policy_is_unknown_and_with_policy_stable():
    net = Network(2)
    bundle = net.bundle()
    assert evidence.evaluate(bundle, None, None, START)["resilience"]["status"] == "stable"
    bundle["policies"] = []
    assert evidence.evaluate(bundle, None, None, START)["resilience"]["status"] == "unknown"


@pytest.mark.parametrize("field", ["after", "collect", "seal"])
def test_policy_v3_bounds(field):
    net = Network(1)
    for value in (FALLBACK[field], network.FALLBACK_LIMITS[field][0] - 1):
        obj = network.sign(net.primary, network.POLICY_V3_CONTEXT, dict(
            net.policy["body"], fallback=dict(FALLBACK, **{ field: value })))
        _, problem = network.check(obj, None, net.net)
        assert problem == (None if value == FALLBACK[field] else "INVALID_FALLBACK")


def test_an_unreachable_member_is_excluded_by_a_majority_and_follows_after_its_return():
    net = Network(4, peers={ 0: 0, 1: 1, 2: 5, 3: 3 })
    now = START
    net.primary_tick(net.tick(now), now)
    net.check(now)
    late = net.signers[2].fingerprint
    net.offline = { late }
    now += timedelta(seconds=151)
    net.check(now)
    assert all(states(net)[node] == "electing" for node in net.nodes if node != late)
    now += timedelta(seconds=61)
    net.check(now)
    winner = net.signers[3].fingerprint
    assert states(net)[winner] == "fallback" and net.ticking == { winner }
    for node, coordinator in net.nodes.items():
        if node != late: assert coordinator.outage["n"] == 2 and coordinator.outage["excluded"] == [late]
    net.offline = set()
    net.check(now)
    assert net.nodes[late].outage["n"] == 2 and net.nodes[late].outage["excluded"] == [late]
    assert states(net)[late] == "following" and net.nodes[late].outage["fallback"] == winner
    now += timedelta(seconds=30)
    accepted = net.broadcast(net.fallback_tick(winner, now, 1), now)
    assert all(accepted[node] for node in net.nodes if node != winner)
    result = evidence.evaluate(net.bundle(), None, None, now)["resilience"]
    assert result["status"] == "fallback" and result["fallback"]["node"] == winner and result["fallback"]["round"] == 2


def test_a_partition_without_majority_never_elects():
    net = Network(4)
    now = START
    net.primary_tick(net.tick(now), now)
    net.check(now)
    left, right = { net.signers[0].fingerprint, net.signers[1].fingerprint }, { net.signers[2].fingerprint,
                                                                                net.signers[3].fingerprint }
    for side, other in ((left, right), (right, left)):
        net.offline = other
        now += timedelta(seconds=151 if side is left else 0)
        net.check(now)
    for _ in range(3):
        now += timedelta(seconds=61)
        for side, other in ((left, right), (right, left)):
            net.offline = other
            net.check(now)
    assert not net.ticking and set(states(net).values()) == { "isolated" }


def test_the_reduced_electorate_needs_a_strict_majority_of_the_original_roster():
    roster = ["A" * 22, "B" * 22, "C" * 22, "D" * 22, "E" * 22]
    assert fallback.advance(roster, [], roster[:3]) == ("exclude", roster[3:])
    assert fallback.advance(roster, roster[3:], roster[:3]) == ("elect", roster[3:])
    assert fallback.advance(roster, roster[3:], roster[:2]) == ("isolated", roster[3:])
    assert fallback.advance(roster[:4], [], roster[:2]) == ("isolated", [])
    higher = [{ "by": node, "excluded": roster[3:] } for node in roster[:3]]
    assert fallback.adopt(roster, [], higher) == ("adopt", roster[3:])
    assert fallback.adopt(roster, [], higher[:2]) == ("keep", [])
    assert fallback.adopt(roster, ["C" * 22], higher) == ("keep", ["C" * 22])


def test_five_members_elect_with_three_reachable_and_a_second_loss_isolates():
    net = Network(5)
    now = START
    net.primary_tick(net.tick(now), now)
    net.check(now)
    lost = sorted(item.fingerprint for item in net.signers[3:])
    net.offline = set(lost)
    now += timedelta(seconds=151)
    net.check(now)
    now += timedelta(seconds=61)
    net.check(now)
    reachable = [item.fingerprint for item in net.signers[:3]]
    assert sorted(states(net)[node] for node in reachable) == ["fallback", "following", "following"]
    assert all(net.nodes[node].outage["n"] == 2 and net.nodes[node].outage["excluded"] == lost for node in reachable)
    result = evidence.evaluate(net.bundle(), None, None, now)["resilience"]
    assert result["status"] == "fallback" and result["roster"] == { "size": 5, "nodes": sorted(net.nodes) }
    assert [entry["participants"] for entry in result["electorate"]] == [sorted(reachable)] * 2
    assert result["excluded"] == [{ "node": node, "round": 1, "reason": "unreachable" } for node in lost]

    net = Network(5)
    now = START
    net.primary_tick(net.tick(now), now)
    net.check(now)
    net.offline = { item.fingerprint for item in net.signers[3:] }
    now += timedelta(seconds=151)
    net.check(now)
    net.offline.add(net.signers[2].fingerprint)
    now += timedelta(seconds=61)
    net.check(now)
    now += timedelta(seconds=61)
    net.check(now)
    for item in net.signers[:2]:
        assert net.nodes[item.fingerprint].outage["n"] == 2 and states(net)[item.fingerprint] == "isolated"
    assert not net.ticking
