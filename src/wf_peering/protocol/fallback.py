from wf_peering.protocol import live, network
from wf_peering.protocol.canonical import canonical, sha256_hex

FREE_WEIGHT = 3
STABLE_WEIGHT = 2
REACH_WEIGHT = 1
UPTIME_UNIT = 864
PEER_REACH = 4


def _round_of(body: dict, wanted: dict) -> bool:
    value = body.get("round")
    return isinstance(value, dict) and set(value) == { "anchor", "n" } and value["anchor"] == wanted["anchor"] \
        and type(value["n"]) is int and value["n"] == wanted["n"]


def _differs(value, expected) -> bool:
    return type(value) is not type(expected) or value != expected


def roster_digest(nodes) -> str:
    return sha256_hex(canonical(sorted(set(nodes))))


def score(stats: dict) -> int:
    cpu = 100 if stats.get("cpu") is None else stats["cpu"]
    ram = 100 if stats.get("ram") is None else stats["ram"]
    free = max(0, min(100, 100 - max(cpu, ram)))
    stable = min(100, stats["uptime"] // UPTIME_UNIT)
    reach = min(100, PEER_REACH * stats["peers"] + stats["apps"])
    return FREE_WEIGHT * free + STABLE_WEIGHT * stable + REACH_WEIGHT * reach


def elect(statements: list[dict], excluded=()) -> tuple[str | None, int | None]:
    best = None
    for body in statements:
        if body["by"] in excluded or not body["stats"]["available"]: continue
        rank = (-score(body["stats"]), body["by"])
        if best is None or rank < best: best = rank
    return (None, None) if best is None else (best[1], -best[0])


def quorum(participants: int) -> int:
    return max(0, participants) // 2 + 1


def majority(count: int, size: int) -> bool:
    return 2 * count > size


def advance(roster, excluded, present) -> tuple[str, list]:
    members = set(roster)
    remaining = members - set(excluded)
    reachable = remaining & set(present)
    if reachable == remaining: return "elect", sorted(set(excluded))
    if majority(len(reachable), len(members)): return "exclude", sorted(set(excluded) | (remaining - reachable))
    return "isolated", sorted(set(excluded))


def adopt(roster, excluded, statements: list[dict]) -> tuple[str, list]:
    members = set(roster)
    rows = [body for body in statements if body["by"] in members - set(excluded)]
    for candidate in sorted({ tuple(body["excluded"]) for body in rows }):
        backers = { body["by"] for body in rows if tuple(body["excluded"]) == candidate }
        if set(excluded) <= set(candidate) and majority(len(backers), len(members)): return "adopt", list(candidate)
    return "keep", sorted(set(excluded))


def newer(body: dict, anchor: dict | None) -> bool:
    if anchor is None: return True
    if body["boot"] == anchor["boot"]: return body["seq"] > anchor["seq"]
    return body["ts"] > anchor["ts"]


def same_round(first: dict, second: dict) -> bool:
    return first["anchor"] == second["anchor"] and first["n"] == second["n"]


def deviation(tick: dict, claim: dict, claim_id: str) -> str | None:
    if not same_round(tick["round"], claim["round"]) or tick["claim"] != claim_id: return "EQUIVOCATION"
    if tick["interval"] != claim["interval"] or tick["policy"] != claim["policy"]: return "CONFIG_DEVIATION"
    return None


def proven(incident: dict, claim: dict | None, claim_id: str | None, key: str | None) -> bool:
    evidence = incident.get("evidence")
    if incident["kind"] != "rejected" or evidence is None or key is None or evidence["key"] != key: return False
    if not network.signed_by(evidence): return False
    body, reason = evidence["body"], incident["reason"]
    if reason == "PRIMARY_ONLY_SIGNED": return evidence["t"] in network.PRIMARY_CONTEXTS
    if reason == "EQUIVOCATION":
        return evidence["t"] == network.FALLBACK_CONTEXT and _round_of(body, incident["round"]) \
            and network.object_id(evidence) != claim_id
    if reason == "CONFIG_DEVIATION" and claim is not None:
        if evidence["t"] != live.FALLBACK_TICK_CONTEXT or not _round_of(body, incident["round"]): return False
        if body.get("claim") != claim_id: return False
        return _differs(body.get("interval"), claim["interval"]) or _differs(body.get("policy"), claim["policy"])
    return False
