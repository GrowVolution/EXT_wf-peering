from datetime import datetime, timedelta, UTC
from pathlib import Path
import copy, hashlib, json, sys

from wf_peering.protocol import chain, evidence, fallback, live, network, spread
from wf_peering.protocol.canonical import canonical_text
from wf_peering.protocol.merkle import consistency_proof, leaf_hash, root
from wf_peering.protocol.signing import Signer

TARGET = Path(__file__).resolve().parent / "network.json"
LIVE_TARGET = Path(__file__).resolve().parent / "live.json"
NOW = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)


def _seed(label: str) -> bytes:
    return hashlib.sha256(f"wf-net-vectors\n{label}".encode("utf-8")).digest()


def _ts(delta: timedelta = timedelta()) -> str:
    return network.now_ts(NOW + delta)


def _leaves(count: int) -> list[str]:
    return [leaf_hash(f"entry-{index}".encode("utf-8")) for index in range(1, count + 1)]


def _head(signer: Signer, net: str, app: str, size: int, ts: str, salt: str = "") -> dict:
    leaves = _leaves(size)
    if salt: leaves[-1] = leaf_hash(f"entry-{size}-{salt}".encode("utf-8"))
    value = hashlib.sha256(f"head-{size}{salt}".encode("utf-8")).hexdigest()
    return network.sign(signer, network.APP_HEAD_CONTEXT, {
        "net": net, "app": app, "seq": size, "hash": value, "root": root(leaves), "ts": ts
    })


def _attest(signer: Signer, net: str, app: str, head: dict, observed_at: str, role: str = "head",
            artifact: dict | None = None, consistency: str = "first") -> dict:
    body = { "net": net, "app": app, "kind": role,
             "head": { key: head["body"][key] for key in ("seq", "hash", "root") },
             "via": "origin", "observed_at": observed_at }
    if role == "head": body["checks"] = { "chain": "verified", "consistency": consistency }
    else: body["artifact"] = artifact
    context = network.ATTEST_V2_CONTEXT if artifact is not None and "policy" in artifact else network.ATTEST_CONTEXT
    return network.sign(signer, context, body)


def _references(signer: Signer, net: str, seq: int, prev: str, references: dict, ts: str) -> dict:
    return network.sign(signer, network.POLICY_V2_CONTEXT, {
        "net": net, "seq": seq, "prev": prev, "inactive_days": 30, "attest_max_age": 26 * 3600, "min_groups": 2,
        "references": references, "ts": ts
    })


def _admit(admitter: Signer, net: str, member: Signer, role: str, url: str | None, ts: str) -> dict:
    join = network.sign(member, network.JOIN_CONTEXT, {
        "net": net, "role": role, "url": url, "aud": admitter.fingerprint, "nonce": "nonce-" + member.fingerprint[:12],
        "app": network.app_id(member.public_key) if role == "app" else None, "ts": ts
    })
    return network.sign(admitter, network.MEMBER_CONTEXT, {
        "net": net, "member": { "node": member.fingerprint, "key": member.public_key, "role": role, "url": url,
                                "app": network.app_id(member.public_key) if role == "app" else None },
        "join": network.object_id(join), "admitted_at": ts
    }), join


def _summary(result: dict) -> dict:
    return {
        "status": result["status"],
        "level": result["level"],
        "reasons": sorted(set(result["reasons"])),
        "proving": result["independence"]["proving"],
        "independent_groups": result["independence"]["independent_groups"],
        "unassigned": result["independence"]["unassigned"],
        "declared_groups": result["independence"]["declared_groups"],
        "declared": { name: info["nodes"] for name, info in result["independence"]["declared"].items() },
        "unresolved": [[entry["node"], entry["reason"]] for entry in result["independence"]["unresolved"]],
        "basis_seq": (result.get("basis") or {}).get("seq"),
        "last_seen": result["last_seen"],
        "policy_seq": (result.get("policy") or {}).get("seq"),
        "references": (result.get("policy") or {}).get("references"),
        "artifacts": sorted([item["id"], item["signer"], item["status"], item["signed_status"], item["provenance"],
                             item["policy_seq"]] for item in result["artifacts"])
    }


def _receipt_summary(result: dict) -> dict:
    return {
        "status": result["status"],
        "reasons": sorted(set(result["reasons"])),
        "witness_groups": result["witness_groups"],
        "declared_groups": result["declared_groups"],
        "position": result["position"]
    }


def _resilience_summary(result: dict) -> dict:
    data = result["resilience"]
    current = data["fallback"]
    return {
        "status": data["status"],
        "outages": data["outages"],
        "flags": data["flags"],
        "reasons": data["reasons"],
        "fallback": None if current is None else {
            "node": current["node"], "round": current["round"], "end": current["end"], "since": current["since"],
            "until": current["until"], "rejected": current["rejected"], "rejected_at": current["rejected_at"],
            "operator": (current["operator"] or {}).get("name"), "group": current["group"]
        },
        "deviations": [[item["by"], item["reason"], item["proven"]] for item in data["deviations"]],
        "secondaries": data["secondaries_at_outage"],
        "config_changed": data["config_changed_after_return"],
        "changes": data["changes"],
        "returned_at": data["primary"]["returned_at"],
        "sealed": data["sealed"],
        "withheld": data["withheld"],
        "roster": data["roster"],
        "electorate": data["electorate"],
        "excluded": data["excluded"],
        "members": data["members"]
    }


def _fallback_vectors(base: dict) -> dict:
    primary, net, genesis = base["primary"], base["net"], base["genesis"]
    secondaries = base["secondaries"]
    nodes = sorted(item.fingerprint for item in secondaries)
    sixth = Signer(_seed("sixth-master"))
    sixth_member, _ = _admit(primary, net, sixth, "master", "https://sixth.example", _ts(timedelta(days=-34)))
    five = sorted(nodes + [sixth.fingerprint])
    policy = network.sign(primary, network.POLICY_V3_CONTEXT, {
        "net": net, "seq": 1, "prev": network.ZERO, "inactive_days": 30, "attest_max_age": 26 * 3600, "min_groups": 2,
        "references": {}, "fallback": dict(network.DEFAULT_FALLBACK), "ts": _ts(timedelta(days=-3))
    })
    policy_id = network.object_id(policy)
    changed = network.sign(primary, network.POLICY_V3_CONTEXT, {
        "net": net, "seq": 2, "prev": policy_id, "inactive_days": 30, "attest_max_age": 26 * 3600, "min_groups": 2,
        "references": { "shop_checkout": base["pinned"] }, "fallback": dict(network.DEFAULT_FALLBACK),
        "ts": _ts(timedelta(minutes=-2))
    })
    anchor = live.sign(primary, live.TICK_CONTEXT, { "net": net, "to": live.EVERYONE, "seq": 100,
                                                     "boot": "boot-primary-1", "interval": 30,
                                                     "ts": _ts(timedelta(minutes=-20)) })
    anchor_id = network.object_id(anchor)
    back = live.sign(primary, live.TICK_CONTEXT, { "net": net, "to": live.EVERYONE, "seq": 1, "boot": "boot-primary-2",
                                                   "interval": 30, "ts": _ts(timedelta(minutes=-5)) })
    loads = { secondaries[0].fingerprint: (10, 20, 2, 86400), secondaries[1].fingerprint: (30, 30, 0, 86400),
              secondaries[2].fingerprint: (50, 10, 1, 3600), secondaries[3].fingerprint: (5, 5, 6, 86400 * 4),
              sixth.fingerprint: (20, 20, 3, 86400 * 2) }

    def statement(signer: Signer, n: int, excluded: list, roster: list, ts: str, **stats) -> dict:
        cpu, ram, peers, uptime = loads[signer.fingerprint]
        values = dict({ "peers": peers, "apps": 1, "cpu": cpu, "ram": ram, "uptime": uptime, "available": True }, **stats)
        return network.sign(signer, network.STATS_CONTEXT, {
            "net": net, "round": { "anchor": anchor_id, "n": n }, "last": anchor, "policy": policy_id,
            "roster": { "size": len(roster), "digest": fallback.roster_digest(roster) }, "stats": values,
            "excluded": excluded, "detected_at": ts, "ts": ts
        })

    lost = _ts(timedelta(minutes=-17))
    first = [statement(item, 1, [], nodes, lost) for item in secondaries]
    by_node = { item["body"]["by"]: item for item in first }
    winner, value = fallback.elect([item["body"] for item in first])
    winner_signer = next(item for item in secondaries if item.fingerprint == winner)

    def claim(signer: Signer, statements: list, n: int, score: int, excluded: list, ts: str, **changes) -> dict:
        return network.sign(signer, network.FALLBACK_CONTEXT, dict({
            "net": net, "round": { "anchor": anchor_id, "n": n }, "policy": policy_id,
            "statements": sorted(network.object_id(item) for item in statements), "excluded": excluded,
            "score": score, "interval": 30, "ts": ts
        }, **changes))

    since = _ts(timedelta(minutes=-16))
    elected = claim(winner_signer, first, 1, value, [], since)
    elected_id = network.object_id(elected)

    def tick(signer: Signer, claim_obj: dict, seq: int, ts: str, **changes) -> dict:
        body = claim_obj["body"]
        return live.sign(signer, live.FALLBACK_TICK_CONTEXT, dict({
            "net": net, "to": live.EVERYONE, "seq": seq, "boot": "boot-fallback-1", "interval": 30,
            "round": body["round"], "claim": network.object_id(claim_obj), "policy": body["policy"], "ts": ts
        }, **changes))

    def incident(signer: Signer, kind: str, n: int, subject: str, claim_id: str | None, reason: str,
                 evidence_obj: dict | None, ts: str) -> dict:
        return network.sign(signer, network.INCIDENT_CONTEXT, {
            "net": net, "kind": kind, "round": { "anchor": anchor_id, "n": n }, "subject": subject, "claim": claim_id,
            "reason": reason, "evidence": evidence_obj, "detected_at": ts, "ts": ts
        })

    others = [item for item in secondaries if item.fingerprint != winner]
    deviating = tick(winner_signer, elected, 3, _ts(timedelta(minutes=-14)), interval=5)
    detected = _ts(timedelta(minutes=-14))
    rejections = [incident(item, "rejected", 1, winner, elected_id, "CONFIG_DEVIATION", deviating, detected)
                  for item in others[:2]]
    unproven = incident(others[0], "rejected", 1, winner, elected_id, "SILENT", None, detected)
    stepped_rejected = incident(winner_signer, "stepped-down", 1, winner, elected_id, "REJECTED", None,
                                _ts(timedelta(minutes=-13)))
    survivors = sorted(item.fingerprint for item in others)
    reopened = _ts(timedelta(minutes=-13))
    second = [statement(item, 2, [winner], survivors, reopened) for item in others]
    runner, runner_value = fallback.elect([item["body"] for item in second], [winner])
    runner_signer = next(item for item in secondaries if item.fingerprint == runner)
    reelected = claim(runner_signer, second, 2, runner_value, [winner], _ts(timedelta(minutes=-12)))
    returned = [incident(item, "returned", 1, primary.fingerprint, elected_id, "PRIMARY_TICK", back,
                         _ts(timedelta(minutes=-4))) for item in others]
    stepped = incident(winner_signer, "stepped-down", 1, winner, elected_id, "PRIMARY_RETURNED", None,
                       _ts(timedelta(minutes=-4)))
    loser = next(item for item in others if item.fingerprint != winner)
    usurper = claim(loser, first, 1, fallback.score(by_node[loser.fingerprint]["body"]["stats"]), [], since)
    minority = claim(winner_signer, [by_node[winner]], 1, value, [], since)
    stranger = base["stranger"]
    phantom = network.sign(stranger, network.STATS_CONTEXT, dict(
        { key: value for key, value in first[0]["body"].items() if key != "by" }))
    equivocation = claim(winner_signer, first, 1, value, [], _ts(timedelta(minutes=-15)))
    absent = others[-1].fingerprint
    present = [item for item in secondaries if item.fingerprint != absent]
    reachable = [statement(item, 2, [absent], sorted(item.fingerprint for item in present), reopened)
                 for item in present]
    chosen, chosen_value = fallback.elect([item["body"] for item in reachable], [absent])
    chosen_signer = next(item for item in secondaries if item.fingerprint == chosen)
    chosen_claim = claim(chosen_signer, reachable, 2, chosen_value, [absent], _ts(timedelta(minutes=-12)))
    unreachable = [item for item in first if item["body"]["by"] != absent] + reachable + [chosen_claim]
    bystander = next(item for item in present if item.fingerprint != chosen)
    standing = [incident(item, "rejected", 2, chosen, network.object_id(chosen_claim), "SILENT", None,
                         _ts(timedelta(minutes=-11))) for item in (others[-1], bystander)]
    kept = [secondaries[0], secondaries[1], secondaries[3]]
    lost_five = sorted({ secondaries[2].fingerprint, sixth.fingerprint })
    kept_nodes = sorted(item.fingerprint for item in kept)
    five_first = [statement(item, 1, [], five, lost) for item in kept]
    five_second = [statement(item, 2, lost_five, kept_nodes, reopened) for item in kept]
    five_winner, five_value = fallback.elect([item["body"] for item in five_second], lost_five)
    five_signer = next(item for item in kept if item.fingerprint == five_winner)
    reduced = five_first + five_second + [claim(five_signer, five_second, 2, five_value, lost_five,
                                                _ts(timedelta(minutes=-12)))]
    isolated = [statement(item, 1, [], nodes, lost) for item in secondaries[:2]]
    runner_id = network.object_id(reelected)
    back_again = [incident(item, "returned", 2, primary.fingerprint, runner_id, "PRIMARY_TICK", back,
                           _ts(timedelta(minutes=-4))) for item in others]
    runner_stepped = incident(runner_signer, "stepped-down", 2, runner, runner_id, "PRIMARY_RETURNED", None,
                              _ts(timedelta(minutes=-4)))
    outage = first + [elected]
    recovered = outage + returned + [stepped]
    records = sorted(network.object_id(item) for item in recovered)
    seal = network.sign(primary, network.BLOCK_V2_CONTEXT, {
        "net": net, "height": 2, "prev": "a" * 64, "root": chain.block_root([]), "events": [], "records": records,
        "ts": _ts(timedelta(minutes=-3))
    })
    deviated = outage + rejections + [stepped_rejected] + second + [reelected] + back_again + [runner_stepped]
    deviated_seal = network.sign(primary, network.BLOCK_V2_CONTEXT, {
        "net": net, "height": 3, "prev": "b" * 64, "root": chain.block_root([]), "events": [],
        "records": sorted(network.object_id(item) for item in deviated), "ts": _ts(timedelta(minutes=-3))
    })
    later = NOW + timedelta(seconds=700)
    groups = { "operator-a": [primary.fingerprint], "operator-b": [secondaries[0].fingerprint,
                                                                   secondaries[1].fingerprint],
               "operator-c": [secondaries[2].fingerprint], "operator-d": [secondaries[3].fingerprint] }

    def bundle(records_list: list, policies: list | None = None, seals: list | None = None, extra=()) -> dict:
        data = base["bundle"](policies=[policy] if policies is None else policies, operators=base["declarations"])
        data.update(fallback=records_list, seals=seals or [], members=list(data["members"]) + list(extra))
        return data

    cases = [
        ("resilience-unknown", bundle([], []), None, NOW),
        ("resilience-stable", bundle([]), None, NOW),
        ("resilience-fallback-active", bundle(outage), None, NOW),
        ("resilience-fallback-active-local-groups", bundle(outage), groups, NOW),
        ("resilience-unproven-rejection", bundle(outage + [unproven]), None, NOW),
        ("resilience-deviation-rejected", bundle(outage + rejections), None, NOW),
        ("resilience-reelected", bundle(outage + rejections + [stepped_rejected] + second + [reelected]), None, NOW),
        ("resilience-recovered", bundle(recovered), None, NOW),
        ("resilience-unreachable-excluded", bundle(unreachable), None, NOW),
        ("resilience-config-changed", bundle(recovered, [policy, changed]), None, NOW),
        ("resilience-withheld", bundle(recovered), None, later),
        ("resilience-sealed", bundle(recovered, None, [seal]), None, later),
        ("resilience-not-elected", bundle(first + [usurper]), None, NOW),
        ("resilience-minority-claim", bundle(first + [minority]), None, NOW),
        ("resilience-phantom-statement", bundle(outage + [phantom]), None, NOW),
        ("resilience-claim-equivocation", bundle(outage + [equivocation]), None, NOW),
        ("resilience-no-fallback", bundle([item for item in first if item["body"]["by"] != winner] +
                                          [statement(winner_signer, 1, [], nodes, lost, available=False)]), None, NOW),
        ("resilience-reduced-five-to-three", bundle(reduced, extra=[sixth_member]), groups, NOW),
        ("resilience-isolated-four-to-two", bundle(isolated), None, NOW),
        ("resilience-excluded-rejection-without-standing", bundle(unreachable + standing), None, NOW),
        ("resilience-deviated-rejected-returned-sealed", bundle(deviated, None, [deviated_seal]), groups, later)
    ]
    results = []
    for name, data, operators, now in cases:
        result = evidence.evaluate(data, net, operators, now)
        results.append({ "name": name, "bundle": data, "anchor": net, "operators": operators,
                         "now": network.now_ts(now), "expect": _resilience_summary(result) })

    elections = []
    for name, statements, excluded in (("round-one", first, []), ("round-two", second, [winner]),
                                       ("all-unavailable", [statement(item, 1, [], nodes, lost, available=False)
                                                            for item in secondaries], []),
                                       ("unknown-load", [statement(item, 1, [], nodes, lost, cpu=None)
                                                         for item in secondaries[:2]], []),
                                       ("tie-by-node", [statement(item, 1, [], nodes, lost, cpu=0, ram=0, peers=0,
                                                                  uptime=0) for item in secondaries], [])):
        bodies = [item["body"] for item in statements]
        chosen, score = fallback.elect(bodies, excluded)
        elections.append({ "name": name, "statements": bodies, "excluded": excluded,
                           "expect": { "winner": chosen, "score": score,
                                       "scores": { body["by"]: fallback.score(body["stats"]) for body in bodies } } })
    second_bodies = [item["body"] for item in five_second]
    for name, excluded, present, higher, statements in (
            ("reduced-five-to-three-excludes", [], kept_nodes, None, []),
            ("reduced-five-to-three-elects", lost_five, kept_nodes, None, second_bodies),
            ("reduced-four-to-two-isolates", [], nodes[:2], None, []),
            ("reduced-second-loss-isolates", lost_five, kept_nodes[:2], None, []),
            ("reduced-adopts-majority-round", [], None, second_bodies, second_bodies),
            ("reduced-keeps-minority-round", [], None, second_bodies[:2], [])):
        roster = nodes if name == "reduced-four-to-two-isolates" else five
        step = fallback.advance(roster, excluded, present) if higher is None             else fallback.adopt(roster, excluded, higher)
        chosen, score = fallback.elect(statements, step[1])
        scores = { body["by"]: fallback.score(body["stats"]) for body in statements }
        elections.append({ "name": name, "roster": roster, "excluded": excluded, "present": present, "higher": higher,
                           "statements": statements,
                           "expect": { "winner": chosen, "score": score, "step": list(step), "scores": scores } })

    objects = [("policy-v3", policy), ("stats", first[0]), ("fallback-claim", elected),
               ("incident-rejected", rejections[0]), ("incident-returned", returned[0]),
               ("incident-stepped-down", stepped), ("block-v2", seal)]
    tampered = copy.deepcopy(first[0])
    tampered["body"]["last"]["body"]["seq"] = 101
    negatives = [
        ("stats-tampered-tick", network.sign(secondaries[0], network.STATS_CONTEXT, dict(
            { key: value for key, value in tampered["body"].items() if key != "by" })), "INVALID_TICK"),
        ("stats-anchor-mismatch", network.sign(secondaries[0], network.STATS_CONTEXT, dict(
            { key: value for key, value in first[0]["body"].items() if key != "by" },
            round={ "anchor": "b" * 64, "n": 1 })), "ANCHOR_MISMATCH"),
        ("stats-float-free", network.sign(secondaries[0], network.STATS_CONTEXT, dict(
            { key: value for key, value in first[0]["body"].items() if key != "by" },
            stats=dict(first[0]["body"]["stats"], cpu=101))), "INVALID_STATS"),
        ("policy-v3-after-too-short", network.sign(primary, network.POLICY_V3_CONTEXT, dict(
            { key: value for key, value in policy["body"].items() if key != "by" },
            fallback=dict(network.DEFAULT_FALLBACK, after=10))), "INVALID_FALLBACK"),
        ("claim-unsorted", network.sign(winner_signer, network.FALLBACK_CONTEXT, dict(
            { key: value for key, value in elected["body"].items() if key != "by" },
            statements=list(reversed(elected["body"]["statements"])))), "INVALID_STATEMENTS"),
        ("incident-returned-without-tick", incident(others[0], "returned", 1, primary.fingerprint, None,
                                                    "PRIMARY_TICK", None, detected), "INVALID_REASON"),
        ("incident-stepped-down-for-other", incident(others[0], "stepped-down", 1, winner, None, "REJECTED", None,
                                                     detected), "INVALID_REASON"),
        ("block-v2-empty", network.sign(primary, network.BLOCK_V2_CONTEXT, dict(
            { key: value for key, value in seal["body"].items() if key != "by" }, records=[])), "INVALID_EVENTS")
    ]
    for name, item, code in negatives:
        _, problem = network.check(item, None, net)
        assert problem == code, (name, problem)
    return {
        "objects": [{ "name": label, "object": item, "message": f"{item['t']}\n{canonical_text(item['body'])}",
                      "id": network.object_id(item) } for label, item in objects],
        "negative": [{ "name": name, "object": item, "net": net, "expect": code } for name, item, code in negatives],
        "resilience": results,
        "election": elections
    }


def _declare(signer: Signer, net: str, url: str, operator: dict, ts: str, seq: int = 1, prev: str | None = None,
             imprint: str | None = None) -> dict:
    return network.sign(signer, network.OPERATOR_CONTEXT, {
        "net": net, "seq": seq, "prev": prev or network.ZERO, "url": url, "operator": operator,
        "imprint": imprint or hashlib.sha256(canonical_text(operator).encode("utf-8")).hexdigest(), "ts": ts
    })


def _register(authority: str, kind: str, number: str, country: str = "DE") -> dict:
    return { "scheme": "register", "country": country, "authority": authority, "type": kind, "number": number }


def build() -> dict:
    primary = Signer(_seed("primary"))
    secondary = Signer(_seed("secondary"))
    third = Signer(_seed("third-master"))
    fourth = Signer(_seed("fourth-master"))
    fifth = Signer(_seed("fifth-master"))
    peer = Signer(_seed("default-peer"))
    app_signer = Signer(_seed("app"))
    other_app = Signer(_seed("other-app"))
    stranger = Signer(_seed("stranger"))

    genesis_body = { "name": "vectors", "primary": { "node": primary.fingerprint, "key": primary.public_key,
                                                     "url": "https://primary.example" },
                     "policy": dict(network.DEFAULT_POLICY), "created_at": _ts(timedelta(days=-40)) }
    genesis = network.sign(primary, network.GENESIS_CONTEXT, genesis_body)
    net = network.network_id(genesis["body"])
    app = network.app_id(app_signer.public_key)
    other = network.app_id(other_app.public_key)

    foreign_body = dict(genesis_body, name="other-network")
    foreign = network.sign(stranger, network.GENESIS_CONTEXT, dict(foreign_body, primary={
        "node": stranger.fingerprint, "key": stranger.public_key, "url": "https://other.example"
    }))

    secondary_member, secondary_join = _admit(primary, net, secondary, "master", "https://secondary.example",
                                              _ts(timedelta(days=-39)))
    third_member, _ = _admit(secondary, net, third, "master", "https://third.example", _ts(timedelta(days=-38)))
    peer_member, _ = _admit(secondary, net, peer, "peer", None, _ts(timedelta(days=-37)))
    app_member, app_join = _admit(primary, net, app_signer, "app", "https://app.example", _ts(timedelta(days=-36)))
    other_member, _ = _admit(primary, net, other_app, "app", "https://other-app.example", _ts(timedelta(days=-36)))
    fourth_member, _ = _admit(secondary, net, fourth, "master", "https://fourth.example", _ts(timedelta(days=-35)))
    fifth_member, _ = _admit(third, net, fifth, "master", "https://fifth.example", _ts(timedelta(days=-35)))
    members = [secondary_member, third_member, peer_member, app_member, other_member, fourth_member, fifth_member]

    head = _head(app_signer, net, app, 12, _ts(timedelta(minutes=-10)))
    old_head = _head(app_signer, net, app, 7, _ts(timedelta(hours=-3)))
    fork_head = _head(app_signer, net, app, 12, _ts(timedelta(minutes=-9)), salt="fork")
    leaves = _leaves(12)
    proof = { "first": 7, "second": 12, "first_root": root(leaves[:7]), "second_root": root(leaves),
              "proof": consistency_proof(7, leaves) }
    fresh = _ts(timedelta(minutes=-5))
    seen = network.sign(primary, network.SEEN_CONTEXT, { "net": net, "app": app, "request": "a" * 64,
                                                        "ts": _ts(timedelta(minutes=-2)) })
    responder = network.sign(primary, network.NODE_CONTEXT, {
        "net": net, "role": "master", "url": "https://primary.example", "software": "vectors", "boot": "boot",
        "debug": False, "ts": _ts()
    })

    def bundle(**changes) -> dict:
        data = {
            "responder": responder, "genesis": genesis, "policies": [], "members": members, "revocations": [],
            "app": { "id": app, "admission": app_member, "rotations": [] }, "head": head, "heads": [],
            "consistency": [], "attestations": [], "sightings": [seen], "conflicts": [], "generated_at": _ts()
        }
        data.update(changes)
        return data

    by_primary = _attest(primary, net, app, head, fresh)
    by_secondary = _attest(secondary, net, app, head, fresh)
    by_third = _attest(third, net, app, head, fresh)
    by_peer = _attest(peer, net, app, head, fresh)
    groups = { "operator-a": [primary.fingerprint], "operator-b": [secondary.fingerprint, third.fingerprint],
               "operator-c": [peer.public_key] }
    forged = copy.deepcopy(by_secondary)
    forged["body"]["observed_at"] = _ts(timedelta(minutes=-1))
    relayed = copy.deepcopy(by_secondary)
    relayed["key"] = primary.public_key
    tampered_head = copy.deepcopy(head)
    tampered_head["body"]["hash"] = "f" * 64
    app_policy = network.sign(app_signer, network.POLICY_CONTEXT, {
        "net": net, "seq": 1, "prev": network.ZERO, "inactive_days": 1, "attest_max_age": 60, "min_groups": 1,
        "ts": _ts()
    })
    primary_policy = network.sign(primary, network.POLICY_CONTEXT, {
        "net": net, "seq": 1, "prev": network.ZERO, "inactive_days": 30, "attest_max_age": 26 * 3600,
        "min_groups": 1, "ts": _ts(timedelta(days=-1))
    })
    old_seen = network.sign(primary, network.SEEN_CONTEXT, { "net": net, "app": app, "request": "b" * 64,
                                                            "ts": _ts(timedelta(days=-31)) })
    edge_seen = network.sign(primary, network.SEEN_CONTEXT, { "net": net, "app": app, "request": "c" * 64,
                                                             "ts": _ts(timedelta(days=-30)) })
    late = _ts(timedelta(hours=-30))
    mismatch = _attest(peer, net, app, head, fresh, "artifact", {
        "id": "shop_checkout", "url": "/shop/static/checkout.js", "claimed": "1" * 64, "observed": "2" * 64,
        "reference": "1" * 64, "status": "served-mismatch"
    })

    company = { "name": "Vektor Netz GmbH", "form": "company", "country": "DE",
                "ids": [_register("Amtsgericht Charlottenburg", "HRB", "HRB 100 B"),
                        { "scheme": "vat", "number": "DE100000001" }] }
    association = { "name": "Vektor Peering e.V.", "form": "association", "country": "DE",
                    "ids": [_register("Amtsgericht Musterstadt", "VR", "VR 12345")] }
    association_variant = { "name": "Vektor-Peering eV", "form": "association", "country": "DE",
                            "ids": [_register("AG Musterstadt", "vr", "12345")] }
    person = { "name": "Erika Vektor", "form": "natural_person", "country": "DE", "ids": [] }
    other_company = { "name": "Andere Netz UG", "form": "company", "country": "DE",
                      "ids": [_register("Amtsgericht Hamburg", "HRB", "999")] }
    foreign_claim = { "name": "Fremd Netz GmbH", "form": "company", "country": "DE",
                      "ids": [_register("AG Charlottenburg", "HRB", "100 B")] }
    declared_at = _ts(timedelta(days=-2))
    primary_declaration = _declare(primary, net, "https://primary.example", company, declared_at)
    secondary_first = _declare(secondary, net, "https://secondary.example", person, _ts(timedelta(days=-20)))
    secondary_declaration = _declare(secondary, net, "https://secondary.example", association, declared_at, 2,
                                     network.object_id(secondary_first))
    third_declaration = _declare(third, net, "https://third.example", association_variant, declared_at)
    fourth_declaration = _declare(fourth, net, "https://fourth.example", person, declared_at)
    fifth_declaration = _declare(fifth, net, "https://fifth.example", other_company, declared_at)
    fifth_foreign = _declare(fifth, net, "https://fifth.example", foreign_claim, declared_at)
    third_stale = _declare(third, net, "https://third.example", association_variant, _ts(timedelta(days=-31)))
    third_elsewhere = _declare(third, net, "https://elsewhere.example", association_variant, declared_at)
    third_rival = _declare(third, net, "https://third.example", other_company, declared_at)
    secondary_forged = copy.deepcopy(secondary_declaration)
    secondary_forged["body"]["operator"] = dict(association, name="Gefälscht e.V.")
    by_fourth = _attest(fourth, net, app, head, fresh)
    by_fifth = _attest(fifth, net, app, head, fresh)
    declarations = [primary_declaration, secondary_declaration, third_declaration, fourth_declaration,
                    fifth_declaration]

    pinned = "https://raw.githubusercontent.com/example/integrity/" + "a" * 40 + "/manifest.json"
    moved = "https://raw.githubusercontent.com/example/integrity/" + "b" * 40 + "/manifest.json"
    refs_first = _references(primary, net, 1, network.ZERO, { "shop_checkout": pinned, "shop_cart": pinned },
                             _ts(timedelta(days=-3)))
    refs_second = _references(primary, net, 2, network.object_id(refs_first), { "shop_checkout": moved },
                              _ts(timedelta(days=-1)))
    refs_empty = _references(primary, net, 3, network.object_id(refs_second), {}, _ts(timedelta(hours=-1)))
    refs_by_secondary = _references(secondary, net, 1, network.ZERO, { "shop_checkout": moved },
                                    _ts(timedelta(days=-1)))
    refs_foreign = _references(primary, network.network_id(foreign["body"]), 1, network.ZERO,
                               { "shop_checkout": moved }, _ts(timedelta(days=-1)))
    refs_tampered = copy.deepcopy(refs_second)
    refs_tampered["body"]["references"] = { "shop_checkout": pinned, "shop_extra": moved }

    def observed(signer: Signer, status: str, policy: dict | None, reference: str | None = "1" * 64,
                 seen: str = "1" * 64) -> dict:
        return _attest(signer, net, app, head, fresh, "artifact", {
            "id": "shop_checkout", "url": "/shop/static/checkout.js", "claimed": "1" * 64, "observed": seen,
            "reference": reference, "status": status,
            "policy": network.object_id(policy) if policy is not None else None
        })

    verified_first = observed(peer, "verified", refs_first)
    legacy_reference = _attest(peer, net, app, head, fresh, "artifact", {
        "id": "shop_checkout", "url": "/shop/static/checkout.js", "claimed": "1" * 64, "observed": "1" * 64,
        "reference": "3" * 64, "status": "reference-mismatch"
    })
    pair = [by_primary, by_secondary]

    cases = [
        ("single-master-assigned", bundle(attestations=[by_primary]), net, groups, NOW),
        ("single-master-unassigned", bundle(attestations=[by_primary]), net, None, NOW),
        ("two-operators", bundle(attestations=[by_primary, by_secondary]), net, groups, NOW),
        ("same-operator-two-masters", bundle(attestations=[by_secondary, by_third]), net, groups, NOW),
        ("app-operator-excluded", bundle(attestations=[by_primary, by_secondary]), net,
         { "operator-a": [primary.fingerprint], "operator-b": [secondary.fingerprint, app_signer.fingerprint] }, NOW),
        ("default-peer-counts", bundle(attestations=[by_primary, by_peer]), net, groups, NOW),
        ("forged-signature", bundle(attestations=[by_primary, forged]), net, groups, NOW),
        ("relayed-by-primary", bundle(attestations=[by_primary, relayed]), net, groups, NOW),
        ("other-network", bundle(attestations=[by_primary, by_secondary]), network.network_id(foreign["body"]),
         groups, NOW),
        ("tofu", bundle(attestations=[by_primary, by_secondary]), None, groups, NOW),
        ("wrong-app", bundle(attestations=[_attest(secondary, net, other, head, fresh), by_primary]), net, groups,
         NOW),
        ("old-head-unproven", bundle(attestations=[by_primary, _attest(secondary, net, app, old_head, fresh)]),
         net, groups, NOW),
        ("old-head-proven", bundle(attestations=[by_primary, _attest(secondary, net, app, old_head, fresh)],
                                   consistency=[proof]), net, groups, NOW),
        ("stale", bundle(attestations=[_attest(primary, net, app, head, late),
                                       _attest(secondary, net, app, head, late)]), net, groups, NOW),
        ("fork", bundle(attestations=[by_primary, by_secondary], heads=[fork_head]), net, groups, NOW),
        ("fork-reported", bundle(attestations=[by_primary], conflicts=[{ "kind": "app-fork",
                                                                         "objects": [head, fork_head] }]),
         net, groups, NOW),
        ("invalid-head", bundle(head=tampered_head, attestations=[by_primary]), net, groups, NOW),
        ("unknown-app", bundle(app={ "id": network.app_id(stranger.public_key), "admission": None,
                                     "rotations": [] }), net, groups, NOW),
        ("unobserved", bundle(), net, groups, NOW),
        ("no-head", bundle(head=None), net, groups, NOW),
        ("inactive", bundle(sightings=[old_seen], attestations=[by_primary]), net, groups, NOW),
        ("inactive-boundary", bundle(sightings=[edge_seen], attestations=[by_primary]), net, groups, NOW),
        ("mismatch", bundle(attestations=[by_primary, by_secondary, mismatch]), net, groups, NOW),
        ("app-signed-policy", bundle(policies=[app_policy], attestations=[by_primary]), net, groups, NOW),
        ("primary-policy", bundle(policies=[primary_policy], attestations=[by_primary]), net, groups, NOW),
        ("declared-two-operators", bundle(attestations=[by_primary, by_secondary], operators=declarations), net,
         None, NOW),
        ("declared-same-association", bundle(attestations=[by_secondary, by_third], operators=declarations), net,
         None, NOW),
        ("declared-three-masters-two-operators", bundle(attestations=[by_primary, by_secondary, by_third],
                                                        operators=declarations), net, None, NOW),
        ("declared-distinct-register-added", bundle(attestations=[by_primary, by_secondary, by_third, by_fifth],
                                                    operators=declarations), net, None, NOW),
        ("declared-relayed-and-late", bundle(attestations=[by_primary, by_secondary],
                                             operators=[secondary_first, primary_declaration, secondary_declaration,
                                                        secondary_declaration, primary_declaration]), net, None, NOW),
        ("declared-new-master-not-attesting", bundle(attestations=[by_primary, by_secondary],
                                                     operators=declarations + [fifth_declaration]), net, None, NOW),
        ("declared-unregistered", bundle(attestations=[by_secondary, by_fourth], operators=declarations), net, None,
         NOW),
        ("declared-unregistered-only", bundle(attestations=[by_fourth], operators=declarations), net, None, NOW),
        ("declared-foreign-register", bundle(attestations=[by_primary, by_fifth],
                                             operators=[primary_declaration, fifth_foreign]), net, None, NOW),
        ("declared-stale", bundle(attestations=[by_primary, by_third], operators=[primary_declaration, third_stale]),
         net, None, NOW),
        ("declared-url-mismatch", bundle(attestations=[by_primary, by_third],
                                         operators=[primary_declaration, third_elsewhere]), net, None, NOW),
        ("declared-forged", bundle(attestations=[by_primary, by_secondary],
                                   operators=[primary_declaration, secondary_forged]), net, None, NOW),
        ("declared-equivocation", bundle(attestations=[by_primary, by_third],
                                         operators=[primary_declaration, third_declaration, third_rival]), net, None,
         NOW),
        ("declared-missing", bundle(attestations=[by_primary, by_secondary]), net, None, NOW),
        ("declared-peer-unresolved", bundle(attestations=[by_primary, by_peer], operators=declarations), net, None,
         NOW),
        ("local-merges-declared", bundle(attestations=[by_primary, by_secondary], operators=declarations), net,
         { "one-operator": [primary.fingerprint, secondary.fingerprint] }, NOW),
        ("local-recognizes", bundle(attestations=[by_primary, by_secondary], operators=declarations), net, groups,
         NOW),
        ("local-cannot-split-declared", bundle(attestations=[by_secondary, by_third], operators=declarations), net,
         { "group-x": [secondary.fingerprint], "group-y": [third.fingerprint] }, NOW),
        ("references-in-force-verified", bundle(policies=[refs_first], attestations=pair + [verified_first]), net,
         groups, NOW),
        ("references-in-force-mismatch", bundle(policies=[refs_first], attestations=pair + [
            observed(peer, "reference-mismatch", refs_first, "3" * 64)]), net, groups, NOW),
        ("references-superseded-mismatch", bundle(policies=[refs_second, refs_first], attestations=pair + [
            observed(peer, "reference-mismatch", refs_first, "3" * 64)]), net, groups, NOW),
        ("references-emptied", bundle(policies=[refs_first, refs_second, refs_empty], attestations=pair + [
            observed(peer, "verified", refs_second)]), net, groups, NOW),
        ("references-none", bundle(attestations=pair + [observed(peer, "unreferenced", None, None)]), net, groups,
         NOW),
        ("references-served-mismatch-without-set", bundle(attestations=pair + [
            observed(peer, "served-mismatch", None, None, "2" * 64)]), net, groups, NOW),
        ("references-legacy-attestation", bundle(policies=[refs_first], attestations=pair + [legacy_reference]), net,
         groups, NOW),
        ("references-secondary-signed", bundle(policies=[refs_first, refs_by_secondary], attestations=pair + [
            observed(peer, "reference-mismatch", refs_by_secondary, "3" * 64)]), net, groups, NOW),
        ("references-other-network", bundle(policies=[refs_foreign], attestations=pair), net, groups, NOW),
        ("references-tampered-update", bundle(policies=[refs_first, refs_tampered], attestations=pair + [
            verified_first]), net, groups, NOW)
    ]

    evidence_cases = []
    for name, data, anchor, operators, now in cases:
        result = evidence.evaluate(data, anchor, operators, now)
        evidence_cases.append({ "name": name, "bundle": data, "anchor": anchor, "operators": operators,
                                "now": network.now_ts(now), "expect": _summary(result) })

    events = []
    for index, (kind, key) in enumerate((("test:mint", None), ("test:consume", "token:1"), ("test:consume",
                                                                                           "token:2"))):
        events.append(network.sign(app_signer, network.EVENT_CONTEXT, {
            "net": net, "app": app, "ns": "test", "type": kind, "commit": hashlib.sha256(f"c{index}".encode()).hexdigest(),
            **({ "key": key } if key else {}), "nonce": f"nonce-event-{index:04d}", "ts": _ts(timedelta(minutes=-3))
        }))
    ids = [network.object_id(item) for item in events]
    block = network.sign(primary, network.BLOCK_CONTEXT, {
        "net": net, "height": 1, "prev": network.ZERO, "root": chain.block_root(ids), "events": ids,
        "ts": _ts(timedelta(minutes=-2))
    })
    block_id = network.object_id(block)
    witness = network.sign(secondary, network.WITNESS_CONTEXT, { "net": net, "height": 1, "block": block_id,
                                                                "root": block["body"]["root"],
                                                                "ts": _ts(timedelta(minutes=-1)) })
    witness_primary = network.sign(primary, network.WITNESS_CONTEXT, { "net": net, "height": 1, "block": block_id,
                                                                      "root": block["body"]["root"],
                                                                      "ts": _ts(timedelta(minutes=-1)) })
    double = network.sign(app_signer, network.EVENT_CONTEXT, {
        "net": net, "app": app, "ns": "test", "type": "test:consume", "commit": "d" * 64, "key": "token:1",
        "nonce": "nonce-event-double", "ts": _ts()
    })
    receipt = { "event": events[1], "event_id": ids[1], "chain": net, "status": "included", "block": block,
                "position": { "height": 1, "index": 1 }, "proof": chain.proof(ids, 1), "witnesses": [] }
    bad_proof = dict(receipt, proof=[ "0" * 64 ] + receipt["proof"][1:])
    witness_fifth = network.sign(fifth, network.WITNESS_CONTEXT, { "net": net, "height": 1, "block": block_id,
                                                                  "root": block["body"]["root"],
                                                                  "ts": _ts(timedelta(minutes=-1)) })
    witness_third = network.sign(third, network.WITNESS_CONTEXT, { "net": net, "height": 1, "block": block_id,
                                                                  "root": block["body"]["root"],
                                                                  "ts": _ts(timedelta(minutes=-1)) })
    receipt_cases = [
        ("submitted", dict(receipt, status="submitted", block=None, position=None, proof=[]), 1, net, groups),
        ("included", receipt, 1, net, groups),
        ("witnessed", dict(receipt, witnesses=[witness]), 1, net, groups),
        ("primary-witness-does-not-count", dict(receipt, witnesses=[witness_primary]), 1, net, groups),
        ("below-required", dict(receipt, witnesses=[witness]), 2, net, groups),
        ("bad-proof", bad_proof, 1, net, groups),
        ("other-network", dict(receipt, witnesses=[witness]), 1, network.network_id(foreign["body"]), groups),
        ("rejected-double-consume", { "event": double, "status": "rejected", "reason": "ALREADY_CONSUMED" }, 1, net,
         groups),
        ("declared-is-not-witnessed", dict(receipt, witnesses=[witness, witness_fifth], operators=declarations), 2,
         net, None),
        ("declared-same-association-below", dict(receipt, witnesses=[witness, witness_third], operators=declarations),
         2, net, None),
        ("declared-with-recognized-groups", dict(receipt, witnesses=[witness, witness_fifth], operators=declarations),
         2, net, { "operator-b": [secondary.fingerprint], "operator-e": [fifth.fingerprint] })
    ]
    receipts = []
    admissions = members
    for name, data, required, anchor, operators in receipt_cases:
        result = chain.verify_receipt(data, genesis, admissions, [], {}, operators, required, anchor, NOW)
        receipts.append({ "name": name, "receipt": data, "required": required, "anchor": anchor,
                          "operators": operators, "now": network.now_ts(NOW), "expect": _receipt_summary(result) })

    objects = []
    for label, item in (("genesis", genesis), ("node", responder), ("join", secondary_join), ("member", secondary_member),
                        ("app-join", app_join), ("app-member", app_member), ("policy", primary_policy),
                        ("app-head", head), ("seen", seen), ("attest-head", by_secondary), ("attest-artifact", mismatch),
                        ("event", events[1]), ("block", block), ("witness", witness),
                        ("operator", primary_declaration), ("operator-successor", secondary_declaration),
                        ("policy-references", refs_first), ("policy-references-empty", refs_empty),
                        ("attest-artifact-v2", verified_first)):
        objects.append({ "name": label, "object": item, "message": f"{item['t']}\n{canonical_text(item['body'])}",
                         "id": network.object_id(item) })

    request_raw = b'{"app":"' + app.encode("ascii") + b'"}'
    request = network.read_header(network.request_header(app_signer, net, primary.fingerprint, "POST",
                                                         "/api/v1/net/heartbeat", request_raw, "nonce-request-0001",
                                                         _ts()))
    negatives = []
    for name, item, code, anchor in (
            ("bad-signature", forged, "INVALID_SIGNATURE", net),
            ("signer-mismatch", relayed, "SIGNER_MISMATCH", net),
            ("unknown-type", dict(by_primary, t="wf-net-unknown-v1"), "UNKNOWN_TYPE", net),
            ("extra-field", dict(by_primary, body=dict(by_primary["body"], extra=1)), "UNEXPECTED_FIELDS", net),
            ("other-network", by_primary, "NETWORK_MISMATCH", network.network_id(foreign["body"])),
            ("legacy-context", { "t": "wf-ledger-head-v1", "body": head["body"], "key": head["key"], "sig": head["sig"] },
             "UNKNOWN_TYPE", net),
            ("operator-forged", secondary_forged, "INVALID_SIGNATURE", net),
            ("operator-first-with-prev", _declare(primary, net, "https://primary.example", company, declared_at, 1,
                                                  "a" * 64), "INVALID_PREV", net),
            ("operator-unknown-scheme", _declare(primary, net, "https://primary.example",
                                                 dict(company, ids=[{ "scheme": "email", "number": "x" }]),
                                                 declared_at), "INVALID_OPERATOR_ID", net),
            ("operator-address-field", _declare(primary, net, "https://primary.example",
                                                dict(company, address="Musterweg 1"), declared_at),
             "INVALID_OPERATOR", net),
            ("references-tampered", refs_tampered, "INVALID_SIGNATURE", net),
            ("references-other-network", refs_foreign, "NETWORK_MISMATCH", net),
            ("references-key", _references(primary, net, 1, network.ZERO, { "Shop": pinned }, _ts()),
             "INVALID_REFERENCES", net),
            ("references-scheme", _references(primary, net, 1, network.ZERO, { "shop": "ftp://example.org/m.json" },
                                              _ts()), "INVALID_REFERENCES", net),
            ("references-fragment", _references(primary, net, 1, network.ZERO, { "shop": pinned + "#latest" }, _ts()),
             "INVALID_REFERENCES", net),
            ("references-space", _references(primary, net, 1, network.ZERO, { "shop": pinned.replace("example",
                                                                                                    "ex ample") },
                                             _ts()), "INVALID_REFERENCES", net),
            ("references-list", _references(primary, net, 1, network.ZERO, [pinned], _ts()), "INVALID_REFERENCES",
             net),
            ("references-too-many", _references(primary, net, 1, network.ZERO,
                                                { f"shop-{index:02d}": pinned for index in range(33) }, _ts()),
             "INVALID_REFERENCES", net),
            ("references-missing", network.sign(primary, network.POLICY_V2_CONTEXT, {
                "net": net, "seq": 1, "prev": network.ZERO, "inactive_days": 30, "attest_max_age": 26 * 3600,
                "min_groups": 2, "ts": _ts() }), "UNEXPECTED_FIELDS", net),
            ("attest-v2-head", network.sign(peer, network.ATTEST_V2_CONTEXT, dict(
                verified_first["body"], kind="head")), "INVALID_KIND", net),
            ("attest-v2-verified-without-set", observed(peer, "verified", None, None), "INVALID_ARTIFACT", net),
            ("attest-v2-reference-without-set", observed(peer, "unreferenced", None, "1" * 64), "INVALID_ARTIFACT",
             net),
            ("attest-v2-policy-id", network.sign(peer, network.ATTEST_V2_CONTEXT, dict(
                verified_first["body"], artifact=dict(verified_first["body"]["artifact"], policy="A" * 64))),
             "INVALID_ARTIFACT", net)):
        _, problem = network.check(item, None, anchor)
        negatives.append({ "name": name, "object": item, "net": anchor, "expect": problem })
        assert problem == code, (name, problem)

    strict = [
        { "name": "duplicate-key", "input": '{"a":1,"a":2}', "expect": "DUPLICATE_KEY" },
        { "name": "float", "input": '{"a":1.5}', "expect": "NOT_CANONICAL" },
        { "name": "too-deep", "input": "[" * 40 + "]" * 40, "expect": "TOO_DEEP" },
        { "name": "big-int", "input": '{"a":9007199254740992}', "expect": "NOT_CANONICAL" },
        { "name": "nested-duplicate", "input": '{"a":{"b":1,"c":{"d":1,"d":2}}}', "expect": "DUPLICATE_KEY" },
        { "name": "duplicate-in-array", "input": '[{"x":1},{"y":1,"y":1}]', "expect": "DUPLICATE_KEY" },
        { "name": "escaped-duplicate", "input": '{"a":1,"\\u0061":2}', "expect": "DUPLICATE_KEY" },
        { "name": "trailing-data", "input": '{"a":1} {}', "expect": "NOT_JSON" },
        { "name": "ok", "input": '{"b":[1,true,null],"a":"x"}', "expect": None }
    ]
    from wf_peering.exceptions import CanonicalError
    from wf_peering.protocol.canonical import strict_loads
    for case in strict:
        try:
            strict_loads(case["input"])
            outcome = None
        except CanonicalError as exc: outcome = str(exc)
        assert outcome == case["expect"], (case["name"], outcome)

    base = next(case for case in evidence_cases if case["name"] == "two-operators")
    raw = canonical_text(base["bundle"])
    head_body = canonical_text(base["bundle"]["head"]["body"])
    seq = f'"seq":{base["bundle"]["head"]["body"]["seq"]},'
    shadowed = raw.replace(head_body, head_body.replace(seq, '"seq":999999,' + seq, 1), 1)
    attest_body = canonical_text(base["bundle"]["attestations"][0]["body"])
    escaped = raw.replace(attest_body, '{"\\u006bind":"artifact",' + attest_body[1:], 1)
    wire = [
        { "name": "wire-valid", "anchor": base["anchor"], "operators": base["operators"], "now": base["now"],
          "raw": raw, "expect": { "parse": None, "verdict": base["expect"] } },
        { "name": "wire-shadowed-signed-field", "anchor": base["anchor"], "operators": base["operators"],
          "now": base["now"], "raw": shadowed, "expect": { "parse": "DUPLICATE_KEY", "verdict": None } },
        { "name": "wire-escaped-duplicate", "anchor": base["anchor"], "operators": base["operators"],
          "now": base["now"], "raw": escaped, "expect": { "parse": "DUPLICATE_KEY", "verdict": None } },
        { "name": "wire-trailing-data", "anchor": base["anchor"], "operators": base["operators"], "now": base["now"],
          "raw": raw + "\n{}", "expect": { "parse": "NOT_JSON", "verdict": None } }
    ]
    for case in wire:
        assert case["raw"] != raw or case["name"] == "wire-valid", case["name"]
        try: parsed, outcome = strict_loads(case["raw"]), None
        except CanonicalError as exc: parsed, outcome = None, str(exc)
        assert outcome == case["expect"]["parse"], (case["name"], outcome)
        if parsed is not None:
            result = evidence.evaluate(parsed, case["anchor"], case["operators"], network.parse_ts(case["now"]))
            assert _summary(result) == case["expect"]["verdict"], case["name"]
    merged = json.loads(shadowed)
    assert _summary(evidence.evaluate(merged, base["anchor"], base["operators"], NOW)) == base["expect"]

    extra = _fallback_vectors({ "primary": primary, "net": net, "genesis": genesis, "bundle": bundle,
                                "secondaries": [secondary, third, fourth, fifth], "declarations": declarations,
                                "pinned": pinned, "stranger": stranger })
    objects.extend(extra["objects"])
    negatives.extend(extra["negative"])
    return {
        "format": 1,
        "now": network.now_ts(NOW),
        "ids": { "net": net, "app": app, "other_app": other, "primary": primary.fingerprint,
                 "secondary": secondary.fingerprint, "peer": peer.fingerprint,
                 "app_key": app_signer.public_key },
        "seeds": { name: _seed(name).hex() for name in ("primary", "secondary", "third-master", "default-peer", "app",
                                                        "other-app", "stranger") },
        "objects": objects,
        "negative": negatives,
        "strict_json": strict,
        "wire": wire,
        "request": { "header_object": request, "raw": request_raw.decode("ascii"), "aud": primary.fingerprint,
                     "method": "POST", "path": "/api/v1/net/heartbeat" },
        "operators": groups,
        "evidence": evidence_cases,
        "resilience": extra["resilience"],
        "election": extra["election"],
        "chain": { "genesis": genesis, "members": admissions, "events": events, "block": block, "receipts": receipts,
                   "double": double }
    }


def build_live() -> dict:
    primary = Signer(_seed("primary"))
    secondary = Signer(_seed("secondary"))
    peer = Signer(_seed("default-peer"))
    app_signer = Signer(_seed("app"))
    stranger = Signer(_seed("stranger"))
    genesis = network.sign(primary, network.GENESIS_CONTEXT, {
        "name": "vectors", "primary": { "node": primary.fingerprint, "key": primary.public_key,
                                        "url": "https://primary.example" },
        "policy": dict(network.DEFAULT_POLICY), "created_at": _ts(timedelta(days=-40))
    })
    net = network.network_id(genesis["body"])
    app = network.app_id(app_signer.public_key)
    ts = _ts()
    location = spread.coarse(48.137, 11.575, "de")
    head = _head(app_signer, net, app, 3, ts)
    event = network.sign(app_signer, network.EVENT_CONTEXT, {
        "net": net, "app": app, "ns": "shop", "type": "shop:order", "commit": "c" * 64, "nonce": "nonce-live-event-1",
        "ts": ts
    })
    tick = live.sign(primary, live.TICK_CONTEXT, { "net": net, "to": live.EVERYONE, "seq": 7, "boot": "boot-primary-1",
                                                   "interval": 30, "ts": ts })
    hello = live.sign(peer, live.HELLO_CONTEXT, { "net": net, "to": secondary.fingerprint, "role": "peer",
                                                  "nonce": "nonce-hello-0001", "boot": "boot-peer-01",
                                                  "location": location, "ts": ts })
    ack = live.sign(peer, live.ACK_CONTEXT, { "net": net, "to": primary.fingerprint, "tick": network.object_id(tick),
                                              "seq": 7, "role": "peer", "upstream": secondary.fingerprint,
                                              "state": { "cursor": 42, "height": 3 }, "ts": ts })
    master_ack = live.sign(secondary, live.ACK_CONTEXT, {
        "net": net, "to": live.MASTERS, "tick": network.object_id(tick), "seq": 7, "role": "master",
        "upstream": primary.fingerprint, "state": { "available": True, "cpu": 12, "ram": 40, "location": location,
                                                    "counts": { "app": 1, "master": 0, "peer": 1 }, "height": 3,
                                                    "objects": 120 }, "ts": ts
    })
    app_ack = live.sign(app_signer, live.ACK_CONTEXT, { "net": net, "to": primary.fingerprint,
                                                        "tick": network.object_id(tick), "seq": 7, "role": "app",
                                                        "upstream": secondary.fingerprint, "state": { "head": head },
                                                        "ts": ts })
    load = live.sign(secondary, live.LOAD_CONTEXT, { "net": net, "to": live.MASTERS, "available": False,
                                                     "reason": "cpu", "cpu": 95, "ram": 40, "seq": 1,
                                                     "boot": "boot-second-1", "ts": ts })
    redirect = live.sign(secondary, live.REDIRECT_CONTEXT, {
        "net": net, "to": peer.fingerprint, "target": { "node": primary.fingerprint, "url": "https://primary.example" },
        "reason": "distance", "nonce": "nonce-redirect-01", "ts": ts
    })
    job = live.job_id(net, 4, network.ZERO, [event])
    work = live.sign(primary, live.WORK_CONTEXT, { "net": net, "to": peer.fingerprint, "job": job, "height": 4,
                                                   "prev": network.ZERO, "events": [event], "ts": ts })
    result = live.sign(peer, live.RESULT_CONTEXT, {
        "net": net, "to": primary.fingerprint, "job": job, "root": chain.block_root([network.object_id(event)]),
        "verdicts": [{ "event": network.object_id(event), "ok": True, "reason": None }], "ts": ts
    })
    fallback_tick = live.sign(secondary, live.FALLBACK_TICK_CONTEXT, {
        "net": net, "to": live.EVERYONE, "seq": 1, "boot": "boot-second-1", "interval": 30,
        "round": { "anchor": network.object_id(tick), "n": 1 }, "claim": "c" * 64, "policy": network.ZERO, "ts": ts
    })
    objects = [("tick", tick), ("hello", hello), ("ack-peer", ack), ("ack-master", master_ack), ("ack-app", app_ack),
               ("load", load), ("redirect", redirect), ("work", work), ("result", result),
               ("fallback-tick", fallback_tick)]

    def resign(signer, item, **body):
        return live.sign(signer, item["t"], { key: value for key, value in dict(item["body"], **body).items()
                                              if key != "by" })

    negatives = [
        ("bad-signature", dict(tick, body=dict(tick["body"], seq=8)), "INVALID_SIGNATURE"),
        ("other-network", resign(primary, tick, net="n1.AAAAAAAAAAAAAAAAAAAAAA"), "NETWORK_MISMATCH"),
        ("stale", resign(primary, tick, ts=_ts(timedelta(minutes=-3))), "STALE_MESSAGE"),
        ("tick-addressed", resign(primary, tick, to=peer.fingerprint), "INVALID_TARGET"),
        ("master-ack-unicast", resign(secondary, master_ack, to=primary.fingerprint), "INVALID_TARGET"),
        ("peer-state-in-master-ack", resign(secondary, master_ack, state={ "cursor": 1 }), "INVALID_STATE"),
        ("float-location", dict(hello, body=dict(hello["body"], location={ "lat": 48.1, "lon": 11, "country": None })),
         "NOT_CANONICAL"),
        ("redirect-to-self", resign(secondary, redirect, target={ "node": peer.fingerprint,
                                                                   "url": "https://primary.example" }),
         "INVALID_REDIRECT"),
        ("work-job-mismatch", resign(primary, work, height=5), "JOB_MISMATCH"),
        ("verdict-without-reason", resign(peer, result, verdicts=[{ "event": network.object_id(event), "ok": False,
                                                                    "reason": None }]), "INVALID_VERDICTS"),
        ("load-recovered-unavailable", resign(secondary, load, reason="recovered"), "INVALID_REASON"),
        ("signer-mismatch", dict(redirect, key=stranger.public_key), "SIGNER_MISMATCH"),
        ("unknown-type", dict(tick, t="wf-net-gossip-v1"), "UNKNOWN_TYPE"),
        ("fallback-tick-round", resign(secondary, fallback_tick, round={ "anchor": "c" * 64, "n": 0 }),
         "INVALID_ROUND"),
        ("fallback-tick-addressed", resign(secondary, fallback_tick, to=peer.fingerprint), "INVALID_TARGET")
    ]
    return {
        "now": _ts(), "ids": { "net": net, "primary": primary.fingerprint, "secondary": secondary.fingerprint,
                               "peer": peer.fingerprint, "app": app },
        "genesis": genesis,
        "objects": [{ "name": name, "object": item, "id": live.message_id(item),
                      "message": f"{item['t']}\n{canonical_text(item['body'])}" } for name, item in objects],
        "negative": [{ "name": name, "object": item, "expect": expect } for name, item, expect in negatives],
        "location": { "input": [48.137, 11.575, "de"], "coarse": location }
    }


def render() -> str:
    return json.dumps(build(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def render_live() -> str:
    return json.dumps(build_live(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else TARGET
    output.write_bytes(render().encode("utf-8"))
    (Path(sys.argv[2]) if len(sys.argv) > 2 else LIVE_TARGET).write_bytes(render_live().encode("utf-8"))
