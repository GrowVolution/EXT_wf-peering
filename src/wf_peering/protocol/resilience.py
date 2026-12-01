from datetime import datetime

from wf_peering.protocol import fallback, network, operators as ops
from wf_peering.protocol.canonical import canonical

MAX_RECORDS = 512
POLICY_FIELDS = ("inactive_days", "attest_max_age", "min_groups", "references", "fallback")
SEVERE = ("FALLBACK_DEVIATED", "FALLBACK_REJECTED", "FALLBACK_INVALID", "CONFIG_CHANGED_AFTER_RETURN",
          "RECORDS_WITHHELD")
STATUSES = ("stable", "fallback", "recovered", "degraded", "unknown")


def _empty(policy: dict) -> dict:
    return { "status": "unknown", "policy": policy.get("fallback"), "outages": 0,
             "primary": { "last_tick": None, "returned_at": None }, "fallback": None, "deviations": [],
             "config_changed_after_return": False, "changes": [], "secondaries_at_outage": None, "sealed": None,
             "withheld": False, "incidents": [], "flags": [], "reasons": [], "roster": None, "electorate": [],
             "excluded": [], "members": [] }


def _earliest(rows: list) -> list:
    chosen = {}
    for identifier, body in rows:
        known = chosen.get(body["by"])
        if known is None or (body["ts"], identifier) < (known[1]["ts"], known[0]): chosen[body["by"]] = (identifier, body)
    return sorted(chosen.values(), key=lambda row: (row[1]["ts"], row[0]))


def _named(rows: list) -> dict:
    values = [{ "size": body["roster"]["size"], "digest": body["roster"]["digest"], "excluded": list(body["excluded"]) }
              for _, body in rows]
    texts = [canonical(value) for value in values]
    return values[min(range(len(values)), key=lambda index: (-texts.count(texts[index]), texts[index]))]


def _roster_of(named: dict, candidates: list) -> list | None:
    excluded = set(named["excluded"])
    for nodes in candidates:
        rest = sorted(set(nodes) - excluded)
        if excluded <= set(nodes) and len(rest) == named["size"] and fallback.roster_digest(rest) == named["digest"]:
            return sorted(set(nodes))
    return None


def _operator(declarations: dict, node: str) -> dict | None:
    declaration = declarations.get(node)
    if declaration is None: return None
    return { key: declaration["body"]["operator"][key] for key in ("name", "form", "country") }


def _rejections(incidents: list, rounds: dict, n: int, node: str, claim: str | None = None) -> tuple[list, list, int]:
    others = [member for member in rounds.get(n, {}) if member != node]
    rows = _earliest([(identifier, body) for identifier, body in incidents
                      if body["kind"] == "rejected" and body["round"]["n"] == n and body["subject"] == node
                      and body["by"] != node and (claim is None or body["claim"] in (claim, None))])
    return rows, [row for row in rows if row[1]["by"] in others], fallback.quorum(len(others))


def _values(policy: dict | None) -> dict | None:
    if policy is None: return None
    return { key: policy.get(key) for key in POLICY_FIELDS }


def _policy_at(identifier: str, genesis: dict, objects: list, primary_key: str, net: str) -> dict | None:
    if identifier == network.ZERO: return dict(genesis["policy"], references=None, fallback=None)
    for item in objects:
        body, problem = network.check(item, network.POLICY_CONTEXTS, net)
        if problem or item["key"] != primary_key or network.object_id(item) != identifier: continue
        return { key: body.get(key) for key in POLICY_FIELDS }
    return None


def _records(bundle: dict, net: str, members, primary) -> tuple[dict, list]:
    found, reasons = {}, []
    items = bundle.get("fallback") if isinstance(bundle.get("fallback"), list) else []
    if len(items) > MAX_RECORDS: reasons.append("FALLBACK_RECORDS_TRUNCATED")
    for item in items[:MAX_RECORDS]:
        body, problem = network.check(item, network.RECORD_CONTEXTS, net)
        signer = members.get(body["by"]) if body else None
        if problem or signer is None or signer.role != "master" or signer.key != item["key"] \
                or not signer.active_at(body["ts"]):
            reasons.append("FALLBACK_RECORD_INVALID")
            continue
        if item["t"] != network.INCIDENT_CONTEXT and signer.node == primary.node:
            reasons.append("FALLBACK_RECORD_INVALID")
            continue
        if item["t"] == network.STATS_CONTEXT and body["last"]["key"] != primary.key:
            reasons.append("FALLBACK_RECORD_INVALID")
            continue
        found[network.object_id(item)] = (item["t"], body, item)
    return found, reasons


def _anchored(bundle: dict, net: str, primary) -> set:
    anchored = set()
    items = bundle.get("seals") if isinstance(bundle.get("seals"), list) else []
    for item in items[:MAX_RECORDS]:
        body, problem = network.check(item, (network.BLOCK_V2_CONTEXT,), net)
        if problem or item["key"] != primary.key: continue
        anchored.update(body["records"])
    return anchored


def _claims(rows: list, rounds: dict, tick: dict) -> tuple[list, list, list]:
    valid, invalid, proven = [], [], []
    by_signer = {}
    for identifier, body in rows: by_signer.setdefault((body["round"]["n"], body["by"]), []).append(identifier)
    for identifier, body in sorted(rows, key=lambda row: (row[1]["round"]["n"], row[1]["ts"], row[0])):
        n, node = body["round"]["n"], body["by"]
        statements = rounds.get(n, {})
        if len(by_signer[(n, node)]) > 1:
            invalid.append({ "claim": identifier, "node": node, "round": n, "reason": "CLAIM_EQUIVOCATION" })
            if identifier == min(by_signer[(n, node)]):
                proven.append({ "node": node, "round": n, "claim": identifier, "by": node, "reason": "EQUIVOCATION",
                                "detected_at": body["ts"], "proven": True })
            continue
        bodies = []
        for statement in body["statements"]:
            row = next((row for row in statements.values() if row[0] == statement), None)
            if row is None: break
            bodies.append(row[1])
        own = statements.get(node)
        digest = fallback.roster_digest(row["by"] for row in bodies)
        reason = None
        if len(bodies) != len(body["statements"]): reason = "CLAIM_UNVERIFIABLE"
        elif own is None or own[0] not in body["statements"]: reason = "CLAIM_NOT_PARTICIPANT"
        elif fallback.elect(bodies, body["excluded"]) != (node, body["score"]): reason = "CLAIM_NOT_ELECTED"
        elif any(row["roster"] != {"size": len(bodies), "digest": digest}
                 or row["policy"] != body["policy"] or row["excluded"] != body["excluded"] for row in bodies):
            reason = "CLAIM_INCOMPLETE_ROSTER"
        elif body["interval"] != tick["interval"] or body["policy"] != own[1]["policy"] \
                or body["excluded"] != own[1]["excluded"]:
            reason = "CLAIM_CONFIG_MISMATCH"
        if reason:
            invalid.append({ "claim": identifier, "node": node, "round": n, "reason": reason })
            continue
        valid.append((identifier, body))
    return valid, invalid, proven


def _outage(anchor: str, rows: dict, context: dict) -> dict:
    stats = [(identifier, body) for identifier, (kind, body, _) in rows.items() if kind == network.STATS_CONTEXT]
    tick = stats[0][1]["last"]["body"]
    rounds = {}
    for identifier, body in stats: rounds.setdefault(body["round"]["n"], []).append((identifier, body))
    rounds = { n: { body["by"]: (identifier, body) for identifier, body in _earliest(items) }
               for n, items in rounds.items() }
    first = rounds[min(rounds)]
    participants = sorted(first)
    roster = max(body["roster"]["size"] for _, body in first.values())
    policies = sorted(body["policy"] for _, body in first.values())
    policy_id = sorted(set(policies), key=lambda value: (-policies.count(value), value))[0]
    incidents = [(identifier, body) for identifier, (kind, body, _) in rows.items()
                 if kind == network.INCIDENT_CONTEXT]
    claim_rows = [(identifier, body) for identifier, (kind, body, _) in rows.items()
                  if kind == network.FALLBACK_CONTEXT]
    keys = context["keys"]
    valid, invalid, deviations = _claims(claim_rows, rounds, tick)
    returned = []
    for identifier, body in incidents:
        if body["kind"] != "returned": continue
        evidence, problem = network.signed_tick(body["evidence"], context["net"])
        if problem or body["evidence"]["key"] != context["primary"].key or not fallback.newer(evidence, tick): continue
        returned.append(evidence["ts"])
    returned_at = min(returned) if returned else None
    fallbacks = []
    for index, (identifier, body) in enumerate(valid):
        node, n = body["by"], body["round"]["n"]
        rejections, counted, needed = _rejections(incidents, rounds, n, node, identifier)
        rejected = len(counted) >= needed
        rejected_at = counted[needed - 1][1]["ts"] if rejected else None
        for item, incident in rejections:
            deviations.append({ "node": node, "round": n, "claim": identifier, "by": incident["by"],
                                "reason": incident["reason"], "detected_at": incident["detected_at"],
                                "proven": fallback.proven(incident, body, identifier, keys.get(node)) })
        ends = []
        stepped = sorted(incident["ts"] for _, incident in incidents
                         if incident["kind"] == "stepped-down" and incident["by"] == node and incident["round"]["n"] == n)
        if stepped: ends.append((stepped[0], "stepped-down"))
        if rejected_at: ends.append((rejected_at, "rejected"))
        later = [other["ts"] for _, other in valid[index + 1:] if other["round"]["n"] > n]
        if later: ends.append((min(later), "superseded"))
        if returned_at: ends.append((returned_at, "primary-returned"))
        until, end = min(ends) if ends else (None, "open")
        fallbacks.append({ "node": node, "claim": identifier, "round": n, "since": body["ts"], "until": until,
                           "end": end, "rejected": rejected, "rejected_at": rejected_at, "quorum": needed,
                           "rejections": len(counted), "operator": _operator(context["declarations"], node),
                           "group": context["assignment"].get(node), "score": body["score"] })
    deviations.sort(key=lambda row: (row["detected_at"], row["by"], row["reason"], row["claim"]))
    named = _named(list(first.values()))
    known = sorted({ body["by"] for _, body in stats } | { node for _, body in stats for node in body["excluded"] })
    masters = [member.node for member in context["masters"]
               if member.admitted_at <= tick["ts"] and member.active_at(tick["ts"])]
    nodes = _roster_of(named, [known, masters])
    original = { "size": named["size"] + len(named["excluded"]), "nodes": nodes }
    electorate, excluded, seen = [], [], set()
    for n in sorted(rounds):
        current = _named(list(rounds[n].values()))
        electorate.append({ "round": n, "size": current["size"], "participants": sorted(rounds[n]),
                            "excluded": current["excluded"],
                            "majority": fallback.majority(len(rounds[n]), original["size"]) })
        for node in current["excluded"]:
            if node in seen: continue
            seen.add(node)
            _, counted, needed = _rejections(incidents, rounds, n - 1, node)
            excluded.append({ "node": node, "round": n - 1,
                              "reason": "rejected" if len(counted) >= needed else "unreachable" })
    excluded.sort(key=lambda row: (row["round"], row["node"]))
    members = [{ "node": node, "declared": _operator(context["declarations"], node),
                 "group": context["assignment"].get(node) } for node in nodes or known]
    records = set(rows)
    sealed = records <= context["anchored"]
    withheld = any(body["kind"] == "withheld" for _, body in incidents)
    if returned_at is not None and not sealed:
        seal = (context["policy"].get("fallback") or network.DEFAULT_FALLBACK)["seal"]
        if (context["now"] - network.parse_ts(returned_at)).total_seconds() > seal: withheld = True
    before = _policy_at(policy_id, context["genesis"], context["policies"], context["primary"].key, context["net"])
    current_id = context["policy"]["id"] or network.ZERO
    changed = returned_at is not None and current_id != policy_id and context["policy"]["ts"] >= returned_at
    after = _values(context["policy"])
    changes = [] if not changed else (["unknown"] if before is None else
                                      [key for key in POLICY_FIELDS if before.get(key) != after.get(key)])
    grouping = ops.independent(context["assignment"], participants)
    declaring = ops.declared(participants, context["declarations"], context["unresolved"], context["assignment"])
    secondaries = { "roster": roster, "participants": len(participants),
                    "declared": declaring["declared_groups"], "recognised": grouping["independent_groups"] }
    active = [item for item in fallbacks if item["end"] == "open"]
    flags = ["PRIMARY_OUTAGE"]
    if returned_at is None: flags.append("FALLBACK_ACTIVE" if active else "NO_FALLBACK")
    if any(item["proven"] for item in deviations): flags.append("FALLBACK_DEVIATED")
    if any(item["rejected"] for item in fallbacks): flags.append("FALLBACK_REJECTED")
    if invalid: flags.append("FALLBACK_INVALID")
    if changed: flags.append("CONFIG_CHANGED_AFTER_RETURN")
    if withheld: flags.append("RECORDS_WITHHELD")
    if declaring["declared_groups"] < context["policy"]["min_groups"]: flags.append("FEW_SECONDARIES")
    return {
        "anchor": anchor, "last_tick": { key: tick[key] for key in ("seq", "boot", "ts") },
        "detected_at": min(body["detected_at"] for _, body in first.values()), "returned_at": returned_at,
        "rounds": max(rounds), "policy": policy_id, "fallbacks": fallbacks, "invalid": invalid,
        "deviations": deviations, "secondaries": secondaries, "config_changed": changed, "changes": changes,
        "sealed": sealed, "withheld": withheld, "records": len(records), "flags": sorted(flags), "roster": original,
        "electorate": electorate, "excluded": excluded, "members": members
    }


def evaluate(bundle: dict, genesis: dict, net: str, members, policy: dict, operators, now: datetime) -> dict:
    result = _empty(policy)
    primary = members.get(genesis["primary"]["node"])
    found, reasons = _records(bundle, net, members, primary)
    result["reasons"] = sorted(set(reasons))
    if not found:
        result["status"] = "stable" if policy.get("fallback") is not None else "unknown"
        return result
    assignment, _ = ops.normalize(operators)
    declarations, unresolved, _ = ops.declarations(list(bundle.get("operators") or []), members, net, now,
                                                   network.OPERATOR_MAX_AGE, network.CLOCK_SKEW)
    context = { "net": net, "genesis": genesis, "primary": primary, "policy": policy, "now": now,
                "policies": list(bundle.get("policies") or []), "assignment": assignment,
                "declarations": declarations, "unresolved": unresolved, "anchored": _anchored(bundle, net, primary),
                "keys": { member.node: member.key for member in members.masters() },
                "masters": [member for member in members.masters() if member.node != primary.node] }
    by_anchor = {}
    for identifier, row in found.items(): by_anchor.setdefault(row[1]["round"]["anchor"], {})[identifier] = row
    outages = []
    for anchor, rows in by_anchor.items():
        if not any(kind == network.STATS_CONTEXT for kind, _, _ in rows.values()):
            result["reasons"] = sorted(set(result["reasons"]) | { "FALLBACK_RECORD_ORPHANED" })
            continue
        outages.append(_outage(anchor, rows, context))
    if not outages:
        result["status"] = "stable" if policy.get("fallback") is not None else "unknown"
        return result
    outages.sort(key=lambda item: (item["last_tick"]["ts"], item["anchor"]))
    latest = outages[-1]
    current = latest["fallbacks"][-1] if latest["fallbacks"] else None
    result.update(
        outages=len(outages), incidents=outages,
        primary={ "last_tick": latest["last_tick"], "returned_at": latest["returned_at"] },
        fallback=None if current is None else { key: current[key] for key in (
            "node", "operator", "group", "round", "since", "until", "end", "rejected", "rejected_at") },
        deviations=[{ key: row[key] for key in ("node", "round", "by", "reason", "detected_at", "proven") }
                    for row in latest["deviations"]],
        config_changed_after_return=latest["config_changed"], changes=latest["changes"],
        secondaries_at_outage=latest["secondaries"], sealed=latest["sealed"], withheld=latest["withheld"],
        flags=sorted({ flag for item in outages for flag in item["flags"] }), roster=latest["roster"],
        electorate=latest["electorate"], excluded=latest["excluded"], members=latest["members"])
    if latest["returned_at"] is None: result["status"] = "fallback" if "FALLBACK_ACTIVE" in latest["flags"] else "degraded"
    else: result["status"] = "degraded" if any(flag in SEVERE for flag in latest["flags"]) else "recovered"
    return result
