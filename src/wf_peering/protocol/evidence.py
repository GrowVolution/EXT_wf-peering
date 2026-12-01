from datetime import datetime, UTC

from wf_peering.protocol import network, operators as ops, resilience
from wf_peering.protocol.merkle import verify_consistency

LEVELS = {
    "witnessed": "verified", "declared": "declared", "single-witness": "limited", "unobserved": "unclear", "stale": "unclear",
    "inactive": "unclear", "unknown": "unclear", "mismatch": "critical", "conflict": "critical",
    "invalid": "critical"
}
PRECEDENCE = ("invalid", "conflict", "mismatch", "unknown", "inactive", "stale", "unobserved", "single-witness",
              "declared", "witnessed")
MISMATCH = ("served-mismatch", "reference-mismatch")


def _result() -> dict:
    return {
        "status": None, "level": None, "reasons": [], "app": None, "net": None,
        "anchor": { "net": None, "mode": None }, "basis": None, "signers": [], "artifacts": [],
        "independence": { "members": 0, "masters": 0, "proving": 0, "independent_groups": 0, "unassigned": [],
                          "same_operator_as_subject": [], "groups": {}, "required": None, "declared_groups": 0,
                          "declared": {}, "unresolved": [] },
        "evidence_age": None, "last_seen": None, "responder": None, "debug": False, "conflicts": [],
        "policy": None, "resilience": None
    }


def _final(result: dict, status: str, *reasons: str) -> dict:
    result["reasons"].extend(reason for reason in reasons if reason not in result["reasons"])
    result["status"] = status
    result["level"] = LEVELS[status]
    return result


def _age(now: datetime, ts: str) -> float:
    return (now - network.parse_ts(ts)).total_seconds()


def _same(head: dict, other: dict) -> bool:
    return head["seq"] == other["seq"] and head["hash"] == other["hash"] and head["root"] == other["root"]


def _proof(entries, first: dict, second: dict) -> bool:
    for item in entries or []:
        if not isinstance(item, dict): continue
        if item.get("first") != first["seq"] or item.get("second") != second["seq"]: continue
        if item.get("first_root") != first["root"] or item.get("second_root") != second["root"]: continue
        proof = item.get("proof")
        if not isinstance(proof, list) or not all(isinstance(node, str) and len(node) == 64 for node in proof): continue
        try:
            if verify_consistency(first["seq"], second["seq"], first["root"], second["root"], proof): return True
        except ValueError: continue
    return False


def _heads(bundle: dict, keys: network.AppKeys, net: str, app: str) -> tuple[list, list]:
    valid, problems = [], []
    for item in [bundle.get("head")] + list(bundle.get("heads") or []):
        if item is None: continue
        body, problem = network.check(item, (network.APP_HEAD_CONTEXT,), net)
        if problem:
            problems.append(f"HEAD_{problem}")
            continue
        if body["app"] != app or item["key"] not in keys.keys:
            problems.append("HEAD_NOT_BY_APP")
            continue
        valid.append((body, item))
    return valid, problems


def _conflicts(bundle: dict, heads: list, keys: network.AppKeys, net: str, app: str) -> list:
    found = []
    by_seq = {}
    for body, item in heads:
        identifier = network.object_id(item)
        for other_id, other in by_seq.get(body["seq"], []):
            if other_id != identifier and (other["hash"] != body["hash"] or other["root"] != body["root"]):
                found.append({ "kind": "app-fork", "seq": body["seq"], "objects": sorted([identifier, other_id]) })
        by_seq.setdefault(body["seq"], []).append((identifier, body))
    for entry in bundle.get("conflicts") or []:
        objects = entry.get("objects") if isinstance(entry, dict) else None
        if not isinstance(objects, list) or len(objects) != 2: continue
        bodies = []
        for item in objects:
            body, problem = network.check(item, (network.APP_HEAD_CONTEXT,), net)
            if problem or body["app"] != app or item["key"] not in keys.keys: break
            bodies.append((network.object_id(item), body))
        if len(bodies) != 2: continue
        (first_id, first), (second_id, second) = bodies
        if first["seq"] == second["seq"] and (first["hash"] != second["hash"] or first["root"] != second["root"]):
            pair = sorted([first_id, second_id])
            if not any(known["objects"] == pair for known in found):
                found.append({ "kind": "app-fork", "seq": first["seq"], "objects": pair })
    for conflict in keys.conflicts: found.append(conflict)
    return found


def provenance(artifact: dict, policy: dict, links: dict) -> tuple[str, int | None]:
    if "policy" not in artifact: return "legacy", None
    identifier = artifact["policy"]
    if identifier is None: return "none", None
    if identifier not in links: return "unknown", None
    return "primary" if identifier == policy["id"] else "superseded", links[identifier]


def evaluate(bundle, anchor: str | None = None, operators=None, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    result = _result()
    if not isinstance(bundle, dict): return _final(result, "invalid", "INVALID_BUNDLE")
    genesis, net, problem = network.genesis_of(bundle.get("genesis"))
    if problem: return _final(result, "invalid", f"GENESIS_{problem}")
    result["net"] = net
    result["anchor"] = { "net": anchor or net, "mode": "pinned" if anchor else "tofu" }
    if anchor is not None and anchor != net: return _final(result, "invalid", "NETWORK_MISMATCH")
    if anchor is None: result["reasons"].append("ANCHOR_TOFU")

    policy, policy_conflicts, rejected, links = network.policy_chain(genesis, list(bundle.get("policies") or []))
    if rejected: result["reasons"].append("POLICY_INVALID")
    if policy_conflicts:
        result["conflicts"].extend(policy_conflicts)
        result["reasons"].append("POLICY_CONFLICT")
    result["policy"] = { key: policy[key] for key in ("seq", "id", "inactive_days", "attest_max_age", "min_groups",
                                                      "references") }
    result["independence"]["required"] = policy["min_groups"]

    members = network.membership(genesis, list(bundle.get("members") or []), list(bundle.get("revocations") or []))
    if members.rejected: result["reasons"].append("MEMBER_INVALID")
    result["independence"]["members"] = len(members.members)
    result["independence"]["masters"] = len(members.masters())
    result["resilience"] = resilience.evaluate(bundle, genesis, net, members, policy, operators, now)

    responder, problem = network.check(bundle.get("responder"), (network.NODE_CONTEXT,), net) \
        if bundle.get("responder") is not None else (None, "NO_RESPONDER")
    if responder is not None:
        known = members.get(responder["by"])
        result["responder"] = { "node": responder["by"], "role": responder["role"], "url": responder["url"],
                                "member": known is not None and known.key == bundle["responder"]["key"] }
        result["debug"] = responder["debug"]
        if responder["debug"]: result["reasons"].append("RESPONDER_DEBUG")
    else: result["reasons"].append(f"RESPONDER_{problem}")

    app_section = bundle.get("app") if isinstance(bundle.get("app"), dict) else {}
    app = app_section.get("id")
    result["app"] = app if network.valid_app(app) else None
    member = members.app(app) if network.valid_app(app) else None
    if member is None: return _final(result, "unknown", "APP_NOT_ADMITTED")
    admission_body, problem = network.check(app_section.get("admission"), (network.MEMBER_CONTEXT,), net)
    if problem or network.object_id(app_section["admission"]) != member.admission:
        return _final(result, "invalid", f"ADMISSION_{problem or 'MISMATCH'}")
    keys = network.app_keys(admission_body, list(app_section.get("rotations") or []))
    if keys.rejected: result["reasons"].append("ROTATION_INVALID")
    app_nodes = [network.fingerprint(key) for key in keys.keys]

    heads, problems = _heads(bundle, keys, net, app)
    if bundle.get("head") is not None and not any(network.object_id(item) == network.object_id(bundle["head"])
                                                  for _, item in heads):
        return _final(result, "invalid", *(problems or ["HEAD_SIGNATURE"]))
    result["reasons"].extend(dict.fromkeys(problems))
    conflicts = _conflicts(bundle, heads, keys, net, app)

    sightings = []
    for item in bundle.get("sightings") or []:
        body, problem = network.check(item, (network.SEEN_CONTEXT,), net)
        signer = members.get(body["by"]) if body else None
        if problem or signer is None or signer.role != "master" or signer.key != item["key"] \
                or body["app"] != app or not signer.active_at(body["ts"]):
            result["reasons"].append("SIGHTING_INVALID")
            continue
        if _age(now, body["ts"]) < -network.CLOCK_SKEW:
            result["reasons"].append("SIGHTING_FROM_FUTURE")
            continue
        sightings.append(body["ts"])
    result["last_seen"] = max(sightings + [member.admitted_at])

    if conflicts:
        result["conflicts"].extend(conflicts)
        return _final(result, "conflict", "SIGNED_CONTRADICTION")

    if not heads: return _final(result, "unobserved", "NO_HEAD")
    basis_body, basis_item = max(heads, key=lambda row: (row[0]["seq"], row[0]["ts"]))
    basis = { "seq": basis_body["seq"], "hash": basis_body["hash"], "root": basis_body["root"] }
    result["basis"] = dict(basis, head=network.object_id(basis_item), ts=basis_body["ts"])
    if basis_item["key"] != keys.key: result["reasons"].append("HEAD_KEY_ROTATED")
    if bundle.get("head") is not None and network.object_id(bundle["head"]) != result["basis"]["head"]:
        result["reasons"].append("RESPONDER_HEAD_BEHIND")

    latest = {}
    for item in bundle.get("attestations") or []:
        body, problem = network.check(item, network.ATTEST_CONTEXTS, net)
        signer = members.get(body["by"]) if body else None
        if problem or signer is None or signer.key != item["key"]:
            result["reasons"].append(f"ATTESTATION_{problem or 'NOT_A_MEMBER'}")
            continue
        if signer.role not in ("master", "peer"):
            result["reasons"].append("ATTESTATION_ROLE_NOT_ALLOWED")
            continue
        if body["app"] != app or not signer.active_at(body["observed_at"]):
            result["reasons"].append("ATTESTATION_NOT_APPLICABLE")
            continue
        if _age(now, body["observed_at"]) < -network.CLOCK_SKEW:
            result["reasons"].append("ATTESTATION_FROM_FUTURE")
            continue
        slot = (signer.node, body["kind"], (body.get("artifact") or {}).get("id"))
        known = latest.get(slot)
        rank = (body["observed_at"], network.object_id(item))
        if known is None or rank > known[0]: latest[slot] = (rank, body, signer)

    max_age = policy["attest_max_age"]
    proving, saw_head, fresh_head = {}, False, False
    for (node, kind, artifact), (_, body, signer) in sorted(latest.items(), key=lambda row: row[0]):
        age = _age(now, body["observed_at"])
        fresh = age <= max_age
        if kind == "artifact":
            item = body["artifact"]
            source, seq = provenance(item, policy, links)
            status = item["status"]
            if status in network.REFERENCE_STATUSES and source != "primary": status = "unreferenced"
            entry = { "id": item["id"], "scope": "observation", "signer": node, "role": signer.role,
                      "status": status, "signed_status": item["status"], "provenance": source,
                      "policy": item.get("policy"), "policy_seq": seq, "observed": item["observed"],
                      "claimed": item["claimed"], "reference": item["reference"], "observed_at": body["observed_at"],
                      "fresh": fresh }
            result["artifacts"].append(entry)
            if fresh and status in MISMATCH: result["reasons"].append(f"ARTIFACT_{status.upper()}")
            elif fresh and status == "outdated": result["reasons"].append("ARTIFACT_OUTDATED")
            continue
        saw_head = True
        if not fresh:
            result["reasons"].append("ATTESTATION_STALE")
            continue
        fresh_head = True
        if body["checks"]["chain"] != "verified" or body["checks"]["consistency"] == "failed":
            result["reasons"].append("ATTESTED_FAILURE")
            continue
        head = body["head"]
        if _same(head, basis): match = "exact"
        elif head["seq"] < basis["seq"] and _proof(bundle.get("consistency"), head, basis): match = "prefix"
        elif head["seq"] < basis["seq"]:
            result["reasons"].append("PREFIX_UNPROVEN")
            continue
        else:
            result["reasons"].append("ATTESTATION_DIVERGES")
            continue
        proving[node] = { "node": node, "role": signer.role, "observed_at": body["observed_at"], "match": match,
                          "via": body["via"], "seq": head["seq"] }

    if any(reason in ("ARTIFACT_SERVED-MISMATCH", "ARTIFACT_REFERENCE-MISMATCH") for reason in result["reasons"]):
        status = "mismatch"
    elif _age(now, result["last_seen"]) > policy["inactive_days"] * 86400: status = "inactive"
    else: status = None

    assignment, problems = ops.normalize(operators)
    result["reasons"].extend(problems)
    grouping = ops.independent(assignment, list(proving), app_nodes)
    latest_declarations, unresolved, declaration_problems = ops.declarations(
        list(bundle.get("operators") or []), members, net, now, network.OPERATOR_MAX_AGE, network.CLOCK_SKEW)
    result["reasons"].extend(declaration_problems)
    counted = [node for node in proving if node not in grouping["same_operator_as_subject"]]
    declaring = ops.declared(counted, latest_declarations, unresolved, assignment)
    group_of = { node: name for name, info in declaring["declared"].items() for node in info["nodes"] }
    for node, info in proving.items():
        info["group"] = assignment.get(node)
        info["declared"] = group_of.get(node)
        entry = latest_declarations.get(node)
        info["operator"] = None if entry is None else {
            key: entry["body"]["operator"][key] for key in ("name", "form", "country") } | {
            "seq": entry["body"]["seq"], "ts": entry["body"]["ts"] }
        result["signers"].append(info)
    result["signers"].sort(key=lambda info: info["node"])
    result["independence"].update(proving=len(proving), independent_groups=grouping["independent_groups"],
                                  unassigned=grouping["unassigned"], groups=grouping["groups"],
                                  same_operator_as_subject=grouping["same_operator_as_subject"],
                                  declared_groups=declaring["declared_groups"], declared=declaring["declared"],
                                  unresolved=declaring["unresolved"])
    if proving:
        newest = max(info["observed_at"] for info in proving.values())
        result["evidence_age"] = int(_age(now, newest))

    if status == "inactive": return _final(result, status, "NOT_SEEN_WITHIN_POLICY")
    if status is not None: return _final(result, status)
    if not saw_head: return _final(result, "unobserved", "NO_ATTESTATION")
    if not fresh_head: return _final(result, "stale")
    if not proving: return _final(result, "unobserved", "NO_PROVING_ATTESTATION")
    if assignment and grouping["unassigned"]: result["reasons"].append("OPERATORS_UNASSIGNED")
    for reason in sorted({ entry["reason"] for entry in declaring["unresolved"] }): result["reasons"].append(reason)
    if declaring["split"]: result["reasons"].append("LOCAL_SPLITS_DECLARED")
    if grouping["independent_groups"] >= policy["min_groups"]: return _final(result, "witnessed")
    recognized = "ONE_OPERATOR_GROUP" if grouping["independent_groups"] == 1 else "NO_INDEPENDENT_GROUP"
    if declaring["declared_groups"] >= policy["min_groups"]: return _final(result, "declared", recognized, "OPERATORS_SELF_DECLARED")
    return _final(result, "single-witness", recognized,
                  "ONE_DECLARED_OPERATOR" if declaring["declared_groups"] == 1 else "NO_DECLARED_OPERATOR")
