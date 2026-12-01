import re

from wf_peering.protocol.signing import fingerprint, valid_ed25519

_GROUP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:@-]{0,63}$")
_NODE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def normalize(operators) -> tuple[dict[str, str], list[str]]:
    assignment, problems = {}, []
    if operators is None: return assignment, problems
    if not isinstance(operators, dict):
        return assignment, ["OPERATORS_NOT_A_MAP"]
    for group, members in operators.items():
        if not isinstance(group, str) or not _GROUP.match(group) or not isinstance(members, (list, tuple)):
            problems.append(f"INVALID_GROUP:{str(group)[:64]}")
            continue
        for value in members:
            if isinstance(value, str) and valid_ed25519(value): node = fingerprint(value)
            elif isinstance(value, str) and _NODE.match(value): node = value
            else:
                problems.append(f"INVALID_MEMBER:{group}")
                continue
            known = assignment.get(node)
            if known is not None and known != group:
                problems.append(f"AMBIGUOUS:{node}")
                assignment[node] = min(known, group)
                continue
            assignment[node] = group
    return assignment, problems


def group_of(assignment: dict[str, str], node: str) -> str | None:
    return assignment.get(node)


def independent(assignment: dict[str, str], signers: list[str], excluded: list[str] = ()) -> dict:
    own = { assignment[node] for node in excluded if node in assignment }
    groups, unassigned, excluded_signers = {}, [], []
    for node in dict.fromkeys(signers):
        group = assignment.get(node)
        if group is None: unassigned.append(node)
        elif group in own: excluded_signers.append(node)
        else: groups.setdefault(group, []).append(node)
    return {
        "groups": { name: sorted(nodes) for name, nodes in sorted(groups.items()) },
        "independent_groups": len(groups),
        "unassigned": sorted(unassigned),
        "same_operator_as_subject": sorted(excluded_signers)
    }


FOLD = {
    "ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss", "Ä": "ae", "Ö": "oe", "Ü": "ue",
    "à": "a", "á": "a", "â": "a", "ã": "a", "å": "a", "À": "a", "Á": "a", "Â": "a", "Ã": "a", "Å": "a",
    "ç": "c", "Ç": "c", "è": "e", "é": "e", "ê": "e", "ë": "e", "È": "e", "É": "e", "Ê": "e", "Ë": "e",
    "ì": "i", "í": "i", "î": "i", "ï": "i", "Ì": "i", "Í": "i", "Î": "i", "Ï": "i", "ñ": "n", "Ñ": "n",
    "ò": "o", "ó": "o", "ô": "o", "õ": "o", "ø": "o", "Ò": "o", "Ó": "o", "Ô": "o", "Õ": "o", "Ø": "o",
    "ù": "u", "ú": "u", "û": "u", "Ù": "u", "Ú": "u", "Û": "u", "ý": "y", "ÿ": "y", "Ý": "y"
}
AUTHORITY_PREFIXES = ("amtsgericht", "ag", "registergericht")
_VAT = re.compile(r"^[A-Z]{2}[A-Z0-9]{2,13}$")


def fold(text: str) -> list[str]:
    out = []
    for char in text:
        if "A" <= char <= "Z": out.append(char.lower())
        elif "a" <= char <= "z" or "0" <= char <= "9": out.append(char)
        elif char in FOLD: out.append(FOLD[char])
        else: out.append(" ")
    return "".join(out).split()


def identity_key(item: dict) -> str | None:
    scheme = item.get("scheme")
    number = "".join(fold(item.get("number") or "")).upper()
    if scheme == "register":
        tokens = fold(item.get("authority") or "")
        while tokens and tokens[0] in AUTHORITY_PREFIXES: tokens = tokens[1:]
        authority = "-".join(tokens)
        kind = "".join(fold(item.get("type") or "")).upper()
        if kind and number.startswith(kind) and len(number) > len(kind): number = number[len(kind):]
        if not authority or not kind or not number: return None
        return f"register:{item['country']}:{authority}:{kind}:{number}"
    if scheme == "vat": return f"vat:{number}" if _VAT.match(number) else None
    if scheme == "economic": return f"economic:{number}" if number else None
    return None


def identity_keys(operator: dict) -> list[str]:
    return sorted({ key for key in (identity_key(item) for item in operator.get("ids") or []) if key })


def declarations(objects: list, members, net: str, now, max_age: int, skew: int) -> tuple[dict, dict, list]:
    from wf_peering.protocol import network
    candidates, refused, reasons = {}, {}, []
    for item in objects or []:
        body, problem = network.check(item, (network.OPERATOR_CONTEXT,), net)
        if problem:
            reasons.append(f"OPERATOR_{problem}")
            continue
        node = body["by"]
        signer = members.get(node)
        if signer is None or signer.role != "master" or signer.key != item["key"]: refused.setdefault(node, "OPERATOR_NOT_A_MASTER")
        elif not signer.active_at(body["ts"]): refused.setdefault(node, "OPERATOR_SIGNER_REVOKED")
        elif body["url"] != signer.url: refused.setdefault(node, "OPERATOR_URL_MISMATCH")
        elif (now - network.parse_ts(body["ts"])).total_seconds() < -skew: refused.setdefault(node, "OPERATOR_FROM_FUTURE")
        else: candidates.setdefault(node, {})[network.object_id(item)] = body
    latest, unresolved = {}, {}
    for node, options in candidates.items():
        top = max(body["seq"] for body in options.values())
        chosen = sorted(identifier for identifier, body in options.items() if body["seq"] == top)
        if len(chosen) > 1:
            unresolved[node] = "OPERATOR_EQUIVOCATION"
            continue
        body = options[chosen[0]]
        if (now - network.parse_ts(body["ts"])).total_seconds() > max_age: unresolved[node] = "OPERATOR_STALE"
        elif not identity_keys(body["operator"]): unresolved[node] = "OPERATOR_UNREGISTERED"
        latest[node] = { "id": chosen[0], "body": body }
    for node, reason in refused.items():
        if node not in latest and node not in unresolved: unresolved[node] = reason
    return latest, unresolved, sorted(set(reasons))


def declared(nodes: list[str], latest: dict, unresolved: dict, assignment: dict[str, str]) -> dict:
    parent = {}

    def find(key: str) -> str:
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    def union(first: str, second: str):
        a, b = find(first), find(second)
        if a != b: parent[max(a, b)] = min(a, b)

    keys_of, open_nodes = {}, []
    for node in sorted(dict.fromkeys(nodes)):
        keys = []
        entry = latest.get(node)
        if entry is not None and node not in unresolved: keys.extend(identity_keys(entry["body"]["operator"]))
        if node in assignment: keys.append(f"local:{assignment[node]}")
        if not keys:
            open_nodes.append({ "node": node, "reason": unresolved.get(node, "OPERATOR_MISSING") })
            continue
        keys_of[node] = sorted(set(keys))
        for key in keys_of[node]: parent.setdefault(key, key)
        for key in keys_of[node][1:]: union(keys_of[node][0], key)
    groups = {}
    for node, keys in keys_of.items():
        root = find(keys[0])
        groups.setdefault(root, []).append(node)
    named, split = {}, []
    for root, members in groups.items():
        component = sorted(key for key in parent if find(key) == root)
        names = sorted({ latest[node]["body"]["operator"]["name"] for node in members
                         if node in latest and node not in unresolved })
        named[component[0]] = { "basis": component[0].split(":", 1)[0], "nodes": sorted(members), "names": names }
        if sum(1 for key in component if key.startswith("local:")) > 1 \
                and any(not key.startswith("local:") for key in component):
            split.append(component[0])
    count = len(named) + (1 if open_nodes and not named else 0)
    return { "declared_groups": count, "declared": dict(sorted(named.items())), "unresolved": open_nodes,
             "split": sorted(split) }
