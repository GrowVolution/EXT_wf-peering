from dataclasses import dataclass, field
from datetime import datetime, UTC

from wf_peering.protocol import network, operators as ops
from wf_peering.protocol.merkle import inclusion_proof, leaf_hash, root, verify_inclusion

STATUSES = ("submitted", "included", "declared", "witnessed", "rejected", "invalid")
FINALITY = "none"


def event_leaf(event_id: str) -> str:
    return leaf_hash(bytes.fromhex(event_id))


def block_root(event_ids: list[str]) -> str:
    return root([event_leaf(identifier) for identifier in event_ids])


def proof(event_ids: list[str], index: int) -> list[str]:
    return inclusion_proof(index, [event_leaf(identifier) for identifier in event_ids])


def check_event(obj, net: str, current_key) -> tuple[dict | None, str | None]:
    body, problem = network.check(obj, (network.EVENT_CONTEXT,), net)
    if problem: return None, problem
    allowed = current_key(body["app"])
    if allowed is None: return None, "UNKNOWN_APP"
    if obj["key"] not in ((allowed,) if isinstance(allowed, str) else tuple(allowed)): return None, "APP_KEY_MISMATCH"
    return body, None


def check_block(obj, net: str, primary_key: str, state: ChainState, events: dict, current_key,
                records: dict | None = None) -> tuple[dict | None, str | None]:
    body, problem = network.check(obj, network.BLOCK_CONTEXTS, net)
    if problem: return None, problem
    if obj["key"] != primary_key: return None, "ROLE_NOT_ALLOWED"
    known = state.blocks.get(body["height"])
    if known is not None and known != network.object_id(obj): return body, "BLOCK_CONFLICT"
    if body["height"] != state.height + 1: return None, "HEIGHT_GAP" if body["height"] > state.height + 1 else "STALE_BLOCK"
    if body["prev"] != (state.head or network.ZERO): return None, "BROKEN_CHAIN"
    if body["root"] != block_root(body["events"]): return None, "ROOT_MISMATCH"
    consumed = {}
    for identifier in body["events"]:
        if identifier in state.positions: return None, "EVENT_REPEATED"
        event = events.get(identifier)
        if event is None: return None, "EVENT_MISSING"
        if network.object_id(event) != identifier: return None, "EVENT_MISMATCH"
        payload, problem = check_event(event, net, current_key)
        if problem: return None, f"EVENT_{problem}"
        key = payload.get("key")
        if key is not None:
            if key in state.consumed or key in consumed: return None, "ALREADY_CONSUMED"
            consumed[key] = identifier
    for identifier in body.get("records") or []:
        if identifier in state.records: return None, "RECORD_REPEATED"
        record = (records or {}).get(identifier)
        if record is None: return None, "RECORD_MISSING"
        if network.object_id(record) != identifier: return None, "RECORD_MISMATCH"
        _, problem = network.check(record, network.RECORD_CONTEXTS, net)
        if problem: return None, f"RECORD_{problem}"
    return body, None


def apply_block(state: ChainState, obj: dict, body: dict):
    identifier = network.object_id(obj)
    state.height = body["height"]
    state.head = identifier
    state.blocks[body["height"]] = identifier
    for index, event in enumerate(body["events"]):
        state.positions[event] = (body["height"], index)
    for record in body.get("records") or []: state.records[record] = body["height"]


def consume(state: ChainState, events: dict, body: dict):
    for identifier in body["events"]:
        key = events[identifier]["body"].get("key")
        if key is not None: state.consumed[key] = identifier


def verify_receipt(receipt, genesis, admissions: list, revocations: list | None = None, rotations: dict | None = None,
                   operators=None, required: int = 1, anchor: str | None = None, now: datetime | None = None) -> dict:
    reasons = []
    result = { "status": "invalid", "event_id": None, "chain": None, "position": None, "witness_groups": 0,
               "declared_groups": 0, "declared": {}, "unresolved": [], "required": required, "finality": FINALITY,
               "reasons": reasons, "witnesses": [] }
    genesis_body, net, problem = network.genesis_of(genesis)
    if problem:
        reasons.append(f"GENESIS_{problem}")
        return result
    result["chain"] = net
    if anchor is not None and anchor != net:
        reasons.append("NETWORK_MISMATCH")
        return result
    if anchor is None: reasons.append("ANCHOR_TOFU")
    members = network.membership(genesis_body, admissions, revocations)
    primary = members.get(genesis_body["primary"]["node"])

    def current_key(app: str) -> list | None:
        member = members.app(app)
        if member is None or member.admission is None: return None
        admission = next((item for item in admissions if network.object_id(item) == member.admission), None)
        if admission is None: return [member.key]
        return network.app_keys(admission["body"], (rotations or {}).get(app, [])).keys

    if not isinstance(receipt, dict):
        reasons.append("INVALID_RECEIPT")
        return result
    event = receipt.get("event")
    body, problem = check_event(event, net, current_key)
    if problem:
        reasons.append(f"EVENT_{problem}")
        return result
    identifier = network.object_id(event)
    result["event_id"] = identifier
    if receipt.get("event_id") not in (None, identifier):
        reasons.append("EVENT_ID_MISMATCH")
        return result
    if receipt.get("status") == "rejected":
        reasons.append(str(receipt.get("reason") or "REJECTED")[:64])
        result["status"] = "rejected"
        return result
    block = receipt.get("block")
    if block is None:
        result["status"] = "submitted"
        reasons.append("NOT_INCLUDED")
        return result
    block_body, problem = network.check(block, network.BLOCK_CONTEXTS, net)
    if problem or block["key"] != primary.key:
        reasons.append(f"BLOCK_{problem or 'ROLE_NOT_ALLOWED'}")
        return result
    position = receipt.get("position") or {}
    index = position.get("index")
    if type(index) is not int or not 0 <= index < len(block_body["events"]) \
            or block_body["events"][index] != identifier or position.get("height") != block_body["height"]:
        reasons.append("POSITION_MISMATCH")
        return result
    if block_body["root"] != block_root(block_body["events"]) or not verify_inclusion(
            index, len(block_body["events"]), event_leaf(identifier), list(receipt.get("proof") or []),
            block_body["root"]):
        reasons.append("PROOF_INVALID")
        return result
    result["position"] = { "height": block_body["height"], "index": index, "block": network.object_id(block) }
    result["status"] = "included"
    block_id = network.object_id(block)
    witnesses = []
    for item in receipt.get("witnesses") or []:
        witness, problem = network.check(item, (network.WITNESS_CONTEXT,), net)
        signer = members.get(witness["by"]) if witness else None
        if problem or signer is None or signer.role != "master" or signer.key != item["key"]:
            reasons.append(f"WITNESS_{problem or 'NOT_A_MASTER'}")
            continue
        if witness["block"] != block_id or witness["height"] != block_body["height"] \
                or witness["root"] != block_body["root"]:
            reasons.append("WITNESS_FOR_OTHER_BLOCK")
            continue
        if signer.node == primary.node: continue
        witnesses.append(signer.node)
    assignment, problems = ops.normalize(operators)
    reasons.extend(problems)
    grouping = ops.independent(assignment, witnesses, [primary.node])
    result["witnesses"] = sorted(set(witnesses))
    result["witness_groups"] = grouping["independent_groups"]
    result["unassigned"] = grouping["unassigned"]
    latest, unresolved, problems = ops.declarations(list(receipt.get("operators") or []), members, net,
                                                    now or datetime.now(UTC), network.OPERATOR_MAX_AGE,
                                                    network.CLOCK_SKEW)
    reasons.extend(problems)
    counted = [node for node in result["witnesses"] if node not in grouping["same_operator_as_subject"]]
    declaring = ops.declared(counted, latest, unresolved, assignment)
    result.update(declared_groups=declaring["declared_groups"], declared=declaring["declared"],
                  unresolved=declaring["unresolved"])
    if declaring["split"]: reasons.append("LOCAL_SPLITS_DECLARED")
    if grouping["independent_groups"] >= max(1, required): result["status"] = "witnessed"
    elif declaring["declared_groups"] >= max(1, required) and counted:
        result["status"] = "declared"
        reasons.append("OPERATORS_SELF_DECLARED")
    elif witnesses: reasons.append("BELOW_REQUIRED_GROUPS")
    return result


@dataclass
class ChainState:
    height: int = 0
    head: str | None = None
    blocks: dict = field(default_factory=dict)
    positions: dict = field(default_factory=dict)
    consumed: dict = field(default_factory=dict)
    records: dict = field(default_factory=dict)
