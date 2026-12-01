from dataclasses import dataclass, field
from datetime import datetime, UTC
import hashlib, re

from wf_peering.exceptions import CanonicalError
from wf_peering.protocol.canonical import canonical, sha256_hex
from wf_peering.protocol.signing import b64decode, b64encode, fingerprint, valid_ed25519, verify

GENESIS_CONTEXT = "wf-net-genesis-v1"
NODE_CONTEXT = "wf-net-node-v1"
JOIN_CONTEXT = "wf-net-join-v1"
MEMBER_CONTEXT = "wf-net-member-v1"
POLICY_CONTEXT = "wf-net-policy-v1"
REQUEST_CONTEXT = "wf-net-request-v1"
APP_HEAD_CONTEXT = "wf-net-app-head-v1"
SEEN_CONTEXT = "wf-net-seen-v1"
ATTEST_CONTEXT = "wf-net-attest-v1"
ROTATE_CONTEXT = "wf-net-rotate-v1"
REVOKE_CONTEXT = "wf-net-revoke-v1"
EVENT_CONTEXT = "wf-net-event-v1"
BLOCK_CONTEXT = "wf-net-block-v1"
WITNESS_CONTEXT = "wf-net-witness-v1"
OPERATOR_CONTEXT = "wf-net-operator-v1"
POLICY_V2_CONTEXT = "wf-net-policy-v2"
ATTEST_V2_CONTEXT = "wf-net-attest-v2"
POLICY_V3_CONTEXT = "wf-net-policy-v3"
STATS_CONTEXT = "wf-net-stats-v1"
FALLBACK_CONTEXT = "wf-net-fallback-v1"
INCIDENT_CONTEXT = "wf-net-incident-v1"
BLOCK_V2_CONTEXT = "wf-net-block-v2"
TICK_CONTEXT = "wf-net-tick-v1"
POLICY_CONTEXTS = (POLICY_CONTEXT, POLICY_V2_CONTEXT, POLICY_V3_CONTEXT)
ATTEST_CONTEXTS = (ATTEST_CONTEXT, ATTEST_V2_CONTEXT)
BLOCK_CONTEXTS = (BLOCK_CONTEXT, BLOCK_V2_CONTEXT)
RECORD_CONTEXTS = (STATS_CONTEXT, FALLBACK_CONTEXT, INCIDENT_CONTEXT)
PRIMARY_CONTEXTS = (GENESIS_CONTEXT, POLICY_CONTEXT, POLICY_V2_CONTEXT, POLICY_V3_CONTEXT, REVOKE_CONTEXT, BLOCK_CONTEXT,
                    BLOCK_V2_CONTEXT, TICK_CONTEXT)

ROLES = ("app", "master", "peer")
ZERO = "0" * 64
MAX_OBJECT_BYTES = 16 * 1024
MAX_EVENT_BYTES = 2 * 1024
MAX_CHAIN_DEPTH = 16
CLOCK_SKEW = 60
NONCE_WINDOW = 600
DEFAULT_POLICY = { "inactive_days": 30, "attest_max_age": 26 * 3600, "min_groups": 2 }
OBSERVATION_STATUSES = ("verified", "outdated", "served-mismatch", "reference-mismatch", "unreferenced",
                        "unreachable", "not-served")
OPERATOR_FORMS = ("natural_person", "sole_trader", "company", "association", "public_body")
OPERATOR_SCHEMES = { "register": { "scheme", "country", "authority", "type", "number" },
                     "vat": { "scheme", "number" }, "economic": { "scheme", "number" } }
OPERATOR_MAX_AGE = 30 * 86400
OPERATOR_MAX_IDS = 4
MAX_REFERENCES = 32
REFERENCE_STATUSES = ("verified", "outdated", "reference-mismatch")
FALLBACK_LIMITS = { "after": (30, 86400), "collect": (10, 3600), "seal": (60, 86400) }
DEFAULT_FALLBACK = { "after": 150, "collect": 60, "seal": 600 }
STATS_FIELDS = ("peers", "apps", "cpu", "ram", "uptime", "available")
INCIDENT_KINDS = ("rejected", "returned", "stepped-down", "withheld")
REJECT_REASONS = ("CONFIG_DEVIATION", "PRIMARY_ONLY_SIGNED", "EQUIVOCATION", "NOT_ELECTED", "SILENT",
                  "STEP_DOWN_REFUSED")
STEP_DOWN_REASONS = ("PRIMARY_RETURNED", "SUPERSEDED", "REJECTED")
MAX_ROUNDS = 64
MAX_ROSTER = 1024
MAX_RECORDS = 64

_NODE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_APP = re.compile(r"^app1\.[A-Za-z0-9_-]{22}$")
_NET = re.compile(r"^n1\.[A-Za-z0-9_-]{22}$")
_HEX = re.compile(r"^[0-9a-f]{64}$")
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_NS = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
_NAME = re.compile(r"^[a-z][a-z0-9_.-]{1,47}$")
_STATE_KEY = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,95}$")
_ARTIFACT = re.compile(r"^[a-z0-9][a-z0-9_.:-]{1,127}$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_PATH = re.compile(r"^/[A-Za-z0-9_./~%:@!$&'()*+,;=-]{0,511}$")
_BOOT = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_CODE = re.compile(r"^[A-Z][A-Z0-9_]{1,47}$")
_CONTEXT = re.compile(r"^wf-[a-z0-9-]{1,60}$")
_SHORT = 256


def _ts(value) -> bool:
    if not isinstance(value, str) or not _TS.match(value): return False
    try: datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError: return False
    return True


def _int(value, low: int = 0) -> bool:
    return type(value) is int and low <= value <= 2 ** 53 - 1


def _text(value, limit: int = _SHORT, optional: bool = False) -> bool:
    if value is None: return optional
    return isinstance(value, str) and 0 < len(value) <= limit and all(ord(c) >= 0x20 for c in value)


def _url(value, optional: bool = False) -> bool:
    if value is None: return optional
    return isinstance(value, str) and len(value) <= 512 and (value.startswith("https://") or
                                                             value.startswith("http://")) \
        and value == value.strip() and not value.endswith("/") and "#" not in value and "?" not in value


def _head(value) -> bool:
    return isinstance(value, dict) and set(value) == { "seq", "hash", "root" } and _int(value["seq"]) \
        and isinstance(value["hash"], str) and bool(_HEX.match(value["hash"])) \
        and isinstance(value["root"], str) and bool(_HEX.match(value["root"]))


def _policy_values(value: dict) -> bool:
    return _int(value.get("inactive_days"), 1) and value["inactive_days"] <= 3650 \
        and _int(value.get("attest_max_age"), 60) and value["attest_max_age"] <= 30 * 86400 \
        and _int(value.get("min_groups"), 1) and value["min_groups"] <= 64


def _genesis(body: dict) -> str | None:
    primary = body.get("primary")
    if not isinstance(primary, dict) or set(primary) != { "node", "key", "url" }: return "INVALID_PRIMARY"
    if not valid_ed25519(primary["key"]) or primary["node"] != fingerprint(primary["key"]): return "INVALID_PRIMARY"
    if primary["node"] != body.get("by") or not _url(primary["url"]): return "INVALID_PRIMARY"
    policy = body.get("policy")
    if not isinstance(policy, dict) or set(policy) != set(DEFAULT_POLICY) or not _policy_values(policy):
        return "INVALID_POLICY"
    if not _text(body.get("name"), 64): return "INVALID_NAME"
    if not _ts(body.get("created_at")): return "INVALID_TIMESTAMP"
    return None


def _node_statement(body: dict) -> str | None:
    if body.get("role") not in ROLES: return "INVALID_ROLE"
    if body["role"] == "peer" and body.get("url") is not None: return "INVALID_URL"
    if body["role"] != "peer" and not _url(body.get("url")): return "INVALID_URL"
    if not _text(body.get("software"), 128) or not _text(body.get("boot"), 64): return "INVALID_FIELD"
    if not isinstance(body.get("debug"), bool): return "INVALID_FIELD"
    operator = body.get("operator")
    if operator is not None:
        if body["role"] != "master" or not isinstance(operator, dict) \
                or not set(operator) <= { "name", "contact" } or not all(_text(v, 128) for v in operator.values()):
            return "INVALID_OPERATOR"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _join(body: dict) -> str | None:
    if body.get("role") not in ROLES: return "INVALID_ROLE"
    if body["role"] == "peer" and body.get("url") is not None: return "INVALID_URL"
    if body["role"] != "peer" and not _url(body.get("url")): return "INVALID_URL"
    if not isinstance(body.get("aud"), str) or not _NODE.match(body["aud"]): return "INVALID_AUDIENCE"
    if not isinstance(body.get("nonce"), str) or not _NONCE.match(body["nonce"]): return "INVALID_NONCE"
    if body["role"] == "app":
        if not isinstance(body.get("app"), str) or not _APP.match(body["app"]): return "INVALID_APP"
    elif body.get("app") is not None: return "INVALID_APP"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _member(body: dict) -> str | None:
    member = body.get("member")
    if not isinstance(member, dict) or set(member) != { "node", "key", "role", "url", "app" }: return "INVALID_MEMBER"
    if not valid_ed25519(member["key"]) or member["node"] != fingerprint(member["key"]): return "INVALID_MEMBER"
    if member["role"] not in ROLES: return "INVALID_ROLE"
    if member["role"] == "peer" and member["url"] is not None: return "INVALID_URL"
    if member["role"] != "peer" and not _url(member["url"]): return "INVALID_URL"
    if member["role"] == "app":
        if member["app"] != app_id(member["key"]): return "INVALID_APP"
    elif member["app"] is not None: return "INVALID_APP"
    if not isinstance(body.get("join"), str) or not _HEX.match(body["join"]): return "INVALID_JOIN"
    return None if _ts(body.get("admitted_at")) else "INVALID_TIMESTAMP"


def _policy(body: dict) -> str | None:
    if not _int(body.get("seq"), 1): return "INVALID_SEQ"
    if not isinstance(body.get("prev"), str) or not _HEX.match(body["prev"]): return "INVALID_PREV"
    if not _policy_values(body): return "INVALID_POLICY"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def reference_url(value) -> bool:
    return isinstance(value, str) and 12 <= len(value) <= 512 and (value.startswith("https://") or
                                                                    value.startswith("http://")) \
        and all(0x21 <= ord(char) <= 0x7E for char in value) and "#" not in value


def references_problem(value) -> str | None:
    if not isinstance(value, dict) or len(value) > MAX_REFERENCES: return "INVALID_REFERENCES"
    for key, url in value.items():
        if not isinstance(key, str) or not _ARTIFACT.fullmatch(key) or not reference_url(url):
            return "INVALID_REFERENCES"
    return None


def _policy_v2(body: dict) -> str | None:
    return _policy(body) or references_problem(body.get("references"))


def fallback_problem(value) -> str | None:
    if not isinstance(value, dict) or set(value) != set(FALLBACK_LIMITS): return "INVALID_FALLBACK"
    for key, (low, high) in FALLBACK_LIMITS.items():
        if not _int(value[key], low) or value[key] > high: return "INVALID_FALLBACK"
    return None


def _policy_v3(body: dict) -> str | None:
    return _policy_v2(body) or fallback_problem(body.get("fallback"))


def _round(value) -> bool:
    return isinstance(value, dict) and set(value) == { "anchor", "n" } and isinstance(value["anchor"], str) \
        and bool(_HEX.match(value["anchor"])) and _int(value["n"], 1) and value["n"] <= MAX_ROUNDS


def _nodes(value, limit: int) -> bool:
    return isinstance(value, list) and len(value) <= limit and all(valid_node(item) for item in value) \
        and value == sorted(set(value))


def _ids(value, low: int, high: int) -> bool:
    return isinstance(value, list) and low <= len(value) <= high \
        and all(isinstance(item, str) and bool(_HEX.match(item)) for item in value) and value == sorted(set(value))


def shaped(value) -> bool:
    return isinstance(value, dict) and set(value) == { "t", "body", "key", "sig" } and isinstance(value["t"], str) \
        and bool(_CONTEXT.match(value["t"])) and isinstance(value["body"], dict) and valid_ed25519(value["key"]) \
        and isinstance(value["sig"], str)


def signed_tick(obj, net: str | None = None) -> tuple[dict | None, str | None]:
    if not shaped(obj) or obj["t"] != TICK_CONTEXT: return None, "INVALID_TICK"
    body = obj["body"]
    if set(body) != { "by", "net", "to", "seq", "boot", "interval", "ts" } or body["to"] != "*": return None, "INVALID_TICK"
    if body["by"] != fingerprint(obj["key"]) or not valid_net(body["net"]) or not _int(body["seq"], 1):
        return None, "INVALID_TICK"
    if not isinstance(body["boot"], str) or not _BOOT.match(body["boot"]): return None, "INVALID_TICK"
    if not _int(body["interval"], 1) or body["interval"] > 3600 or not _ts(body["ts"]): return None, "INVALID_TICK"
    try: canonical(obj)
    except CanonicalError: return None, "INVALID_TICK"
    if not verify(obj["key"], TICK_CONTEXT, body, obj["sig"]): return None, "INVALID_TICK"
    if net is not None and body["net"] != net: return None, "NETWORK_MISMATCH"
    return body, None


def signed_by(obj) -> bool:
    if not shaped(obj): return False
    try: canonical(obj)
    except CanonicalError: return False
    return obj["body"].get("by") == fingerprint(obj["key"]) and verify(obj["key"], obj["t"], obj["body"], obj["sig"])


def _stats(body: dict) -> str | None:
    if not _round(body.get("round")): return "INVALID_ROUND"
    _, problem = signed_tick(body.get("last"), body.get("net"))
    if problem: return "INVALID_TICK"
    if object_id(body["last"]) != body["round"]["anchor"]: return "ANCHOR_MISMATCH"
    if not isinstance(body.get("policy"), str) or not _HEX.match(body["policy"]): return "INVALID_POLICY"
    roster = body.get("roster")
    if not isinstance(roster, dict) or set(roster) != { "size", "digest" } or not _int(roster["size"], 1) \
            or roster["size"] > MAX_ROSTER or not isinstance(roster["digest"], str) or not _HEX.match(roster["digest"]):
        return "INVALID_ROSTER"
    stats = body.get("stats")
    if not isinstance(stats, dict) or set(stats) != set(STATS_FIELDS): return "INVALID_STATS"
    if not all(_int(stats[key]) and stats[key] <= 10 ** 6 for key in ("peers", "apps")): return "INVALID_STATS"
    if not all(stats[key] is None or (_int(stats[key]) and stats[key] <= 100) for key in ("cpu", "ram")):
        return "INVALID_STATS"
    if not _int(stats["uptime"]) or not isinstance(stats["available"], bool): return "INVALID_STATS"
    if not _nodes(body.get("excluded"), MAX_ROUNDS): return "INVALID_EXCLUDED"
    if not _ts(body.get("detected_at")): return "INVALID_TIMESTAMP"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _claim(body: dict) -> str | None:
    if not _round(body.get("round")): return "INVALID_ROUND"
    if not isinstance(body.get("policy"), str) or not _HEX.match(body["policy"]): return "INVALID_POLICY"
    if not _ids(body.get("statements"), 1, MAX_RECORDS): return "INVALID_STATEMENTS"
    if not _nodes(body.get("excluded"), MAX_ROUNDS): return "INVALID_EXCLUDED"
    if not _int(body.get("score")) or body["score"] > 1000: return "INVALID_SCORE"
    if not _int(body.get("interval"), 1) or body["interval"] > 3600: return "INVALID_INTERVAL"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _incident(body: dict) -> str | None:
    kind = body.get("kind")
    if kind not in INCIDENT_KINDS: return "INVALID_KIND"
    if not _round(body.get("round")): return "INVALID_ROUND"
    if not valid_node(body.get("subject")): return "INVALID_SUBJECT"
    if body.get("claim") is not None and (not isinstance(body["claim"], str) or not _HEX.match(body["claim"])):
        return "INVALID_CLAIM"
    reason = body.get("reason")
    if not isinstance(reason, str) or not _CODE.match(reason): return "INVALID_REASON"
    if body.get("evidence") is not None and not shaped(body["evidence"]): return "INVALID_EVIDENCE"
    if kind == "rejected" and reason not in REJECT_REASONS: return "INVALID_REASON"
    if kind == "returned" and (reason != "PRIMARY_TICK" or body.get("evidence") is None): return "INVALID_REASON"
    if kind == "stepped-down" and (reason not in STEP_DOWN_REASONS or body["subject"] != body.get("by")):
        return "INVALID_REASON"
    if kind == "withheld" and reason != "RECORDS_WITHHELD": return "INVALID_REASON"
    if not _ts(body.get("detected_at")): return "INVALID_TIMESTAMP"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _request(body: dict) -> str | None:
    if not isinstance(body.get("aud"), str) or not _NODE.match(body["aud"]): return "INVALID_AUDIENCE"
    if body.get("method") not in ("GET", "POST"): return "INVALID_METHOD"
    if not isinstance(body.get("path"), str) or not _PATH.match(body["path"]): return "INVALID_PATH"
    if not isinstance(body.get("digest"), str) or not _HEX.match(body["digest"]): return "INVALID_DIGEST"
    if not isinstance(body.get("nonce"), str) or not _NONCE.match(body["nonce"]): return "INVALID_NONCE"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _app_head(body: dict) -> str | None:
    if not isinstance(body.get("app"), str) or not _APP.match(body["app"]): return "INVALID_APP"
    if not _head({ key: body.get(key) for key in ("seq", "hash", "root") }): return "INVALID_HEAD"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _seen(body: dict) -> str | None:
    if not isinstance(body.get("app"), str) or not _APP.match(body["app"]): return "INVALID_APP"
    if not isinstance(body.get("request"), str) or not _HEX.match(body["request"]): return "INVALID_REQUEST"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _attest(body: dict) -> str | None:
    if not isinstance(body.get("app"), str) or not _APP.match(body["app"]): return "INVALID_APP"
    if body.get("kind") not in ("head", "artifact"): return "INVALID_KIND"
    if not _head(body.get("head")): return "INVALID_HEAD"
    if body.get("via") not in ("origin", "master"): return "INVALID_VIA"
    if not _ts(body.get("observed_at")): return "INVALID_TIMESTAMP"
    if body["kind"] == "head":
        checks = body.get("checks")
        if not isinstance(checks, dict) or set(checks) != { "chain", "consistency" }: return "INVALID_CHECKS"
        if checks["chain"] not in ("verified", "failed") or checks["consistency"] not in ("first", "proven", "failed"):
            return "INVALID_CHECKS"
        return None if body.get("artifact") is None else "UNEXPECTED_FIELDS"
    return _artifact(body, { "id", "url", "claimed", "observed", "reference", "status" })


def _attest_v2(body: dict) -> str | None:
    if not isinstance(body.get("app"), str) or not _APP.match(body["app"]): return "INVALID_APP"
    if body.get("kind") != "artifact": return "INVALID_KIND"
    if not _head(body.get("head")): return "INVALID_HEAD"
    if body.get("via") not in ("origin", "master"): return "INVALID_VIA"
    if not _ts(body.get("observed_at")): return "INVALID_TIMESTAMP"
    problem = _artifact(body, { "id", "url", "claimed", "observed", "reference", "status", "policy" })
    if problem: return problem
    artifact = body["artifact"]
    if artifact["policy"] is None:
        if artifact["status"] in REFERENCE_STATUSES or artifact["reference"] is not None: return "INVALID_ARTIFACT"
    elif not isinstance(artifact["policy"], str) or not _HEX.fullmatch(artifact["policy"]): return "INVALID_ARTIFACT"
    return None


def _artifact(body: dict, keys: set) -> str | None:
    artifact = body.get("artifact")
    if not isinstance(artifact, dict) or set(artifact) != keys: return "INVALID_ARTIFACT"
    if not isinstance(artifact["id"], str) or not _ARTIFACT.match(artifact["id"]): return "INVALID_ARTIFACT"
    if artifact["status"] not in OBSERVATION_STATUSES: return "INVALID_ARTIFACT"
    for key in ("claimed", "observed", "reference"):
        value = artifact[key]
        if value is not None and (not isinstance(value, str) or not re.match(r"^[0-9a-f]{64,128}$", value)):
            return "INVALID_ARTIFACT"
    if artifact["url"] is not None and (not isinstance(artifact["url"], str) or not artifact["url"].startswith("/")
                                        or len(artifact["url"]) > 512):
        return "INVALID_ARTIFACT"
    return None if body.get("checks") is None else "UNEXPECTED_FIELDS"


def _rotate(body: dict) -> str | None:
    if not isinstance(body.get("app"), str) or not _APP.match(body["app"]): return "INVALID_APP"
    if not _int(body.get("seq"), 1): return "INVALID_SEQ"
    if not valid_ed25519(body.get("new_key")): return "INVALID_KEY"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _revoke(body: dict) -> str | None:
    if not isinstance(body.get("subject"), str) or not _NODE.match(body["subject"]): return "INVALID_SUBJECT"
    if not _text(body.get("reason"), 128): return "INVALID_REASON"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _event(body: dict) -> str | None:
    if not isinstance(body.get("app"), str) or not _APP.match(body["app"]): return "INVALID_APP"
    ns = body.get("ns")
    if not isinstance(ns, str) or not _NS.match(ns): return "INVALID_NAMESPACE"
    kind = body.get("type")
    if not isinstance(kind, str) or ":" not in kind or kind.split(":", 1)[0] != ns or not _NAME.match(kind.split(":", 1)[1]):
        return "INVALID_TYPE"
    if not isinstance(body.get("commit"), str) or not _HEX.match(body["commit"]): return "INVALID_COMMIT"
    if body.get("key") is not None and (not isinstance(body["key"], str) or not _STATE_KEY.match(body["key"])):
        return "INVALID_STATE_KEY"
    if not isinstance(body.get("nonce"), str) or not _NONCE.match(body["nonce"]): return "INVALID_NONCE"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _block(body: dict) -> str | None:
    if not _int(body.get("height"), 1): return "INVALID_HEIGHT"
    if not isinstance(body.get("prev"), str) or not _HEX.match(body["prev"]): return "INVALID_PREV"
    if not isinstance(body.get("root"), str) or not _HEX.match(body["root"]): return "INVALID_ROOT"
    events = body.get("events")
    if not isinstance(events, list) or not 1 <= len(events) <= 256 \
            or not all(isinstance(item, str) and _HEX.match(item) for item in events) or len(set(events)) != len(events):
        return "INVALID_EVENTS"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _block_v2(body: dict) -> str | None:
    if not _int(body.get("height"), 1): return "INVALID_HEIGHT"
    if not isinstance(body.get("prev"), str) or not _HEX.match(body["prev"]): return "INVALID_PREV"
    if not isinstance(body.get("root"), str) or not _HEX.match(body["root"]): return "INVALID_ROOT"
    events = body.get("events")
    if not isinstance(events, list) or len(events) > 256 \
            or not all(isinstance(item, str) and _HEX.match(item) for item in events) or len(set(events)) != len(events):
        return "INVALID_EVENTS"
    if not _ids(body.get("records"), 0, MAX_RECORDS): return "INVALID_RECORDS"
    if not events and not body["records"]: return "INVALID_EVENTS"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _witness(body: dict) -> str | None:
    if not _int(body.get("height"), 1): return "INVALID_HEIGHT"
    for key in ("block", "root"):
        if not isinstance(body.get(key), str) or not _HEX.match(body[key]): return f"INVALID_{key.upper()}"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


def _operator(body: dict) -> str | None:
    if not _int(body.get("seq"), 1): return "INVALID_SEQ"
    if not isinstance(body.get("prev"), str) or not _HEX.match(body["prev"]): return "INVALID_PREV"
    if (body["seq"] == 1) != (body["prev"] == ZERO): return "INVALID_PREV"
    if not _url(body.get("url")): return "INVALID_URL"
    if not isinstance(body.get("imprint"), str) or not _HEX.match(body["imprint"]): return "INVALID_IMPRINT"
    operator = body.get("operator")
    if not isinstance(operator, dict) or set(operator) != { "name", "form", "country", "ids" }: return "INVALID_OPERATOR"
    if not _text(operator["name"], 128) or operator["form"] not in OPERATOR_FORMS: return "INVALID_OPERATOR"
    if not isinstance(operator["country"], str) or not _COUNTRY.match(operator["country"]): return "INVALID_OPERATOR"
    ids = operator["ids"]
    if not isinstance(ids, list) or len(ids) > OPERATOR_MAX_IDS: return "INVALID_OPERATOR"
    for item in ids:
        if not isinstance(item, dict) or item.get("scheme") not in OPERATOR_SCHEMES \
                or set(item) != OPERATOR_SCHEMES[item["scheme"]]:
            return "INVALID_OPERATOR_ID"
        if not _text(item["number"], 64): return "INVALID_OPERATOR_ID"
        if item["scheme"] == "register" and (not isinstance(item["country"], str) or not _COUNTRY.match(item["country"])
                                             or not _text(item["authority"], 128) or not _text(item["type"], 16)):
            return "INVALID_OPERATOR_ID"
    return None if _ts(body.get("ts")) else "INVALID_TIMESTAMP"


_SCHEMAS = {
    GENESIS_CONTEXT: ({ "by", "name", "primary", "policy", "created_at" }, set(), _genesis),
    NODE_CONTEXT: ({ "by", "net", "role", "url", "software", "boot", "debug", "ts" }, { "operator" }, _node_statement),
    JOIN_CONTEXT: ({ "by", "net", "role", "url", "aud", "nonce", "app", "ts" }, set(), _join),
    MEMBER_CONTEXT: ({ "by", "net", "member", "join", "admitted_at" }, set(), _member),
    POLICY_CONTEXT: ({ "by", "net", "seq", "prev", "inactive_days", "attest_max_age", "min_groups", "ts" }, set(),
                     _policy),
    REQUEST_CONTEXT: ({ "by", "net", "aud", "method", "path", "digest", "nonce", "ts" }, set(), _request),
    APP_HEAD_CONTEXT: ({ "by", "net", "app", "seq", "hash", "root", "ts" }, set(), _app_head),
    SEEN_CONTEXT: ({ "by", "net", "app", "request", "ts" }, set(), _seen),
    ATTEST_CONTEXT: ({ "by", "net", "app", "kind", "head", "via", "observed_at" }, { "checks", "artifact" }, _attest),
    ROTATE_CONTEXT: ({ "by", "net", "app", "seq", "new_key", "ts" }, set(), _rotate),
    REVOKE_CONTEXT: ({ "by", "net", "subject", "reason", "ts" }, set(), _revoke),
    EVENT_CONTEXT: ({ "by", "net", "app", "ns", "type", "commit", "nonce", "ts" }, { "key" }, _event),
    BLOCK_CONTEXT: ({ "by", "net", "height", "prev", "root", "events", "ts" }, set(), _block),
    WITNESS_CONTEXT: ({ "by", "net", "height", "block", "root", "ts" }, set(), _witness),
    OPERATOR_CONTEXT: ({ "by", "net", "seq", "prev", "url", "operator", "imprint", "ts" }, set(), _operator),
    POLICY_V2_CONTEXT: ({ "by", "net", "seq", "prev", "inactive_days", "attest_max_age", "min_groups", "references",
                          "ts" }, set(), _policy_v2),
    ATTEST_V2_CONTEXT: ({ "by", "net", "app", "kind", "head", "via", "observed_at", "artifact" }, set(), _attest_v2),
    POLICY_V3_CONTEXT: ({ "by", "net", "seq", "prev", "inactive_days", "attest_max_age", "min_groups", "references",
                          "fallback", "ts" }, set(), _policy_v3),
    STATS_CONTEXT: ({ "by", "net", "round", "last", "policy", "roster", "stats", "excluded", "detected_at", "ts" },
                    set(), _stats),
    FALLBACK_CONTEXT: ({ "by", "net", "round", "policy", "statements", "excluded", "score", "interval", "ts" }, set(),
                       _claim),
    INCIDENT_CONTEXT: ({ "by", "net", "kind", "round", "subject", "claim", "reason", "evidence", "detected_at", "ts" },
                       set(), _incident),
    BLOCK_V2_CONTEXT: ({ "by", "net", "height", "prev", "root", "events", "records", "ts" }, set(), _block_v2)
}

TYPES = tuple(_SCHEMAS)


def now_ts(moment: datetime | None = None) -> str:
    return (moment or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: str) -> datetime:
    if not _ts(value): raise ValueError("INVALID_TIMESTAMP")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def network_id(genesis_body: dict) -> str:
    raw = GENESIS_CONTEXT.encode("utf-8") + b"\n" + canonical(genesis_body)
    return "n1." + b64encode(hashlib.sha256(raw).digest()[:16])


def app_id(public_key: str) -> str:
    raw = b"wf-net-app-v1\n" + b64decode(public_key)
    return "app1." + b64encode(hashlib.sha256(raw).digest()[:16])


def object_id(obj: dict) -> str:
    return sha256_hex(canonical(obj))


def valid_net(value) -> bool:
    return isinstance(value, str) and bool(_NET.match(value))


def valid_app(value) -> bool:
    return isinstance(value, str) and bool(_APP.match(value))


def valid_node(value) -> bool:
    return isinstance(value, str) and bool(_NODE.match(value))


def sign(signer, context: str, body: dict) -> dict:
    if context not in _SCHEMAS: raise ValueError("UNKNOWN_TYPE")
    body = dict(body, by=signer.fingerprint)
    return { "t": context, "body": body, "key": signer.public_key, "sig": signer.sign(context, body) }


def check(obj, types: tuple | None = None, net: str | None = None) -> tuple[dict | None, str | None]:
    if not isinstance(obj, dict) or set(obj) != { "t", "body", "key", "sig" }: return None, "INVALID_OBJECT"
    context = obj["t"]
    if context not in _SCHEMAS: return None, "UNKNOWN_TYPE"
    if types is not None and context not in types: return None, "UNEXPECTED_TYPE"
    body, key = obj["body"], obj["key"]
    if not isinstance(body, dict) or not isinstance(obj["sig"], str): return None, "INVALID_OBJECT"
    try: size = len(canonical(obj))
    except CanonicalError: return None, "NOT_CANONICAL"
    if size > (MAX_EVENT_BYTES if context == EVENT_CONTEXT else MAX_OBJECT_BYTES): return None, "TOO_LARGE"
    if not valid_ed25519(key): return None, "INVALID_KEY"
    if body.get("by") != fingerprint(key): return None, "SIGNER_MISMATCH"
    required, optional, validate = _SCHEMAS[context]
    if not required <= set(body) or not set(body) <= required | optional: return None, "UNEXPECTED_FIELDS"
    if context == GENESIS_CONTEXT:
        if "net" in body: return None, "UNEXPECTED_FIELDS"
    elif context in (JOIN_CONTEXT, NODE_CONTEXT):
        if body["net"] is not None and not valid_net(body["net"]): return None, "INVALID_NETWORK"
    elif not valid_net(body.get("net")): return None, "INVALID_NETWORK"
    problem = validate(body)
    if problem: return None, problem
    if not verify(key, context, body, obj["sig"]): return None, "INVALID_SIGNATURE"
    if net is not None and context != GENESIS_CONTEXT:
        nullable = context in (JOIN_CONTEXT, NODE_CONTEXT)
        if body["net"] != net and not (nullable and body["net"] is None): return None, "NETWORK_MISMATCH"
    return body, None


def check_request(obj, aud: str, method: str, path: str, raw: bytes, now: datetime, net: str | None = None,
                  used=None) -> tuple[dict | None, str | None]:
    body, problem = check(obj, (REQUEST_CONTEXT,), net)
    if problem: return None, problem
    if body["aud"] != aud: return None, "WRONG_AUDIENCE"
    if body["method"] != method or body["path"] != path: return None, "REQUEST_MISMATCH"
    if body["digest"] != hashlib.sha256(raw).hexdigest(): return None, "DIGEST_MISMATCH"
    if abs((now - parse_ts(body["ts"])).total_seconds()) > CLOCK_SKEW: return None, "STALE_REQUEST"
    if used is not None and used(body["by"], body["nonce"]): return None, "REPLAYED"
    return body, None


def request_header(signer, net: str, aud: str, method: str, path: str, raw: bytes, nonce: str,
                   ts: str | None = None) -> str:
    obj = sign(signer, REQUEST_CONTEXT, {
        "net": net, "aud": aud, "method": method, "path": path, "digest": hashlib.sha256(raw).hexdigest(),
        "nonce": nonce, "ts": ts or now_ts()
    })
    return b64encode(canonical(obj))


def read_header(value: str):
    from wf_peering.protocol.canonical import strict_loads
    if not isinstance(value, str) or len(value) > 8192: raise CanonicalError("TOO_LARGE")
    try: raw = b64decode(value)
    except ValueError as exc: raise CanonicalError("NOT_CANONICAL") from exc
    return strict_loads(raw, MAX_OBJECT_BYTES)


def genesis_of(obj) -> tuple[dict | None, str | None, str | None]:
    body, problem = check(obj, (GENESIS_CONTEXT,))
    if problem: return None, None, problem
    if obj["key"] != body["primary"]["key"]: return None, None, "INVALID_PRIMARY"
    return body, network_id(body), None


def membership(genesis: dict, admissions: list, revocations: list | None = None) -> Membership:
    net = network_id(genesis)
    primary = genesis["primary"]
    state = Membership(net, primary["node"])
    state.members[primary["node"]] = Member(primary["node"], primary["key"], "master", primary["url"], None,
                                            None, genesis["created_at"], None)
    for item in revocations or []:
        body, problem = check(item, (REVOKE_CONTEXT,), net)
        if problem or body["by"] != primary["node"] or item["key"] != primary["key"]:
            state.rejected.append({ "id": _safe_id(item), "reason": problem or "ROLE_NOT_ALLOWED" })
            continue
        if body["subject"] == primary["node"]: continue
        known = state.revoked.get(body["subject"])
        if known is None or body["ts"] < known: state.revoked[body["subject"]] = body["ts"]

    candidates = []
    for item in admissions:
        body, problem = check(item, (MEMBER_CONTEXT,), net)
        if problem:
            state.rejected.append({ "id": _safe_id(item), "reason": problem })
            continue
        candidates.append((body["admitted_at"], object_id(item), body, item))
    candidates.sort(key=lambda row: (row[0], row[1]))

    for _ in range(MAX_CHAIN_DEPTH):
        progressed = False
        for admitted_at, identifier, body, item in candidates:
            member = body["member"]
            if member["node"] in state.members: continue
            admitter = state.members.get(body["by"])
            if admitter is None: continue
            if admitter.role != "master" or admitter.key != item["key"]:
                state.rejected.append({ "id": identifier, "reason": "ROLE_NOT_ALLOWED" })
                continue
            revoked = state.revoked.get(admitter.node)
            if revoked is not None and admitted_at >= revoked:
                state.rejected.append({ "id": identifier, "reason": "ADMITTER_REVOKED" })
                continue
            state.members[member["node"]] = Member(member["node"], member["key"], member["role"], member["url"],
                                                   member["app"], body["by"], admitted_at, identifier)
            progressed = True
        if not progressed: break
    for admitted_at, identifier, body, item in candidates:
        node = body["member"]["node"]
        known = state.members.get(node)
        if known is None:
            if not any(entry["id"] == identifier for entry in state.rejected):
                state.rejected.append({ "id": identifier, "reason": "MEMBER_INVALID" })
        elif known.admission not in (None, identifier) and known.role != body["member"]["role"]:
            state.conflicts.append({ "kind": "admission-role", "node": node, "objects": [known.admission, identifier] })
    for node, since in state.revoked.items():
        if node in state.members: state.members[node].revoked_at = since
    return state


def policy(genesis: dict, objects: list) -> tuple[dict, list, list]:
    current, conflicts, rejected, _ = policy_chain(genesis, objects)
    return current, conflicts, rejected


def policy_chain(genesis: dict, objects: list) -> tuple[dict, list, list, dict]:
    net = network_id(genesis)
    primary = genesis["primary"]
    current = dict(genesis["policy"], seq=0, id=None, ts=genesis["created_at"], references=None, fallback=None)
    by_seq: dict[int, list] = {}
    rejected = []
    for item in objects:
        body, problem = check(item, POLICY_CONTEXTS, net)
        if problem:
            rejected.append({ "id": _safe_id(item), "reason": problem })
            continue
        if body["by"] != primary["node"] or item["key"] != primary["key"]:
            rejected.append({ "id": object_id(item), "reason": "ROLE_NOT_ALLOWED" })
            continue
        by_seq.setdefault(body["seq"], []).append((object_id(item), body))
    conflicts = []
    links = {}
    seq = 1
    while seq in by_seq:
        options = { identifier: body for identifier, body in by_seq[seq] }
        expected = current["id"] or ZERO
        linked = { identifier: body for identifier, body in options.items() if body["prev"] == expected }
        if len(options) > 1:
            conflicts.append({ "kind": "policy-equivocation", "seq": seq, "objects": sorted(options) })
            break
        if not linked: break
        identifier, body = next(iter(linked.items()))
        references = dict(body["references"]) if "references" in body else None
        current = { key: body[key] for key in DEFAULT_POLICY } | { "seq": seq, "id": identifier, "ts": body["ts"],
                                                                   "references": references,
                                                                   "fallback": body.get("fallback") }
        if references is not None: links[identifier] = seq
        seq += 1
    return current, conflicts, rejected, links


def app_keys(admission: dict, rotations: list) -> AppKeys:
    member = admission["member"]
    state = AppKeys(member["app"], member["key"], [member["key"]])
    by_seq: dict[int, dict] = {}
    for item in rotations:
        body, problem = check(item, (ROTATE_CONTEXT,), admission["net"])
        if problem or body["app"] != state.app:
            state.rejected.append({ "id": _safe_id(item), "reason": problem or "APP_MISMATCH" })
            continue
        identifier = object_id(item)
        known = by_seq.get(body["seq"])
        if known is not None and known["id"] != identifier:
            state.conflicts.append({ "kind": "rotation-equivocation", "seq": body["seq"],
                                     "objects": sorted([known["id"], identifier]) })
            continue
        by_seq[body["seq"]] = { "id": identifier, "body": body, "key": item["key"] }
    seq = 1
    while seq in by_seq and not state.conflicts:
        rotation = by_seq[seq]
        if rotation["key"] != state.key:
            state.rejected.append({ "id": rotation["id"], "reason": "ROTATION_NOT_BY_CURRENT_KEY" })
            break
        state.key = rotation["body"]["new_key"]
        state.keys.append(state.key)
        state.seq = seq
        seq += 1
    return state


def _safe_id(item) -> str | None:
    try: return object_id(item)
    except (CanonicalError, TypeError): return None


@dataclass
class Member:
    node: str
    key: str
    role: str
    url: str | None
    app: str | None
    admitted_by: str | None
    admitted_at: str
    admission: str | None
    revoked_at: str | None = None

    def active_at(self, ts: str) -> bool:
        return self.revoked_at is None or ts < self.revoked_at

    def to_dict(self) -> dict:
        return { "node": self.node, "key": self.key, "role": self.role, "url": self.url, "app": self.app,
                 "admitted_by": self.admitted_by, "admitted_at": self.admitted_at, "admission": self.admission,
                 "revoked_at": self.revoked_at }


@dataclass
class Membership:
    net: str
    primary: str
    members: dict = field(default_factory=dict)
    revoked: dict = field(default_factory=dict)
    rejected: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)

    def get(self, node: str) -> Member | None:
        return self.members.get(node)

    def app(self, identifier: str) -> Member | None:
        return next((member for member in self.members.values() if member.role == "app" and member.app == identifier),
                    None)

    def masters(self) -> list[Member]:
        return [member for member in self.members.values() if member.role == "master"]


@dataclass
class AppKeys:
    app: str
    key: str
    keys: list
    seq: int = 0
    rejected: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)
