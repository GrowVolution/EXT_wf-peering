from datetime import datetime
import re

from wf_peering.exceptions import CanonicalError
from wf_peering.protocol import network
from wf_peering.protocol.canonical import canonical
from wf_peering.protocol.signing import fingerprint, valid_ed25519, verify

HELLO_CONTEXT = "wf-net-hello-v1"
TICK_CONTEXT = "wf-net-tick-v1"
ACK_CONTEXT = "wf-net-ack-v1"
LOAD_CONTEXT = "wf-net-load-v1"
REDIRECT_CONTEXT = "wf-net-redirect-v1"
WORK_CONTEXT = "wf-net-work-v1"
RESULT_CONTEXT = "wf-net-result-v1"
FALLBACK_TICK_CONTEXT = "wf-net-fallback-tick-v1"

EVERYONE = "*"
MASTERS = "masters"
FRESHNESS = 120
MAX_HOPS = 16
MAX_MESSAGE_BYTES = 16 * 1024
MAX_WORK_BYTES = 192 * 1024
MAX_WORK_EVENTS = 64
MAX_FRAME_MESSAGES = 64
MAX_FRAME_OBJECTS = 64
ROLES = ("master", "peer", "app")
REDIRECT_REASONS = ("distance", "occupancy")
LOAD_REASONS = ("cpu", "ram", "cpu+ram", "recovered")
SIGNERS = {
    HELLO_CONTEXT: ("master", "peer", "app"),
    TICK_CONTEXT: ("primary",),
    ACK_CONTEXT: ("master", "peer", "app"),
    LOAD_CONTEXT: ("master",),
    REDIRECT_CONTEXT: ("master",),
    WORK_CONTEXT: ("primary",),
    RESULT_CONTEXT: ("master", "peer"),
    FALLBACK_TICK_CONTEXT: ("master",)
}

_HEX = re.compile(r"^[0-9a-f]{64}$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_BOOT = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_REASON = re.compile(r"^[A-Z][A-Z0-9_]{1,47}$")
_COUNTS = ("app", "master", "peer")
_STATE = {
    "master": { "available", "cpu", "ram", "location", "counts", "height", "objects" },
    "peer": { "cursor", "height" },
    "app": { "head" }
}


def _int(value, low: int = 0, high: int = 2 ** 53 - 1) -> bool:
    return type(value) is int and low <= value <= high


def _target(value) -> bool:
    return value in (EVERYONE, MASTERS) or network.valid_node(value)


def _percent(value) -> bool:
    return value is None or _int(value, 0, 100)


def valid_location(value) -> bool:
    if value is None: return True
    if not isinstance(value, dict) or set(value) != { "lat", "lon", "country" }: return False
    if not _int(value["lat"], -900, 900) or not _int(value["lon"], -1800, 1800): return False
    return value["country"] is None or (isinstance(value["country"], str) and bool(_COUNTRY.match(value["country"])))


def _counts(value) -> bool:
    return isinstance(value, dict) and set(value) == set(_COUNTS) and all(_int(value[key], 0, 10 ** 6)
                                                                          for key in _COUNTS)


def _state(role: str, value) -> bool:
    if not isinstance(value, dict) or not set(value) <= _STATE[role]: return False
    if role == "master":
        if set(value) != _STATE["master"]: return False
        return isinstance(value["available"], bool) and _percent(value["cpu"]) and _percent(value["ram"]) \
            and valid_location(value["location"]) and _counts(value["counts"]) and _int(value["height"]) \
            and _int(value["objects"])
    if role == "peer":
        return all(_int(value.get(key, 0)) for key in ("cursor", "height"))
    head = value.get("head")
    return head is None or (isinstance(head, dict) and network.check(head, (network.APP_HEAD_CONTEXT,))[1] is None)


def _fallback_tick(body: dict) -> str | None:
    if body.get("to") != EVERYONE: return "INVALID_TARGET"
    if not _int(body.get("seq"), 1): return "INVALID_SEQ"
    if not isinstance(body.get("boot"), str) or not _BOOT.match(body["boot"]): return "INVALID_BOOT"
    if not _int(body.get("interval"), 1, 3600): return "INVALID_INTERVAL"
    election = body.get("round")
    if not isinstance(election, dict) or set(election) != { "anchor", "n" } or not isinstance(election["anchor"], str) \
            or not _HEX.match(election["anchor"]) or not _int(election["n"], 1, network.MAX_ROUNDS):
        return "INVALID_ROUND"
    for key in ("claim", "policy"):
        if not isinstance(body.get(key), str) or not _HEX.match(body[key]): return f"INVALID_{key.upper()}"
    return None


def _hello(body: dict) -> str | None:
    if not network.valid_node(body.get("to")): return "INVALID_TARGET"
    if body.get("role") not in ROLES: return "INVALID_ROLE"
    if not isinstance(body.get("nonce"), str) or not _NONCE.match(body["nonce"]): return "INVALID_NONCE"
    if not isinstance(body.get("boot"), str) or not _BOOT.match(body["boot"]): return "INVALID_BOOT"
    if not valid_location(body.get("location")): return "INVALID_LOCATION"
    name = body.get("name")
    if name is not None and (body["role"] != "app" or not isinstance(name, str) or not 0 < len(name) <= 128):
        return "INVALID_NAME"
    return None


def _tick(body: dict) -> str | None:
    if body.get("to") != EVERYONE: return "INVALID_TARGET"
    if not _int(body.get("seq"), 1): return "INVALID_SEQ"
    if not isinstance(body.get("boot"), str) or not _BOOT.match(body["boot"]): return "INVALID_BOOT"
    if not _int(body.get("interval"), 1, 3600): return "INVALID_INTERVAL"
    return None


def _ack(body: dict) -> str | None:
    if body.get("role") not in ROLES: return "INVALID_ROLE"
    if body["role"] == "master" and body.get("to") != MASTERS: return "INVALID_TARGET"
    if body["role"] != "master" and not network.valid_node(body.get("to")): return "INVALID_TARGET"
    if not isinstance(body.get("tick"), str) or not _HEX.match(body["tick"]): return "INVALID_TICK"
    if not _int(body.get("seq"), 1): return "INVALID_SEQ"
    if body.get("upstream") is not None and not network.valid_node(body["upstream"]): return "INVALID_UPSTREAM"
    return None if _state(body["role"], body.get("state")) else "INVALID_STATE"


def _load(body: dict) -> str | None:
    if body.get("to") != MASTERS: return "INVALID_TARGET"
    if not isinstance(body.get("available"), bool): return "INVALID_AVAILABILITY"
    if body.get("reason") not in LOAD_REASONS: return "INVALID_REASON"
    if (body["reason"] == "recovered") != body["available"]: return "INVALID_REASON"
    if not _percent(body.get("cpu")) or not _percent(body.get("ram")): return "INVALID_LOAD"
    if not _int(body.get("seq"), 1): return "INVALID_SEQ"
    if not isinstance(body.get("boot"), str) or not _BOOT.match(body["boot"]): return "INVALID_BOOT"
    return None


def _redirect(body: dict) -> str | None:
    if not network.valid_node(body.get("to")): return "INVALID_TARGET"
    target = body.get("target")
    if not isinstance(target, dict) or set(target) != { "node", "url" } or not network.valid_node(target["node"]) \
            or not isinstance(target["url"], str) or not target["url"].startswith(("https://", "http://")) \
            or len(target["url"]) > 512:
        return "INVALID_REDIRECT"
    if target["node"] in (body["to"], body["by"]): return "INVALID_REDIRECT"
    if body.get("reason") not in REDIRECT_REASONS: return "INVALID_REASON"
    if not isinstance(body.get("nonce"), str) or not _NONCE.match(body["nonce"]): return "INVALID_NONCE"
    return None


def _work(body: dict) -> str | None:
    if not network.valid_node(body.get("to")): return "INVALID_TARGET"
    if not isinstance(body.get("job"), str) or not _HEX.match(body["job"]): return "INVALID_JOB"
    if not _int(body.get("height"), 1): return "INVALID_HEIGHT"
    if not isinstance(body.get("prev"), str) or not _HEX.match(body["prev"]): return "INVALID_PREV"
    events = body.get("events")
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_WORK_EVENTS \
            or not all(isinstance(item, dict) for item in events):
        return "INVALID_EVENTS"
    return None if body["job"] == job_id(body["net"], body["height"], body["prev"], events) else "JOB_MISMATCH"


def _result(body: dict) -> str | None:
    if not network.valid_node(body.get("to")): return "INVALID_TARGET"
    if not isinstance(body.get("job"), str) or not _HEX.match(body["job"]): return "INVALID_JOB"
    if not isinstance(body.get("root"), str) or not _HEX.match(body["root"]): return "INVALID_ROOT"
    verdicts = body.get("verdicts")
    if not isinstance(verdicts, list) or not 1 <= len(verdicts) <= MAX_WORK_EVENTS: return "INVALID_VERDICTS"
    for item in verdicts:
        if not isinstance(item, dict) or set(item) != { "event", "ok", "reason" }: return "INVALID_VERDICTS"
        if not isinstance(item["event"], str) or not _HEX.match(item["event"]): return "INVALID_VERDICTS"
        if not isinstance(item["ok"], bool): return "INVALID_VERDICTS"
        if item["ok"] != (item["reason"] is None): return "INVALID_VERDICTS"
        if item["reason"] is not None and (not isinstance(item["reason"], str) or not _REASON.match(item["reason"])):
            return "INVALID_VERDICTS"
    return None


_SCHEMAS = {
    HELLO_CONTEXT: ({ "by", "net", "to", "role", "nonce", "boot", "location", "ts" }, { "name" }, _hello),
    TICK_CONTEXT: ({ "by", "net", "to", "seq", "boot", "interval", "ts" }, set(), _tick),
    ACK_CONTEXT: ({ "by", "net", "to", "tick", "seq", "role", "upstream", "state", "ts" }, set(), _ack),
    LOAD_CONTEXT: ({ "by", "net", "to", "available", "reason", "cpu", "ram", "seq", "boot", "ts" }, set(), _load),
    REDIRECT_CONTEXT: ({ "by", "net", "to", "target", "reason", "nonce", "ts" }, set(), _redirect),
    WORK_CONTEXT: ({ "by", "net", "to", "job", "height", "prev", "events", "ts" }, set(), _work),
    RESULT_CONTEXT: ({ "by", "net", "to", "job", "root", "verdicts", "ts" }, set(), _result),
    FALLBACK_TICK_CONTEXT: ({ "by", "net", "to", "seq", "boot", "interval", "round", "claim", "policy", "ts" }, set(),
                            _fallback_tick)
}

TYPES = tuple(_SCHEMAS)


def job_id(net: str, height: int, prev: str, events: list) -> str:
    return network.object_id({ "t": WORK_CONTEXT, "net": net, "height": height, "prev": prev,
                               "events": [network.object_id(item) for item in events] })


def sign(signer, context: str, body: dict) -> dict:
    if context not in _SCHEMAS: raise ValueError("UNKNOWN_TYPE")
    body = dict(body, by=signer.fingerprint)
    return { "t": context, "body": body, "key": signer.public_key, "sig": signer.sign(context, body) }


def message_id(obj: dict) -> str:
    return network.object_id(obj)


def check(obj, net: str, now: datetime, types: tuple | None = None) -> tuple[dict | None, str | None]:
    if not isinstance(obj, dict) or set(obj) != { "t", "body", "key", "sig" }: return None, "INVALID_OBJECT"
    context = obj["t"]
    if context not in _SCHEMAS: return None, "UNKNOWN_TYPE"
    if types is not None and context not in types: return None, "UNEXPECTED_TYPE"
    body, key = obj["body"], obj["key"]
    if not isinstance(body, dict) or not isinstance(obj["sig"], str): return None, "INVALID_OBJECT"
    try: size = len(canonical(obj))
    except CanonicalError: return None, "NOT_CANONICAL"
    if size > (MAX_WORK_BYTES if context == WORK_CONTEXT else MAX_MESSAGE_BYTES): return None, "TOO_LARGE"
    if not valid_ed25519(key): return None, "INVALID_KEY"
    if body.get("by") != fingerprint(key): return None, "SIGNER_MISMATCH"
    required, optional, validate = _SCHEMAS[context]
    if not required <= set(body) or not set(body) <= required | optional: return None, "UNEXPECTED_FIELDS"
    if not network.valid_net(body.get("net")): return None, "INVALID_NETWORK"
    if not _target(body.get("to")): return None, "INVALID_TARGET"
    if not isinstance(body.get("ts"), str): return None, "INVALID_TIMESTAMP"
    try: moment = network.parse_ts(body["ts"])
    except ValueError: return None, "INVALID_TIMESTAMP"
    problem = validate(body)
    if problem: return None, problem
    if not verify(key, context, body, obj["sig"]): return None, "INVALID_SIGNATURE"
    if body["net"] != net: return None, "NETWORK_MISMATCH"
    if abs((now - moment).total_seconds()) > FRESHNESS: return None, "STALE_MESSAGE"
    return body, None


def authorize(context: str, body: dict, key: str, member, primary_key: str) -> str | None:
    allowed = SIGNERS[context]
    if "primary" in allowed: return None if key == primary_key else "ROLE_NOT_ALLOWED"
    if member is None: return "NOT_A_MEMBER"
    if member.revoked_at is not None: return "REVOKED"
    if member.role not in allowed: return "ROLE_NOT_ALLOWED"
    if context in (HELLO_CONTEXT, ACK_CONTEXT) and body["role"] != member.role: return "ROLE_MISMATCH"
    return None


def delivered_to(body: dict, node: str, role: str) -> bool:
    target = body["to"]
    return target == node or target == EVERYONE or (target == MASTERS and role == "master")


class Seen:
    def __init__(self, ttl: float = 2 * FRESHNESS, limit: int = 100_000):
        self.ttl = ttl
        self.limit = limit
        self._items: dict[str, float] = {}

    def add(self, identifier: str, now: float) -> bool:
        if len(self._items) >= self.limit or len(self._items) % 512 == 0: self.prune(now)
        if identifier in self._items and self._items[identifier] >= now: return False
        if len(self._items) >= self.limit: self._items.pop(next(iter(self._items)))
        self._items[identifier] = now + self.ttl
        return True

    def prune(self, now: float):
        for identifier, expires in list(self._items.items()):
            if expires < now: self._items.pop(identifier, None)

    def __contains__(self, identifier: str) -> bool:
        return identifier in self._items

    def __len__(self) -> int:
        return len(self._items)
