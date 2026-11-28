from datetime import datetime, timedelta, UTC
from pathlib import Path
import copy, hashlib, json, pytest

from wf_peering.exceptions import CanonicalError
from wf_peering.protocol import chain, evidence, network, operators
from wf_peering.protocol.canonical import strict_loads, canonical_text
from wf_peering.protocol.signing import Signer
from wf_peering.vectors import build

VECTORS = Path(build.__file__).resolve().parent / "network.json"
DATA = json.loads(VECTORS.read_text(encoding="utf-8"))
NOW = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)


def signer(label: str) -> Signer:
    return Signer(hashlib.sha256(f"test\n{label}".encode()).digest())


def genesis(primary: Signer, **policy) -> dict:
    return network.sign(primary, network.GENESIS_CONTEXT, {
        "name": "test", "primary": { "node": primary.fingerprint, "key": primary.public_key,
                                     "url": "https://primary.example" },
        "policy": dict(network.DEFAULT_POLICY, **policy), "created_at": "2026-10-01T00:00:00Z"
    })


def admit(admitter: Signer, net: str, member: Signer, role: str, ts: str = "2026-10-02T00:00:00Z") -> dict:
    url = None if role == "peer" else f"https://{member.fingerprint[:6].lower()}.example"
    return network.sign(admitter, network.MEMBER_CONTEXT, {
        "net": net, "member": { "node": member.fingerprint, "key": member.public_key, "role": role, "url": url,
                                "app": network.app_id(member.public_key) if role == "app" else None },
        "join": "1" * 64, "admitted_at": ts
    })


def test_vectors_are_reproducible():
    assert VECTORS.read_bytes().replace(b"\r\n", b"\n").decode("utf-8") == build.render()


def test_vector_objects_verify_and_hash():
    for case in DATA["objects"]:
        item = case["object"]
        body, problem = network.check(item, None, None if item["t"] == network.GENESIS_CONTEXT else DATA["ids"]["net"])
        assert problem is None, case["name"]
        assert f"{item['t']}\n{canonical_text(item['body'])}" == case["message"]
        assert network.object_id(item) == case["id"]


def test_vector_negatives():
    for case in DATA["negative"]:
        assert network.check(case["object"], None, case["net"])[1] == case["expect"], case["name"]


def test_strict_json_vectors():
    for case in DATA["strict_json"]:
        if case["expect"] is None:
            assert strict_loads(case["input"]) is not None
            continue
        with pytest.raises(CanonicalError) as caught:
            strict_loads(case["input"])
        assert str(caught.value) == case["expect"], case["name"]


@pytest.mark.parametrize("case", DATA["wire"], ids=[case["name"] for case in DATA["wire"]])
def test_wire_vectors_are_judged_from_the_raw_bytes(case):
    from wf_peering.vectors.build import _summary
    try: parsed, outcome = strict_loads(case["raw"].encode("utf-8")), None
    except CanonicalError as exc: parsed, outcome = None, str(exc)
    assert outcome == case["expect"]["parse"]
    if parsed is None: return
    result = evidence.evaluate(parsed, case["anchor"], case["operators"], network.parse_ts(case["now"]))
    assert _summary(result) == case["expect"]["verdict"]


@pytest.mark.parametrize("case", DATA["evidence"], ids=[case["name"] for case in DATA["evidence"]])
def test_evidence_vectors(case):
    now = network.parse_ts(case["now"])
    result = evidence.evaluate(case["bundle"], case["anchor"], case["operators"], now)
    assert build._summary(result) == case["expect"]


@pytest.mark.parametrize("case", DATA["chain"]["receipts"], ids=[case["name"] for case in DATA["chain"]["receipts"]])
def test_receipt_vectors(case):
    result = chain.verify_receipt(case["receipt"], DATA["chain"]["genesis"], DATA["chain"]["members"], [], {},
                                  case["operators"], case["required"], case["anchor"], network.parse_ts(case["now"]))
    assert build._receipt_summary(result) == case["expect"]


def test_ids_are_derived_from_keys_and_genesis():
    primary = signer("primary")
    first = genesis(primary)
    assert network.network_id(first["body"]) == network.genesis_of(first)[1]
    assert network.network_id(genesis(primary, min_groups=3)["body"]) != network.network_id(first["body"])
    app = signer("app")
    assert network.valid_app(network.app_id(app.public_key))
    assert network.app_id(app.public_key) != network.app_id(signer("other").public_key)


def test_genesis_must_be_signed_by_its_primary():
    primary, other = signer("primary"), signer("other")
    forged = network.sign(other, network.GENESIS_CONTEXT, genesis(primary)["body"] | { "primary": {
        "node": primary.fingerprint, "key": primary.public_key, "url": "https://primary.example" } })
    assert network.genesis_of(forged)[2] in ("SIGNER_MISMATCH", "INVALID_PRIMARY")


def test_request_rules():
    primary, app = signer("primary"), signer("app")
    net = network.network_id(genesis(primary)["body"])
    raw = b'{"x":1}'
    stamp = network.now_ts(NOW)
    header = network.request_header(app, net, primary.fingerprint, "POST", "/api/v1/net/heartbeat", raw, "n" * 16,
                                    stamp)
    obj = network.read_header(header)
    used = set()

    def seen(by, nonce):
        if (by, nonce) in used: return True
        used.add((by, nonce))
        return False

    assert network.check_request(obj, primary.fingerprint, "POST", "/api/v1/net/heartbeat", raw, NOW, net, seen)[1] is None
    assert network.check_request(obj, primary.fingerprint, "POST", "/api/v1/net/heartbeat", raw, NOW, net,
                                 seen)[1] == "REPLAYED"
    assert network.check_request(obj, "x" * 22, "POST", "/api/v1/net/heartbeat", raw, NOW, net)[1] == "WRONG_AUDIENCE"
    assert network.check_request(obj, primary.fingerprint, "POST", "/api/v1/net/events", raw, NOW,
                                 net)[1] == "REQUEST_MISMATCH"
    assert network.check_request(obj, primary.fingerprint, "POST", "/api/v1/net/heartbeat", b"{}", NOW,
                                 net)[1] == "DIGEST_MISMATCH"
    assert network.check_request(obj, primary.fingerprint, "POST", "/api/v1/net/heartbeat", raw,
                                 NOW + timedelta(seconds=61), net)[1] == "STALE_REQUEST"
    other = network.network_id(genesis(signer("x"))["body"])
    assert network.check_request(obj, primary.fingerprint, "POST", "/api/v1/net/heartbeat", raw, NOW,
                                 other)[1] == "NETWORK_MISMATCH"
    with pytest.raises(CanonicalError):
        network.read_header("e30" * 4000)


def test_membership_chain_roles_and_revocation():
    primary, secondary, peer, app, late = (signer(name) for name in ("primary", "secondary", "peer", "app", "late"))
    first = genesis(primary)
    body = first["body"]
    net = network.network_id(body)
    admissions = [admit(primary, net, secondary, "master"), admit(secondary, net, peer, "peer"),
                  admit(peer, net, app, "app"), admit(secondary, net, late, "master", "2026-10-05T00:00:00Z")]
    revoke = network.sign(primary, network.REVOKE_CONTEXT, { "net": net, "subject": secondary.fingerprint,
                                                           "reason": "operator request", "ts": "2026-10-04T00:00:00Z" })
    state = network.membership(body, admissions, [revoke])
    assert state.get(secondary.fingerprint).role == "master"
    assert state.get(peer.fingerprint).role == "peer"
    assert state.get(app.fingerprint) is None
    assert state.get(late.fingerprint) is None
    reasons = { entry["reason"] for entry in state.rejected }
    assert "ROLE_NOT_ALLOWED" in reasons and "ADMITTER_REVOKED" in reasons
    assert state.get(secondary.fingerprint).revoked_at == "2026-10-04T00:00:00Z"
    app_revoke = network.sign(app, network.REVOKE_CONTEXT, { "net": net, "subject": secondary.fingerprint,
                                                           "reason": "x", "ts": "2026-10-03T00:00:00Z" })
    assert network.membership(body, admissions, [app_revoke]).get(secondary.fingerprint).revoked_at is None


def test_policy_only_from_primary_and_equivocation_kept():
    primary, secondary = signer("primary"), signer("secondary")
    body = genesis(primary)["body"]
    net = network.network_id(body)

    def make(by, seq, prev, days):
        return network.sign(by, network.POLICY_CONTEXT, { "net": net, "seq": seq, "prev": prev, "inactive_days": days,
                                                         "attest_max_age": 3600, "min_groups": 2,
                                                         "ts": "2026-10-03T00:00:00Z" })

    one = make(primary, 1, network.ZERO, 10)
    two = make(primary, 2, network.object_id(one), 20)
    current, conflicts, rejected = network.policy(body, [two, one, make(secondary, 3, network.object_id(two), 1)])
    assert current["inactive_days"] == 20 and current["seq"] == 2 and not conflicts
    assert rejected and rejected[0]["reason"] == "ROLE_NOT_ALLOWED"
    current, conflicts, _ = network.policy(body, [one, make(primary, 1, network.ZERO, 99)])
    assert current["seq"] == 0 and conflicts and conflicts[0]["kind"] == "policy-equivocation"


def test_reference_set_is_bound_to_network_primary_and_version():
    primary, secondary, stranger = signer("primary"), signer("secondary"), signer("stranger")
    body = genesis(primary)["body"]
    net = network.network_id(body)
    foreign = network.network_id(genesis(stranger)["body"])
    url = "https://raw.githubusercontent.com/example/ref/" + "a" * 40 + "/manifest.json"

    def make(by, seq, prev, references, net_value=net, context=network.POLICY_V2_CONTEXT):
        values = { "net": net_value, "seq": seq, "prev": prev, "inactive_days": 30, "attest_max_age": 3600,
                   "min_groups": 2, "ts": "2026-10-03T00:00:00Z" }
        if references is not None: values["references"] = references
        return network.sign(by, context, values)

    one = make(primary, 1, network.ZERO, { "widget": url, "cart": url })
    two = make(primary, 2, network.object_id(one), { "widget": url })
    three = make(primary, 3, network.object_id(two), {})
    current, _, _, links = network.policy_chain(body, [three, one, two])
    assert current["seq"] == 3 and current["references"] == {} and links == {
        network.object_id(one): 1, network.object_id(two): 2, network.object_id(three): 3 }
    replayed, _, _ = network.policy(body, [two, one, one])
    assert replayed["seq"] == 2 and replayed["references"] == { "widget": url }
    downgrade = make(primary, 4, network.object_id(three), None, context=network.POLICY_CONTEXT)
    assert network.policy(body, [one, two, three, downgrade])[0]["references"] is None
    by_secondary = make(secondary, 4, network.object_id(three), { "widget": url })
    current, _, rejected = network.policy(body, [one, two, three, by_secondary])
    assert current["seq"] == 3 and rejected[0]["reason"] == "ROLE_NOT_ALLOWED"
    other = make(primary, 4, network.object_id(three), { "widget": url }, foreign)
    current, _, rejected = network.policy(body, [one, two, three, other])
    assert current["seq"] == 3 and rejected[0]["reason"] == "NETWORK_MISMATCH"
    tampered = json.loads(json.dumps(two))
    tampered["body"]["references"]["cart"] = url
    current, _, rejected = network.policy(body, [one, tampered])
    assert current["seq"] == 1 and rejected[0]["reason"] == "INVALID_SIGNATURE"
    rival = make(primary, 2, network.object_id(one), { "widget": url, "extra": url })
    current, conflicts, _ = network.policy(body, [one, two, rival])
    assert current["seq"] == 1 and conflicts[0]["kind"] == "policy-equivocation"
    for bad in ({ "Widget": url }, { "widget": "ftp://example.org/x.json" }, { "widget": url + "#x" }, [url],
                { f"w{index:02d}": url for index in range(33) }):
        assert network.check(make(primary, 1, network.ZERO, bad), None, net)[1] == "INVALID_REFERENCES"


def test_app_rotation_chain():
    primary, app, new, newer = signer("primary"), signer("app"), signer("new"), signer("newer")
    body = genesis(primary)["body"]
    net = network.network_id(body)
    admission = admit(primary, net, app, "app")
    identifier = network.app_id(app.public_key)
    first = network.sign(app, network.ROTATE_CONTEXT, { "net": net, "app": identifier, "seq": 1,
                                                       "new_key": new.public_key, "ts": "2026-10-03T00:00:00Z" })
    second = network.sign(new, network.ROTATE_CONTEXT, { "net": net, "app": identifier, "seq": 2,
                                                        "new_key": newer.public_key, "ts": "2026-10-04T00:00:00Z" })
    keys = network.app_keys(admission["body"], [second, first])
    assert keys.key == newer.public_key and keys.seq == 2 and keys.app == identifier
    rival = network.sign(app, network.ROTATE_CONTEXT, { "net": net, "app": identifier, "seq": 1,
                                                       "new_key": newer.public_key, "ts": "2026-10-03T00:00:01Z" })
    assert network.app_keys(admission["body"], [first, rival]).conflicts
    gap = network.app_keys(admission["body"], [second])
    assert gap.key == app.public_key and gap.seq == 0


def test_chain_blocks_single_use_and_conflicts():
    primary, app = signer("primary"), signer("app")
    body = genesis(primary)["body"]
    net = network.network_id(body)
    identifier = network.app_id(app.public_key)

    def event(key, nonce):
        return network.sign(app, network.EVENT_CONTEXT, { "net": net, "app": identifier, "ns": "test",
                                                         "type": "test:consume", "commit": "a" * 64, "key": key,
                                                         "nonce": nonce, "ts": "2026-10-03T00:00:00Z" })

    one, two = event("token:1", "nonce-0000000001"), event("token:1", "nonce-0000000002")
    events = { network.object_id(one): one, network.object_id(two): two }
    state = chain.ChainState()

    def block(ids, height=1, prev=network.ZERO):
        return network.sign(primary, network.BLOCK_CONTEXT, { "net": net, "height": height, "prev": prev,
                                                             "root": chain.block_root(ids), "events": ids,
                                                             "ts": "2026-10-03T00:00:05Z" })

    keys = lambda app_identifier: app.public_key if app_identifier == identifier else None
    double = block([network.object_id(one), network.object_id(two)])
    assert chain.check_block(double, net, primary.public_key, state, events, keys)[1] == "ALREADY_CONSUMED"
    good = block([network.object_id(one)])
    payload, problem = chain.check_block(good, net, primary.public_key, state, events, keys)
    assert problem is None
    chain.apply_block(state, good, payload)
    chain.consume(state, events, payload)
    later = block([network.object_id(two)], 2, network.object_id(good))
    assert chain.check_block(later, net, primary.public_key, state, events, keys)[1] == "ALREADY_CONSUMED"
    rival = block([network.object_id(two)])
    assert chain.check_block(rival, net, primary.public_key, state, events, keys)[1] == "BLOCK_CONFLICT"
    foreign = network.sign(app, network.BLOCK_CONTEXT, later["body"] | { "by": app.fingerprint })
    assert chain.check_block(foreign, net, primary.public_key, state, events, keys)[1] == "ROLE_NOT_ALLOWED"
    assert chain.check_block(block([network.object_id(two)], 3, network.object_id(good)), net, primary.public_key,
                             state, events, keys)[1] == "HEIGHT_GAP"


def test_event_shape_refuses_free_payloads():
    primary, app = signer("primary"), signer("app")
    net = network.network_id(genesis(primary)["body"])
    identifier = network.app_id(app.public_key)
    base = { "net": net, "app": identifier, "ns": "test", "type": "test:mint", "commit": "a" * 64,
             "nonce": "nonce-0000000001", "ts": "2026-10-03T00:00:00Z" }
    assert network.check(network.sign(app, network.EVENT_CONTEXT, base), None, net)[1] is None
    assert network.check(network.sign(app, network.EVENT_CONTEXT, base | { "type": "other:mint" }), None,
                         net)[1] == "INVALID_TYPE"
    assert network.check(network.sign(app, network.EVENT_CONTEXT, base | { "commit": "not hex" }), None,
                         net)[1] == "INVALID_COMMIT"
    with pytest.raises(ValueError):
        network.sign(app, "wf-net-unknown-v1", base)
    raw = network.sign(app, network.EVENT_CONTEXT, base)
    raw["body"]["memo"] = "free text"
    assert network.check(raw, None, net)[1] == "UNEXPECTED_FIELDS"


def test_operator_assignment_rules():
    a, b = signer("a"), signer("b")
    assignment, problems = operators.normalize({ "one": [a.public_key], "two": [a.fingerprint, b.fingerprint],
                                                 "bad name!": [a.fingerprint], "three": ["nope"] })
    assert assignment[a.fingerprint] == "one" and assignment[b.fingerprint] == "two"
    assert any(problem.startswith("AMBIGUOUS") for problem in problems)
    assert any(problem.startswith("INVALID_GROUP") for problem in problems)
    grouping = operators.independent(assignment, [a.fingerprint, b.fingerprint, "z" * 22], [b.fingerprint])
    assert grouping["independent_groups"] == 1 and grouping["unassigned"] == ["z" * 22]
    assert grouping["same_operator_as_subject"] == [b.fingerprint]


def test_tampered_attestations_never_confirm():
    for case in DATA["evidence"]:
        bundle = copy.deepcopy(case["bundle"])
        for item in bundle.get("attestations") or []:
            item["body"]["observed_at"] = "2026-11-20T11:59:59Z"
        result = evidence.evaluate(bundle, case["anchor"], case["operators"], network.parse_ts(case["now"]))
        assert result["status"] not in ("witnessed", "single-witness"), case["name"]
        assert result["independence"]["proving"] == 0
