from datetime import datetime, timedelta, UTC
from pathlib import Path
import copy, hashlib, json, sys

from wf_peering.protocol import chain, evidence, network
from wf_peering.protocol.canonical import canonical_text
from wf_peering.protocol.merkle import consistency_proof, leaf_hash, root
from wf_peering.protocol.signing import Signer

TARGET = Path(__file__).resolve().parent / "network.json"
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
    return network.sign(signer, network.ATTEST_CONTEXT, body)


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
        "last_seen": result["last_seen"]
    }


def _receipt_summary(result: dict) -> dict:
    return {
        "status": result["status"],
        "reasons": sorted(set(result["reasons"])),
        "witness_groups": result["witness_groups"],
        "declared_groups": result["declared_groups"],
        "position": result["position"]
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
         { "group-x": [secondary.fingerprint], "group-y": [third.fingerprint] }, NOW)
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
                        ("operator", primary_declaration), ("operator-successor", secondary_declaration)):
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
             "INVALID_OPERATOR", net)):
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
        "chain": { "genesis": genesis, "members": admissions, "events": events, "block": block, "receipts": receipts,
                   "double": double }
    }


def render() -> str:
    return json.dumps(build(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else TARGET
    output.write_bytes(render().encode("utf-8"))
