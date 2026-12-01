# wf-peering — Network protocol

<!-- index -->
Read this file in parts. Each range is `first-last` as the file stands now — open one with the Read
tool's `offset`/`limit`, or `sed -n 'first,lastp'`.

- `26-52` **Model and assumptions**
- `53-70` **Roles and rights**
- `71-105` **Encoding, identifiers and signed objects**
- `106-207` **Object types**
- `208-238` **Authenticated requests and join**
- `239-268` **Synchronisation and ordering**
- `269-432` **Evidence and the verdict**
- `433-472` **Event chain and receipts**
- `473-625` **Live link**
- `626-749` **Fallback primary**
- `750-776` **Limits and refusals**
- `777-803` **Legacy contexts**
<!-- /index -->

This file is normative. A second client that implements it byte for byte reaches the same verdict as
`wf_peering.protocol` for the same evidence, anchor and operator assignment. The vectors in
`src/wf_peering/vectors/network.json` are the conformance test; every implementation must reproduce
them.

## Model and assumptions

The protocol assumes that **no single operator is trustworthy**, including the operator of the
application that is being assessed. An application operator controls its server, database, the HTML
and JavaScript it serves and its own application key. A master operator may answer falsely,
selectively or with stale data. Every positive statement therefore names

- the **signed evidence** it rests on (objects in this file, each with its original signature),
- the **anchor** the verifier started from (a network id, pinned or trusted on first use), and
- the **observer basis**: which signers confirmed the same current fact, and how many independent
  operator groups they belong to according to an operator assignment **the verifier chose**.

Availability, integrity, independent confirmation and finality are different properties and are
reported separately. What an operator can still do, and who notices:

| Operator controls        | Can still                                                                                                                  | Detected by / when                                                                                                                                                            |
|--------------------------|----------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Application              | Serve different bytes to different visitors; sign two histories; stop reporting.                                           | Two signed heads with one size → `conflict` at every node that holds both. Selective bytes → only observers that received them.                                               |
| Application + its origin | Replace HTML, the verifier script, CSP/SRI and the badge for its own visitors.                                             | Not from inside that origin. A native client or a master view with its own anchor sees the network evidence instead.                                                          |
| One master               | Withhold objects, answer stale, refuse joins, transport forged attestations.                                               | Forged attestations fail their signature. Withholding shows as missing or stale evidence; other masters answer independently.                                                 |
| Primary master           | Sequence events in its order, refuse events, sign two blocks for one height, change the policy and the trusted references. | Two blocks per height → `conflict` at every witness. Refusals stay `submitted`. Policy changes are signed and replicated.                                                     |
| Primary master, absent   | Stop sending heartbeats, return with a changed policy, withhold the outage records.                                        | Secondaries elect a non-authoritative fallback (§ Fallback primary); outage, fallback, deviations, return and policy change are signed records in the verdict's `resilience`. |
| Several masters, one org | Look like many signers.                                                                                                    | Only an operator assignment the verifier trusts separates groups; unassigned signers are reported, never counted as independent.                                              |

Nothing in this protocol proves which code runs **inside** a node. An observation of a node's public
answers proves only what was observed.

## Roles and rights

| Role             | Configured as                                 | Reachable                    | May sign                                                                                                  | Accepts joins |
|------------------|-----------------------------------------------|------------------------------|-----------------------------------------------------------------------------------------------------------|---------------|
| Primary master   | a master that founds (explicitly no upstream) | public URL                   | genesis, policy, admissions, sightings, attestations, blocks, witnesses                                   | yes           |
| Secondary master | a master with an upstream master              | public URL                   | admissions, sightings, attestations, witnesses; fallback statements, claims, incidents and fallback ticks | yes           |
| Default peer     | a node with exactly one upstream master       | outbound only                | attestations (through its master)                                                                         | no            |
| Application      | a web application with a chosen master        | public origin (it is an app) | its ledger entries and heads, liveness requests, chain events, key rotation                               | no            |

- Exactly one primary per network; its key is fixed by the genesis.
- An application can never sign a policy, an admission, a sighting, an attestation, a block or a
  witness; a verifier rejects such objects by role (`ROLE_NOT_ALLOWED`).
- Every master of a network is an equivalent join entry. A member keeps its identity and history
  when it changes its entry master inside the same network. Another network needs an explicit
  rebinding (a configured anchor naming the new network), never an automatic one.
- A default peer has no join endpoint, no dashboard, no legal pages and no public URL; it
  authenticates every request it makes on its own outbound connection.

## Encoding, identifiers and signed objects

**Canonical JSON** is WF-CJSON-1 (see `CONTRACT.md` § Protocols): sorted printable-ASCII keys, no
whitespace, integers within ±(2^53−1), no floats, minimal escaping, lone surrogates rejected.
Parsers of network input must additionally reject duplicate object keys, nesting deeper than 32 and
documents above the size limit of their type (`DUPLICATE_KEY`, `TOO_DEEP`, `TOO_LARGE`).

**Timestamps** are UTC strings `YYYY-MM-DDTHH:MM:SSZ`.

**Keys and signatures** are Ed25519 (RFC 8032), raw 32-byte public keys and 64-byte signatures,
base64url without padding.

| Identifier | Derivation                                                                          | Example      |
|------------|-------------------------------------------------------------------------------------|--------------|
| node id    | `base64url(sha256(raw public key)[0:16])`                                           | `Zm9v…` (22) |
| network id | `"n1." + base64url(sha256("wf-net-genesis-v1\n" + canonical(genesis body))[0:16])`  | `n1.…`       |
| app id     | `"app1." + base64url(sha256("wf-net-app-v1\n" + raw initial app public key)[0:16])` | `app1.…`     |
| object id  | lowercase hex `sha256(canonical(signed object))`                                    | 64 hex       |
| chain id   | the network id                                                                      |              |

The app id is derived from the application's **first** key and survives key rotation, origin
changes, a second domain and restarts. Origin, node id and reachability address are separate
fields; none of them is an identity of the application.

A **signed object** is

```json
{ "t": "<context>", "body": { … }, "key": "<base64url public key>", "sig": "<base64url signature>" }
```

with `sig = Ed25519(key, utf8(t) + "\n" + canonical(body))`. Every body carries `by`, the node id
of `key`; a body whose `by` differs from `fingerprint(key)` is `SIGNER_MISMATCH`. Every body except
the genesis carries `net`; a different network is `NETWORK_MISMATCH`. A verifier that does not know
`t` rejects the object (`UNKNOWN_TYPE`) — old verifiers therefore never accept new semantics.

## Object types

| `t`                  | Signer                    | Body fields (besides `by`, `net`)                                                                                                                                        |
|----------------------|---------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `wf-net-genesis-v1`  | primary                   | `name`, `primary` `{node, key, url}`, `policy` `{inactive_days, attest_max_age, min_groups}`, `created_at` (no `net`)                                                    |
| `wf-net-node-v1`     | any node                  | `role` (`app`/`master`/`peer`), `url` (null for peers), `software`, `boot`, `debug`, `operator` (masters, self-declared, optional), `ts`                                 |
| `wf-net-join-v1`     | the joining node          | `role`, `url`, `aud` (entry master node id), `nonce` (from the challenge), `app` (applications), `ts`; `net` is the expected network or `null`                           |
| `wf-net-member-v1`   | the admitting master      | `member` `{node, key, role, url, app}`, `join` (object id of the request), `admitted_at`                                                                                 |
| `wf-net-policy-v1`   | primary                   | `seq` (≥ 1), `prev` (object id or 64 zeros), `inactive_days`, `attest_max_age`, `min_groups`, `ts`                                                                       |
| `wf-net-request-v1`  | the requesting member     | `aud`, `method`, `path`, `digest` (hex sha256 of the raw body), `nonce`, `ts`                                                                                            |
| `wf-net-app-head-v1` | application (current key) | `app`, `seq`, `hash`, `root`, `ts`                                                                                                                                       |
| `wf-net-seen-v1`     | master                    | `app`, `request` (object id of the authenticated liveness request), `ts` (the master's clock)                                                                            |
| `wf-net-attest-v1`   | master or default peer    | `app`, `kind` (`head`/`artifact`), `head` `{seq, hash, root}`, `via` (`origin`/`master`), `observed_at`, kind specific `checks` / `artifact`                             |
| `wf-net-rotate-v1`   | application (old key)     | `app`, `seq`, `new_key`, `ts`                                                                                                                                            |
| `wf-net-revoke-v1`   | primary                   | `subject` (node id), `reason`, `ts`                                                                                                                                      |
| `wf-net-event-v1`    | application               | `app`, `ns`, `type`, `commit`, `key` (optional single-use state key), `nonce`, `ts`                                                                                      |
| `wf-net-block-v1`    | primary                   | `height`, `prev`, `root`, `events` (event ids in order), `ts`                                                                                                            |
| `wf-net-witness-v1`  | master                    | `height`, `block` (object id), `root`, `ts`                                                                                                                              |
| `wf-net-operator-v1` | master                    | `seq` (≥ 1), `prev` (object id of the signer's previous declaration, 64 zeros for `seq` 1), `url`, `operator` `{name, form, country, ids}`, `imprint`, `ts`              |
| `wf-net-policy-v2`   | primary                   | the fields of `wf-net-policy-v1` plus `references` `{artifact id: manifest URL}` (the trusted reference set of the network)                                              |
| `wf-net-attest-v2`   | master or default peer    | `kind` `artifact` only; the fields of `wf-net-attest-v1` with `artifact` `{id, url, claimed, observed, reference, status, policy}`                                       |
| `wf-net-policy-v3`   | primary                   | the fields of `wf-net-policy-v2` plus `fallback` `{after, collect, seal}` (§ Fallback primary)                                                                           |
| `wf-net-stats-v1`    | secondary master          | `round` `{anchor, n}`, `last` (primary tick), `policy`, `roster` `{size, digest}`, `stats`, `excluded`, `detected_at`, `ts`                                              |
| `wf-net-fallback-v1` | secondary master          | `round`, `policy`, `statements` (sorted ids), `excluded`, `score`, `interval`, `ts`                                                                                      |
| `wf-net-incident-v1` | master                    | `kind` (`rejected`, `returned`, `stepped-down`, `withheld`), `round`, `subject`, `claim` (id or null), `reason`, `evidence` (signed object or null), `detected_at`, `ts` |
| `wf-net-block-v2`    | primary                   | the fields of `wf-net-block-v1` plus `records` (sorted ids of sealed fallback records, 0–64); `events` may be empty when `records` is not                                |

Head attestations carry `checks` `{chain, consistency}`: `chain` is `verified` when the attester
verified every ledger entry up to `head.seq` against the application keys, `consistency` is `first`
(no earlier head known to the attester), `proven` (an RFC 9162 consistency proof from its previous
head) or `failed`. Artifact attestations carry `artifact`
`{id, url, claimed, observed, reference, status}` with the statuses of the observation (`verified`,
`outdated`, `served-mismatch`, `reference-mismatch`, `unreferenced`, `unreachable`, `not-served`).

**Policy.** The genesis carries policy 0. Only the genesis' primary key may sign
`wf-net-policy-v1`; the valid object with the highest `seq` whose `prev` chain reaches the genesis
is the policy in force. Two valid policies with one `seq` are an equivocation (`conflict`, both
kept). A policy object signed by any other key — a secondary, an application — is refused with
`ROLE_NOT_ALLOWED`; a secondary's local configuration never changes the policy in force.
`wf-net-policy-v1`, `wf-net-policy-v2` and `wf-net-policy-v3` objects form one chain: `seq` and `prev`
count across all three contexts; a v3 policy carries the trusted references of v2.

**Trusted references.** The trusted reference set of a network is the `references` of the policy in
force when that policy is a `wf-net-policy-v2` or `-v3`; a genesis or `wf-net-policy-v1` in force means **no**
reference set (`none`). An empty object is a reference set without entries. Only the primary sets
it, from its own configuration (`PEERING_TRUSTED_REFERENCES`); it is bound to the network (`net`), the
primary key (genesis) and a version (`seq` on the policy chain), so an older set never replaces a newer
one and a set of another network or signer is refused (`NETWORK_MISMATCH`, `ROLE_NOT_ALLOWED`).
Secondaries and default peers relay the signed object unchanged; their own configuration has no effect
— not with an empty set, not while their upstream is unreachable, not as a fallback.

- `references` holds at most 32 entries. A key matches the artifact id pattern
  (`^[a-z0-9][a-z0-9_.:-]{1,127}$`), a value is a manifest URL of 12–512 printable ASCII characters
  (`0x21`–`0x7E`) beginning with `https://` or `http://`, without `#`. Anything else is
  `INVALID_REFERENCES`.
- **Pinning** is a rule of use, not of the signature: a node in debug mode signs and uses any valid
  URL; outside debug mode the primary refuses to sign a set with a URL whose path has no commit segment
  (`/<40 or 64 hex>/`) and keeps the set in force, and every observer refuses to fetch such a URL
  (`REFERENCE_NOT_PINNED`, the artifact stays `unreferenced`).
- A node uses only the set of the policy in force it derived itself from verified objects of its
  bound network. Its store keeps those objects with their signatures, so a restart reuses only a set it
  verified before; a node without one has no references until a verified set arrives.
- Observers sign artifact observations as `wf-net-attest-v2` with `artifact.policy` = object id of the
  policy whose set they used, or `null` when no set was in force. With `null`, `status` is never
  `verified`, `outdated` or `reference-mismatch` and `reference` is `null` (`INVALID_ARTIFACT`).
  Head attestations stay `wf-net-attest-v1`.

**Membership chain.** The primary is a member by the genesis. Any other member is valid when its
`wf-net-member-v1` object is signed by a valid master whose own membership chain reaches the
genesis (depth ≤ 16) and that was not revoked by the primary before `admitted_at`. Admissions
signed by peers or applications are `ROLE_NOT_ALLOWED`.

**Application keys.** The admission of an application binds its first key and its app id
(`app` must equal the derivation from `member.key`). `wf-net-rotate-v1` objects, signed by the
current key, move the application to `new_key`; `seq` counts rotations from 1. A rotation whose
`seq` is not the next one, or two rotations with one `seq`, are `conflict`. A lost key cannot be
rotated: the application rejoins with a new key and therefore a new app id; the old id expires.

**Operator declarations.** Every master signs a `wf-net-operator-v1` derived from the public fields of
its imprint configuration and serves it at `GET /api/v1/net/operator` together with those fields
(`imprint`), their digest and the list of field names (`fields.imprint`, `fields.replicated`).
Default peers do not register the route and sign no declaration.

- `operator.name` (≤ 128 characters), `operator.form` (`natural_person`, `sole_trader`, `company`,
  `association`, `public_body`) and `operator.country` (ISO 3166-1 alpha-2) come from the imprint.
- `operator.ids` holds at most four identifiers: `{scheme: "register", country, authority, type,
  number}` (register court or authority, register type such as `HRB` or `VR`, register number),
  `{scheme: "vat", number}` and `{scheme: "economic", number}`. Nothing else: no postal address,
  e-mail, phone or representative is replicated.
- `imprint` is the hex SHA-256 of the canonical JSON of the public imprint fields the master serves.
  It binds the full imprint without copying it into every store; a client that fetches
  `/api/v1/net/operator` can recompute it.
- `url` must equal the master's admitted public origin (`URL_MISMATCH` otherwise); the signing key must
  be the master's member key; `by` is its node id. Any master may relay another master's declaration
  — the client verifies the original signature against the membership chain itself.
- A master signs a new declaration when the imprint fields or its origin change and at least every
  7 days; `seq` grows by one and `prev` links to the previous object. Superseded declarations are
  deleted after 30 days, declarations that are no longer renewed after 60 days.

`GET /api/v1/net/operators` lists the newest declaration a master knows per master. Evidence bundles
and receipts carry `operators`: the newest declaration of every signer they contain.

## Authenticated requests and join

Every writing request to a master carries the header `X-WF-Net-Auth` with
`base64url(canonical(<wf-net-request-v1 object>))`. A master accepts it only if

1. the object verifies and `by` is an admitted, not revoked member — or, for `POST /api/v1/net/join`,
   the key inside the join request;
2. `aud` is its own node id (`WRONG_AUDIENCE`), `method` and `path` are the request's
   (`REQUEST_MISMATCH`), `digest` is the sha256 of the raw body (`DIGEST_MISMATCH`);
3. `ts` lies within ±60 s of its clock (`STALE_REQUEST`) and `nonce` was not used by `by` within
   the last 10 minutes (`REPLAYED`);
4. the member's role may call the path (`ROLE_NOT_ALLOWED`).

**Join.** `GET /api/v1/net/challenge` → `{nonce, aud, net, ts}`. The joiner signs a
`wf-net-join-v1` with that nonce and posts it to `POST /api/v1/net/join`. The entry master refuses
a request for another network (`NETWORK_MISMATCH`), a join to itself (`SELF_JOIN`) and, for masters
and applications, checks the claimed URL: it fetches `<url>/api/v1/net/node` (masters) or
`<url>/peering/api/v1/net/node` (applications) and requires a `wf-net-node-v1` object of the same key
(`URL_UNREACHABLE`, `URL_NOT_VERIFIED`). Default peers are never called back. The answer is the
admission, the genesis, the policy in force and the entry master's node statement. A repeated join
of the same key returns the existing admission (`duplicate: true`) — a second join, a second domain
or a restart never creates a second member.

**First trust and reconnection.** A joiner without a configured anchor trusts the network id of the
first genesis it receives (trust on first use), persists it, and reports `anchor: "tofu"`; with a
configured anchor (`PEERING_NETWORK_ANCHOR`) it refuses any other id. A bound node never accepts
another network on reconnection, whatever master it talks to. A primary that loses its database
restores its binding from the genesis it kept next to its key and does **not** found a new network;
with a configured anchor and no genesis it refuses to start. A node founds a network only when it is
explicitly configured to found. An unreachable upstream is retried, never answered with a genesis.

## Synchronisation and ordering

Masters expose their store of signed objects as pages: `GET /api/v1/net/objects?after=<cursor>&limit=<n>`
→ `{objects: [{cursor, object}], next, more}`. A receiver

- verifies every object on its own (signature, network, role, membership chain) and ignores invalid
  ones with a recorded reason — a master can transport an attestation, never author it;
- deduplicates by object id, applies a page in one transaction and advances its cursor for that
  source only after the commit; a page that does not advance the cursor stops the run
  (`NO_PROGRESS`);
- pulls from every master it knows, not only from its entry master.

| Data                 | Order and merge rule                                                                                               |
|----------------------|--------------------------------------------------------------------------------------------------------------------|
| Genesis              | One per network; a second one is `NETWORK_MISMATCH`.                                                               |
| Policy               | Highest valid `seq` on a chain to the genesis (v1 and v2); same `seq`, different object → `conflict`.              |
| Operator declaration | Per master the valid object with the highest `seq`; two different ones with that `seq` → `OPERATOR_EQUIVOCATION`.  |
| Admissions           | Per member node id the earliest valid admission; later ones are duplicates.                                        |
| Application heads    | Per app the largest `seq`; same `seq`, different `hash` or `root` → `conflict` (both objects kept forever).        |
| Rotations            | Per app by `seq`; gaps wait, duplicates with another key → `conflict`.                                             |
| Sightings            | Set union; `last_seen` is the maximum `ts` not later than the receiver's clock plus 60 s.                          |
| Attestations         | Set union, kept per signer; a newer one of a signer supersedes its older ones for the verdict.                     |
| Blocks and witnesses | Per height one block; a second signed block for a height → `conflict`; witnesses are a set per block.              |
| Fallback records     | Set union; grouped per outage by `round.anchor`, per round by `round.n`; the earliest statement per signer counts. |

During a partition each side keeps accepting what it can verify. A dashboard marks objects that
have not been seen by another master as **local**, a chain event without a block as **pending**.
Merging after a partition is a set union under these rules, so the result does not depend on the
order in which pages arrive. Signed contradictions are never resolved by timestamps.

## Evidence and the verdict

`GET /api/v1/apps/{app}/evidence` on any master returns a bundle of raw signed objects: `responder`
(the master's node statement), `genesis`, `policies`, `members`, `app` `{id, admission, rotations}`,
`head`, `heads` (heads referenced by attestations), `consistency` (proofs from each attested head to
`head`), `attestations`, `sightings`, `conflicts` (pairs of contradicting objects), `fallback` (the
statements, claims and incidents it holds, at most 512), `seals` (the `wf-net-block-v2` blocks that seal
them) and `generated_at`. The verifier trusts none of it beyond the signatures.

`evaluate(bundle, anchor, operators, now)`:

1. Verify the genesis and derive the network id. A configured anchor that differs →
   `invalid / NETWORK_MISMATCH`. No anchor → continue with reason `ANCHOR_TOFU`.
2. Determine the policy in force; invalid policy objects are skipped (`POLICY_INVALID`).
3. Validate the membership chain of every signer that is used.
4. No admission for the app → `unknown`.
5. Verify the head against the application key in force. Invalid → `invalid / HEAD_SIGNATURE`.
   No head → `unobserved / NO_HEAD`.
6. Any verified signed contradiction for the app (two heads, two rotations) → `conflict`.
7. Sightings give `last_seen`. `now − last_seen > inactive_days` (strictly greater) →
   `inactive`. Exactly at the limit the app is active.
8. Head attestations that verify, come from a valid master or default peer, are not older than
   `attest_max_age` and whose head equals `head` or is a prefix of it proven by a verifying
   consistency proof are **proving**. An attester's newer attestation replaces its older one.
   Artifact attestations (`wf-net-attest-v1` or `-v2`, one slot per signer and artifact) get a
   **provenance**: `legacy` (v1, made under the attester's own configuration), `none` (`policy` null),
   `primary` (`policy` is the policy in force), `superseded` (an earlier `wf-net-policy-v2` of the
   valid chain) or `unknown` (any other id). A signed `verified`, `outdated` or `reference-mismatch`
   counts only with provenance `primary`; otherwise its effective `status` is `unreferenced` and the
   signed one stays in `signed_status`. Fresh effective `served-mismatch` or `reference-mismatch` →
   `mismatch`.
9. **Recognised groups.** Proving signers are grouped by the verifier's own operator assignment
   `operators` (`{group: [node ids or keys]}`). Signers that no group lists are **unassigned**. A group
   that also lists the application's key or node id is the application's own group and does not
   count. `independent_groups` is the number of remaining groups with at least one proving signer.
   Only this assignment says that a key belongs to an operator; it is the verifier's decision.
10. **Declared operators.** For every proving signer (outside the application's own group) the
    verifier takes the valid declaration with the highest `seq` from `operators` in the bundle:
    signature and network verify, the signer is a master of the membership chain, active at `ts`,
    `url` equals its admitted origin and `ts` is not in the future. Two different valid declarations
    with the highest `seq` → `OPERATOR_EQUIVOCATION`; older than 30 days → `OPERATOR_STALE`; no
    identifier that normalises → `OPERATOR_UNREGISTERED`; none at all → `OPERATOR_MISSING`. Such a
    signer is **unresolved**.
    Each identifier normalises to a key: letters fold to lower-case ASCII (`ä`→`ae`, `ö`→`oe`, `ü`→`ue`,
    `ß`→`ss`, Latin accents dropped, every other character separates words); register →
    `register:<country>:<authority words joined by "-", leading "amtsgericht", "ag",
    "registergericht" removed>:<TYPE>:<NUMBER without the type prefix>`, VAT → `vat:<NUMBER>` (two
    letters and 2–13 alphanumerics), economic → `economic:<NUMBER>`. A signer the verifier's
    assignment lists also carries `local:<group>`. Signers that share any key are one declared
    operator (union of keys; the group is named by its smallest key). `declared_groups` is the number
    of declared operators, plus one if unresolved signers exist but no declared operator does — a
    lower bound: unresolved signers never add a group next to a declared one.
11. No head attestation at all → `unobserved`; only attestations older than `attest_max_age` →
    `stale`; at least `min_groups` recognised groups → `witnessed`; otherwise at least `min_groups`
    declared operators → `declared`; otherwise `single-witness`.

Precedence: `invalid` > `conflict` > `mismatch` > `unknown` > `inactive` > `stale` > `unobserved` >
`single-witness` > `declared` > `witnessed`. Uptime, age or ledger length never offset any of the
first three.

**What a declaration proves.** A declaration proves which master made a statement about its
operator. It does not prove that the named organisation controls the key: a master can copy another
organisation's register number. Copying an existing operator's identifier only merges the copier into
that operator's group (it cannot raise the count); inventing an identifier can. Therefore
`declared` is never `witnessed`: actions that require operators the verifier itself recognises keep
requiring `independent_groups`. A shared postal address is no identifier; a different spelling of a
name proves no independence. Operators without register or tax identification number are shown with
`OPERATOR_UNREGISTERED`; they confirm, but never add a distinguishable operator. Two masters of one
company, one with only its register entry and one with only its VAT number, count twice — publish all
identifiers in the imprint.

**Local assignment and declarations.** The verifier's assignment only adds `local:<group>` keys. It
can therefore merge declared operators (never split them) and is the only source of recognised
groups. When it puts signers of one declared operator into different groups, the result keeps both
counts and adds `LOCAL_SPLITS_DECLARED`. Python, the static JS utility and the Dart SDK implement this
identically (vectors `evidence/declared-*`, `evidence/local-*`).

| Status           | Level      | Meaning                                                                                      |
|------------------|------------|----------------------------------------------------------------------------------------------|
| `witnessed`      | `verified` | At least `min_groups` operator groups recognised by the verifier confirm the current head.   |
| `declared`       | `declared` | Fewer recognised groups, but at least `min_groups` distinguishable declared operators.       |
| `single-witness` | `limited`  | Operational and consistent, but confirmed by fewer recognised groups and declared operators. |
| `unobserved`     | `unclear`  | Known app, no usable attestation yet.                                                        |
| `stale`          | `unclear`  | Attestations exist but are older than the policy allows.                                     |
| `inactive`       | `unclear`  | Not seen for longer than the network's inactivity period; tracking ended.                    |
| `unknown`        | `unclear`  | The network does not know the app.                                                           |
| `mismatch`       | `critical` | An observer saw served bytes that differ from the claim or the reference.                    |
| `conflict`       | `critical` | Two validly signed, contradicting statements exist; both are in the bundle.                  |
| `invalid`        | `critical` | A required signature, the network anchor or the membership chain does not verify.            |

The result is machine readable: `status`, `level`, `reasons` (codes), `app`, `net`, `anchor`
`{net, mode}`, `basis` `{seq, hash, root, head}`, `signers` `[{node, role, group, declared, operator,
observed_at, match}]`, `independence` `{members, masters, proving, independent_groups, unassigned,
required, declared_groups, declared {group: {basis, nodes, names}}, unresolved [{node, reason}]}`,
`evidence_age` (seconds since the newest proving attestation), `last_seen`, `responder`
`{node, role, url}`, `debug`, `policy` `{seq, id, inactive_days, attest_max_age, min_groups,
references}` (`references` null when no set is in force) and `artifacts` `[{id, signer, role, status,
signed_status, provenance, policy, policy_seq, observed, claimed, reference, observed_at, fresh}]`.

**Resilience.** Independently of the status, `resilience` reports the primary's outages from
`fallback` and `seals`. A record counts when it verifies, its signer is an admitted master active at
`ts`, statements and claims are not signed by the primary and a statement's `last` is a primary tick
(otherwise `FALLBACK_RECORD_INVALID`; more than 512 → `FALLBACK_RECORDS_TRUNCATED`; records of an
anchor without statements → `FALLBACK_RECORD_ORPHANED`). Per anchor (one outage): rounds use the
earliest statement per signer; a claim is valid when it is the signer's only claim of the round
(`CLAIM_EQUIVOCATION`), every listed statement is present (`CLAIM_UNVERIFIABLE`), its own statement is
listed (`CLAIM_NOT_PARTICIPANT`), the election over the listed statements yields signer and `score`
(`CLAIM_NOT_ELECTED`), all listed statements name the listed roster, `policy` and `excluded`
(`CLAIM_INCOMPLETE_ROSTER`) and `interval`, `policy` and `excluded` equal those of `last` and its own
statement (`CLAIM_CONFIG_MISMATCH`). A valid claim ends `stepped-down`, `rejected` (quorum of distinct
other participants of its round), `superseded` (a valid claim of a later round), `primary-returned`
(the earliest `returned` incident with a newer primary tick as evidence) or stays `open`, whichever
comes first.

```
resilience = { status, policy, outages, reasons, flags,
               primary {last_tick {seq, boot, ts}, returned_at},
               fallback {node, operator {name, form, country} | null, group, round, since, until, end,
                         rejected, rejected_at} | null,
               deviations [{node, round, by, reason, detected_at, proven}],
               config_changed_after_return, changes [policy fields | "unknown"],
               secondaries_at_outage {roster, participants, declared, recognised} | null,
               sealed, withheld, incidents [one entry per outage] }
```

`primary`, `fallback`, `deviations`, `changes`, `secondaries_at_outage`, `sealed` and `withheld` describe
the latest outage (by the `ts` of its last tick); `flags` unite all outages; `incidents` holds every
outage with its rounds, all fallbacks and invalid claims. `operator` comes from the fallback's newest
valid declaration, `group` from the verifier's assignment. `secondaries_at_outage` counts the
participants of the first round: `declared` operators and `recognised` groups exactly as in steps 9–10,
reported separately. `changes` lists the policy fields (`inactive_days`, `attest_max_age`, `min_groups`,
`references`, `fallback`) in which the policy in force — signed at or after the return — differs from
the one the statements named.

| Flag                          | Set when                                                                              |
|-------------------------------|---------------------------------------------------------------------------------------|
| `PRIMARY_OUTAGE`              | an outage is recorded                                                                 |
| `FALLBACK_ACTIVE`             | the primary has not returned and a valid claim is open                                |
| `NO_FALLBACK`                 | the primary has not returned and no valid claim is open                               |
| `FALLBACK_DEVIATED`           | a proven deviation exists                                                             |
| `FALLBACK_REJECTED`           | a fallback reached the rejection quorum                                               |
| `FALLBACK_INVALID`            | an invalid claim exists                                                               |
| `CONFIG_CHANGED_AFTER_RETURN` | `changes` is not empty                                                                |
| `RECORDS_WITHHELD`            | a `withheld` incident exists, or `seal` passed after the return with records unsealed |
| `FEW_SECONDARIES`             | fewer declared operators than `min_groups` took part                                  |

| `status`    | Meaning                                                                                                                                                                           |
|-------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `stable`    | No outage recorded; the policy in force announces a fallback configuration.                                                                                                       |
| `unknown`   | No outage recorded and no fallback configuration announced.                                                                                                                       |
| `fallback`  | The primary is away and a compliant fallback runs (`FALLBACK_ACTIVE`).                                                                                                            |
| `recovered` | The primary returned; the latest outage has none of the flags below.                                                                                                              |
| `degraded`  | The primary is away without fallback, or the latest outage has `FALLBACK_DEVIATED`, `FALLBACK_REJECTED`, `FALLBACK_INVALID`, `CONFIG_CHANGED_AFTER_RETURN` or `RECORDS_WITHHELD`. |

`resilience` never changes `status` or `level`: the head verdict rests on attestations, which a
fallback cannot sign for others. Consumers weigh it themselves; a consumer that requires recognised
operators reads `secondaries_at_outage.recognised`, never `declared`. Vectors `resilience/*`.

**What a byte result means.** Artifact results carry `scope`: `own-fetch` (this client fetched the
bytes now — a browser page may already run other bytes), `observation` (a signer fetched them at
`observed_at`), `bound` (bytes were pinned before execution by an anchor outside the origin, e.g. a
native client's pins). A verifier inside the application's origin never reports `bound` for that
origin's scripts; service workers and caches do not change that.

## Event chain and receipts

The network's event chain is a log of `wf-net-event-v1` objects that the **primary sequences**.
This is a single-sequencer log with independent witnesses, not a consensus protocol.

- **Submission.** An application posts an event through any master
  (`POST /api/v1/net/events`, authenticated). `ns` matches `^[a-z][a-z0-9-]{1,31}$`, `type` is
  `<ns>:<name>` with `name` matching `^[a-z][a-z0-9_.-]{1,47}$`, `commit` is 64 lowercase hex — a
  commitment, never a payload — `key` (optional) matches `^[a-z0-9][a-z0-9_.:-]{0,95}$`, `nonce` is
  16 random bytes base64url, the whole object stays below 2 KiB. Free text, payment, chat or
  personal data has no field to go into. `by` must be the app's key in force and `app` its id.
- **Event id** = object id. Submitting the same object again returns the same receipt.
- **Ordering.** The primary appends valid events to the pending set in arrival order and closes a
  block every few seconds (`wf-net-block-v2` when it also seals fallback records): `height` = previous + 1, `prev` = previous block id (64 zeros for the
  first), `events` in order, `root` = RFC 9162 Merkle root over `leaf_hash(bytes.fromhex(event id))`.
- **Single-use state.** An event with `key` consumes that key. The first event for a key in chain
  order is applied; a later one is refused (`ALREADY_CONSUMED`, naming the consuming event) and never
  included. A block that includes two consumptions of one key is invalid; witnesses refuse it.
- **Witnessing.** Every other master verifies a block — primary signature, height and `prev`
  linkage, every event's signature, app key and network, the single-use rule, the root — and signs a
  `wf-net-witness-v1`. A second block for a known height is `conflict`; both stay available.
- **Receipt** (`GET /api/v1/net/receipts/{event}`): `{event, event_id, chain, status, block,
  position {height, index}, proof, witnesses, operators, confirmation {witness_groups,
  declared_groups, required, finality}}`. A consumer that requires recognised operators checks for
  `witnessed`; `declared` never satisfies it.

| Status      | Means                                                                                                 |
|-------------|-------------------------------------------------------------------------------------------------------|
| `submitted` | A master accepted and relayed the event; no block includes it yet. Pending while the primary is away. |
| `included`  | A primary-signed block contains it; the proof verifies against that block's root.                     |
| `declared`  | Fewer recognised groups, but at least `required` distinguishable declared operators witnessed it.     |
| `witnessed` | At least `required` operator groups the verifier recognises, other than the primary, witnessed it.    |
| `rejected`  | Refused with a reason (`ALREADY_CONSUMED`, `INVALID_EVENT`, …).                                       |
| `invalid`   | The receipt does not verify (signature, position, proof, anchor); it proves nothing.                  |

`finality` is always `none`: a witness confirms that a master verified a block, not that no other
history exists. A consumer that needs a minimum confirmation (a future wallet) passes
`required_groups` and treats anything below it as pending; nothing in this protocol may be read as
BFT finality or an irreversible payment.

## Live link

Members keep one outbound live connection to their master. A secondary connects to its upstream
master, a default peer and an application to the master they joined, so the tree
`default peer → secondary B → secondary A → primary` carries every network message in both
directions. The transport is the WebFluid event socket `/ws/events` of the master (`wss://` with
TLS, `ws://` only where `PEERING_ALLOW_INSECURE` or debug mode allow `http`); the client resolves and
pins the address like every other outgoing request (`netcheck`) and keeps one long-lived HTTP client.

**Public surface.** A master offers exactly two public queries and nothing else that an anonymous
client could reach:

| Query                | Data                                                     | Answer                                                       |
|----------------------|----------------------------------------------------------|--------------------------------------------------------------|
| `peering:live:hello` | `{hello: <wf-net-hello-v1>}`                             | `{session, channel, node, net, interval, tick}` or `{error}` |
| `peering:live:send`  | `{session, messages: [{hops, message}], objects: [...]}` | `{results, objects, seen?}` or `{error}`                     |

A verified hello creates (once per member and runtime) a public event `peering:live:<capability>`
whose name only that member learns, in the answer to its own request; the member subscribes to it and
receives its downward frames `{messages: [{hops, message}], objects: [...]}` there. A client that
triggers or subscribes to anything else reaches nothing: every message is verified by its receiver,
so an injected frame changes no state.

**Messages.** Live messages are signed objects in the format of § Encoding, with contexts that
`network.check` does not know: they are never evidence, never stored and never part of a bundle.

| `t`                       | Signer               | `to`                | Body fields (besides `by`, `net`, `to`, `ts`)                                              |
|---------------------------|----------------------|---------------------|--------------------------------------------------------------------------------------------|
| `wf-net-hello-v1`         | any member           | the master          | `role`, `nonce`, `boot`, `location` (coarse or `null`), `name` (applications, optional)    |
| `wf-net-tick-v1`          | primary              | `*`                 | `seq` (per boot, from 1), `boot`, `interval` (seconds)                                     |
| `wf-net-ack-v1`           | any member           | primary / `masters` | `tick` (id of the tick), `seq`, `role`, `upstream` (node id of its master), `state`        |
| `wf-net-load-v1`          | master               | `masters`           | `available`, `reason` (`cpu`, `ram`, `cpu+ram`, `recovered`), `cpu`, `ram`, `seq`, `boot`  |
| `wf-net-redirect-v1`      | master               | the participant     | `target` `{node, url}`, `reason` (`distance`, `occupancy`), `nonce`                        |
| `wf-net-work-v1`          | primary              | the worker          | `job`, `height`, `prev`, `events` (1–64 event objects)                                     |
| `wf-net-result-v1`        | default peer, master | primary             | `job`, `root`, `verdicts` `[{event, ok, reason}]`                                          |
| `wf-net-fallback-tick-v1` | secondary master     | `*`                 | `seq`, `boot`, `interval`, `round` `{anchor, n}`, `claim` (id of the claim), `policy` (id) |

`state` of an acknowledgement depends on the role: masters send `{available, cpu, ram, location,
counts {app, master, peer}, height, objects}` and address it to `masters`, default peers send
`{cursor, height}`, applications send `{head}` (their signed `wf-net-app-head-v1`) — both to the
primary. Coordinates are integers in tenths of a degree (`{lat, lon, country}`), never floats. The job
id is `object_id({t: "wf-net-work-v1", net, height, prev, events: [event ids]})`; a work order whose
`job` differs is `JOB_MISMATCH`.

**Verification.** Every receiver — the master that gets a message from a session or an
authenticated `POST /api/v1/net/live`, every relay and the addressee — checks, before any state
changes:

1. the object: schema, `by` = fingerprint of `key`, signature, network (`NETWORK_MISMATCH`), and
   `ts` within ±120 s of its clock (`STALE_MESSAGE`);
2. the signer: ticks and work orders only with the genesis primary key, every other context only from
   an admitted, not revoked member of the listed roles (`NOT_A_MEMBER`, `ROLE_NOT_ALLOWED`); the
   `role` of a hello or an acknowledgement must be the member's role (`ROLE_MISMATCH`);
3. the hop: only a master's session may relay messages signed by others (`RELAY_NOT_ALLOWED`), at
   most 16 hops (`TOO_MANY_HOPS`); a hello must address the receiving master (`WRONG_TARGET`), its
   nonce must be new (`REPLAYED`), and a master never accepts its own upstream as participant
   (`RELAY_LOOP`);
4. the message id (object id): a message seen within the last 240 s is a `duplicate` and is neither
   applied nor forwarded again.

Relays forward the signed object unchanged; the hop count travels unsigned next to it. The original
signer therefore stays verifiable at every hop, and a relay can drop, delay or repeat a message but
never alter or author one.

**Routing.** A node delivers a message when `to` is its node id, `*`, or `masters` and it is a
master; masters additionally record every acknowledgement that passes them. It forwards

- `*` only downward, to every session except the one it came from;
- `masters` to every master session except the sender, and upward unless it came from upstream;
- a node id to that node's session, else to the child master it learned the node from (the session
  that relayed the node's messages), else upward when the message came from below, else to every
  child master.

Network objects travel the same tree: a master pushes every object it signed or received live to its
upstream, its child masters and its default peers — policy objects also when it learned them through
synchronisation, so a policy that arrives while a relay reconnects still travels on at once (each
node pushes a newly stored object once) — a default peer pushes its attestations upward
(applications receive no objects); receivers store them
through the normal object store rules (§ Synchronisation), so a pushed object needs the same signature,
network, role and membership chain as a synchronised one.

**Clock and liveness.** Only the primary signs ticks; it is the only clock of the network — while it
is away, an elected fallback's `wf-net-fallback-tick-v1` takes its place (§ Fallback primary).
Masters forward a fallback tick they reject only to masters, so every master can judge it. Every
other node forwards ticks and acknowledges each new one (`seq` higher in the same boot, or a later
`ts` after a primary restart) with its own `wf-net-ack-v1`. Network time is the `ts` of the newest
verified tick. A member is **alive** while its newest acknowledgement is at most three tick intervals
of network time old. A member that is not alive for longer than `PEERING_INACTIVE_HOURS` (default 1)
leaves the active set: it no longer counts in statistics or the measured chain height and gets no work
and no redirect. Its signed history stays verifiable; its next valid acknowledgement returns it to the
active set (`peering:member-returned`). Nothing replaces a missing clock: without ticks a node keeps
its last judgement, and when ticks resume after a gap the gap is not counted against anyone.

A participant reports its path: `ok` while ticks arrive, `fallback` while only an elected fallback's
ticks arrive, `primary-lost` when its own connection is up but no tick arrived for three intervals,
`retrying` when the connection itself is down; a master that is the fallback reports `fallback-clock`. A master
reports a member as `down` when the member's own master is alive and `unreachable` when that master
is not.

**Load.** Every master samples CPU and memory against the limits of its process or container (cgroup
v2 and v1, else the host) every `PEERING_LOAD_INTERVAL` seconds (5). When CPU **or** memory exceeds
its critical value (90 % each) it signs one `wf-net-load-v1` with `available: false`; it is then
excluded from new assignments, whatever else it reports, until both values stayed at least 10 points
below their limits for three samples in a row and it signs `available: true` (`recovered`).

**Assignment.** A secondary evaluates its participants on every tick; the primary does so once it
knows at least one alive secondary. Candidates are admitted, not revoked masters of the network that
are alive, available and have a known location. For a participant with a known location:

1. **Distance.** Every candidate and the current master within `PEERING_SPREAD_TOLERANCE_KM` (300)
   of the nearest one count as about equally far.
2. **Occupancy.** Among those, the one with the fewest connected participants of the same role
   (applications for an application, default peers for a default peer) wins; ties go to the nearer
   one, then the smaller node id.
3. **Load** excludes a master independently of both.

The current master keeps the participant when it is about equally far and has fewer than two
participants more than the winner — a move must leave the winner below the current master, so it
never invites the reverse move. Otherwise the participant receives a signed `wf-net-redirect-v1`; a
master sends at most one per participant per `PEERING_REDIRECT_COOLDOWN` seconds (600) and counts
the moves of one evaluation before the next participant. The participant accepts a redirect only from
its current master, at most once per cooldown, after it verified the target: an admitted master
whose admitted URL and signed node statement match the redirect. It then joins the target and uses
it **for the runtime only**; after a restart it returns to its configured master, a default peer also
after three failed connections to the target. An application moves away from its master on its own
once that master counts as failed: no live link and no answered liveness request for longer than
`after` of the policy in force (§ Fallback primary; 150 s without a `fallback` announcement). A
redirected or earlier failover target falls back to the configured master first; otherwise the
application tries the masters it knows — the genesis primary and the masters its master lists — in
random order, skipping the failed one. A candidate must answer its health endpoint and, when its node
is known, serve a matching signed node statement before the application joins it; it keeps that master
for the runtime only and, without a usable candidate, tries again after another `after` seconds.

**Block work.** The primary prepares a candidate block (height, `prev`, pending events in its order)
every `PEERING_BLOCK_INTERVAL` seconds and splits it into jobs of at most 64 events. It assigns each
job to the alive default peer with the fewest assignments; when no default peer is alive, to an alive,
available master or itself. The worker checks every event (signature, network, application key in
force, repeated single-use keys) and answers with `wf-net-result-v1`. The primary accepts a result only
from the assigned worker, for an outstanding job, with the job's event order and the recomputed root;
it re-checks one event chosen by the result id and every event the worker refused. A wrong `ok` voids
the result, a wrong refusal is overruled; both flag the worker, which gets no more work after three
flags. A job without an accepted result after `PEERING_WORK_TIMEOUT` seconds (10) goes to the next
worker, after three attempts to the primary itself. Sequencing, the single-use rule and the block
signature stay with the primary: it seals a height only once, only events still pending, so late,
repeated or reassigned results never include an event twice.

**Reconnection.** A broken connection is retried after 1, 2, 4 … seconds up to
`PEERING_RECONNECT_MAX` (60), each delay shortened by up to half at random; a connection that lasted
60 s resets the series. After each connect the client says hello, subscribes to its channel, then
catches up through the cursor synchronisation (§ Synchronisation) and only then processes the frames
that arrived meanwhile; object and message ids make every overlap harmless. Every
`PEERING_SYNC_INTERVAL` seconds (600) it runs the same synchronisation again as anti-entropy.

## Fallback primary

The primary is the network's clock and the only signer of its policy, trusted references,
revocations and blocks. When it fails, the secondaries elect a **fallback primary** that keeps the
clock and the operational duties running under the primary's last configuration. A fallback is never
authoritative: it cannot sign anything only the primary may sign, every secondary checks each of its
messages against its own persisted configuration, and a quorum rejects it as soon as it deviates.
This is a fail-over of operation, not of authority; it ends with the first verified primary tick.

**Configuration.** A `wf-net-policy-v3` carries `fallback` `{after, collect, seal}` (seconds;
`after` 30–86400, `collect` 10–3600, `seal` 60–86400, anything else `INVALID_FALLBACK`). The primary
signs it from its configuration (`PEERING_FALLBACK_AFTER` 150, `PEERING_FALLBACK_COLLECT` 60,
`PEERING_FALLBACK_SEAL` 600); `after` is never shorter than four tick intervals, so a fallback starts
only after the liveness rule (three intervals) already reports `primary-lost`. A genesis, v1 or v2
policy in force announces no fallback: secondaries then never elect. Every secondary persists its
**fallback configuration** and keeps it aligned with every newly verified primary announcement while
no outage is open: the policy in force (id and values, including the trusted references), the
**roster** (admitted, not revoked masters other than the primary), the active set, the newest verified
primary tick and the time of alignment. The configuration survives restarts; during an outage it is
frozen.

**Detection.** A secondary in the roster opens an outage when no verified primary tick arrived for
more than `after` seconds (counted from its own start after a restart). While no primary tick arrives
for three intervals, or an outage is open, it asks the primary directly for its newest tick at most
once per interval. During an outage a verified answer is handled like a live tick and ends the outage;
outside an outage it only keeps this detection current — it is neither forwarded nor acknowledged and
moves no network time — so a live link that is still reconnecting after the primary's return opens no
new outage. The **anchor** of the outage is the object id of the newest verified primary tick; round
`n` starts at 1.

**Statements.** In each round every roster member that is not excluded signs one `wf-net-stats-v1`:

| Field         | Content                                                                                                                                                                           |
|---------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `round`       | `{anchor, n}` — `anchor` is the object id of `last`, `n` 1–64                                                                                                                     |
| `last`        | the newest verified primary tick (`wf-net-tick-v1`, signed by the genesis primary key) — the last received heartbeat                                                              |
| `policy`      | object id of the policy in force (64 zeros for the genesis policy)                                                                                                                |
| `roster`      | `{size, digest}` of the roster without the excluded members; `digest` = hex SHA-256 of the canonical sorted list of node ids                                                      |
| `stats`       | `{peers, apps, cpu, ram, uptime, available}` — attached default peers and applications, CPU and memory use in percent (`null` unknown), uptime in seconds, available for election |
| `excluded`    | sorted node ids excluded in earlier rounds                                                                                                                                        |
| `detected_at` | when the signer detected the loss                                                                                                                                                 |

It delivers the statement with `POST /api/v1/net/fallback` (`{objects: [...]}`, authenticated as in
§ Authenticated requests, masters only, at most 64 records) to every other roster member; a receiver
stores each record through the object store rules, relays new valid statements to the members that
have not sent them, and answers `{results: [{id, status}], known: [...]}` with the records of the
current outage it holds. Only admitted, not revoked masters other than the primary may sign
statements and claims, and a statement counts only when its `roster` digest, `excluded` and `policy`
equal the receiver's own: a phantom secondary, a member outside the roster or a statement for another
roster changes no count.

**Decision.** A member decides once it holds a matching statement of every member of the roster
**and** its own statement was accepted by every member of the roster. Every member evaluates the same
statements:

```
free   = clamp(100 − max(cpu, ram), 0, 100)      (cpu or ram null → 100, i.e. free = 0)
stable = min(100, floor(uptime / 864))           (a full day of uptime → 100)
reach  = min(100, 4 · peers + apps)
score  = 3 · free + 2 · stable + reach            (0–600)
```

Statements with `available: false` and excluded signers do not compete; the highest score wins, a tie
goes to the smaller node id. The winner signs a `wf-net-fallback-v1` claim `{round, policy,
statements (sorted ids of all counted statements), excluded, score, interval}` with the interval of
`last`, sends it with the statements to every roster member and starts signing fallback ticks. A member
follows a claim only when it reproduces the same election from its own statements. Vectors:
`election/*`.

**Unreachable members.** A member whose statement is missing or that did not accept the own
statement within `collect` seconds is unreachable. When the reachable members including the member
itself form a strict majority of the roster, the member excludes the unreachable ones and enters round
`n + 1` (the exclusion is recorded in the `excluded` of every next statement). Without a strict
majority it reports `isolated`, keeps resending its statement every 10 s and never elects — two
partitions can therefore never both run a fallback. A member that receives statements of a higher
round of the same anchor from a strict majority of its roster with one `excluded` set that contains
its own adopts that round, also when it is excluded itself (it then follows without standing). A
statement whose `last` is newer than the own anchor restarts the outage with that anchor. At most 64
rounds.

**Duties and limits.** The fallback signs `wf-net-fallback-tick-v1` (§ Live link) every tick interval
and is the network's clock while it is followed: members acknowledge its ticks (default peers and
applications address their acknowledgements to it), network time and the liveness and active-set rules
use them, and masters keep evaluating assignments and redirects under the persisted policy. It serves
the persisted policy and trusted references unchanged. It **cannot** sign a genesis, policy, revocation,
block or primary tick (the contexts verify only with the genesis key), so it changes neither policy,
references nor membership rights. Chain events submitted meanwhile stay `submitted`: heights remain
primary-signed, there is no provisional sequencing. Joins and synchronisation work as before.

**Deviation and rejection.** Every follower checks each fallback tick against the claim it follows and
its frozen configuration; any finding is signed as a `wf-net-incident-v1` of kind `rejected` and sent to
every roster member:

| Reason                | Finding                                                                                    | Evidence                     |
|-----------------------|--------------------------------------------------------------------------------------------|------------------------------|
| `CONFIG_DEVIATION`    | a tick of the followed claim, or a claim, with another `interval`, `policy` or `excluded`  | the tick or the claim        |
| `EQUIVOCATION`        | a tick of another claim, or a second claim of the same signer in the round                 | the tick or the second claim |
| `PRIMARY_ONLY_SIGNED` | an object of a primary-only context signed with the fallback's key                         | that object                  |
| `NOT_ELECTED`         | a claim that the member's statements do not elect                                          | the claim                    |
| `SILENT`              | no tick of the followed fallback for `after` seconds                                       | none                         |
| `STEP_DOWN_REFUSED`   | fallback ticks signed later than `max(2 intervals, after)` after the member saw the return | the tick                     |

When distinct roster members other than the subject reach the quorum `floor(p / 2) + 1` (`p` = roster
members other than the subject), the subject is untrustworthy: it is excluded, signs `stepped-down`
(`REJECTED`) if it is honest, and the next round elects without it — repeatable until the primary
returns. A `CONFIG_DEVIATION`, `EQUIVOCATION` or `PRIMARY_ONLY_SIGNED` rejection whose evidence verifies
against the subject's key and shows the finding is **proven**; the other reasons count for the quorum
but prove nothing by themselves.

**Return of the primary.** The first verified primary tick newer than the anchor ends the outage at
once: the fallback stops ticking and signs `stepped-down` (`PRIMARY_RETURNED`), every secondary signs
`returned` (`PRIMARY_TICK`, the tick as evidence), follows the primary and pushes the records of the
outage to it. The primary seals them; a secondary that still misses a record of the outage in a
primary-signed `wf-net-block-v2` `seal` seconds after the return signs `withheld`
(`RECORDS_WITHHELD`) about the primary. The verdict compares the policy in force with the one the
statements named (§ Evidence).

**Records in the chain.** Statements, claims and incidents replicate to every master like other
objects (§ Synchronisation, kept as long as the network exists) and are carried by evidence bundles in
`fallback`. While the primary is away they are pending; the primary seals them in `wf-net-block-v2`
blocks (`records`: sorted ids, at most 64 per block, a block may have no events). A witness refuses a
block whose record is missing, altered, invalid or already sealed (`RECORD_MISSING`,
`RECORD_MISMATCH`, `RECORD_<problem>`, `RECORD_REPEATED`).

## Limits and refusals

| Limit                           | Value                   | Refusal                            |
|---------------------------------|-------------------------|------------------------------------|
| Signed object                   | 16 KiB                  | `TOO_LARGE`                        |
| Chain event                     | 2 KiB                   | `TOO_LARGE`                        |
| Request body                    | 256 KiB                 | `TOO_LARGE`                        |
| Sync page                       | 200 objects / 2 MiB     | `TOO_LARGE`                        |
| Clock skew of requests          | ±60 s                   | `STALE_REQUEST`                    |
| Replay window of request nonces | 10 min                  | `REPLAYED`                         |
| Membership chain depth          | 16                      | `MEMBER_INVALID`                   |
| Evidence bundle                 | 2 MiB                   | `TOO_LARGE`                        |
| Live message (work order)       | 16 KiB (192 KiB)        | `TOO_LARGE`                        |
| Live message freshness          | ±120 s                  | `STALE_MESSAGE`                    |
| Live relay hops                 | 16                      | `TOO_MANY_HOPS`                    |
| Live frame                      | 64 messages, 64 objects | `INVALID_BODY`                     |
| Fallback request                | 64 records              | `INVALID_BODY`                     |
| Fallback roster / rounds        | 1024 masters / 64       | `INVALID_ROSTER` / `INVALID_ROUND` |
| Records per sealing block       | 64                      | `INVALID_RECORDS`                  |
| Fallback records in a bundle    | 512                     | `FALLBACK_RECORDS_TRUNCATED`       |

Every outgoing request of a node — joins, sync, application ledgers, artifact observations,
URL verification — goes through `wf_peering.utils.netcheck`: `https` and global addresses only
(unless `PEERING_ALLOW_INSECURE` or debug mode), DNS resolved once and pinned, no redirects, no
proxies, identity encoding, bounded size and time. Debug mode is disclosed as `debug: true` in node
statements and verdicts.

## Legacy contexts

The contexts of the host–peer protocol stay valid for the data that was signed with them:
`wf-ledger-v1`, `wf-ledger-head-v1`, `wf-journal-v1`, `wf-peering-node-v1`, `wf-checkpoint-v1`,
`wf-trust-v1`, `wf-peer-hello-v1`, `wf-peer-auth-v1`, `wf-peer-welcome-v1`, `wf-keylog-v1:*` and
`wf-action-v1`. Their bytes and vectors are unchanged.

- Application ledgers keep `wf-ledger-v1` entries; the network adds `wf-net-app-head-v1` heads that
  bind the app id and the network id instead of an origin.
- A legacy host head (`wf-ledger-head-v1`) is evidence about that host's ledger at that time. It is
  never a network genesis and never counts as a master attestation.
- Legacy checkpoints and trust reports remain verifiable with their context; they do not enter a
  verdict.
- `wf-net-block-v1` stays the block of every height without fallback records; a verifier that does not
  know `wf-net-policy-v3`, `wf-net-block-v2` or the fallback contexts stops the policy chain at the
  last v2 object, refuses those blocks (`UNKNOWN_TYPE`) and reports no `resilience`.
- `wf-net-policy-v1` and `wf-net-attest-v1` stay valid. A v1 policy in force carries no reference set;
  a v1 artifact attestation keeps its signed status as `signed_status` with provenance `legacy` and
  never contributes `verified`, `outdated` or `reference-mismatch`. A verifier that does not know the
  v2 contexts stops the policy chain at the last v1 object and ignores v2 artifact attestations
  (`UNKNOWN_TYPE`); head verdicts are unaffected.
- The legacy trust score (0–100, caps, `independent_observers`) maps to the verdict as follows:
  `independent_observers` → `independent_groups` under the verifier's assignment; the cap of 70
  below two observers → `single-witness`; `unclear` without an observer → `unobserved`/`stale`;
  critical caps (`equivocation_free`, `root_agreement`, `local_copy_valid`) → `conflict`/`invalid`;
  `artifact:*` mismatches → `mismatch`. The tenure ramps (`peer_tenure`, `observation_tenure`)
  remain display signals and never lift a verdict.
