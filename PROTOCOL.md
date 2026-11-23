# wf-peering — Network protocol

<!-- index -->
Read this file in parts. Each range is `first-last` as the file stands now — open one with the Read
tool's `offset`/`limit`, or `sed -n 'first,lastp'`.

- `24-49` **Model and assumptions**
- `50-67` **Roles and rights**
- `68-102` **Encoding, identifiers and signed objects**
- `103-170` **Object types**
- `171-201` **Authenticated requests and join**
- `202-230` **Synchronisation and ordering**
- `231-326` **Evidence and the verdict**
- `327-366` **Event chain and receipts**
- `367-385` **Limits and refusals**
- `386-404` **Legacy contexts**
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

| Operator controls        | Can still                                                                                                   | Detected by / when                                                                                                                  |
|--------------------------|-------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------|
| Application              | Serve different bytes to different visitors; sign two histories; stop reporting.                            | Two signed heads with one size → `conflict` at every node that holds both. Selective bytes → only observers that received them.   |
| Application + its origin | Replace HTML, the verifier script, CSP/SRI and the badge for its own visitors.                             | Not from inside that origin. A native client or a master view with its own anchor sees the network evidence instead.              |
| One master               | Withhold objects, answer stale, refuse joins, transport forged attestations.                               | Forged attestations fail their signature. Withholding shows as missing or stale evidence; other masters answer independently.     |
| Primary master           | Sequence events in its order, refuse events, sign two blocks for one height, change the inactivity policy. | Two blocks per height → `conflict` at every witness. Refusals stay `submitted`. Policy changes are signed and replicated.          |
| Several masters, one org | Look like many signers.                                                                                     | Only an operator assignment the verifier trusts separates groups; unassigned signers are reported, never counted as independent. |

Nothing in this protocol proves which code runs **inside** a node. An observation of a node's public
answers proves only what was observed.

## Roles and rights

| Role             | Configured as                                        | Reachable                    | May sign                                                                     | Accepts joins |
|------------------|------------------------------------------------------|------------------------------|------------------------------------------------------------------------------|---------------|
| Primary master   | a master that founds (explicitly no upstream)        | public URL                   | genesis, policy, admissions, sightings, attestations, blocks, witnesses     | yes           |
| Secondary master | a master with an upstream master                     | public URL                   | admissions, sightings, attestations, witnesses                              | yes           |
| Default peer     | a node with exactly one upstream master              | outbound only                | attestations (through its master)                                            | no            |
| Application      | a web application with a chosen master               | public origin (it is an app) | its ledger entries and heads, liveness requests, chain events, key rotation | no            |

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

| Identifier | Derivation                                                                                       | Example        |
|------------|--------------------------------------------------------------------------------------------------|----------------|
| node id    | `base64url(sha256(raw public key)[0:16])`                                                         | `Zm9v…` (22)   |
| network id | `"n1." + base64url(sha256("wf-net-genesis-v1\n" + canonical(genesis body))[0:16])`               | `n1.…`         |
| app id     | `"app1." + base64url(sha256("wf-net-app-v1\n" + raw initial app public key)[0:16])`              | `app1.…`       |
| object id  | lowercase hex `sha256(canonical(signed object))`                                                 | 64 hex         |
| chain id   | the network id                                                                                   |                |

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

| `t`                     | Signer                     | Body fields (besides `by`, `net`)                                                                                                                  |
|-------------------------|----------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------|
| `wf-net-genesis-v1`     | primary                    | `name`, `primary` `{node, key, url}`, `policy` `{inactive_days, attest_max_age, min_groups}`, `created_at` (no `net`)                                |
| `wf-net-node-v1`        | any node                   | `role` (`app`/`master`/`peer`), `url` (null for peers), `software`, `boot`, `debug`, `operator` (masters, self-declared, optional), `ts`           |
| `wf-net-join-v1`        | the joining node           | `role`, `url`, `aud` (entry master node id), `nonce` (from the challenge), `app` (applications), `ts`; `net` is the expected network or `null` |
| `wf-net-member-v1`      | the admitting master       | `member` `{node, key, role, url, app}`, `join` (object id of the request), `admitted_at`                                                            |
| `wf-net-policy-v1`      | primary                    | `seq` (≥ 1), `prev` (object id or 64 zeros), `inactive_days`, `attest_max_age`, `min_groups`, `ts`                                                 |
| `wf-net-request-v1`     | the requesting member      | `aud`, `method`, `path`, `digest` (hex sha256 of the raw body), `nonce`, `ts`                                                                     |
| `wf-net-app-head-v1`    | application (current key)  | `app`, `seq`, `hash`, `root`, `ts`                                                                                                                 |
| `wf-net-seen-v1`        | master                     | `app`, `request` (object id of the authenticated liveness request), `ts` (the master's clock)                                                      |
| `wf-net-attest-v1`      | master or default peer     | `app`, `kind` (`head`/`artifact`), `head` `{seq, hash, root}`, `via` (`origin`/`master`), `observed_at`, kind specific `checks` / `artifact`       |
| `wf-net-rotate-v1`      | application (old key)      | `app`, `seq`, `new_key`, `ts`                                                                                                                      |
| `wf-net-revoke-v1`      | primary                    | `subject` (node id), `reason`, `ts`                                                                                                                |
| `wf-net-event-v1`       | application                | `app`, `ns`, `type`, `commit`, `key` (optional single-use state key), `nonce`, `ts`                                                                |
| `wf-net-block-v1`       | primary                    | `height`, `prev`, `root`, `events` (event ids in order), `ts`                                                                                      |
| `wf-net-witness-v1`     | master                     | `height`, `block` (object id), `root`, `ts`                                                                                                        |
| `wf-net-operator-v1`    | master                     | `seq` (≥ 1), `prev` (object id of the signer's previous declaration, 64 zeros for `seq` 1), `url`, `operator` `{name, form, country, ids}`, `imprint`, `ts` |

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

| Data                 | Order and merge rule                                                                                                   |
|----------------------|------------------------------------------------------------------------------------------------------------------------|
| Genesis              | One per network; a second one is `NETWORK_MISMATCH`.                                                                  |
| Policy               | Highest valid `seq` on a chain to the genesis; same `seq`, different object → `conflict`.                             |
| Operator declaration | Per master the valid object with the highest `seq`; two different ones with that `seq` → `OPERATOR_EQUIVOCATION`.     |
| Admissions           | Per member node id the earliest valid admission; later ones are duplicates.                                           |
| Application heads    | Per app the largest `seq`; same `seq`, different `hash` or `root` → `conflict` (both objects kept forever).          |
| Rotations            | Per app by `seq`; gaps wait, duplicates with another key → `conflict`.                                                |
| Sightings            | Set union; `last_seen` is the maximum `ts` not later than the receiver's clock plus 60 s.                             |
| Attestations         | Set union, kept per signer; a newer one of a signer supersedes its older ones for the verdict.                        |
| Blocks and witnesses | Per height one block; a second signed block for a height → `conflict`; witnesses are a set per block.                 |

During a partition each side keeps accepting what it can verify. A dashboard marks objects that
have not been seen by another master as **local**, a chain event without a block as **pending**.
Merging after a partition is a set union under these rules, so the result does not depend on the
order in which pages arrive. Signed contradictions are never resolved by timestamps.

## Evidence and the verdict

`GET /api/v1/apps/{app}/evidence` on any master returns a bundle of raw signed objects: `responder`
(the master's node statement), `genesis`, `policies`, `members`, `app` `{id, admission, rotations}`,
`head`, `heads` (heads referenced by attestations), `consistency` (proofs from each attested head to
`head`), `attestations`, `sightings`, `conflicts` (pairs of contradicting objects) and
`generated_at`. The verifier trusts none of it beyond the signatures.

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
   Artifact attestations with `served-mismatch` or `reference-mismatch` → `mismatch`.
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

| Status           | Level      | Meaning                                                                                     |
|------------------|------------|---------------------------------------------------------------------------------------------|
| `witnessed`      | `verified` | At least `min_groups` operator groups recognised by the verifier confirm the current head.  |
| `declared`       | `declared` | Fewer recognised groups, but at least `min_groups` distinguishable declared operators.      |
| `single-witness` | `limited`  | Operational and consistent, but confirmed by fewer recognised groups and declared operators.|
| `unobserved`     | `unclear`  | Known app, no usable attestation yet.                                                       |
| `stale`          | `unclear`  | Attestations exist but are older than the policy allows.                                    |
| `inactive`       | `unclear`  | Not seen for longer than the network's inactivity period; tracking ended.                  |
| `unknown`        | `unclear`  | The network does not know the app.                                                          |
| `mismatch`       | `critical` | An observer saw served bytes that differ from the claim or the reference.                   |
| `conflict`       | `critical` | Two validly signed, contradicting statements exist; both are in the bundle.                |
| `invalid`        | `critical` | A required signature, the network anchor or the membership chain does not verify.          |

The result is machine readable: `status`, `level`, `reasons` (codes), `app`, `net`, `anchor`
`{net, mode}`, `basis` `{seq, hash, root, head}`, `signers` `[{node, role, group, declared, operator,
observed_at, match}]`, `independence` `{members, masters, proving, independent_groups, unassigned,
required, declared_groups, declared {group: {basis, nodes, names}}, unresolved [{node, reason}]}`,
`evidence_age` (seconds since the newest proving attestation), `last_seen`, `responder`
`{node, role, url}` and `debug`.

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
  block every few seconds: `height` = previous + 1, `prev` = previous block id (64 zeros for the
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
| `included`  | A primary-signed block contains it; the proof verifies against that block's root.                    |
| `declared`  | Fewer recognised groups, but at least `required` distinguishable declared operators witnessed it.    |
| `witnessed` | At least `required` operator groups the verifier recognises, other than the primary, witnessed it.    |
| `rejected`  | Refused with a reason (`ALREADY_CONSUMED`, `INVALID_EVENT`, …).                                       |
| `invalid`   | The receipt does not verify (signature, position, proof, anchor); it proves nothing.                  |

`finality` is always `none`: a witness confirms that a master verified a block, not that no other
history exists. A consumer that needs a minimum confirmation (a future wallet) passes
`required_groups` and treats anything below it as pending; nothing in this protocol may be read as
BFT finality or an irreversible payment.

## Limits and refusals

| Limit                           | Value     | Refusal                    |
|---------------------------------|-----------|----------------------------|
| Signed object                   | 16 KiB    | `TOO_LARGE`                |
| Chain event                     | 2 KiB     | `TOO_LARGE`                |
| Request body                    | 256 KiB   | `TOO_LARGE`                |
| Sync page                       | 200 objects / 2 MiB | `TOO_LARGE`      |
| Clock skew of requests          | ±60 s     | `STALE_REQUEST`            |
| Replay window of request nonces | 10 min    | `REPLAYED`                 |
| Membership chain depth          | 16        | `MEMBER_INVALID`           |
| Evidence bundle                 | 2 MiB     | `TOO_LARGE`                |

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
- The legacy trust score (0–100, caps, `independent_observers`) maps to the verdict as follows:
  `independent_observers` → `independent_groups` under the verifier's assignment; the cap of 70
  below two observers → `single-witness`; `unclear` without an observer → `unobserved`/`stale`;
  critical caps (`equivocation_free`, `root_agreement`, `local_copy_valid`) → `conflict`/`invalid`;
  `artifact:*` mismatches → `mismatch`. The tenure ramps (`peer_tenure`, `observation_tenure`)
  remain display signals and never lift a verdict.
