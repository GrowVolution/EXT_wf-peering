# Changelog

## 1.0a1

### Operator declarations — 21 November 2026

- **`wf-net-operator-v1`.** Every master signs an operator declaration from the public fields of its
  imprint: name, legal form, country and register entry, VAT or economic identification number, bound
  to the network, its node key, its admitted origin and a `seq`/`prev` chain, plus a digest of the full
  public imprint. Addresses and contact data are not part of it. Bundles and receipts carry the newest
  declaration of each signer; any master may relay it, clients verify the original signature.
- **Declared operators in the verdict.** `evaluate` groups proving signers by their normalised
  identifiers (union of keys, lower bound for unresolved signers) and reports `declared_groups`,
  `declared` and `unresolved` next to the verifier's own recognised groups. New status `declared`
  (level `declared`) between `single-witness` and `witnessed`; `witnessed` still requires recognised
  groups. A local assignment can merge declared operators, never split them (`LOCAL_SPLITS_DECLARED`).
  Receipts gain the same split (`declared` never counts as `witnessed`).
- **Vectors.** Declaration objects, negative objects and the cases `declared-*`, `local-*`; strict JSON
  cases for nested and escaped duplicate keys and trailing data, and `wire` cases judged from raw bytes.

First version: the node core both roles of the peering network run — protocols, storage,
verification, checkpoints, the trust assessment and the public API handlers — in one package, so
a host and its peers share one implementation.

Requires WebFluid `1.0.0rc1`. The documentation is split by reader: `README.md` says what the
extension is and why it exists, `DOCS.md` explains the protocol, the roles and the operation of a
node to the people who run one, `src/wf_peering/.agents/CONTRACT.md` holds the integration surface — expansion, settings,
protocols, public API, trust score, security notes and limits — and `src/wf_peering/.agents` tells a
coding agent how to work on it or with it. Nothing in the package's API changed with that split.

- `CONTRACT.md` moves to `.agents/CONTRACT.md`, next to the skill, so everything addressed to agents
  lives in one folder.
- Every service is a class exported from `wf_peering.services`: `IdentityService`, `LedgerService`,
  `JournalService`, `AccountService`, `IntegrityService`, `PeerService`, `UptimeService`,
  `CheckpointService`, `TrustService`, `StateService`, `ConflictService` and `StatusService`. The
  module functions of `accounts`, `checkpoints`, `ledger`, `peers`, `status` and `trust` are
  methods of their service now, `services.store` is split into `services.state`,
  `services.conflicts` and `utils.serialization`, every exception lives in `wf_peering.exceptions`
  (the integrity record error is `IntegrityRecordError`), and the package imports itself absolutely.
  **Upgrade:** import services from `wf_peering.services` and exceptions from
  `wf_peering.exceptions`; `Ledger` is `LedgerService`, `Peers` is `PeerService`,
  `NodeIdentity` is `IdentityService`, `State` is `StateService`, `Conflicts` is `ConflictService`,
  and so on; `verify_claim`, `check_node`, `next_at` and `summary` are called on their service.
- Protocols: WF-CJSON-1 canonical JSON, RFC 6962/9162 Merkle roots with inclusion and consistency proofs,
  signed ledger entries and heads, node journal, key log (`wf-keylog-v1`), signed actions (`wf-action-v1`),
  integrity records, checkpoints, trust reports, the host–peer handshake.
- Storage of both roles in `peering_*` tables, the signed ledger with `append` (host) and `ingest` (peer)
  including fork, truncation and equivocation detection.
- Account replay, integrity storage, network policy with DNS pinning, peer directory, uptime, daily
  checkpoints with a role-specific basis, trust assessment with disclosed basis and caps.
- `NodeRole` as the only seam between host and peer.
- The public API handlers with `register()`, and the status page served under `/wf-peering/static`.
- Shared jobs; the startup reset keeps peer sockets that connected before the startup job ran.
- Requires `EXT_BABEL`: the status page is translated on the server (`i18n/default.json`, English and
  German, `PEERING_*` keys) instead of in `status.js` by the browser language.
- Debug mode (`wf run -d`) allows `http` and local addresses like `PEERING_ALLOW_INSECURE`, leaves the
  HTTPS and TLS signals out of the trust assessment and discloses `debug` in every signed trust report.
- Peers without contact for `PEERING_PEER_INACTIVE_DAYS` days (30; `0` turns it off) become inactive and
  leave `GET /peers`, the status counts and the trust population; they are re-checked daily, come back on
  the next contact, and every expiry is journaled as `peering:peers-inactive`.
- Key log: `browser.link` and `browser.unlink` with the replayed `links`, `HOST_ASSERTED_LINK` (critical) and
  `HOST_ASSERTED_UNLINK` (normal); `self` may not link or unlink; links end with a device bound by recovery
  or the host and with `device.revoke`. A `device.revoke` with `reset: true` is valid without a bound device.
- Layout: the settings, `NodeRole` and the shared jobs are modules of their own (`wf_peering.settings`,
  `wf_peering.role`, `wf_peering.jobs`, the latter formerly `services/tasks.py`), and the network checks
  moved to `wf_peering.utils.netcheck`; `services/` keeps the stateful parts. The package's `__all__` is
  unchanged.
- Pushed integrity records (`Integrity.push_id`, `Integrity.retract`): appended when an artifact changes,
  never marked missing by an integrity run, retracted only by their owner. Records with `served: false`
  are listed separately on the status page.
- `GET /status` reports `debug`, so a browser check can tell a debug host whose page it may open on a
  loopback address.
- `services.peers.verify_claim(url, node)` checks that a peer's claimed URL serves that node's signed
  statement; hosts refuse a peer connection with `URL_UNREACHABLE` or `URL_NOT_VERIFIED` otherwise.
- The startup job is scheduled with `misfire_grace_time=None`. With APScheduler's default of one second
  it was skipped on any host that needs more than a few seconds to enable its Additives, so the node
  start, the connection reset, the checkpoint backfill, the role's startup and the first probes, ledger
  verification and trust assessment never ran.

- Trust builds up over time. The history category weighs `checkpoint_track_record` (verified daily
  checkpoints among the last 30), `observation_tenure` (days since the node's first checkpoint) and,
  per peer, `peer_tenure` (days since it was first seen or last changed its key); reachability adds
  `uptime_30d`. Tenure reaches its full value after 30 days. A verified peer counts as an independent
  observer only after `PEERING_OBSERVER_TENURE_HOURS` (24, `0` turns it off, debug mode ignores it)
  under its current key; until then the population reports it as `seasoning`, and the status page
  shows that count.
- The expansion error for a missing `NodeRole` names the two roles instead of the applications that
  provide them.

### Network of masters, peers and applications

The host–peer topology becomes a network: masters (one primary, any number of secondaries) form it,
default peers take part through one master without any inbound surface, and applications join it as
peripheral participants with their own identity. `PROTOCOL.md` specifies the wire protocol so that a
second client can implement it independently; `vectors/network.json` is its conformance test.

- Roles are `app`, `master` and `peer`; `host` is accepted as the legacy name of `app`. `NodeRole`
  gains `serves_ui` (assets and template only when true) and `shared_jobs` (the shared jobs a role
  runs) plus `retention()`. `settings` gains `is_app`, `is_master`, `legacy_role`, `anchor`,
  `operators`, `net_interval`, `block_interval`; `PEERING_HOST`/`PEERING_HOST_KEY` are no longer read
  and a peer has no origin. **Upgrade:** a role that still calls itself `host` keeps working; set
  `serves_ui = False` on a role without public pages.
- New signed objects with their own contexts (`wf-net-genesis-v1`, `-node-`, `-join-`, `-member-`,
  `-policy-`, `-request-`, `-app-head-`, `-seen-`, `-attest-`, `-rotate-`, `-revoke-`, `-event-`,
  `-block-`, `-witness-v1`) in `protocol.network`; the verdict in `protocol.evidence`; the event chain
  in `protocol.chain`; the operator assignment in `protocol.operators`. Verifiers that do not know a
  context refuse the object. Legacy contexts and their vectors are unchanged; an application keeps
  signing legacy statements, checkpoints and trust reports with `role: "host"`.
- `canonical.strict_loads` parses network input and refuses duplicate keys, floats, deep nesting and
  oversized documents.
- `BindingService` keeps the node's network binding (founded, trusted on first use or pinned by
  `PEERING_NETWORK_ANCHOR`) and refuses another network; `NetClient` joins a master (challenge, signed
  join, verified admission chain) and sends signed requests; `netcheck.post_json` posts under the same
  network policy; `IdentityService.net_statement()` signs the `wf-net-node-v1` statement.
- Reference manifests may carry an `http` digest per version (exact served bytes, also as SRI); the
  text normalisation applies only to `sha256`.
- `Peering.texts()` returns the translated status page strings; `status.js` tolerates a page without
  its score element.

### Audit hardening

- `LedgerService.check_head(remote, expected_key=None, origin=None, max_age=600)` validates signed
  heads before comparison: signer identity, key binding, schema, origin, integer sequence, digests,
  timestamp and empty-ledger consistency. Timestamps allow up to 60 seconds of future clock skew.
- Verified observer counts require a recent successful probe and a matching or verified-prefix head;
  ahead and empty histories do not establish consistency. Prefix comparisons also check the root.
- Checkpoints reject foreign origins, incompatible schemas, malformed ledger coordinates and state roots.
  `remember_remote(..., expected_key=None)` lets a transport bind a checkpoint to its authenticated
  sender. Agreement counts a node once, treats same-day equivocation as divergence and compares
  replayed state roots when ledger sizes are equal.
- Outbound HTTP uses a total response deadline and identity encoding. Compressed responses are
  refused before decompression (`ENCODING_NOT_ALLOWED`); size limits still apply. Ambiguous paths
  are rejected. `netcheck.tls_context()` is the shared, cached TLS context factory.
- The string `"False"` no longer enables insecure networking. `cryptography>=50.0.0` is declared directly.
- Merkle-root hashing runs off the event loop. Protocol and schema versions remain 1: the signed
  formats are unchanged; verification of the existing format is stricter.
