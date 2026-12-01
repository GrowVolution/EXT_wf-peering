# Changelog

## 1.0a1

### Applications move away from a failed master — 1 December 2026

- `PROTOCOL.md` § Live link, redirects: an application whose master has had no live link and no answered
  liveness request for longer than `after` of the policy in force (150 s without a `fallback`
  announcement) moves on its own — a redirected target back to the configured master first, otherwise
  to a random known master (genesis primary and the masters its master lists) that answers its health
  endpoint and serves a matching signed node statement. A default peer keeps the old rule.

### Outage detection without a live link — 1 December 2026

- `PROTOCOL.md` § Fallback primary, Detection: a secondary that has received no primary tick for three
  intervals asks the primary directly for its newest tick, at most once per interval. Outside an outage
  that tick only keeps the detection current (not forwarded, not acknowledged, no network time), so a
  live link that is still reconnecting after the primary's return no longer opens a new outage.

### PROTOCOL.md in the wheel — 1 December 2026

- The wheel ships `wf_peering/.agents/PROTOCOL.md`, a byte copy of the distribution root's `PROTOCOL.md`,
  next to the SKILL that links and indexes it, so an installed package answers protocol questions too; a
  test keeps both copies equal.

### Fair step-down after the primary's return — 1 December 2026

- `STEP_DOWN_REFUSED` is signed only for a fallback tick signed later than `max(2 intervals, after)` after
  the member itself saw the primary's return (`sealing.detected_at`), no longer two intervals after the
  primary's own tick time: a fallback that learned of the return later through the mesh is not accused.

### Fallback primary — 29 November 2026

- **Fallback configuration.** New context `wf-net-policy-v3` = `wf-net-policy-v2` plus `fallback`
  `{after, collect, seal}` (seconds; 30–86400, 10–3600, 60–86400, else `INVALID_FALLBACK`;
  `network.DEFAULT_FALLBACK` = 150/60/600) on the same `seq`/`prev` chain. `network.policy(...)` reports
  `fallback` (`None` for a genesis, v1 or v2 policy) and `ts` of the policy in force.
- **Election and incidents.** New network objects `wf-net-stats-v1` (signed capacity statement of a
  secondary bound to the outage anchor, round, roster digest and policy), `wf-net-fallback-v1` (the
  winner's claim) and `wf-net-incident-v1` (`rejected`, `returned`, `stepped-down`, `withheld`), signed
  only by admitted masters (statements and claims never by the primary); `network.RECORD_CONTEXTS`,
  `network.PRIMARY_CONTEXTS`, `network.signed_tick(...)`, `network.signed_by(...)`. New live message
  `wf-net-fallback-tick-v1` (`live.FALLBACK_TICK_CONTEXT`). `wf_peering.protocol.fallback` holds the
  scoring (`score`, `elect`, `quorum`, `majority`, `roster_digest`, `deviation`, `proven`),
  `wf_peering.protocol.election.Coordinator` the I/O-free state machine every secondary runs
  (detection, statements, decision, exclusion of unreachable members by a strict majority, deviation
  checks, rejection quorum, re-election, return of the primary, sealing deadline; `export`/`restore`).
- **Chain.** New context `wf-net-block-v2` = `wf-net-block-v1` plus `records` (sealed fallback records,
  up to 64; a block may have no events then). `chain.check_block(..., records)` verifies them
  (`RECORD_MISSING`, `RECORD_MISMATCH`, `RECORD_REPEATED`, `RECORD_<problem>`); `ChainState.records`.
  Heights stay primary-signed; events submitted during an outage wait for the primary.
- **Verdict.** `evaluate` returns `resilience` (status `stable`/`unknown`/`fallback`/`recovered`/
  `degraded`, last primary tick and return, current fallback with its declared operator, deviations,
  policy changes after the return, secondaries at the outage as `declared` and `recognised` separately,
  sealing, flags) from the bundle's new `fallback` and `seals` lists; `status` and `level` are
  unchanged. `PROTOCOL.md` § Fallback primary and § Evidence specify it.
- **Vectors.** `vectors/network.json` gains `resilience` (17 cases), `election` (5 cases), 7 objects
  and 8 negatives; `live.json` gains the fallback tick and 2 negatives. Existing expectations are
  unchanged.
- **Upgrade:** a verifier that does not know the new contexts stops the policy chain at the last v2
  object and refuses `wf-net-block-v2` (`UNKNOWN_TYPE`); every earlier context keeps verifying with
  unchanged bytes.
- Agent docs: SKILL reorganised around task routes with a line-range map of `PROTOCOL.md`; eval
  cases in `.agents/evals/` for `claude plugin eval`.

### Trusted references from the primary — 27 November 2026

- **One reference set per network.** The trusted reference set (artifact id → manifest URL) is part
  of the signed network policy: new context `wf-net-policy-v2` = `wf-net-policy-v1` plus `references`,
  on the same `seq`/`prev` chain, signed only by the genesis primary. `network.policy(...)` reports it
  as `references` of the policy in force (`None` for a genesis or v1 policy);
  `network.policy_chain(...)` also returns the v2 links; `network.references_problem(...)` validates a
  set (`INVALID_REFERENCES`: at most 32 entries, artifact-id keys, printable `http(s)` URLs without
  `#`).
- **Provenance of observations.** Artifact attestations are signed as `wf-net-attest-v2` with
  `artifact.policy` (the reference set used, or `null`); head attestations stay v1. `evaluate`
  reports `policy.id`, `policy.references` and per artifact `signed_status`, `provenance`
  (`primary`, `superseded`, `none`, `legacy`, `unknown`), `policy` and `policy_seq`. A signed
  `verified`, `outdated` or `reference-mismatch` counts only under the set in force; otherwise the
  effective `status` is `unreferenced`. **Behaviour change:** a v1 `reference-mismatch` (made under a
  node's own configuration) no longer makes a verdict `mismatch`.
- **Vectors.** `vectors/network.json` gains 10 evidence cases, 3 objects and 15 negatives; every
  evidence expectation now also carries `policy_seq`, `references` and `artifacts`. `live.json` is
  unchanged.
- `PEERING_TRUSTED_REFERENCES` is read only by the primary master; every other node ignores it.
- `PROTOCOL.md` § Live link: relays also push policy objects they learned through synchronisation.

### Live link — 25 November 2026

- **Live link.** Members keep one outbound connection to their master's WebFluid event socket
  (`/ws/events`, `wss://` over TLS) instead of polling it. `PROTOCOL.md` § Live link specifies the two
  public queries (`peering:live:hello`, `peering:live:send`), the per-member channel, the frames, the
  routing through chains of secondaries and the reconnect rules; `wf_peering.utils.livesocket` brings
  the client (`LiveSocket` on `httpx-ws`, `Backoff`).
- **Signed live messages.** New contexts `wf-net-hello-v1`, `wf-net-tick-v1`, `wf-net-ack-v1`,
  `wf-net-load-v1`, `wf-net-redirect-v1`, `wf-net-work-v1` and `wf-net-result-v1`
  (`wf_peering.protocol.live`): signed like network objects and checked for network, membership, role,
  target, freshness (±120 s) and repetition at every hop, but never evidence and never stored. The
  network objects, the verdict and `vectors/network.json` are unchanged; `vectors/live.json` is new.
- **Heartbeat and active set.** Only the primary signs ticks; members acknowledge each one. A member
  that stays silent longer than `PEERING_INACTIVE_HOURS` (1) leaves the active set and returns with
  its next acknowledgement.
- **Assignment and load.** `wf_peering.protocol.spread` holds coarse locations, distances, the rule
  distance → occupancy within `PEERING_SPREAD_TOLERANCE_KM` (300) → load exclusion, and the load
  hysteresis (`LoadState`); `wf_peering.utils.capacity.CapacityProbe` measures against cgroup limits;
  `LocationService` determines a coarse location at start (ipify and GeoJS by default, configurable,
  in memory only).
- **Settings.** `PEERING_INACTIVE_HOURS`, `PEERING_LOAD_INTERVAL`, `PEERING_CPU_CRITICAL`,
  `PEERING_RAM_CRITICAL`, `PEERING_SPREAD_TOLERANCE_KM`, `PEERING_REDIRECT_COOLDOWN`,
  `PEERING_WORK_TIMEOUT`, `PEERING_SYNC_INTERVAL`, `PEERING_RECONNECT_MAX`, `PEERING_LOCATION`,
  `PEERING_LOCATION_IPV4_URL`, `PEERING_LOCATION_GEO_URL`. `PEERING_NET_INTERVAL` is the tick interval
  of a primary and the interval of fallback heartbeats over HTTP.
- `netcheck.literal` is public (it was `_literal`).
- **Upgrade:** install the new dependencies `httpx>=0.28.1` and `httpx-ws>=0.10,<0.11`. A role
  implementation that offers the live link enables `EXT_EVENTS`; one that only connects to it needs
  nothing more. Verifiers of evidence and receipts need no change.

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
