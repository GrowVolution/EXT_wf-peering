---
name: extension-wf-peering
description: Work on or with `wf-peering`, the WebFluid extension that both sides of the peering network share — node identity, the signed hash-chained ledger, key log and signed-action replay, integrity records, Merkle proofs, checkpoints, the trust assessment and the public read-only API. Load it before changing any protocol, verification, ledger or trust code of the peering network, before writing a `NodeRole`, and before mounting its API in a host or peer application.
---

# wf-peering — agent guide

<!-- index -->
This file is short enough to read whole; the ranges are for coming back to one section. Every file
it points to opens with an index of the same shape — read those first 30 lines, then only the ranges
the task needs.

- `23-56` **Rules**
- `57-63` **Verify**
- `64-83` **Contract map**
<!-- /index -->

`wf-peering` is the one implementation every application, master and peer runs, so all reach the
same verdict about the same bytes. It is a `FluidExtension` that is expanded with a role, not a
battery: the process says whether it is an application, a master or a peer, and the extension brings
storage, jobs, the protocol, the client, the public API and — for roles with pages — the status page.

## Rules

1. **Protocol code is pure.** `wf_peering.protocol` does no I/O and depends on nothing but the
   standard library and `cryptography`; a change there changes what every node accepts, so it needs
   a test vector and a version bump of the format it touches.
2. **Roles differ only behind `NodeRole`.** Shared services never import a role implementation; a
   new difference becomes a method or attribute of the role (`serves_ui`, `shared_jobs`).
3. **Expand exactly once per process, with one role.** `peering.expand_fluid(fluid, role=…,
   root=…)`; a second expansion with another role raises.
4. **Never weaken a verification to make a sync pass.** Forks, truncations, equivocations and
   signature failures are findings to record, not errors to swallow.
5. **Debug mode is disclosed.** Anything relaxed under `DEBUG_MODE` must keep appearing as
   `debug: true` in signed reports and `/status`.
6. **The public API is read-only** and mounted with the application's limiter through
   `wf_peering.api.register(router, limit)`; write paths belong to the role's own routes.
7. **The network protocol is `PROTOCOL.md` plus `vectors/network.json`.** A change of a signed
   object, a refusal code or a verdict rule updates both (`python -m wf_peering.vectors.build`) and
   gets a new context instead of new semantics under an old one.
8. **Every change of a route, a setting or a record format is a contract change.** Record it in
   `CHANGELOG.md` and `CONTRACT.md` with the version it lands in, so every role implementation can
   follow it; this package never adapts itself to one of them.
9. **Live messages stay out of the evidence.** Live contexts live in `protocol.live`, never in
   `network.TYPES`, so no evidence bundle, receipt or browser/Dart verifier ever sees them. Each is
   checked at every hop (signature, network, membership and role, target, freshness, message id) and
   relays forward it unchanged; a new or changed one updates `PROTOCOL.md` § Live link and
   `vectors/live.json`.
10. **Location is coarse and volatile.** Positions are 0.1° integers, held by `LocationService` in
    memory only and sent to the own master only; no network object carries one, and every function
    must keep working when the lookup fails.
11. **Trusted references come from the primary's signed policy only.** `settings.references` is the
    primary's input for `wf-net-policy-v2`, never a reference set of any other node; observers use
    `references` of the policy in force and sign `wf-net-attest-v2` naming that policy. A verifier
    change to provenance updates Python, the JS utility and the Dart SDK together.

## Verify

- `pytest` from the distribution root runs the protocol, verification and network tests; a role implementation tests its own side
  in its own repository.
- `GET /status` of a node shows its role, protocol and schema version, debug flag, ledger head and
  latest checkpoint.

## Contract map

<!-- index CONTRACT.md -->
Sections of `CONTRACT.md`, as that file stands now:

- `29-44` **At a glance**
- `45-99` **Using it**
  - `81-89` Status page and translations
  - `90-99` Debug mode
- `100-147` **Configuration**
- `148-194` **Protocols**
  - `177-194` Network protocol
- `195-231` **Public API**
  - `217-231` Integrity records and reference manifests
- `232-251` **Network building blocks**
- `252-264` **Trust score (legacy view)**
- `265-285` **Security notes**
- `286-295` **Limits**
- `296-326` **Verification rules**
<!-- /index -->
