---
name: extension-wf-peering
description: Work on or with `wf-peering`, the WebFluid extension that both sides of the peering network share — node identity, the signed hash-chained ledger, key log and signed-action replay, integrity records, Merkle proofs, checkpoints, the trust assessment and the public read-only API. Load it before changing any protocol, verification, ledger or trust code of the peering network, before writing a `NodeRole`, and before mounting its API in a host or peer application.
---

# wf-peering — agent guide

<!-- index -->
This file is short enough to read whole; the ranges are for coming back to one section. Every file
it points to opens with an index of the same shape — read those first 30 lines, then only the ranges
the task needs.

- `23-44` **Rules**
- `45-51` **Verify**
- `52-71` **Contract map**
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
- `100-135` **Configuration**
- `136-178` **Protocols**
  - `163-178` Network protocol
- `179-215` **Public API**
  - `201-215` Integrity records and reference manifests
- `216-231` **Network building blocks**
- `232-244` **Trust score (legacy view)**
- `245-258` **Security notes**
- `259-268` **Limits**
- `269-293` **Verification rules**
<!-- /index -->
