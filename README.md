# wf-peering

> A WebFluid extension: the shared node core of the peering network.

Independent nodes replicate, verify and confirm what WebFluid applications publish about themselves, so
nobody has to take an application's word for it — not even the word of its own operator. The network
has three kinds of participants:

| Role                              | Job                                                                                                                                          |
|-----------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------|
| **Master**                        | Forms the network: one primary founds it and sequences the event chain, secondaries join it; every master admits members and answers checks. |
| **Peer**                          | Takes part through one master, only with outbound connections: it replicates applications itself and signs what it observed.                 |
| **Application**                   | A web application that joins through a master: it keeps its signed ledger, proves that it is alive and receives verifiable evidence.         |
| **`wf-peering`** (this extension) | Everything the roles must do identically: the protocols, the storage, the verification, the verdict, the client, the public API handlers.    |

All roles must reach the same verdict about the same bytes. Keeping that code in one package instead of a
copy per role is the reason this extension exists. `PROTOCOL.md` specifies the wire protocol for
implementations in other languages, `src/wf_peering/vectors/network.json` is their conformance test.

---

## Why

A host cannot prove by itself that it serves what it claims, and integrity checks that every
project writes for itself are checks nobody can compare. `wf-peering` is the one implementation
both sides of the peering network share — the host and the independent peers — so a
host and its peers reach the same verdict about the same bytes, and every improvement to the
protocol reaches all of them at once. Projects do not build transparency logs or peer
verification; they enable this.

---

## What it contains

| Package                 | Content                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
|-------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `wf_peering.protocol`   | Pure, I/O-free protocol code: canonical JSON, Merkle trees and proofs, ledger entries, key log, signed actions, integrity records, network policy, network objects, the verdict, the event chain, operator assignment, the signed live link messages, the assignment rule (distance, occupancy, load), the fallback primary (`fallback`: scoring and checks, `election`: the per-secondary state machine, `resilience`: the verdict part), legacy trust scoring. |
| `wf_peering.models`     | The SQLAlchemy models (`peering_*` tables) both roles store their state in.                                                                                                                                                                                                                                                                                                                                                                                      |
| `wf_peering.services`   | One `<Domain>Service` per concern, exported from the package: identity, ledger (`append` on the host, `ingest` on a peer), journal, accounts, integrity, peers, uptime, checkpoints, trust, state, conflicts, status, location.                                                                                                                                                                                                                                  |
| `wf_peering.utils`      | `netcheck`: fetching and inspecting a remote origin under the network policy (DNS pinning, TLS, size limits); `netclient`: joining a master and signed requests; `livesocket`: the live link client for a master's event socket; `capacity`: CPU and memory against container limits; `serialization`: the compact JSON every table stores.                                                                                                                      |
| `wf_peering.vectors`    | `network.json`, `live.json` and their generator: the conformance vectors of the network protocol and of the live link.                                                                                                                                                                                                                                                                                                                                           |
| `wf_peering.exceptions` | `CanonicalError`, `IntegrityRecordError`, `PolicyError`, `LedgerError`, `CheckError`.                                                                                                                                                                                                                                                                                                                                                                            |
| `wf_peering.settings`   | The `PEERING_*` settings of the process (`settings`, `configure`) and the protocol constants (`HOST_API`, `PEER_API`, `HOST_SOCKET`, versions).                                                                                                                                                                                                                                                                                                                  |
| `wf_peering.role`       | `NodeRole`, the seam between host and peer, and the role the extension was expanded with.                                                                                                                                                                                                                                                                                                                                                                        |
| `wf_peering.jobs`       | The shared jobs (startup, heartbeat, probes, trust, ledger verification, activity, retention, checkpoint) and `guarded`, which an application wraps its own jobs in.                                                                                                                                                                                                                                                                                             |
| `wf_peering.api`        | The public, read-only API handlers both roles serve, and `register()` to mount them on a router.                                                                                                                                                                                                                                                                                                                                                                 |
| `static/`, `templates/` | The status page both roles render (`/wf-peering/static/…`).                                                                                                                                                                                                                                                                                                                                                                                                      |

Everything that differs between host and peer is behind one interface, `NodeRole`
(`wf_peering.role`): the startup work, where a checkpoint's ledger size comes from and where it is
published, the signals only one side can observe, the extra status fields. Each side implements it once,
as its host or peer role; the shared services never import a role implementation.

---

## Using it

```python
from wf_peering import peering

peering.expand_fluid(fluid, role=MyAppRole(), root=additive_dir)  # an application, e.g. in an Additive's before_enable
peering.expand_fluid(app, role=MyNodeRole())                      # a master or peer, e.g. in its prepare_fluid()
```

The extension is expanded with the role of the process that uses it; the settings, jobs, API and
status page it brings are described in [CONTRACT.md](src/wf_peering/.agents/CONTRACT.md).

## For developers and agents

- [CONTRACT.md](src/wf_peering/.agents/CONTRACT.md) — expansion, settings, protocols, public API, building blocks, limits
- [PROTOCOL.md](PROTOCOL.md) — the normative network protocol: roles, signed objects, join, sync, verdict, receipts
- [.agents/SKILL.md](src/wf_peering/.agents/SKILL.md) — what a coding agent needs to work on or with it
- [CHANGELOG.md](CHANGELOG.md) — what changed, version by version

---

## Installation and tests

```bash
pip install -e .          # or: wf ocean install -e peering
pip install -e ".[test]"
pytest                                      # from this distribution: protocol and service tests
```

These tests cover the protocol. A role implementation tests its own side against this extension in its
own repository.

---

## Verification

Signed heads and checkpoints are checked against their network and signing identity before they
influence trust. Unverified ahead histories do not add verified observers; equal-size checkpoints
also compare replayed state. HTTP reads have size and total-time limits and reject compression.
See [DOCS.md](DOCS.md#verification-and-resource-limits) and [CHANGELOG.md](CHANGELOG.md).

---

## License

The peering extension is maintained by **GrowVolution e.V.** and licensed under the
[Mozilla Public License 2.0](LICENSE).

## Guide

[DOCS.md](DOCS.md) explains setup, operation and troubleshooting.
