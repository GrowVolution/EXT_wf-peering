# wf-peering — Documentation

`wf-peering` is the shared core of the peering network: the code every **application**, **master**
and **peer** runs, so that they reach the same verdict about the same bytes. A host publishes facts
about itself — what it serves, which keys its users' accounts hold, what those users signed — and
peers that anyone can operate replicate those facts, check every signature and hash themselves,
observe what the host really serves, and sign what they found. Nobody has to take the host's word
for it.

This guide explains the ideas behind the protocol, how a process takes one of the two roles, what an
operator configures, and what the network can and cannot prove. The exact settings, routes and
signature contexts are in [CONTRACT.md](src/wf_peering/.agents/CONTRACT.md).

---

## The network

The network starts when a **primary master** founds it: it signs a **genesis** whose hash is the
network id. **Secondary masters** join through any master and keep the same id; every master admits
new members and answers checks. **Default peers** join through exactly one master and never accept a
connection: they replicate applications from the outside and send their signed observations through
their master. **Applications** join through a master, prove regularly that they are alive and keep
their own signed ledger.

Every statement is a signed object; masters exchange them in pages and every receiver verifies each
one itself, so a master can transport but never author someone else's statement. Whether an
application is **witnessed** is computed by the client from raw evidence: the application's signed
head, the attestations of masters and peers that verified its ledger, and an **operator assignment**
the client chooses — signers that the client cannot attribute to independent operators are shown but
never counted. Without such an assignment the client groups the confirming masters by the operator
declarations they sign from their imprints (register entry, VAT or economic identification number):
enough distinguishable declared operators make an application *declared* — usable, with that basis
named, but never *witnessed*, because a declaration proves who made it, not who controls the key.
One master alone makes an application *single-witness*: operational, but confirmed by one side only.
A signed contradiction is *conflict*, a broken signature *invalid*, old evidence *stale*; uptime or
age never offset them.

The primary also orders application **events** into a chain of blocks that other masters witness.
That gives verifiable receipts — event id, network, position, inclusion proof, witnesses — but no
consensus and no finality; a consumer that needs a minimum confirmation states it and waits.

Members stay connected through a **live link**: every node keeps one outbound connection to its
master's event socket (`/ws/events`, over TLS), and the masters form a tree with the primary at the
top. Over it the primary sends the **heartbeat** — it is the only clock of the network — and every
member answers each tick, so every master knows who is alive, which master each member uses, how busy
and where (roughly) the masters are, and which chain height they hold. A member that does not answer
for longer than an hour (configurable) leaves the active set until it answers again. Masters move
applications and default peers to a nearer or less busy master with a signed redirect, and the
primary hands the checking of block candidates to live default peers, while it alone keeps ordering
and signing the blocks. Every live message is signed by its author and checked at every hop.

`PROTOCOL.md` is the exact specification; `src/wf_peering/vectors/network.json` lets any other
implementation check that it computes the same verdicts, `vectors/live.json` covers the live
messages.

## The ideas

**A node** is one running process in the network, host or peer. It has an Ed25519 **node key**,
created on first start and kept in a file, and a signed **statement**: its id, key, role, public URL
and the host it belongs to. Everything a node says is signed with that key.

**The ledger** is the host's append-only record. Each entry is hashed together with the previous
one, so the entries form a chain, and the host signs every entry and every **head** (the size, the
latest hash and the Merkle root over all entries). An entry records an integrity change, an account
key statement or a signed user action. Peers copy the ledger and verify each entry as it arrives; a
host that rewrites, truncates or forks its history contradicts a signed head it already gave out,
and the peers keep both as evidence.

**Merkle proofs** let anyone check that one entry is part of a ledger of a given size, or that a
larger ledger extends a smaller one, without downloading either — the same construction as
certificate transparency (RFC 6962/9162).

**The journal** is a node's own signed log of what it did: connections, syncs, conflicts, peers that
went inactive. It makes a node's behaviour reviewable, not only the host's.

**Account replay.** Account key changes and signed user actions are in the ledger, so a peer replays
every account from the ledger and arrives at the same state as the host — or records exactly where
it does not. A key change the host asserts without a proof from the account's own keys is flagged.

**Integrity records** say which artifact — a script, a source tree, a release — has which hash. Peers
fetch the publicly served ones and compare, and they compare the host's claim with a **reference
manifest** the artifact's maintainer publishes elsewhere, so even a host that lies consistently to
everyone can be caught for artifacts with an independent reference. In a network, which manifests
count is decided by the primary master alone: it signs its `PEERING_TRUSTED_REFERENCES` into the
network policy, every other node relays that set unchanged and ignores its own setting, and each
observation names the signed set it was made under.

**A fallback primary** keeps a network running when its primary fails. The primary announces in its
signed policy (`wf-net-policy-v3`) after how many seconds without a heartbeat its secondaries take
over. Every secondary keeps that configuration, the roster of secondaries and the last heartbeat on
disk. When the primary falls silent, the secondaries exchange signed statements of their free
capacity, attached peers and applications and uptime, and every one of them computes the same winner.
The winner keeps the network's clock and duties under the primary's last configuration but can never
change it — the policy, the trusted references and the blocks stay primary-signed — and the other
secondaries reject it as soon as it deviates, then elect the next one. When the primary returns, the
fallback steps down; outage, fallback, deviations, rejections, the return and any policy change after
it are signed records the primary seals into its event chain. `evaluate` reports them as `resilience`
(`PROTOCOL.md` § Fallback primary).

**Checkpoints.** Once a day every node signs a checkpoint: the ledger size, root and head it
verified, the replayed account state, its journal, and the previous checkpoint. Peers exchange
checkpoints and the network shows where they agree.

**The trust score** condenses all of this into 0–100, from five categories — integrity, keys,
reachability, history and diversity. Severe findings cap the score instead of being averaged away,
and a score without at least two independent observers is capped at 70. Without any independent
observer, or with too little data, the status is **unclear** — never green. Every report discloses
its signals, their age and the basis it was computed on.

**Trust takes time.** A record counts for more the longer it holds: the share of verified daily
checkpoints over the last 30 days, how long a node has been checkpointing at all, how long each peer
has been known under its current key, and uptime over 24 hours, 7 and 30 days. A new node starts
assessed but below its full score and reaches it after 30 days of consistent behaviour. A peer only
counts as an independent observer after `PEERING_OBSERVER_TENURE_HOURS` (24) under its key — until
then it is listed as *seasoning* — so a crowd of peers that turns up at once cannot vouch for a host,
and a node that changes its key starts over.

---

## Roles, one package

Everything the roles do differently sits behind one interface, `NodeRole`: what runs at startup,
which shared jobs run, whether the node serves pages at all (`serves_ui`), where a checkpoint's ledger
size comes from, what the status shows in addition. A process expands the extension once, with exactly
one role:

```python
from wf_peering import peering

peering.expand_fluid(fluid, role=MyAppRole(), root=additive_dir)    # an application
peering.expand_fluid(app, role=MyNodeRole())                        # a master or a peer
```

Expansion binds the `peering_*` tables, loads or creates the node key, registers the status page
assets, template and translations, and — unless `PEERING_SCHEDULE = False` — schedules the jobs both
roles share: heartbeat, probes, trust, ledger verification, activity, retention and the daily
checkpoint. Each role adds its own jobs on top. The shared services never import a role, so the
host side never carries peer code and the other way round.

`wf-peering` is not a battery: it is not switched on with an `EXT_*` flag but expanded by the code
that takes a role. It needs the SQLAlchemy and Babel batteries, and the scheduling battery unless
jobs are off; expansion names the missing one if it is not enabled.

---

## Operating a node

**The node key.** `PEERING_KEY_FILE` (default `keys/node.key`, relative to the role's root) holds the
seed and is created with mode `0600`. Keep it out of version control and in your backups: a node that
loses its key becomes a new node, and a host whose key changes is reported by every peer. A peer can
pin the host's key with `PEERING_HOST_KEY` instead of trusting the first one it sees.

**One origin.** A node's public URL is part of its signed statement, and account handles derive from
the host's origin. Serve the host under exactly one address; a host reached as `localhost` in one
place and as a LAN address in another makes its peers report a mismatch.

**Network policy.** Every outgoing request goes through one policy: `https` only, global addresses
only, DNS resolved once and pinned, bounded sizes and timeouts, no proxies and no redirects.
`PEERING_ALLOW_INSECURE` lifts the first two for local development; debug mode (`wf run -d`) implies
it, keeps the HTTPS signals out of the trust score and stamps every report with `debug: true`, so a
debug report is never mistaken for a production one.

**One process per node.** The scheduler and the live link state are in memory. Run a node as a
single process.

**The live link.** A node reaches its master on the master's event socket only, with outbound
connections, so a default peer behind NAT takes part fully. A dropped connection is retried after 1,
2, 4 … seconds up to `PEERING_RECONNECT_MAX` with random jitter; after each reconnect the node first
catches up through the normal object synchronisation and then continues live, and it synchronises
again every `PEERING_SYNC_INTERVAL` seconds in case a push was lost. Status pages show the link, the
path to the primary (`ok`, or `primary-lost` when the master is reachable but no heartbeat arrives)
and, on masters, how many members are alive, down or removed.

**Location.** For the assignment by distance a node needs its rough position. Unless
`PEERING_LOCATION` fixes it, the node asks two free public HTTPS services at every start: one for its
public IPv4 address (`PEERING_LOCATION_IPV4_URL`, default ipify) and one for the position of that
address (`PEERING_LOCATION_GEO_URL`, default GeoJS). Both answer anonymous requests without an account
and state that they keep no access logs; their terms only forbid abusive request volumes, and a node
asks once per start. Nothing but those two requests is sent. The position is rounded to a tenth of a
degree, kept in memory only and determined anew after a restart, so a moved server is placed at its
new site. Set either URL to `None` to switch the lookup off; joins and the live link work without a
position, only the assignment by distance is skipped.

**Load.** Masters measure CPU and memory every `PEERING_LOAD_INTERVAL` seconds against the limits of
their process or container. Above `PEERING_CPU_CRITICAL` or `PEERING_RAM_CRITICAL` percent they
announce once that they take no new members or work, and announce once again when both values have
been clearly lower for three samples.

**Schedules.** The daily checkpoint runs at `PEERING_CHECKPOINT_TIME` (UTC), integrity work every
`PEERING_INTEGRITY_INTERVAL` seconds, probes and trust on their own intervals. Peers that have not
been seen for `PEERING_PEER_INACTIVE_DAYS` drop out of every statistic until they are seen again.

---

## What the network can and cannot establish

It can establish that the host's history is consistent, that every signature and hash chain
verifies, that account key changes carry the account's own proof, that what the host serves matches
what it claims, and — where a maintainer publishes a reference — that the claim matches the
reference. Every finding is recorded with the signed evidence.

It cannot see inside the host's server. A host that lies the same way to everyone from the start is
caught only where an independent reference exists, and a host decides which peers it lists — though
peers compare among themselves, and their API is public, so anyone can ask a peer instead of the
host. The independence check sees infrastructure, not operators: two peers of one person on
unrelated providers count as independent. A clean result means agreement, not a guarantee.

Nodes exchange only public data: signed statements, ledger entries with pseudonymous account handles
and public keys, checkpoints and reports. No private key, credential, session or plaintext profile
data is ever replicated.

---

## Installing

```bash
wf ocean install -e peering --prefer-stable
```

or, from a checkout, `pip install -e .`. The test suite covers the protocol:

```bash
pip install -e ".[test]"
pytest
```

`tests/vectors.py` produces the cross-language vectors that any other implementation of the
canonical JSON and signatures must reproduce byte for byte.

---

## Troubleshooting

| You see                                     | Because                                                                                                       |
|---------------------------------------------|---------------------------------------------------------------------------------------------------------------|
| Expansion raises a `FrameworkException`     | A required battery is not enabled; the message names it                                                       |
| Requests fail with `HTTPS_REQUIRED`         | A node is on `http` or a local address outside debug mode — set `PEERING_ALLOW_INSECURE` for development only |
| The trust status stays **unclear**          | There is no independent observer yet, or not enough data                                                      |
| Verified peers do not count as independent  | They are still *seasoning*: known for less than `PEERING_OBSERVER_TENURE_HOURS`                               |
| A healthy new node is not at its full score | Its history is short; track record and tenure fill up over 30 days                                            |
| Peers report a URL mismatch                 | The host is reached under more than one address                                                               |
| A conflict about a changed node key         | The node lost its key file, or someone else answers under its address                                         |
| A peer is missing from the statistics       | It was not seen for `PEERING_PEER_INACTIVE_DAYS` and counts as inactive until it is again                     |
| A member shows as removed on a master       | It did not answer the heartbeat for longer than `PEERING_INACTIVE_HOURS`; its next answer brings it back      |
| The path shows `primary-lost`               | The node reaches its master, but no heartbeat of the primary arrives: a master above it lost its upstream     |
| A node keeps its configured master          | No other master is clearly nearer or less busy, its position is unknown, or the redirect cooldown runs        |

---

## Further reading

- [CONTRACT.md](src/wf_peering/.agents/CONTRACT.md) — expansion, every setting, the signature contexts, the public API, limits
- [CHANGELOG.md](CHANGELOG.md) — what changed, release by release
- [.agents/SKILL.md](src/wf_peering/.agents/SKILL.md) — how a coding agent works on or with the extension

## Verification and resource limits

Heads are accepted only after signature, origin, key, coordinate and freshness checks. A remote
history ahead of the local copy is unverified until a common prefix can be checked. Old probes
leave the verified observer population after two hours. Checkpoint agreement compares replayed
state as well as the ledger when sizes match, and counts an equivocating node only once.

Every HTTP response must finish within the configured request timeout and fit the byte limit.
The client requests uncompressed responses and rejects compressed bodies before decompression.
Operators serving node APIs and reference manifests must support `Accept-Encoding: identity`.
The public TLS-context helper shares certificate configuration within a process; restart after
changing its trust store. No protocol/schema version or database migration is required.
