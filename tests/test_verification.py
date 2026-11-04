from wf_peering.protocol import entries, merkle
from wf_peering.protocol.signing import Signer
from wf_peering.services import CheckpointService, LedgerService, PeerService
from wf_peering.settings import settings
from datetime import datetime, timedelta, UTC
from types import SimpleNamespace
import pytest

ORIGIN = "https://host.example"


def signed_head(signer, **changes):
    head = entries.head(1, "a" * 64, "b" * 64, entries.utc_now(), ORIGIN, 1, 1) | changes
    return {"head": head, "key": signer.public_key, "signer": signer.fingerprint,
            "signature": signer.sign(entries.HEAD_CONTEXT, head)}


def test_head_signature_identity_and_origin_are_bound():
    signer = Signer.generate()
    remote = signed_head(signer)
    assert LedgerService.check_head(remote, signer.public_key, ORIGIN) is None
    assert LedgerService.check_head(remote, Signer.generate().public_key, ORIGIN) == "HEAD_KEY_MISMATCH"
    assert LedgerService.check_head(remote, signer.public_key, "https://other.example") == "HEAD_ORIGIN_MISMATCH"
    remote["head"]["root"] = "c" * 64
    assert LedgerService.check_head(remote) == "INVALID_HEAD_SIGNATURE"


@pytest.mark.parametrize("changes,code", [
    ({"seq": True}, "INVALID_HEAD"), ({"seq": -1}, "INVALID_HEAD"),
    ({"seq": 0}, "INVALID_HEAD"), ({"hash": "x" * 64}, "INVALID_HEAD"),
    ({"ts": "2026-99-99T00:00:00Z"}, "INVALID_HEAD"), ({"schema": 2}, "SCHEMA_MISMATCH"),
    ({"ts": entries.to_ts(datetime.now(UTC) - timedelta(hours=1))}, "STALE_HEAD"),
    ({"ts": entries.to_ts(datetime.now(UTC) + timedelta(hours=1))}, "STALE_HEAD")
])
def test_signed_but_invalid_heads_are_refused(changes, code):
    assert LedgerService.check_head(signed_head(Signer.generate(), **changes)) == code


async def test_head_comparison_verifies_signature_and_prefix_root(monkeypatch):
    monkeypatch.setattr(settings, "role", "host")
    monkeypatch.setattr(settings, "origin", ORIGIN)

    class Ledger:
        @staticmethod
        async def head(): return 2, "c" * 64

        @staticmethod
        async def root(size): return size, "b" * 64

        @staticmethod
        async def get(size): return SimpleNamespace(hash="a" * 64)

    signer = Signer.generate()
    assert (await PeerService.compare_head(signed_head(signer), Ledger, signer.public_key))["status"] == "behind"
    forged = signed_head(signer, root="d" * 64)
    assert (await PeerService.compare_head(forged, Ledger, signer.public_key))["status"] == "diverged"
    forged["signature"] = ""
    assert (await PeerService.compare_head(forged, Ledger, signer.public_key))["status"] == "unknown"


def test_checkpoint_from_another_origin_or_malformed_ledger_is_rejected(monkeypatch):
    from wf_peering.services.checkpoints import CONTEXT
    monkeypatch.setattr(settings, "role", "host")
    monkeypatch.setattr(settings, "origin", ORIGIN)
    signer = Signer.generate()
    content = {"v": 1, "node": signer.fingerprint, "key": signer.public_key, "role": "peer", "origin": ORIGIN,
               "protocol": 1, "schema": 1, "day": "2026-11-01", "computed_at": entries.utc_now(),
               "ledger": {"size": 0, "head": entries.GENESIS, "root": merkle.root([])},
               "state": {"root": merkle.root([])}}

    def check():
        return CheckpointService.check_signed({"checkpoint": content, "signature": signer.sign(CONTEXT, content)})[1]

    assert check() is None
    content["origin"] = "https://other.example"
    assert check() == "ORIGIN_MISMATCH"
    content["origin"] = ORIGIN
    content["ledger"]["size"] = -1
    assert check() == "INVALID_CHECKPOINT"
    content["ledger"]["size"] = 0
    for state in (None, [], ["invalid"], {}, {"root": "x" * 64}):
        content["state"] = state
        assert check() == "INVALID_CHECKPOINT"
    content["state"] = {"root": merkle.root([])}
    content["schema"] = True
    assert check() == "SCHEMA_MISMATCH"


@pytest.mark.parametrize("item", [None, [], {"content": []}, {"content": 1}])
async def test_malformed_entries_raise_a_controlled_error(item):
    from wf_peering.exceptions import LedgerError
    with pytest.raises(LedgerError, match="INVALID_ENTRY"):
        await LedgerService.ingest(item, Signer.generate().public_key)


@pytest.mark.parametrize("mode", ["match", "state-mismatch", "malformed-state", "equivocation"])
async def test_checkpoint_agreement_counts_each_node_once_and_compares_replayed_state(monkeypatch, mode):
    from wf_peering.utils.serialization import dumps
    own = {"ledger": {"size": 1, "root": "a" * 64}, "state": {"root": "b" * 64}}
    other = {"ledger": dict(own["ledger"]), "state": dict(own["state"]), "status": "verified"}
    if mode == "state-mismatch": other["state"]["root"] = "c" * 64
    if mode == "malformed-state": other["state"] = ["invalid"]
    items = [{"node": "peer", "hash": "d" * 64, "content": other, "via": "direct"}]
    if mode == "equivocation": items.append({"node": "peer", "hash": "e" * 64, "content": other})

    async def get(day): return SimpleNamespace(content=dumps(own))
    async def remote(day): return items
    async def head(): return 1, "f" * 64

    monkeypatch.setattr(CheckpointService, "get", get)
    monkeypatch.setattr(CheckpointService, "remote", remote)
    monkeypatch.setattr(LedgerService, "head", head)
    result = await CheckpointService.agreement("2026-11-01")
    assert len(result["nodes"]) == 1
    assert result["nodes"][0]["verdict"] == ("match" if mode == "match" else "diverged")
