from webfluid.core.ext import db
from webfluid.utils.logging import factory as log_factory
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from datetime import date, datetime, timedelta, UTC
import asyncio, json

from wf_peering.exceptions import IntegrityRecordError
from wf_peering.models.ledger import LedgerEntry
from wf_peering.models.sync import Checkpoint, RemoteCheckpoint
from wf_peering.protocol import entries, keylog, actions, integrity as spec
from wf_peering.protocol.canonical import canonical, canonical_text, digest
from wf_peering.protocol.merkle import leaf_hash, root
from wf_peering.protocol.signing import verify, fingerprint, valid_ed25519
from wf_peering.role import current as role
from wf_peering.services.conflicts import ConflictService
from wf_peering.services.identity import IdentityService
from wf_peering.services.journal import JournalService
from wf_peering.services.ledger import LedgerService
from wf_peering.settings import settings, PROTOCOL_VERSION, SCHEMA_VERSION

CONTEXT = "wf-checkpoint-v1"
GENESIS = "0" * 64


class CheckpointService:
    _lock: asyncio.Lock | None = None

    @classmethod
    def _guard(cls) -> asyncio.Lock:
        if cls._lock is None: cls._lock = asyncio.Lock()
        return cls._lock

    @staticmethod
    async def previous(day: str) -> Checkpoint | None:
        async with db.async_executor(model=Checkpoint) as e:
            result = await e.exec(select(Checkpoint).where(Checkpoint.day < day, Checkpoint.hash.is_not(None))
                                  .order_by(Checkpoint.day.desc()).limit(1))
            return result.first()

    @staticmethod
    async def get(day: str) -> Checkpoint | None:
        async with db.async_executor(model=Checkpoint) as e:
            result = await e.exec(select(Checkpoint).where(Checkpoint.day == day))
            return result.first()

    @classmethod
    async def compute(cls, day: str | None = None, moment: datetime | None = None) -> dict:
        moment = moment or datetime.now(UTC)
        day = day or (moment - timedelta(minutes=1)).strftime("%Y-%m-%d")
        async with cls._guard():
            existing = await cls.get(day)
            if existing and existing.status not in ("missing",):
                return CheckpointService.serialize(existing)

            size, status, sync = await role().checkpoint_basis(day, moment)

            _, ledger_root = await LedgerService.root(size)
            head_row = await LedgerService.get(size) if size else None
            state = await CheckpointService.replay(size)
            journal_size, journal_root = await JournalService.root()
            previous = await cls.previous(day)

            content = {
                "v": 1,
                "node": IdentityService.node_id(),
                "key": IdentityService.public_key(),
                "role": settings.legacy_role,
                "origin": settings.assessed,
                "day": day,
                "status": status,
                "ledger": { "size": size, "root": ledger_root, "head": head_row.hash if head_row else GENESIS },
                "state": state,
                "journal": { "size": journal_size, "root": journal_root },
                "sync": { key: sync.get(key) for key in ("id", "status", "finished_at", "to_seq") },
                "prev": previous.hash if previous else GENESIS,
                "computed_at": entries.utc_now(),
                "protocol": PROTOCOL_VERSION,
                "schema": SCHEMA_VERSION
            }
            value = digest(content)
            signature = IdentityService.sign(CONTEXT, content)
            async with db.async_executor(model=Checkpoint) as e:
                if existing:
                    existing.status = status
                    existing.hash = value
                    existing.content = canonical_text(content)
                    existing.signature = signature
                    existing.computed_at = content["computed_at"]
                else:
                    await e.insert(Checkpoint(day, status, content["computed_at"], value,
                                              canonical_text(content), signature))

        await JournalService.append("peering:checkpoint", { "day": day, "status": status, "hash": value,
                                                     "ledger": content["ledger"], "state_root": state["root"] })
        signed = { "checkpoint": content, "signature": signature, "hash": value }
        try: await role().publish_checkpoint(signed)
        except Exception as exc:
            log_factory.exception(exc, "[peering] Publishing the checkpoint failed.")
        if status != "verified":
            await ConflictService.record("checkpoint-" + status, "high" if status == "failed" else "normal",
                                   f"The checkpoint of {day} is {status}.", { "day": day, "sync": sync },
                                   subject="self", key=day)
        return { "day": day, "status": status, "hash": value, "content": content, "signature": signature }

    @classmethod
    async def fill_missing(cls):
        async with db.async_executor(model=Checkpoint) as e:
            result = await e.exec(select(Checkpoint).order_by(Checkpoint.day.desc()).limit(1))
            last = result.first()
        if last is None: return
        start = datetime.strptime(last.day, "%Y-%m-%d").replace(tzinfo=UTC).date() + timedelta(days=1)
        yesterday = (datetime.now(UTC) - timedelta(days=1)).date()
        missed = []
        async with db.async_executor(model=Checkpoint) as e:
            day = start
            while day <= yesterday and len(missed) < 366:
                missed.append(day.isoformat())
                await e.insert(Checkpoint(day.isoformat(), "missing", entries.utc_now()))
                day += timedelta(days=1)
        if missed:
            await JournalService.append("peering:checkpoint-missing", { "days": missed })

    @staticmethod
    async def latest() -> dict | None:
        async with db.async_executor(model=Checkpoint) as e:
            result = await e.exec(select(Checkpoint).order_by(Checkpoint.day.desc()).limit(1))
            row = result.first()
            return CheckpointService.serialize(row) if row else None

    @staticmethod
    async def latest_with_root() -> dict | None:
        async with db.async_executor(model=Checkpoint) as e:
            result = await e.exec(select(Checkpoint).where(Checkpoint.hash.is_not(None))
                                  .order_by(Checkpoint.day.desc()).limit(1))
            row = result.first()
            return CheckpointService.serialize(row) if row else None

    @staticmethod
    async def history(limit: int = 30) -> list[dict]:
        async with db.async_executor(model=Checkpoint) as e:
            result = await e.exec(select(Checkpoint).order_by(Checkpoint.day.desc()).limit(limit))
            return [CheckpointService.serialize(row) for row in result.all()]

    @staticmethod
    async def track_record(days: int = 30) -> dict:
        async with db.async_executor(model=Checkpoint) as e:
            first = (await e.exec(select(func.min(Checkpoint.day)), scalars=False)).first()
            result = await e.exec(select(Checkpoint.day, Checkpoint.status, Checkpoint.computed_at)
                                  .order_by(Checkpoint.day.desc()).limit(days), scalars=False)
            rows = list(result.all())
        first_day = first[0] if first else None
        streak = 0
        for row in rows:
            if row.status != "verified": break
            streak += 1
        try: tenure = (datetime.now(UTC).date() - date.fromisoformat(first_day)).days if first_day else 0
        except ValueError: tenure = 0
        return {
            "days": len(rows),
            "verified": sum(1 for row in rows if row.status == "verified"),
            "streak": streak,
            "first_day": first_day,
            "tenure_days": max(0, tenure),
            "latest_at": rows[0].computed_at if rows else None
        }

    @staticmethod
    def check_signed(body: dict) -> tuple[dict | None, str | None]:
        if not isinstance(body, dict): return None, "NO_CHECKPOINT"
        content, signature = (body or {}).get("checkpoint"), (body or {}).get("signature")
        if not isinstance(content, dict): return None, "NO_CHECKPOINT"
        key = content.get("key")
        if not valid_ed25519(key) or content.get("node") != fingerprint(key): return content, "INVALID_KEY"
        if not verify(key, CONTEXT, content, signature or ""): return content, "INVALID_SIGNATURE"
        if (body or {}).get("hash") not in (None, digest(content)): return content, "HASH_MISMATCH"
        if content.get("origin") != settings.assessed: return content, "ORIGIN_MISMATCH"
        if type(content.get("protocol")) is not int or type(content.get("schema")) is not int \
                or content["protocol"] != PROTOCOL_VERSION or content["schema"] != SCHEMA_VERSION:
            return content, "SCHEMA_MISMATCH"
        if type(content.get("v")) is not int or content["v"] != 1 or content.get("role") not in ("host", "peer"):
            return content, "INVALID_CHECKPOINT"
        ledger = content.get("ledger")
        if not isinstance(ledger, dict) or type(ledger.get("size")) is not int or ledger["size"] < 0:
            return content, "INVALID_CHECKPOINT"
        for field in ("root", "head"):
            value = ledger.get(field)
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                return content, "INVALID_CHECKPOINT"
        state = content.get("state")
        if not isinstance(state, dict): return content, "INVALID_CHECKPOINT"
        value = state.get("root")
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            return content, "INVALID_CHECKPOINT"
        try:
            entries.parse_ts(f"{content.get('day')}T00:00:00Z")
            entries.parse_ts(content.get("computed_at"))
        except ValueError: return content, "INVALID_CHECKPOINT"
        return content, None

    @classmethod
    async def remember_remote(cls, body: dict, via: str, expected_key: str | None = None) -> str | None:
        content, problem = cls.check_signed(body)
        if content is None: return problem
        if not problem and expected_key is not None and content["key"] != expected_key:
            problem = "KEY_MISMATCH"
        if problem:
            await ConflictService.record("invalid-checkpoint", "critical",
                                   f"A checkpoint attributed to {content.get('node')} failed verification: {problem}",
                                   { "body": body, "via": via }, subject=content.get("node"))
            return problem
        if content.get("node") == IdentityService.node_id(): return None
        value = digest(content)
        try:
            async with db.async_executor(model=RemoteCheckpoint) as e:
                result = await e.exec(select(RemoteCheckpoint).where(
                    RemoteCheckpoint.node_id == content["node"], RemoteCheckpoint.day == content.get("day")
                ))
                rows = list(result.all())
                if any(row.hash == value for row in rows): return None
                others = [row.hash for row in rows]
                await e.insert(RemoteCheckpoint(content["node"], str(content.get("day")), value,
                                                canonical_text(content), body.get("signature"), True, via,
                                                entries.utc_now()))
        except IntegrityError:
            return None
        if others:
            await ConflictService.record("checkpoint-equivocation", "critical",
                                   f"Node {content['node']} signed different checkpoints for {content.get('day')}.",
                                   { "day": content.get("day"), "hashes": sorted([value] + others) },
                                   subject=content["node"], key={ "day": content.get("day"), "node": content["node"] })
        return None

    @staticmethod
    async def remote(day: str | None = None, limit: int = 200) -> list[dict]:
        async with db.async_executor(model=RemoteCheckpoint) as e:
            stmt = select(RemoteCheckpoint)
            if day: stmt = stmt.where(RemoteCheckpoint.day == day)
            result = await e.exec(stmt.order_by(RemoteCheckpoint.id.desc()).limit(limit))
            return [{
                "node": row.node_id, "day": row.day, "hash": row.hash, "content": json.loads(row.content),
                "signature": row.signature, "verified": row.verified, "via": row.via, "received_at": row.received_at
            } for row in result.all()]

    @classmethod
    async def agreement(cls, day: str | None = None) -> dict:
        own = await cls.get(day) if day else None
        if own is None or not own.content:
            latest = await cls.latest_with_root()
            if latest is None: return { "day": day, "status": "no-checkpoint", "nodes": [] }
            day = latest["day"]
            own_content = latest["content"]
        else:
            own_content = json.loads(own.content)

        size, mine = own_content["ledger"]["size"], own_content["ledger"]["root"]
        local_size, _ = await LedgerService.head()
        rows = []
        by_node = {}
        for item in await cls.remote(day):
            by_node.setdefault(item["node"], []).append(item)
        for node, checkpoints in by_node.items():
            item = checkpoints[0]
            ledger = (item["content"].get("ledger") or {})
            if not isinstance(ledger, dict): continue
            other_size, other_root = ledger.get("size"), ledger.get("root")
            if type(other_size) is not int or other_size < 0: continue
            if len({checkpoint["hash"] for checkpoint in checkpoints}) > 1: verdict = "diverged"
            elif other_size == size:
                state = item["content"].get("state")
                same_state = isinstance(state, dict) and state.get("root") == own_content["state"]["root"]
                verdict = "match" if other_root == mine and same_state else "diverged"
            elif other_size <= local_size:
                _, at = await LedgerService.root(other_size)
                verdict = "consistent-prefix" if at == other_root else "diverged"
            else: verdict = "ahead-unverified"
            rows.append({ "node": item["node"], "status": item["content"].get("status"), "size": other_size,
                          "root": other_root, "verdict": verdict, "via": item["via"],
                          "role": item["content"].get("role") })
        return { "day": day, "size": size, "root": mine, "status": own_content.get("status"), "nodes": rows }

    @staticmethod
    def state_leaves(contents: list[dict]) -> dict:
        accounts_state: dict[str, tuple] = {}
        artifacts: dict[str, str] = {}
        from wf_peering.services.accounts import AccountService
        for content in contents:
            body = content.get("body") or {}
            protocol = body.get("protocol")
            if content.get("kind") == "peering:integrity":
                try: artifacts[body["record"]["id"]] = spec.fingerprint(spec.normalize(body["record"],
                                                                                       body.get("provider")))
                except (KeyError, TypeError, IntegrityRecordError): pass
                continue
            if content.get("kind") == "peering:integrity-missing":
                artifacts.pop(body.get("artifact"), None)
                continue
            handle = None
            if protocol == keylog.PROTOCOL: handle = (body.get("statement") or {}).get("account")
            elif protocol == actions.PROTOCOL: handle = (body.get("action") or {}).get("account")
            elif protocol == AccountService.CHANGE_PROTOCOL: handle = body.get("account")
            if not keylog.valid_handle(handle): continue
            keys, state = accounts_state.get(handle) or (keylog.AccountKeys(handle=handle), actions.ActionState())
            try:
                if protocol == keylog.PROTOCOL:
                    _, keys = keylog.evaluate(keys, body)
                elif protocol == actions.PROTOCOL:
                    try: recorded = int(entries.parse_ts(content.get("ts")).timestamp())
                    except ValueError: recorded = None
                    actions.evaluate(keys, state, body, recorded)
                else:
                    actions.apply_unsigned(state, body.get("target"), body.get("params") or {}, body.get("result"))
            except Exception as exc:
                log_factory.warning(f"[peering] Replaying entry {content.get('seq')} failed: {exc}")
            accounts_state[handle] = (keys, state)

        rows = []
        for handle, (keys, state) in accounts_state.items():
            rows.append(["account", handle, digest({ "keys": keys.to_dict(), "actions": state.to_dict() })])
        for artifact, value in artifacts.items():
            rows.append(["artifact", artifact, value])
        rows.sort(key=lambda row: (row[0], row[1]))
        return {
            "root": root([leaf_hash(canonical(row)) for row in rows]),
            "accounts": len(accounts_state),
            "artifacts": len(artifacts)
        }

    @classmethod
    async def replay(cls, size: int) -> dict:
        async with db.async_executor(model=LedgerEntry) as e:
            result = await e.exec(select(LedgerEntry.content).where(LedgerEntry.seq <= size).order_by(LedgerEntry.seq))
            contents = [json.loads(text) for text in result.all()]
        return await asyncio.get_running_loop().run_in_executor(None, cls.state_leaves, contents)

    @staticmethod
    def serialize(row: Checkpoint) -> dict:
        return {
            "day": row.day,
            "status": row.status,
            "hash": row.hash,
            "content": json.loads(row.content) if row.content else None,
            "signature": row.signature,
            "computed_at": row.computed_at
        }
