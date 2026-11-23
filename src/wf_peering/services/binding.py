from wf_peering.protocol import network
from wf_peering.protocol.entries import utc_now
from wf_peering.services.journal import JournalService
from wf_peering.services.state import StateService
from wf_peering.settings import settings

KEY = "net_binding"


class BindingService:
    @staticmethod
    async def get() -> dict | None:
        return await StateService.get(KEY)

    @classmethod
    async def network(cls) -> str | None:
        binding = await cls.get()
        return binding.get("net") if binding else None

    @classmethod
    async def genesis(cls) -> dict | None:
        binding = await cls.get()
        return binding.get("genesis") if binding else None

    @classmethod
    async def accept(cls, genesis: dict) -> tuple[str | None, str | None]:
        body, net, problem = network.genesis_of(genesis)
        if problem: return None, f"GENESIS_{problem}"
        binding = await cls.get()
        if binding and binding.get("net") != net: return net, "NETWORK_MISMATCH"
        if settings.anchor and settings.anchor != net: return net, "NETWORK_MISMATCH"
        return net, None

    @classmethod
    async def found(cls, genesis: dict) -> dict:
        net, problem = await cls.accept(genesis)
        if problem: raise ValueError(problem)
        binding = await cls.get()
        if binding: return binding
        binding = { "net": net, "genesis": genesis, "admission": None, "members": [], "anchor": "founded",
                    "entry": None, "bound_at": utc_now(), "history": [] }
        await StateService.set(KEY, binding)
        await JournalService.append("peering:network-founded", { "net": net })
        return binding

    @classmethod
    async def bind(cls, genesis: dict, admission: dict, members: list, entry: dict) -> dict:
        net, problem = await cls.accept(genesis)
        if problem: raise ValueError(problem)
        binding = await cls.get()
        now = utc_now()
        if binding is None:
            binding = { "net": net, "genesis": genesis, "admission": admission, "members": members,
                        "anchor": "pinned" if settings.anchor else "tofu", "entry": entry, "bound_at": now,
                        "history": [dict(entry, at=now)] }
            await StateService.set(KEY, binding)
            await JournalService.append("peering:network-bound", { "net": net, "anchor": binding["anchor"],
                                                                  "entry": entry })
            return binding
        changed = (binding.get("entry") or {}).get("node") != entry.get("node")
        binding.update(admission=binding.get("admission") or admission, members=members or binding.get("members"),
                       entry=entry)
        if changed:
            binding["history"] = (binding.get("history") or [])[-49:] + [dict(entry, at=now)]
            await JournalService.append("peering:entry-changed", { "net": net, "entry": entry })
        await StateService.set(KEY, binding)
        return binding

    @classmethod
    async def rebind(cls) -> None:
        binding = await cls.get()
        if binding:
            await JournalService.append("peering:network-unbound", { "net": binding.get("net") })
            await StateService.set(KEY, None)
