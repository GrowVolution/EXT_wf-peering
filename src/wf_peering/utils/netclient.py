import json, secrets

from wf_peering.exceptions import CheckError
from wf_peering.protocol import network
from wf_peering.protocol.canonical import canonical
from wf_peering.protocol.signing import b64encode
from wf_peering.settings import settings, NET_API
from wf_peering.utils import netcheck

MAX_ANSWER = 2 * 1024 * 1024
HEADER = "X-WF-Net-Auth"


def _nonce() -> str:
    return b64encode(secrets.token_bytes(18))


class NetError(Exception):
    def __init__(self, code: str, detail: dict | None = None):
        super().__init__(code)
        self.code = code
        self.detail = detail or {}


class NetClient:
    @staticmethod
    async def get(url: str, path: str, max_bytes: int = MAX_ANSWER) -> object:
        try: status, data, _ = await netcheck.get_json(url, path, max_bytes)
        except CheckError as exc: raise NetError(exc.code, { "detail": exc.detail }) from exc
        if status != 200: raise NetError(f"HTTP_{status}", data if isinstance(data, dict) else {})
        return data

    @classmethod
    async def node(cls, url: str, api: str = NET_API) -> tuple[dict, dict]:
        data = await cls.get(url, f"{api}/node", 64 * 1024)
        body, problem = network.check(data, (network.NODE_CONTEXT,))
        if problem: raise NetError(f"NODE_{problem}")
        return body, data

    @classmethod
    async def join(cls, url: str, role: str, own_url: str | None, app: str | None = None) -> dict:
        from wf_peering.services import BindingService, IdentityService
        challenge = await cls.get(url, f"{NET_API}/challenge", 16 * 1024)
        if not isinstance(challenge, dict) or not network.valid_node(challenge.get("aud")):
            raise NetError("INVALID_CHALLENGE")
        if challenge["aud"] == IdentityService.node_id(): raise NetError("SELF_JOIN")
        expected = await BindingService.network() or settings.anchor
        if expected and challenge.get("net") not in (None, expected):
            raise NetError("NETWORK_MISMATCH", { "expected": expected, "offered": challenge.get("net") })
        request = network.sign(IdentityService.signer, network.JOIN_CONTEXT, {
            "net": expected, "role": role, "url": own_url, "aud": challenge["aud"], "nonce": challenge.get("nonce"),
            "app": app, "ts": network.now_ts()
        })
        raw = canonical({ "join": request })
        try: status, data, _ = await netcheck.post_json(url, f"{NET_API}/join", raw, max_bytes=MAX_ANSWER)
        except CheckError as exc: raise NetError(exc.code) from exc
        if status != 200 or not isinstance(data, dict):
            raise NetError(str((data or {}).get("detail") or f"HTTP_{status}") if isinstance(data, dict)
                           else f"HTTP_{status}")
        return await cls.accept(data, challenge["aud"])

    @staticmethod
    async def accept(data: dict, aud: str) -> dict:
        from wf_peering.services import BindingService, IdentityService
        net, problem = await BindingService.accept(data.get("genesis"))
        if problem: raise NetError(problem)
        responder, problem = network.check(data.get("responder"), (network.NODE_CONTEXT,), net)
        if problem or responder["by"] != aud or responder["role"] != "master":
            raise NetError(f"RESPONDER_{problem or 'MISMATCH'}")
        genesis_body = data["genesis"]["body"]
        admission = data.get("admission")
        members = [item for item in data.get("members") or [] if isinstance(item, dict)]
        state = network.membership(genesis_body, members + ([admission] if admission else []))
        own = state.get(IdentityService.node_id())
        entry = state.get(aud)
        if own is None or own.key != IdentityService.public_key(): raise NetError("ADMISSION_INVALID")
        if entry is None or entry.role != "master": raise NetError("ENTRY_NOT_A_MEMBER")
        binding = await BindingService.bind(data["genesis"], admission, members,
                                            { "url": responder["url"], "node": responder["by"] })
        return { "binding": binding, "net": net, "admission": admission, "policy": data.get("policy"),
                 "responder": data["responder"], "duplicate": bool(data.get("duplicate")), "member": own.to_dict() }

    @staticmethod
    async def send(url: str, aud: str, path: str, payload: dict, max_bytes: int = MAX_ANSWER) -> tuple[int, object]:
        from wf_peering.services import BindingService, IdentityService
        net = await BindingService.network()
        if net is None: raise NetError("NOT_BOUND")
        raw = canonical(payload)
        header = network.request_header(IdentityService.signer, net, aud, "POST", path, raw, _nonce())
        try: status, data, _ = await netcheck.post_json(url, path, raw, { HEADER: header }, max_bytes)
        except CheckError as exc: raise NetError(exc.code) from exc
        return status, data

    @staticmethod
    def dumps(value) -> bytes:
        return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
