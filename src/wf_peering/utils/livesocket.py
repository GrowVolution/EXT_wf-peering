from contextlib import asynccontextmanager
from httpx_ws import aconnect_ws
import asyncio, httpx, json, random, uuid

from wf_peering.exceptions import CheckError
from wf_peering.settings import settings
from wf_peering.utils import netcheck

PATH = "/ws/events"
MAX_MESSAGE = 4 * 1024 * 1024
PING_INTERVAL = 20
PING_TIMEOUT = 20


class LiveError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code = code
        self.detail = detail


class Backoff:
    def __init__(self, base: float = 1.0, cap: float = 60.0, factor: float = 2.0, jitter: float = 0.5, rand=None):
        self.base = base
        self.cap = cap
        self.factor = factor
        self.jitter = jitter
        self.attempt = 0
        self._rand = rand or random.random

    def next(self) -> float:
        delay = min(self.cap, self.base * self.factor ** self.attempt)
        self.attempt += 1
        return delay * (1 - self.jitter) + delay * self.jitter * self._rand()

    def reset(self):
        self.attempt = 0


class LiveSocket:
    def __init__(self, ws, origin: str):
        self.origin = origin
        self._ws = ws
        self._pending: dict[str, asyncio.Future] = {}
        self._listening: dict[str, str] = {}
        self._frames: asyncio.Queue = asyncio.Queue(maxsize=1024)
        self._error: Exception | None = None
        self._reader: asyncio.Task | None = None
        self.dropped = 0

    @staticmethod
    def client(timeout: float | None = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(verify=netcheck.tls_context(), trust_env=False, follow_redirects=False,
                                 timeout=httpx.Timeout(timeout or settings.timeout))

    @classmethod
    @asynccontextmanager
    async def connect(cls, client: httpx.AsyncClient, origin: str, path: str = PATH):
        ports = (443, 80) if settings.allow_insecure else (443,)
        where = netcheck.target(origin, ports)
        addresses = await netcheck.resolve(where)
        candidates = addresses["v4"] + addresses["v6"]
        if not candidates: raise CheckError("NO_ADDRESS")
        address = candidates[0]
        default = 443 if where.scheme == "https" else 80
        name = netcheck.literal(where.host)
        host = name if where.port == default else f"{name}:{where.port}"
        scheme = "wss" if where.scheme == "https" else "ws"
        url = f"{scheme}://{netcheck.literal(address)}:{where.port}{path}"
        extensions = { "sni_hostname": where.host } if where.scheme == "https" else {}
        headers = { "Host": host, "User-Agent": netcheck.USER_AGENT }
        async with aconnect_ws(url, client, max_message_size_bytes=MAX_MESSAGE,
                               keepalive_ping_interval_seconds=PING_INTERVAL,
                               keepalive_ping_timeout_seconds=PING_TIMEOUT, headers=headers,
                               extensions=extensions) as ws:
            socket = cls(ws, origin)
            socket._reader = asyncio.create_task(socket._read())
            try: yield socket
            finally:
                socket._reader.cancel()
                try: await socket._reader
                except (asyncio.CancelledError, Exception): pass
                socket._fail(LiveError("CLOSED"))

    @property
    def closed(self) -> bool:
        return self._error is not None

    @property
    def error(self) -> Exception | None:
        return self._error

    def _fail(self, error: Exception):
        if self._error is None: self._error = error
        for future in self._pending.values():
            if not future.done(): future.set_exception(self._error)
        self._pending.clear()
        try: self._frames.put_nowait(None)
        except asyncio.QueueFull: pass

    async def _send(self, kind: str, data, identifier: str | None = None) -> str:
        identifier = identifier or uuid.uuid4().hex
        await self._ws.send_text(json.dumps({ "id": identifier, "type": kind, "data": data },
                                            separators=(",", ":")))
        return identifier

    async def _listen(self, event: str):
        identifier = uuid.uuid4().hex
        self._listening[identifier] = event
        await self._send("listen", event, identifier)

    async def _read(self):
        try:
            while True:
                text = await self._ws.receive_text()
                try: message = json.loads(text)
                except ValueError: continue
                if not isinstance(message, dict): continue
                identifier = message.get("id")
                future = self._pending.pop(identifier, None)
                if future is not None:
                    if not future.done(): future.set_result(message)
                    continue
                event = self._listening.pop(identifier, None)
                if event is None: continue
                if "error" in message:
                    self._fail(LiveError("LISTEN_FAILED", str(message["error"])[:200]))
                    return
                await self._listen(event)
                try: self._frames.put_nowait((event, message.get("data")))
                except asyncio.QueueFull: self.dropped += 1
        except asyncio.CancelledError: raise
        except Exception as exc:
            self._fail(LiveError("DISCONNECTED", type(exc).__name__))

    async def request(self, kind: str, data, timeout: float | None = None):
        if self._error is not None: raise self._error
        identifier = uuid.uuid4().hex
        future = asyncio.get_running_loop().create_future()
        self._pending[identifier] = future
        try:
            await self._send(kind, data, identifier)
            message = await asyncio.wait_for(future, timeout or settings.timeout)
        except asyncio.TimeoutError as exc:
            self._pending.pop(identifier, None)
            raise LiveError("TIMEOUT") from exc
        if "error" in message: raise LiveError("REFUSED", str(message["error"])[:200])
        return message.get("data")

    async def query(self, name: str, data, timeout: float | None = None):
        return await self.request("request", { "query": name, "data": data }, timeout)

    async def subscribe(self, event: str):
        if await self.request("subscribe", event) is not True: raise LiveError("SUBSCRIBE_FAILED")
        await self._listen(event)

    async def frame(self, timeout: float | None = None) -> tuple[str, object] | None:
        if self._error is not None and self._frames.empty(): raise self._error
        try: item = await asyncio.wait_for(self._frames.get(), timeout)
        except asyncio.TimeoutError: return None
        if item is None: raise self._error or LiveError("CLOSED")
        return item

    async def close(self):
        try: await self._ws.close()
        except Exception: pass
