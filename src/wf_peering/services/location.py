from webfluid.utils.logging import factory as log_factory
from urllib.parse import urlsplit
import asyncio, ipaddress, json

from wf_peering.exceptions import CheckError
from wf_peering.protocol.spread import coarse
from wf_peering.settings import settings
from wf_peering.utils import netcheck

MAX_ANSWER = 16 * 1024


def _split(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.netloc or parts.username or parts.password or parts.fragment:
        raise CheckError("INVALID_LOCATION_URL")
    return f"{parts.scheme}://{parts.netloc}", (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


async def _json(url: str) -> dict:
    origin, path = _split(url)
    result = await netcheck.get(origin, path, MAX_ANSWER)
    if result["status"] != 200: raise CheckError(f"HTTP_{result['status']}")
    try: data = json.loads(result["body"].decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc: raise CheckError("INVALID_ANSWER") from exc
    if not isinstance(data, dict): raise CheckError("INVALID_ANSWER")
    return data


def _ipv4(data: dict) -> str:
    value = data.get("ip")
    try: address = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError: address = None
    if not isinstance(address, ipaddress.IPv4Address) or not address.is_global: raise CheckError("NO_PUBLIC_IPV4")
    return str(address)


def _first(data: dict, *names):
    return next((data[name] for name in names if data.get(name) not in (None, "")), None)


class LocationService:
    location: dict | None = None
    source: str = "unresolved"
    error: str | None = None
    _task: asyncio.Task | None = None

    @classmethod
    def current(cls) -> dict | None:
        return dict(cls.location) if cls.location else None

    @classmethod
    def snapshot(cls) -> dict:
        return { "location": cls.current(), "source": cls.source, "error": cls.error }

    @classmethod
    def configured(cls) -> dict | None:
        value = settings.location
        if not isinstance(value, dict): return None
        return coarse(value.get("lat"), value.get("lon"), value.get("country"))

    @classmethod
    async def resolve(cls) -> dict | None:
        fixed = cls.configured()
        if fixed is not None:
            cls.location, cls.source, cls.error = fixed, "configured", None
            return cls.current()
        if not settings.location_ipv4_url or not settings.location_geo_url:
            cls.location, cls.source, cls.error = None, "disabled", None
            return None
        try:
            address = _ipv4(await _json(settings.location_ipv4_url))
            geo = await _json(settings.location_geo_url.replace("{ip}", address))
            found = coarse(_first(geo, "latitude", "lat"), _first(geo, "longitude", "lon", "lng"),
                           _first(geo, "country_code", "countryCode", "country"))
            if found is None: raise CheckError("NO_LOCATION")
            cls.location, cls.source, cls.error = found, "lookup", None
        except CheckError as exc:
            cls.location, cls.source, cls.error = None, "unavailable", exc.code
        except Exception as exc:
            log_factory.exception(exc, "[peering] Resolving the coarse location failed.")
            cls.location, cls.source, cls.error = None, "unavailable", type(exc).__name__
        return cls.current()

    @classmethod
    def start(cls) -> asyncio.Task | None:
        if cls._task is not None and not cls._task.done(): return cls._task
        try: loop = asyncio.get_running_loop()
        except RuntimeError: return None
        cls._task = loop.create_task(cls.resolve())
        return cls._task
