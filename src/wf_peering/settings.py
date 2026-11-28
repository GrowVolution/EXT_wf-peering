from webfluid.core.constants import DEBUG
from dataclasses import dataclass, field
from pathlib import Path
import os

PROTOCOL_VERSION = 1
SCHEMA_VERSION = 1

HOST_API = "/peering/api/v1"
PEER_API = "/api/v1"
NET_API = "/api/v1/net"
APP_NET_API = "/peering/api/v1/net"
HOST_SOCKET = "/peering/ws/peer"
ROLES = ("app", "master", "peer")
ALIASES = { "host": "app" }


def _origin(value: str | None) -> str | None:
    if not value: return None
    value = value.strip()
    while value.endswith("/"): value = value[:-1]
    return value.lower()


def _enabled(value) -> bool:
    return value in (True, 1, "1", "true", "True")


def _percent(value, default: int) -> int:
    if value is None: return default
    return max(1, min(100, int(value)))


def configure(config, role: str, root: Path) -> Settings:
    role = ALIASES.get(role, role)
    if role not in ROLES: raise ValueError(f"The peering role must be 'app', 'master' or 'peer', not {role!r}.")

    key_file = Path(config.get("PEERING_KEY_FILE") or "keys/node.key")
    if not key_file.is_absolute(): key_file = root / key_file

    settings.role = role
    public = _origin(config.get("PEERING_PUBLIC_URL") or config.get("BASE_URL"))
    settings.origin = None if role == "peer" else public or Settings.origin
    settings.host = None
    settings.host_key = config.get("PEERING_HOST_KEY")
    settings.key_file = key_file
    settings.node_key = config.get("PEERING_NODE_KEY") or os.getenv("PEERING_NODE_KEY")
    settings.peers = [_origin(url) for url in config.get("PEERING_PEERS") or [] if url]
    settings.references = dict(config.get("PEERING_TRUSTED_REFERENCES") or {})
    settings.reference_hosts = list(config.get("PEERING_REFERENCE_HOSTS") or ["raw.githubusercontent.com"])
    settings.debug = DEBUG
    settings.allow_insecure = _enabled(config.get("PEERING_ALLOW_INSECURE")) or DEBUG
    settings.max_peers = int(config.get("PEERING_MAX_PEERS") or 64)
    settings.registrations_per_hour = int(config.get("PEERING_REGISTRATIONS_PER_HOUR") or 20)
    settings.max_response_bytes = int(config.get("PEERING_MAX_RESPONSE_BYTES") or 2 * 1024 * 1024)
    settings.timeout = int(config.get("PEERING_REQUEST_TIMEOUT") or 10)
    settings.schedule = config.get("PEERING_SCHEDULE", True) not in (False, 0, "0", "false", "False")
    settings.sync_time = tuple(config.get("PEERING_SYNC_TIME") or (23, 59))
    settings.checkpoint_time = tuple(config.get("PEERING_CHECKPOINT_TIME") or (0, 0))
    settings.checkpoint_grace = int(config.get("PEERING_CHECKPOINT_GRACE") or 300)
    settings.sync_attempts = max(1, int(config.get("PEERING_SYNC_ATTEMPTS") or 3))
    settings.integrity_interval = int(config.get("PEERING_INTEGRITY_INTERVAL") or 900)
    settings.probe_interval = int(config.get("PEERING_PROBE_INTERVAL") or 300)
    settings.trust_interval = int(config.get("PEERING_TRUST_INTERVAL") or 600)
    settings.heartbeat_interval = int(config.get("PEERING_HEARTBEAT_INTERVAL") or 30)
    settings.probe_retention_days = int(config.get("PEERING_PROBE_RETENTION_DAYS") or 30)
    inactive_days = config.get("PEERING_PEER_INACTIVE_DAYS")
    settings.peer_inactive_days = 30 if inactive_days is None else max(0, int(inactive_days))
    tenure = config.get("PEERING_OBSERVER_TENURE_HOURS")
    settings.observer_tenure_hours = 24 if tenure is None else max(0, int(tenure))
    settings.ledger_page = max(10, min(int(config.get("PEERING_LEDGER_PAGE") or 500), 2000))
    settings.anchor = config.get("PEERING_NETWORK_ANCHOR") or None
    settings.operators = dict(config.get("PEERING_OPERATORS") or {})
    settings.net_interval = max(2, int(config.get("PEERING_NET_INTERVAL") or 30))
    settings.block_interval = max(1, int(config.get("PEERING_BLOCK_INTERVAL") or 5))
    settings.location = config.get("PEERING_LOCATION") or None
    settings.location_ipv4_url = config.get("PEERING_LOCATION_IPV4_URL", Settings.location_ipv4_url) or None
    settings.location_geo_url = config.get("PEERING_LOCATION_GEO_URL", Settings.location_geo_url) or None
    settings.inactive_hours = max(0.0, float(config.get("PEERING_INACTIVE_HOURS", 1) or 0))
    settings.load_interval = max(1.0, float(config.get("PEERING_LOAD_INTERVAL") or 5))
    settings.cpu_critical = _percent(config.get("PEERING_CPU_CRITICAL"), 90)
    settings.ram_critical = _percent(config.get("PEERING_RAM_CRITICAL"), 90)
    settings.spread_tolerance_km = max(0, int(config.get("PEERING_SPREAD_TOLERANCE_KM", 300) or 0))
    settings.redirect_cooldown = max(0, int(config.get("PEERING_REDIRECT_COOLDOWN", 600) or 0))
    settings.work_timeout = max(1.0, float(config.get("PEERING_WORK_TIMEOUT") or 10))
    settings.sync_interval = max(10, int(config.get("PEERING_SYNC_INTERVAL") or 600))
    settings.reconnect_max = max(1.0, float(config.get("PEERING_RECONNECT_MAX") or 60))
    return settings


@dataclass
class Settings:
    role: str = "app"
    origin: str = "http://localhost:8000"
    host: str | None = None
    host_key: str | None = None
    key_file: Path | None = None
    node_key: str | None = None
    peers: list = field(default_factory=list)
    references: dict = field(default_factory=dict)
    reference_hosts: list = field(default_factory=list)
    allow_insecure: bool = False
    debug: bool = False
    max_peers: int = 64
    registrations_per_hour: int = 20
    max_response_bytes: int = 2 * 1024 * 1024
    timeout: int = 10
    schedule: bool = True
    sync_time: tuple = (23, 59)
    checkpoint_time: tuple = (0, 0)
    checkpoint_grace: int = 300
    sync_attempts: int = 3
    integrity_interval: int = 900
    probe_interval: int = 300
    trust_interval: int = 600
    heartbeat_interval: int = 30
    probe_retention_days: int = 30
    peer_inactive_days: int = 30
    observer_tenure_hours: int = 24
    ledger_page: int = 500
    anchor: str | None = None
    operators: dict = field(default_factory=dict)
    upstream: str | None = None
    net_interval: int = 30
    block_interval: int = 5
    location: dict | None = None
    location_ipv4_url: str | None = "https://api.ipify.org?format=json"
    location_geo_url: str | None = "https://get.geojs.io/v1/ip/geo/{ip}.json"
    inactive_hours: float = 1.0
    load_interval: float = 5.0
    cpu_critical: int = 90
    ram_critical: int = 90
    spread_tolerance_km: int = 300
    redirect_cooldown: int = 600
    work_timeout: float = 10.0
    sync_interval: int = 600
    reconnect_max: float = 60.0

    def api_of(self, url: str | None) -> str:
        return HOST_API if url is not None and url == self.assessed else PEER_API

    @property
    def is_host(self) -> bool:
        return self.role == "app"

    @property
    def is_app(self) -> bool:
        return self.role == "app"

    @property
    def legacy_role(self) -> str:
        return "host" if self.role == "app" else self.role

    @property
    def is_master(self) -> bool:
        return self.role == "master"

    @property
    def is_peer(self) -> bool:
        return self.role == "peer"

    @property
    def assessed(self) -> str | None:
        return self.host if self.is_peer else self.origin


settings = Settings()
