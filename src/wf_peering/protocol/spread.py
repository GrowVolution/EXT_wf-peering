from dataclasses import dataclass, field
import math

EARTH_KM = 6371.0
TOLERANCE_KM = 300
MOVE_MARGIN = 2
RECOVERY_MARGIN = 10
RECOVERY_SAMPLES = 3


def coarse(lat, lon, country=None) -> dict | None:
    try: lat, lon = float(lat), float(lon)
    except (TypeError, ValueError): return None
    if not (math.isfinite(lat) and math.isfinite(lon)) or not -90 <= lat <= 90 or not -180 <= lon <= 180: return None
    if isinstance(country, str) and len(country.strip()) == 2 and country.strip().isalpha():
        country = country.strip().upper()
    else: country = None
    return { "lat": int(round(lat * 10)), "lon": int(round(lon * 10)), "country": country }


def distance_km(a: dict, b: dict) -> float:
    lat1, lon1 = math.radians(a["lat"] / 10), math.radians(a["lon"] / 10)
    lat2, lon2 = math.radians(b["lat"] / 10), math.radians(b["lon"] / 10)
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * EARTH_KM * math.asin(min(1.0, math.sqrt(h)))


def choose(location: dict | None, current: Candidate, candidates: list, tolerance_km: float = TOLERANCE_KM) -> Decision:
    if location is None: return Decision(None, "NO_LOCATION")
    if current.location is None: return Decision(None, "CURRENT_UNKNOWN")
    pool = { current.node: distance_km(location, current.location) }
    eligible = {}
    for item in candidates:
        if item.node == current.node or item.location is None or not item.alive or not item.available: continue
        eligible[item.node] = item
        pool[item.node] = distance_km(location, item.location)
    if not eligible: return Decision(None, "NO_ALTERNATIVE", pool[current.node])
    nearest = min(pool.values())
    band = { node for node, value in pool.items() if value <= nearest + tolerance_km }
    others = [eligible[node] for node in band if node != current.node]
    if not others: return Decision(None, "BEST_ALREADY", pool[current.node], sorted(band))
    best = min(others, key=lambda item: (item.occupancy, pool[item.node], item.node))
    if current.node not in band:
        return Decision(best, "distance", pool[best.node], sorted(band))
    if current.occupancy - best.occupancy >= MOVE_MARGIN:
        return Decision(best, "occupancy", pool[best.node], sorted(band))
    return Decision(None, "BALANCED", pool[current.node], sorted(band))


@dataclass
class Candidate:
    node: str
    url: str | None
    location: dict | None
    alive: bool = True
    available: bool = True
    occupancy: int = 0


@dataclass
class Decision:
    target: Candidate | None
    reason: str
    distance: float | None = None
    band: list = field(default_factory=list)


class LoadState:
    def __init__(self, cpu_limit: int = 90, ram_limit: int = 90, margin: int = RECOVERY_MARGIN,
                 samples: int = RECOVERY_SAMPLES):
        self.cpu_limit = cpu_limit
        self.ram_limit = ram_limit
        self.margin = margin
        self.samples = samples
        self.available = True
        self.seq = 0
        self.cpu = None
        self.ram = None
        self._clear = 0

    def update(self, cpu: int | None, ram: int | None) -> str | None:
        self.cpu, self.ram = cpu, ram
        over = [name for name, value, limit in (("cpu", cpu, self.cpu_limit), ("ram", ram, self.ram_limit))
                if value is not None and value > limit]
        if self.available:
            if not over: return None
            self.available = False
            self._clear = 0
            self.seq += 1
            return "+".join(over)
        calm = all(value is None or value <= limit - self.margin
                   for value, limit in ((cpu, self.cpu_limit), (ram, self.ram_limit)))
        self._clear = self._clear + 1 if calm else 0
        if self._clear < self.samples: return None
        self.available = True
        self._clear = 0
        self.seq += 1
        return "recovered"
