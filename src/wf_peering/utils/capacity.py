from pathlib import Path
import ctypes, os, sys, time

CGROUP = Path("/sys/fs/cgroup")
UNLIMITED = 1 << 60


def _read(path: Path) -> str | None:
    try: return path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError): return None


def _number(text: str | None) -> int | None:
    if text is None or text == "max": return None
    try: value = int(text)
    except ValueError: return None
    return None if value <= 0 or value >= UNLIMITED else value


def _stat(text: str | None) -> dict:
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit(): out[parts[0]] = int(parts[1])
    return out


def _cpus() -> float:
    try: available = len(os.sched_getaffinity(0))
    except (AttributeError, OSError): available = os.cpu_count() or 1
    quota = _read(CGROUP / "cpu.max")
    if quota:
        parts = quota.split()
        limit, period = _number(parts[0]), _number(parts[1]) if len(parts) > 1 else None
        if limit and period: return max(0.01, min(available, limit / period))
    limit = _number(_read(CGROUP / "cpu" / "cpu.cfs_quota_us"))
    period = _number(_read(CGROUP / "cpu" / "cpu.cfs_period_us"))
    if limit and period: return max(0.01, min(available, limit / period))
    return float(max(1, available))


def _host_memory() -> tuple[int, int] | None:
    info = {}
    for line in (_read(Path("/proc/meminfo")) or "").splitlines():
        name, _, rest = line.partition(":")
        value = rest.split()
        if value and value[0].isdigit(): info[name] = int(value[0]) * 1024
    if "MemTotal" not in info: return None
    available = info.get("MemAvailable", info.get("MemFree", 0))
    return info["MemTotal"] - available, info["MemTotal"]


def _cgroup_memory() -> tuple[int, int] | None:
    limit = _number(_read(CGROUP / "memory.max"))
    if limit is not None:
        used = _number(_read(CGROUP / "memory.current"))
        if used is None: return None
        inactive = _stat(_read(CGROUP / "memory.stat")).get("inactive_file", 0)
        return max(0, used - inactive), limit
    limit = _number(_read(CGROUP / "memory" / "memory.limit_in_bytes"))
    if limit is None: return None
    used = _number(_read(CGROUP / "memory" / "memory.usage_in_bytes"))
    if used is None: return None
    inactive = _stat(_read(CGROUP / "memory" / "memory.stat")).get("total_inactive_file", 0)
    return max(0, used - inactive), limit


def _cgroup_cpu() -> float | None:
    usage = _stat(_read(CGROUP / "cpu.stat")).get("usage_usec")
    if usage is not None: return usage / 1_000_000
    usage = _number(_read(CGROUP / "cpuacct" / "cpuacct.usage"))
    return usage / 1_000_000_000 if usage is not None else None


def _host_cpu() -> tuple[float, float] | None:
    line = (_read(Path("/proc/stat")) or "").splitlines()[:1]
    if not line or not line[0].startswith("cpu "): return None
    values = [int(value) for value in line[0].split()[1:] if value.isdigit()]
    if len(values) < 4: return None
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return float(sum(values) - idle), float(sum(values))


def _windows_cpu() -> tuple[float, float] | None:
    idle, kernel, user = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
    if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
        return None
    total = kernel.value + user.value
    return float(total - idle.value), float(total)


def _windows_memory() -> tuple[int, int] | None:
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                    ("available", ctypes.c_ulonglong), ("page_total", ctypes.c_ulonglong),
                    ("page_available", ctypes.c_ulonglong), ("virtual_total", ctypes.c_ulonglong),
                    ("virtual_available", ctypes.c_ulonglong), ("extended", ctypes.c_ulonglong)]

    status = Status()
    status.length = ctypes.sizeof(Status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)): return None
    return status.total - status.available, status.total


class CapacityProbe:
    def __init__(self):
        self.windows = sys.platform == "win32"
        self.cpus = 1.0 if self.windows else _cpus()
        self._last: tuple[str, float, float] | None = None
        self.source = "none"

    def _cpu_counter(self) -> tuple[str, float, float] | None:
        if self.windows:
            found = _windows_cpu()
            return ("windows", *found) if found else None
        used = _cgroup_cpu()
        if used is not None: return "cgroup", used, time.monotonic() * self.cpus
        found = _host_cpu()
        return ("proc", *found) if found else None

    def cpu(self) -> int | None:
        current = self._cpu_counter()
        if current is None: return None
        previous, self._last = self._last, current
        if previous is None or previous[0] != current[0]: return None
        busy, total = current[1] - previous[1], current[2] - previous[2]
        if total <= 0: return None
        return max(0, min(100, int(round(100 * busy / total))))

    def ram(self) -> int | None:
        found = _windows_memory() if self.windows else (_cgroup_memory() or _host_memory())
        if not found or found[1] <= 0: return None
        return max(0, min(100, int(round(100 * found[0] / found[1]))))

    def sample(self) -> tuple[int | None, int | None]:
        cpu, ram = self.cpu(), self.ram()
        self.source = self._last[0] if self._last else "none"
        return cpu, ram
