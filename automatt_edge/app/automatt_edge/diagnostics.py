"""
Host and agent self-inspection.

This exists so that nobody ever has to attach a monitor to an appliance to
find out why it is unhappy. Everything an operator would otherwise SSH in to
check — disk, memory, uptime, Python version, which release is active, whether
Home Assistant is actually answering — is gathered here and published to the
portal.

Deliberately dependency-free and failure-tolerant: a diagnostics report that
raises is worse than one with a missing field, because the missing field is
still diagnostic and the exception is not.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
from pathlib import Path


def _safe(fn, default=None):
    """Every probe here is best-effort. A container, a read-only /proc or an
    unusual filesystem should cost one field, not the whole report."""
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return default


def uptime_seconds() -> int | None:
    def read() -> int:
        with open("/proc/uptime", encoding="utf-8") as handle:
            return int(float(handle.read().split()[0]))

    return _safe(read)


def load_average() -> float | None:
    return _safe(lambda: round(os.getloadavg()[0], 2))


def disk_free_mb(path: Path) -> int | None:
    return _safe(lambda: shutil.disk_usage(path).free // (1024 * 1024))


def memory_free_mb() -> int | None:
    def read() -> int:
        values: dict[str, int] = {}
        with open("/proc/meminfo", encoding="utf-8") as handle:
            for line in handle:
                key, _, rest = line.partition(":")
                values[key] = int(rest.split()[0])
        # MemAvailable is the number that matters — MemFree excludes cache the
        # kernel would hand back under pressure, and reads alarmingly low on a
        # perfectly healthy machine.
        return values.get("MemAvailable", values.get("MemFree", 0)) // 1024

    return _safe(read)


def os_release() -> str | None:
    def read() -> str:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
        return platform.platform()

    return _safe(read, platform.platform())


def python_version() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


def active_release(root: Path) -> str | None:
    """Which release the `current` symlink points at, which is what is running."""
    return _safe(lambda: (root / "edge" / "current").resolve().name)


def host_report(root: Path) -> dict:
    report = {
        "uptime_seconds": uptime_seconds(),
        "disk_free_mb": disk_free_mb(root),
        "memory_free_mb": memory_free_mb(),
        "load_average": load_average(),
    }
    # Omit rather than send nulls: the contract marks these optional, and a
    # null reads as "measured zero" in a UI that is not careful.
    return {key: value for key, value in report.items() if value is not None}
