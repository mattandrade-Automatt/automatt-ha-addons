"""
Pairing-code exchange (SDR §7.2, PAIR-002).

An installer types a short-lived code; the cloud returns a durable machine
identity. A human login never becomes the edge credential, so nothing here
takes a username or password.
"""

from __future__ import annotations

import json
import logging
import platform
import subprocess
import urllib.error
import urllib.request
from hashlib import sha256
from pathlib import Path

from . import haos
from .config import EdgeConfig, EdgeIdentity

log = logging.getLogger(__name__)


def hardware_fingerprint() -> str:
    """
    Stable hash of machine identity (ADR-0008).

    Combines whatever the host reliably exposes. The value is a HASH, never the
    raw identifiers — the cloud has no need for a customer's MAC address, and
    hashing means a leaked fingerprint reveals nothing about the hardware.
    """
    parts: list[str] = [platform.machine(), platform.system()]

    if haos.in_addon():
        # A container's machine-id and DMI view are not dependable across
        # add-on updates; the installation's own id in /data is (haos.py).
        parts.append(haos.instance_id())
        return sha256("|".join(parts).encode("utf-8")).hexdigest()

    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            parts.append(Path(path).read_text(encoding="utf-8").strip())
            break
        except OSError:
            continue

    try:
        serial = subprocess.run(
            ["cat", "/sys/class/dmi/id/product_serial"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        ).stdout.strip()
        if serial:
            parts.append(serial)
    except (OSError, subprocess.SubprocessError):
        pass

    return sha256("|".join(p for p in parts if p).encode("utf-8")).hexdigest()


def hardware_serial() -> str | None:
    try:
        value = Path("/sys/class/dmi/id/product_serial").read_text(encoding="utf-8").strip()
        return value or None
    except OSError:
        return None


def enroll(config: EdgeConfig, code: str, timeout: int = 30) -> EdgeIdentity:
    """
    Exchanges a pairing code for a machine identity, over HTTPS.

    The returned password is written to disk with 0600 and never logged: it is
    shown by the cloud exactly once, and this is its only home.
    """
    body = json.dumps(
        {
            "code": code.strip(),
            "agent_version": __import__("automatt_edge").__version__,
            "hardware": {
                "serial": hardware_serial(),
                "fingerprint": hardware_fingerprint(),
                "platform": platform.platform(),
                "python": platform.python_version(),
            },
        }
    ).encode("utf-8")

    request = urllib.request.Request(
        config.cloud.enroll_url,
        data=body,
        # A user agent of our own: Cloudflare refuses Python's default (error 1010).
        headers={"content-type": "application/json", "user-agent": "AutoMatt-Edge"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        raise RuntimeError(f"enrollment refused ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"could not reach the cloud: {exc.reason}") from exc

    if not payload.get("ok"):
        raise RuntimeError(f"enrollment refused: {payload.get('reason', 'unknown')}")

    mqtt = payload["mqtt"]
    identity = EdgeIdentity(
        edge_id=payload["edgeId"],
        property_id=payload["propertyId"],
        mqtt_username=mqtt["username"],
        mqtt_password=mqtt["password"],
        mqtt_endpoint=mqtt["endpoint"],
        property_name=payload.get("propertyName"),
    )
    identity.save(config.credentials_path)
    log.info("enrolled as %s for property %s", identity.edge_id, identity.property_id)
    return identity
