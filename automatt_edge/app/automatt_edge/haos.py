"""
Running as a Home Assistant OS add-on (ADR-0014).

The same agent ships two ways: a `.deb` for Ubuntu, and an add-on for boxes
that run Home Assistant OS, where packages and systemd units cannot be
installed at all. This module is everything that differs between the two, so
the rest of the agent does not need to know which one it is.

What the Supervisor changes:

  * Home Assistant is reached through the Supervisor's proxy with the token it
    hands every add-on. Nobody creates or pastes a long-lived token, and the
    portal never holds one for this property.
  * Settings come from the add-on's options (/data/options.json), filled in
    the Home Assistant UI, not from edge.toml.
  * /data is the only storage that survives an update and is included in
    Home Assistant backups, so the identity and queue live there.
  * Updates are a new add-on version from the add-on store. The agent's own
    updater would write into an image that is thrown away on the next start.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import urllib.error
import urllib.request
from pathlib import Path

log = logging.getLogger("automatt.edge.haos")

OPTIONS_PATH = Path("/data/options.json")
DATA_ROOT = Path("/data")
SUPERVISOR_URL = "http://supervisor"

# The Supervisor's proxy to Home Assistant Core. REST calls go under
# /core/api/…, which is what the adapter appends to this base.
CORE_URL = f"{SUPERVISOR_URL}/core"
CORE_WEBSOCKET_URL = "ws://supervisor/core/websocket"


def in_addon() -> bool:
    """True when the Supervisor started this process."""
    return bool(os.environ.get("SUPERVISOR_TOKEN"))


def supervisor_token() -> str:
    return os.environ.get("SUPERVISOR_TOKEN", "")


def load_options(path: Path = OPTIONS_PATH) -> dict:
    """The add-on's options as the person saved them. Empty if unreadable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("could not read add-on options %s: %s", path, exc)
        return {}
    return data if isinstance(data, dict) else {}


def enroll_url(portal_url: str) -> str:
    """The portal address a person types, turned into the pairing endpoint."""
    base = portal_url.strip().rstrip("/")
    return f"{base}/v1/edge/enroll" if base else ""


def pairing_bootstrap(options: dict) -> dict | None:
    """The pairing code from the options, shaped like bootstrap.conf."""
    code = str(options.get("pairing_code") or "").strip()
    return {"pairing_code": code} if code else None


def instance_id(root: Path = DATA_ROOT) -> str:
    """
    A random id kept in /data, for the hardware fingerprint.

    Inside a container the usual machine identifiers belong to the image, not
    the box, and a fingerprint that changed with every add-on update would flag
    each update as "credential copied to other hardware" (ADR-0008). /data is
    per-installation and survives updates, which is the property needed.
    Restoring a backup onto new hardware carries it along, which is correct:
    that is a replacement, not a copy.
    """
    path = root / "instance-id"
    try:
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value
    except OSError:
        pass
    value = secrets.token_hex(16)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
    except OSError as exc:
        log.warning("could not store the instance id: %s", exc)
    return value


def _supervisor(method: str, path: str, body: dict | None = None, timeout: int = 15) -> dict:
    request = urllib.request.Request(
        f"{SUPERVISOR_URL}{path}",
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers={
            "Authorization": f"Bearer {supervisor_token()}",
            "Content-Type": "application/json",
        },
        method=method,
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read().decode("utf-8") or "{}"
    return json.loads(payload)


def clear_pairing_code(options: dict) -> None:
    """
    Removes a used pairing code from the add-on's options.

    The code is single-use, so once it is spent it is only a credential left
    lying in the settings screen. Saving options replaces all of them, which is
    why the rest are sent back unchanged. Never fatal: the code is already
    worthless to anyone who reads it.
    """
    remaining = {key: value for key, value in options.items() if key != "pairing_code"}
    try:
        _supervisor("POST", "/addons/self/options", {"options": remaining})
    except (OSError, urllib.error.URLError, ValueError) as exc:
        log.warning("could not clear the used pairing code from the options: %s", exc)


def restart_self() -> bool:
    """Asks the Supervisor to restart this add-on. False if it would not."""
    try:
        _supervisor("POST", "/addons/self/restart")
        return True
    except (OSError, urllib.error.URLError, ValueError) as exc:
        log.warning("the Supervisor did not accept a restart: %s", exc)
        return False
