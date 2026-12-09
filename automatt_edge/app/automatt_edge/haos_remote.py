"""
Remote access on a Home Assistant OS add-on (ADR-0020).

On the Ubuntu appliance the root updater installs the WireGuard client and
runs it as a systemd unit (updater.py). An add-on has neither root on the host
nor systemd, so here the agent runs the same pinned client itself, inside the
add-on's container:

  * `tailscaled --tun=userspace-networking`: no network device, no routes.
    The container is the only thing that joins the support network; the home
    network behind it is never reachable.
  * In userspace mode, a connection arriving on the support network is handed
    to the container's own localhost. Two small forwarders listen there and
    pass it on: 8123 to Home Assistant, 22 to the host's SSH add-on if one is
    installed. Nothing else answers.
  * It closes itself at the deadline, and is never restored after a restart:
    if the add-on or the box restarts, remote access is simply off (staff
    open it again). Failing closed is the point.

The client is the version pinned in remote.json (the same file the .deb
signs), downloaded on first use and checked against its SHA-256. It is kept in
/data so it is downloaded once, not on every update.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

from . import haos

log = logging.getLogger("automatt.edge.haos_remote")

# Shipped next to this module by haos-addon/sync.py, from edge/packaging.
PINS = Path(__file__).with_name("remote.json")
ROOT = Path("/data/remote")
SOCKET = "/tmp/automatt-remote.sock"
MAX_MINUTES = 8 * 60

# Where the forwarders send what arrives over the support network. Home
# Assistant is `homeassistant` on the add-on network; the host (where an SSH
# add-on listens on port 22) is the network's gateway. Staff always open
# :8123; the port Home Assistant really listens on varies (`server_port`
# in its http settings — one customer's is 80), so it is looked up.
HA_HOST = "homeassistant"
HA_TARGET: tuple[str, int] | None = None
SSH_TARGET = ("172.30.32.1", 22)
HA_PORT_GUESSES = (8123, 80, 443)


def _supervisor_ha_port() -> int | None:
    """The port the Supervisor says Home Assistant listens on."""
    try:
        info = haos._supervisor("GET", "/core/info", timeout=10)
    except Exception as exc:  # noqa: BLE001
        log.debug("Supervisor /core/info: %s", exc)
        return None
    data = info.get("data") if isinstance(info, dict) else None
    port = (data or {}).get("port")
    return port if isinstance(port, int) and 0 < port < 65536 else None


async def _answers(host: str, port: int) -> bool:
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    return True


async def find_ha_target() -> tuple[str, int]:
    """Home Assistant's real address: the Supervisor's word, else the first usual port that answers."""
    if HA_TARGET:
        return HA_TARGET
    port = await asyncio.to_thread(_supervisor_ha_port)
    candidates = ([port] if port else []) + [p for p in HA_PORT_GUESSES if p != port]
    for candidate in candidates:
        if await _answers(HA_HOST, candidate):
            return (HA_HOST, candidate)
    log.warning("Home Assistant did not answer on %s; forwarding to 8123 anyway", candidates)
    return (HA_HOST, 8123)

_HOSTNAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_AUTH_KEY = re.compile(r"^[A-Za-z0-9_-]{8,200}$")
_ARCH = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}


def pins(path: Path = PINS) -> dict:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError("remote access is not set up in this add-on version") from exc
    if not str(config.get("login_server", "")).startswith("https://"):
        raise RuntimeError("remote access has no valid login server")
    return config


def check_request(hostname: str, auth_key: str, minutes: Any) -> int:
    """The values from the portal, validated again here. Returns the minutes."""
    if not _HOSTNAME.fullmatch(hostname):
        raise RuntimeError("invalid hostname")
    if auth_key and not _AUTH_KEY.fullmatch(auth_key):
        raise RuntimeError("invalid auth key")
    try:
        value = int(minutes or 120)
    except (TypeError, ValueError):
        value = 120
    return max(5, min(value, MAX_MINUTES))


def _install_client(config: dict, root: Path = ROOT) -> Path:
    build = config["tailscale"]
    version = str(build["version"])
    target = root / version
    if (target / "tailscaled").exists() and (target / "tailscale").exists():
        return target
    machine = _ARCH.get(platform.machine().lower(), platform.machine())
    pin = build.get(machine)
    if not pin:
        raise RuntimeError(f"no remote-access client for this hardware ({machine})")
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "client.tgz"
        digest = hashlib.sha256()
        with urllib.request.urlopen(pin["url"], timeout=300) as response, archive.open("wb") as handle:
            while chunk := response.read(1 << 16):
                digest.update(chunk)
                handle.write(chunk)
        if digest.hexdigest() != pin["sha256"]:
            raise RuntimeError("the remote-access client download does not match its checksum")
        extracted = Path(tmp) / "x"
        extracted.mkdir()
        with tarfile.open(archive) as tar:
            tar.extractall(extracted, filter="data")
        staged = root / f".{version}.new"
        shutil.rmtree(staged, ignore_errors=True)
        staged.mkdir(parents=True)
        for binary in ("tailscale", "tailscaled"):
            found = next(extracted.rglob(binary), None)
            if not found:
                raise RuntimeError(f"{binary} missing from the client archive")
            shutil.copyfile(found, staged / binary)
            os.chmod(staged / binary, 0o755)
        shutil.rmtree(target, ignore_errors=True)
        os.replace(staged, target)
    # Older versions are dead weight in the backups.
    for old in root.iterdir():
        if old.is_dir() and old.name not in (version, "state"):
            shutil.rmtree(old, ignore_errors=True)
    return target


async def _forward(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, target: tuple[str, int]) -> None:
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(asyncio.open_connection(*target), timeout=10)
    except (OSError, asyncio.TimeoutError):
        writer.close()
        return

    async def pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
        try:
            while data := await source.read(1 << 16):
                sink.write(data)
                await sink.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            sink.close()

    await asyncio.gather(pipe(reader, upstream_writer), pipe(upstream_reader, writer))


class HaosRemote:
    """The support link inside the add-on: start, report, stop."""

    def __init__(self, root: Path = ROOT):
        self.root = root
        self._daemon: asyncio.subprocess.Process | None = None
        self._servers: list[asyncio.base_events.Server] = []
        self._closer: asyncio.Task | None = None
        self._client: Path | None = None
        self.until: float | None = None
        self.ip: str | None = None

    def state(self) -> dict | None:
        """For the heartbeat, in the same shape the Ubuntu appliance reports."""
        if self._daemon is None or self._daemon.returncode is not None:
            return {"state": "off"}
        report: dict[str, Any] = {"state": "on" if self.ip else "connecting"}
        if self.ip:
            report["ip"] = self.ip
        if self.until:
            from datetime import datetime, timezone

            report["until"] = datetime.fromtimestamp(self.until, timezone.utc).isoformat(timespec="seconds")
        return report

    async def _tailscale(self, *args: str, timeout: float = 60) -> str:
        assert self._client is not None
        process = await asyncio.create_subprocess_exec(
            str(self._client / "tailscale"), f"--socket={SOCKET}", *args,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        try:
            output, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            process.kill()
            raise RuntimeError(f"tailscale {args[0]} did not finish in time") from None
        text = output.decode("utf-8", "replace").strip()
        if process.returncode != 0:
            raise RuntimeError(f"tailscale {args[0]}: {text[-300:]}")
        return text

    async def open(self, *, hostname: str, auth_key: str, minutes: Any) -> dict:
        duration = check_request(hostname, auth_key, minutes)
        config = pins()
        self._client = await asyncio.to_thread(_install_client, config, self.root)

        if self._daemon is None or self._daemon.returncode is not None:
            state = self.root / "state"
            state.mkdir(parents=True, exist_ok=True)
            self._daemon = await asyncio.create_subprocess_exec(
                str(self._client / "tailscaled"), "--tun=userspace-networking",
                f"--state={state / 'tailscaled.state'}", f"--socket={SOCKET}", "--port=0",
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.sleep(2)
        await self._listen()

        args = ["up", f"--login-server={config['login_server']}", f"--hostname={hostname}",
                "--accept-dns=false", "--accept-routes=false", "--timeout=60s"]
        if auth_key:
            args.append(f"--auth-key={auth_key}")
        try:
            await self._tailscale(*args, timeout=90)
            lines = (await self._tailscale("ip", "-4")).splitlines()
        except Exception:
            await self.close()
            raise
        self.ip = lines[0].strip() if lines else None
        self.until = time.time() + duration * 60

        # Closes on its own at the deadline, whatever the portal does.
        if self._closer:
            self._closer.cancel()
        self._closer = asyncio.create_task(self._close_at(self.until))
        log.info("remote access open as %s until %s", hostname, time.strftime("%H:%M", time.localtime(self.until)))
        return self.state() or {"state": "off"}

    async def _listen(self) -> None:
        if self._servers:
            return
        ha = await find_ha_target()
        log.info("remote access forwards 8123 to Home Assistant at %s:%s", *ha)
        for port, target in ((8123, ha), (22, SSH_TARGET)):
            try:
                server = await asyncio.start_server(
                    lambda r, w, t=target: _forward(r, w, t), host="127.0.0.1", port=port
                )
            except OSError as exc:
                log.warning("remote access cannot listen on %s: %s", port, exc)
                continue
            self._servers.append(server)

    async def _close_at(self, deadline: float) -> None:
        await asyncio.sleep(max(0.0, deadline - time.time()))
        log.info("remote access window ended")
        await self.close()

    async def close(self) -> dict:
        if self._closer and self._closer is not asyncio.current_task():
            self._closer.cancel()
        self._closer = None
        if self._daemon is not None and self._daemon.returncode is None:
            try:
                # Leaves the network for good, so the node cannot come back
                # with the old key.
                await self._tailscale("logout", timeout=20)
            except Exception as exc:  # noqa: BLE001
                log.warning("tailscale logout: %s", exc)
            self._daemon.terminate()
            try:
                await asyncio.wait_for(self._daemon.wait(), timeout=10)
            except asyncio.TimeoutError:
                self._daemon.kill()
        self._daemon = None
        for server in self._servers:
            server.close()
        self._servers = []
        shutil.rmtree(self.root / "state", ignore_errors=True)
        self.ip = None
        self.until = None
        return {"state": "off"}
