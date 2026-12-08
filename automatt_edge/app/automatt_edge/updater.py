"""
Signed release updater (SDR §6.4, SEC-007).

An appliance in a stranger's basement that installs whatever the network hands
it is a remote-code-execution hole with extra steps. So the rule here is
absolute: **nothing is installed that has not been verified against a public
key baked into the appliance at build time.**

The update is staged, health-checked, and rolled back automatically. A failed
update that leaves a property dark is worse than not updating at all, so the
previous release is never removed until the new one has proven it runs AND
reaches the cloud.

Who runs this, and why it is a separate program
-----------------------------------------------
The agent runs unprivileged in a read-only sandbox and cannot replace its own
code, so a compromised agent cannot either. Updates are installed by this
file, run as root by `automatt-edge-update.service`, which a systemd path unit
starts the moment the agent writes `data/update-request.json`. The cloud
decides when that happens (it pushes an `update` task); nothing polls.

Running as root, it must never load code the agent could have touched. So it
is installed root-owned at /usr/lib/automatt/automatt_update.py, run with
`python3 -I`, and uses only the standard library plus the distribution's
`cryptography`. It takes the release address from the appliance's own
configuration, never from the request. The public key sits beside it, also
root-owned; a release can carry a new key or a new updater, and both are
replaced only after that release has verified against the current key.

Support actions
---------------
The same request file carries the few other things staff may need root for
on an appliance nobody can walk up to: `reboot`, `logs` (the agent's and this
updater's journal) and remote access (`remote_on` / `remote_off` /
`remote_status`). Each is a fixed operation with validated parameters; the
agent cannot name a command, a path or a server. Remote access connects only
to the login server in the signed `remote.json`, runs the WireGuard client in
userspace (it can reach this machine's own SSH and nothing on the home
network behind it), admits only the keys in the signed `support_keys`, and
closes itself on a timer even if the agent never asks.

Layout (SDR §6.3):

    /opt/automatt/edge/
      current -> releases/0.3.0     <- an atomic symlink swap
      releases/0.2.0/
      releases/0.3.0/
      venv/                         <- installer layout; the .deb vendors instead
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

# Ed25519 verification. `cryptography` is optional at import time so the agent
# still runs where it is absent — but an update will REFUSE rather than
# proceed unverified.
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    CRYPTO_AVAILABLE = False

DEFAULT_ROOT = Path("/opt/automatt")
# Root-owned: this program and the key it trusts.
INSTALL_DIR = Path("/usr/lib/automatt")
SERVICE = "automatt-edge"
SERVICE_USER = "automatt"
DEFAULT_PORTAL = "https://api.automatt.tech"
# Shared with the agent (agent.py), in the data directory both can write.
REQUEST = "update-request.json"
RESULT = "update-result.json"
RUNNING = "running.json"
# Outcome of a support action (anything but an update), and the remote-access
# state the agent reports in its heartbeat. Written here, read by the agent.
TASK_RESULT = "task-result.json"
REMOTE_STATE = "remote.json"
# How long a new release has to come up and reach the cloud before it is
# rolled back. Generous: Home Assistant and the broker both have to answer.
HEALTH_TIMEOUT_SECONDS = 90

# Cloudflare's Browser Integrity Check refuses Python's default user agent
# ("Python-urllib/3.x", error 1010), so every request names itself.
USER_AGENT = "AutoMatt-Updater"


def _get(url: str, timeout: int):
    return urllib.request.urlopen(
        urllib.request.Request(url, headers={"user-agent": USER_AGENT}), timeout=timeout
    )


@dataclass(slots=True)
class Release:
    version: str
    url: str
    sha256: str
    signature: str  # base64 Ed25519 over the sha256 digest
    notes: str = ""


class UpdateRefused(RuntimeError):
    """Raised when a release fails verification. Never downgraded to a warning."""


def version_key(version: str) -> tuple[int, ...]:
    """
    Orders versions numerically, so 0.10.0 comes after 0.9.0.

    Anything that is not a number counts as 0: an odd version string must
    never be read as newer than a real one.
    """
    parts = []
    for part in version.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


class Updater:
    def __init__(self, root: Path, public_key_path: Path, current_version: str):
        self.root = root
        self.releases_dir = root / "edge" / "releases"
        self.current_link = root / "edge" / "current"
        self.public_key_path = public_key_path
        self.current_version = current_version

    # --- verification ------------------------------------------------------

    def _public_key(self) -> "Ed25519PublicKey":
        if not CRYPTO_AVAILABLE:
            raise UpdateRefused(
                "cryptography is not installed; cannot verify a release signature"
            )
        if not self.public_key_path.exists():
            raise UpdateRefused(f"no release public key at {self.public_key_path}")
        raw = self.public_key_path.read_bytes()
        return Ed25519PublicKey.from_public_bytes(raw[-32:])

    @staticmethod
    def _digest(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            # Chunked so a large release does not have to fit in memory on a
            # machine with 8GB doing other work.
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def verify(self, archive: Path, release: Release) -> None:
        """
        Verifies integrity AND authenticity, in that order.

        The hash proves the download is intact; the signature proves WE
        published it. A hash alone is worthless if an attacker controls the
        manifest that carries it.
        """
        import base64

        actual = self._digest(archive)
        if actual != release.sha256:
            raise UpdateRefused(
                f"digest mismatch: expected {release.sha256[:16]}…, got {actual[:16]}…"
            )

        # Resolve the key BEFORE the try. `InvalidSignature` only exists when
        # `cryptography` is installed, so naming it in an except clause that
        # can be reached without the import raises NameError — turning a clean
        # refusal into a crash on exactly the appliance least able to update.
        key = self._public_key()

        try:
            key.verify(base64.b64decode(release.signature), actual.encode("ascii"))
        except Exception as exc:  # noqa: BLE001 - any verification failure is a refusal
            raise UpdateRefused("release signature is not valid for this appliance") from exc

        log.info("release %s verified", release.version)

    # --- install -----------------------------------------------------------

    def fetch_manifest(self, url: str, timeout: int = 30) -> Release | None:
        """The newest published release, or None when there is nothing newer."""
        try:
            with _get(url, timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                # A deployment with no release channel is a NORMAL state, not a
                # fault: the portal simply has nothing to offer yet.
                log.info("no release published at %s", url)
                return None
            raise

        version = str(data["version"])
        if version_key(version) <= version_key(self.current_version):
            # Equal: nothing to do. Older: refused, so a replayed old (but
            # validly signed) release cannot roll an appliance back onto a
            # known bug.
            if version != self.current_version:
                log.warning("ignoring release %s: older than the running %s", version, self.current_version)
            return None
        return Release(
            version=version,
            url=data["url"],
            sha256=data["sha256"],
            signature=data["signature"],
            notes=data.get("notes", ""),
        )

    def install(self, release: Release, timeout: int = 300) -> Path:
        """Downloads, verifies and stages a release. Does NOT activate it."""
        target = self.releases_dir / release.version
        if target.exists():
            # A leftover from an attempt that did not finish. It cannot be
            # trusted to be complete, so it is replaced, not reused.
            shutil.rmtree(target)

        self.releases_dir.mkdir(parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / f"{release.version}.tar.gz"
            with _get(release.url, timeout) as response, archive.open(
                "wb"
            ) as handle:
                shutil.copyfileobj(response, handle)

            # Verify BEFORE extracting. Extracting first would already have
            # written attacker-controlled paths to disk.
            self.verify(archive, release)

            staging = Path(tmp) / "extract"
            staging.mkdir()
            with tarfile.open(archive, "r:gz") as tar:
                _safe_extract(tar, staging)

            roots = list(staging.iterdir())
            source = roots[0] if len(roots) == 1 and roots[0].is_dir() else staging
            shutil.copytree(source, target)

        log.info("staged release %s at %s", release.version, target)
        return target

    def activate(self, version: str) -> str | None:
        """
        Points `current` at a release. Returns the previous version.

        The swap is atomic: a symlink is replaced with `os.replace`, so a power
        cut during an update leaves `current` pointing at exactly one valid
        release — never at a half-written directory.
        """
        target = self.releases_dir / version
        if not target.exists():
            raise UpdateRefused(f"release {version} is not staged")

        previous = None
        if self.current_link.is_symlink():
            previous = Path(os.readlink(self.current_link)).name

        temporary = self.current_link.with_suffix(".new")
        if temporary.exists() or temporary.is_symlink():
            temporary.unlink()
        # Relative, like the installer's link, so the tree can be inspected or
        # moved as a whole.
        temporary.symlink_to(Path("releases") / version)
        os.replace(temporary, self.current_link)

        log.info("activated %s (was %s)", version, previous or "none")
        return previous

    # --- the running agent -------------------------------------------------

    def _install_dependencies(self, staged: Path, previous: str | None) -> None:
        """
        Brings Python dependencies in line with the new release, when they changed.

        An installer-made appliance has a virtualenv and pip does it. A `.deb`
        appliance vendors its dependencies with the package instead, so a
        release that needs different ones cannot be applied in place: refused,
        with the reason, rather than started with the wrong libraries.
        """
        wanted = _read(staged / "requirements.txt")
        had = _read(self.releases_dir / previous / "requirements.txt") if previous else None
        if wanted == had:
            return
        pip = self.root / "edge" / "venv" / "bin" / "pip"
        if not pip.exists():
            raise UpdateRefused("this release needs new dependencies; reinstall the appliance to update it")
        subprocess.run(
            [str(pip), "install", "--quiet", "--disable-pip-version-check", "-r", str(staged / "requirements.txt")],
            check=True,
            timeout=600,
        )
        _chown_tree(self.root / "edge" / "venv")

    def _restart_agent(self) -> float:
        """Restarts the agent; returns when, for the health check."""
        started = time.time()
        subprocess.run(["systemctl", "restart", SERVICE], check=False, timeout=120)
        return started

    def _came_up(self, version: str, since: float, timeout: int = HEALTH_TIMEOUT_SECONDS) -> bool:
        """
        Waits for the agent to report this version running and connected.

        The agent writes RUNNING once it is connected to the broker, so this
        proves more than "the process started": a release that cannot reach the
        cloud fails here and is rolled back.
        """
        path = self.root / "data" / RUNNING
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
                if report.get("version") == version and float(report.get("at", 0)) >= since:
                    return True
            except (OSError, ValueError):
                pass
            time.sleep(2)
        return False

    def _adopt_updater_and_key(self, staged: Path) -> None:
        """
        Takes this program and the release key from a release that has proven
        itself, so the updater can be fixed and the key rotated by an update.
        Both were covered by the signature that was just checked.
        """
        for source, name in (
            (staged / "automatt_edge" / "updater.py", "automatt_update.py"),
            (staged / "packaging" / "release.pub", "release.pub"),
            # Remote support: which server, which client build, whose keys.
            (staged / "packaging" / "remote.json", "remote.json"),
            (staged / "packaging" / "support_keys", "support_keys"),
        ):
            if not source.exists():
                continue
            destination = INSTALL_DIR / name
            temporary = destination.with_suffix(".new")
            shutil.copyfile(source, temporary)
            os.chmod(temporary, 0o644)
            os.replace(temporary, destination)

    def update(self, manifest_url: str) -> str | None:
        """
        Full update cycle with automatic rollback.

        Returns the newly running version, or None if there was nothing newer.
        Any failure leaves the appliance on the release it started with.
        """
        release = self.fetch_manifest(manifest_url)
        if not release:
            return None

        log.info("update available: %s -> %s", self.current_version, release.version)
        staged = self.install(release)
        previous = Path(os.readlink(self.current_link)).name if self.current_link.is_symlink() else None
        self._install_dependencies(staged, previous)
        _chown_tree(staged)

        previous = self.activate(release.version)
        since = self._restart_agent()
        if self._came_up(release.version, since):
            log.info("update to %s complete", release.version)
            self._adopt_updater_and_key(staged)
            self._prune(keep={release.version, previous} - {None})
            return release.version

        # Rolling back is not optional: a property with a dead agent reports
        # nothing, and nobody is on site to notice.
        log.error("release %s did not come up; rolling back", release.version)
        if previous:
            self.activate(previous)
            self._restart_agent()
        raise UpdateRefused(
            f"release {release.version} did not reconnect within {HEALTH_TIMEOUT_SECONDS}s; "
            f"rolled back to {previous or 'the previous release'}"
        )

    def _prune(self, keep: set[str | None], max_kept: int = 3) -> None:
        if not self.releases_dir.exists():
            return
        versions = sorted(
            (p for p in self.releases_dir.iterdir() if p.is_dir()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for path in versions[max_kept:]:
            if path.name in keep:
                continue
            shutil.rmtree(path, ignore_errors=True)
            log.info("pruned old release %s", path.name)


def _safe_extract(tar: tarfile.TarFile, destination: Path) -> None:
    """
    Extracts a tar, refusing any member that escapes the destination.

    Without this, a crafted archive containing `../../etc/cron.d/x` writes
    outside the staging directory — the classic tar path-traversal. Python's
    `data` filter handles this on 3.12+, but the explicit check stays so the
    guarantee does not depend on an interpreter default.
    """
    root = destination.resolve()
    for member in tar.getmembers():
        target = (root / member.name).resolve()
        if not target.is_relative_to(root):
            raise UpdateRefused(f"archive member escapes the target directory: {member.name}")
        if member.issym() or member.islnk():
            link = (target.parent / member.linkname).resolve()
            if not link.is_relative_to(root):
                raise UpdateRefused(f"archive link escapes the target directory: {member.name}")
    tar.extractall(destination, filter="data")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _chown_tree(path: Path) -> None:
    """Hands files written as root back to the service account."""
    subprocess.run(["chown", "-R", f"{SERVICE_USER}:{SERVICE_USER}", str(path)], check=False, timeout=120)


def manifest_url(root: Path) -> str:
    """
    The release feed, from the appliance's own configuration.

    Never from the update request: the agent writes that, and the agent is
    exactly what this program must not take instructions from.
    """
    try:
        config = tomllib.loads((root / "edge" / "config" / "edge.toml").read_text(encoding="utf-8"))
        enroll = str(config.get("cloud", {}).get("enroll_url") or "")
    except (OSError, tomllib.TOMLDecodeError):
        enroll = ""
    base = enroll.split("/v1/edge/enroll")[0] if enroll else DEFAULT_PORTAL
    # Appliances paired against the website address still fetch from the API
    # host: only it is exempt from the website's browser checks.
    base = re.sub(r"^https://(www\.)?automatt\.tech(?=/|$)", DEFAULT_PORTAL, base.rstrip("/"))
    return base + "/v1/edge/releases/latest"


def running_version(root: Path) -> str:
    link = root / "edge" / "current"
    return Path(os.readlink(link)).name if link.is_symlink() else "0"


# --- support actions -------------------------------------------------------

REMOTE_DIR = INSTALL_DIR / "remote"
REMOTE_STATE_DIR = Path("/var/lib/automatt-remote")
REMOTE_SOCKET = "/run/automatt-remote/tailscaled.sock"
REMOTE_UNIT = "automatt-remote"
REMOTE_CLOSE_UNIT = "automatt-remote-close"
SUPPORT_USER = "automatt-support"
MAX_REMOTE_MINUTES = 8 * 60
LOG_UNITS = ("automatt-edge", "automatt-edge-update", REMOTE_UNIT)

_HOSTNAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_AUTH_KEY = re.compile(r"^[A-Za-z0-9_-]{8,200}$")


def _run(args: list[str], timeout: int = 60, check: bool = True) -> str:
    done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    if check and done.returncode != 0:
        raise RuntimeError(f"{args[0]} failed: {(done.stderr or done.stdout).strip()[:300]}")
    return done.stdout


def _write_json(path: Path, value: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    os.replace(temporary, path)
    _chown_tree(path)


def action_logs(request: dict) -> dict:
    """The last lines of the agent's, the updater's and remote access's journals."""
    lines = max(20, min(int(request.get("lines") or 300), 1000))
    args = ["journalctl", "--no-pager", "-o", "short-iso", "-n", str(lines)]
    for unit in LOG_UNITS:
        args += ["-u", unit]
    text = _run(args, timeout=60, check=False)
    # Bounded so the report fits one broker message, newest lines kept.
    return {"lines": text[-60_000:].splitlines()}


def action_reboot(_request: dict) -> dict:
    """Restarts the whole machine, a minute from now so this report gets out first."""
    _run(["shutdown", "-r", "+1", "AutoMatt support restart"], timeout=30)
    return {"message": "restarting in one minute"}


def _remote_config() -> dict:
    try:
        config = json.loads((INSTALL_DIR / "remote.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError("remote access is not set up in this release") from exc
    if not str(config.get("login_server", "")).startswith("https://"):
        raise RuntimeError("remote access has no valid login server")
    return config


def _install_client(config: dict) -> Path:
    """The pinned WireGuard client, verified against the checksum in the signed release."""
    build = config["tailscale"]
    version = str(build["version"])
    target = REMOTE_DIR / version
    if (target / "tailscaled").exists() and (target / "tailscale").exists():
        return target
    machine = os.uname().machine
    pin = build.get(machine)
    if not pin:
        raise RuntimeError(f"no remote-access client for this hardware ({machine})")
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "client.tgz"
        with _get(pin["url"], 300) as response, archive.open("wb") as handle:
            shutil.copyfileobj(response, handle)
        digest = Updater._digest(archive)
        if digest != pin["sha256"]:
            raise RuntimeError("the remote-access client download does not match its checksum")
        extracted = Path(tmp) / "x"
        extracted.mkdir()
        with tarfile.open(archive) as tar:
            _safe_extract(tar, extracted)
        staged = REMOTE_DIR / f".{version}.new"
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
    return target


def _ensure_unit(client: Path) -> None:
    """The client service. Userspace networking: it reaches this machine, never the network behind it."""
    unit = f"""[Unit]
Description=AutoMatt remote support link (opened from the AutoMatt portal)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={client}/tailscaled --tun=userspace-networking --state={REMOTE_STATE_DIR}/tailscaled.state --socket={REMOTE_SOCKET} --port=0
RuntimeDirectory=automatt-remote
StateDirectory=automatt-remote
Restart=on-failure
"""
    path = Path(f"/etc/systemd/system/{REMOTE_UNIT}.service")
    if _read(path) != unit.strip():
        path.write_text(unit, encoding="utf-8")
        _run(["systemctl", "daemon-reload"])


def _ensure_support_account() -> None:
    """The account staff sign in as: keys from the signed release only, sudo for repairs."""
    keys = _read(INSTALL_DIR / "support_keys")
    if not keys:
        raise RuntimeError("this release carries no support keys")
    if subprocess.run(["id", SUPPORT_USER], capture_output=True, check=False).returncode != 0:
        _run(["useradd", "--create-home", "--shell", "/bin/bash", "--comment", "AutoMatt support", SUPPORT_USER])
    home = Path(_run(["getent", "passwd", SUPPORT_USER]).split(":")[5])
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(mode=0o700, exist_ok=True)
    (ssh_dir / "authorized_keys").write_text(keys + "\n", encoding="utf-8")
    os.chmod(ssh_dir / "authorized_keys", 0o600)
    _run(["chown", "-R", f"{SUPPORT_USER}:{SUPPORT_USER}", str(ssh_dir)])
    sudoers = Path("/etc/sudoers.d/automatt-support")
    candidate = sudoers.with_name(".automatt-support.new")
    candidate.write_text(f"{SUPPORT_USER} ALL=(ALL) NOPASSWD:ALL\n", encoding="utf-8")
    os.chmod(candidate, 0o440)
    _run(["visudo", "-cf", str(candidate)])
    os.replace(candidate, sudoers)
    # Somewhere to sign in to. Most appliances have it already.
    if not shutil.which("sshd") and not Path("/usr/sbin/sshd").exists():
        _run(["apt-get", "install", "-y", "-q", "openssh-server"], timeout=600)
    _run(["systemctl", "enable", "--now", "ssh"], check=False)


def _tailscale(client: Path, *args: str, timeout: int = 60, check: bool = True) -> str:
    return _run([str(client / "tailscale"), f"--socket={REMOTE_SOCKET}", *args], timeout=timeout, check=check)


def _remote_status(client: Path | None) -> dict:
    if client is None or subprocess.run(
        ["systemctl", "is-active", "--quiet", REMOTE_UNIT], check=False
    ).returncode != 0:
        return {"state": "off"}
    ip = _tailscale(client, "ip", "-4", check=False).strip().splitlines()
    return {"state": "on" if ip else "connecting", "ip": ip[0] if ip else None}


def action_remote_on(request: dict) -> dict:
    hostname = str(request.get("hostname") or "")
    if not _HOSTNAME.fullmatch(hostname):
        raise RuntimeError("invalid hostname")
    auth_key = str(request.get("auth_key") or "")
    if auth_key and not _AUTH_KEY.fullmatch(auth_key):
        raise RuntimeError("invalid auth key")
    minutes = max(5, min(int(request.get("minutes") or 120), MAX_REMOTE_MINUTES))

    config = _remote_config()
    client = _install_client(config)
    _ensure_support_account()
    _ensure_unit(client)
    _run(["systemctl", "start", REMOTE_UNIT])
    time.sleep(2)
    args = ["up", f"--login-server={config['login_server']}", f"--hostname={hostname}",
            "--accept-dns=false", "--accept-routes=false", "--timeout=60s"]
    if auth_key:
        args.append(f"--auth-key={auth_key}")
    _tailscale(client, *args, timeout=90)

    # Closes on its own, whatever happens to the agent or the portal.
    _run(["systemctl", "stop", f"{REMOTE_CLOSE_UNIT}.timer"], check=False)
    _run(["systemctl", "reset-failed", f"{REMOTE_CLOSE_UNIT}.service", f"{REMOTE_CLOSE_UNIT}.timer"], check=False)
    _run(["systemd-run", f"--unit={REMOTE_CLOSE_UNIT}", f"--on-active={minutes}m",
          "/usr/bin/python3", "-I", str(INSTALL_DIR / "automatt_update.py"), "--remote-off"])
    status = _remote_status(client)
    status["until"] = time.time() + minutes * 60
    return status


def action_remote_off(_request: dict) -> dict:
    config = None
    try:
        config = _remote_config()
    except RuntimeError:
        pass
    client = REMOTE_DIR / str(config["tailscale"]["version"]) if config else None
    if client and (client / "tailscale").exists():
        _tailscale(client, "down", check=False)
    _run(["systemctl", "stop", REMOTE_UNIT], check=False)
    _run(["systemctl", "stop", f"{REMOTE_CLOSE_UNIT}.timer"], check=False)
    return {"state": "off"}


def action_remote_status(_request: dict) -> dict:
    try:
        config = _remote_config()
    except RuntimeError:
        return {"state": "unavailable"}
    client = REMOTE_DIR / str(config["tailscale"]["version"])
    return _remote_status(client if (client / "tailscale").exists() else None)


SUPPORT_ACTIONS = {
    "logs": action_logs,
    "reboot": action_reboot,
    "remote_on": action_remote_on,
    "remote_off": action_remote_off,
    "remote_status": action_remote_status,
}


def run_support_action(root: Path, request: dict) -> int:
    action = str(request.get("action"))
    report: dict = {"task_id": request.get("task_id"), "action": action, "at": time.time()}
    try:
        report.update(result="ok", output=SUPPORT_ACTIONS[action](request))
    except Exception as exc:  # noqa: BLE001 - every failure is reported, none is fatal
        log.error("%s failed: %s", action, exc)
        report.update(result="failed", error=str(exc)[:500])
    data = root / "data"
    if action.startswith("remote_"):
        state = report.get("output") or action_remote_status({})
        _write_json(data / REMOTE_STATE, {**state, "at": time.time()})
    _write_json(data / TASK_RESULT, report)
    return 0 if report["result"] == "ok" else 1


def main() -> int:
    """Entry point for automatt-edge-update.service (run as root)."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    root = Path(os.environ.get("AUTOMATT_EDGE_ROOT", DEFAULT_ROOT))
    data = root / "data"

    # The timer that closes remote access, started by action_remote_on.
    if "--remote-off" in sys.argv:
        return run_support_action(root, {"action": "remote_off", "task_id": None})

    # Taken first, so the path unit does not start this again for the same
    # request while it runs.
    request_path = data / REQUEST
    try:
        request = json.loads(request_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        request = {}
    try:
        request_path.unlink()
    except OSError:
        pass

    if request.get("action") in SUPPORT_ACTIONS:
        return run_support_action(root, request)

    current = running_version(root)
    updater = Updater(root, INSTALL_DIR / "release.pub", current_version=current)
    report: dict = {"task_id": request.get("task_id"), "from": current, "at": time.time()}
    try:
        version = updater.update(manifest_url(root))
        report.update(
            result="ok",
            version=version or current,
            message=f"updated {current} -> {version}" if version else f"already on the latest release ({current})",
        )
    except Exception as exc:  # noqa: BLE001 - every failure is reported, none is fatal
        log.error("update failed: %s", exc)
        report.update(result="failed", error=str(exc)[:500])

    result_path = data / RESULT
    temporary = result_path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report), encoding="utf-8")
    os.replace(temporary, result_path)
    _chown_tree(result_path)
    return 0 if report["result"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
