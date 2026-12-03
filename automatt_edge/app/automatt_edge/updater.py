"""
Signed release updater (SDR §6.4, SEC-007).

An appliance in a stranger's basement that installs whatever the network hands
it is a remote-code-execution hole with extra steps. So the rule here is
absolute: **nothing is installed that has not been verified against a public
key baked into the appliance at build time.**

The update is staged, health-checked, and rolled back automatically. A failed
update that leaves a property dark is worse than not updating at all, so the
previous release is never removed until the new one has proven it can start.

Layout (SDR §6.3):

    /opt/automatt/edge/
      current -> releases/0.1.0     <- an atomic symlink swap
      releases/0.1.0/
      releases/0.2.0/
      venv/
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import tarfile
import tempfile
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


@dataclass(slots=True)
class Release:
    version: str
    url: str
    sha256: str
    signature: str  # base64 Ed25519 over the sha256 digest
    notes: str = ""


class UpdateRefused(RuntimeError):
    """Raised when a release fails verification. Never downgraded to a warning."""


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
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                # A deployment with no release channel is a NORMAL state, not a
                # fault: the portal simply has nothing to offer yet. Reporting
                # it as an error would make "check for updates" look broken on
                # every appliance until the first release is published.
                log.debug("no release manifest published at %s", url)
                return None
            raise

        if data["version"] == self.current_version:
            return None
        return Release(
            version=data["version"],
            url=data["url"],
            sha256=data["sha256"],
            signature=data["signature"],
            notes=data.get("notes", ""),
        )

    def install(self, release: Release, timeout: int = 300) -> Path:
        """Downloads, verifies and stages a release. Does NOT activate it."""
        target = self.releases_dir / release.version
        if target.exists():
            log.info("release %s is already staged", release.version)
            return target

        self.releases_dir.mkdir(parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / f"{release.version}.tar.gz"
            with urllib.request.urlopen(release.url, timeout=timeout) as response, archive.open(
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
        temporary.symlink_to(target)
        os.replace(temporary, self.current_link)

        log.info("activated %s (was %s)", version, previous or "none")
        return previous

    def health_check(self, timeout: int = 30) -> bool:
        """Restarts the service and asks systemd whether it stayed up."""
        try:
            subprocess.run(
                ["systemctl", "restart", "automatt-edge"], check=True, timeout=timeout
            )
            # A crash loop takes a few seconds to become visible; asking
            # immediately would call a doomed release healthy.
            subprocess.run(["sleep", "10"], check=False, timeout=timeout)
            result = subprocess.run(
                ["systemctl", "is-active", "automatt-edge"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return result.stdout.strip() == "active"
        except (subprocess.SubprocessError, OSError) as exc:
            log.error("health check could not run: %s", exc)
            return False

    def update(self, manifest_url: str) -> str | None:
        """
        Full update cycle with automatic rollback.

        Returns the newly running version, or None if nothing changed. Any
        failure leaves the appliance on the release it started with.
        """
        release = self.fetch_manifest(manifest_url)
        if not release:
            return None

        log.info("update available: %s -> %s", self.current_version, release.version)
        self.install(release)
        previous = self.activate(release.version)

        if self.health_check():
            log.info("update to %s complete", release.version)
            self._prune(keep={release.version, previous} - {None})
            return release.version

        # Rolling back is not optional: a property with a dead agent reports
        # nothing, and nobody is on site to notice.
        log.error("release %s failed its health check; rolling back", release.version)
        if previous:
            self.activate(previous)
            self.health_check()
        raise UpdateRefused(f"release {release.version} failed health check and was rolled back")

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
