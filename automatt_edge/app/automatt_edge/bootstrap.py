"""
First-boot self-enrollment.

The appliance is installed from a package that already knows which property it
belongs to: the portal built it, and baked a single-use pairing code into
/etc/automatt/bootstrap.conf. This module is what turns that into an identity
WITHOUT anyone typing anything.

Why the agent does this rather than the package's postinst script:

  * order stops mattering. The package can be installed before the network is
    up, before Home Assistant exists, before the portal is reachable — the
    agent simply keeps trying until it succeeds.
  * a failed install is not a half-installed appliance. postinst exiting
    non-zero leaves dpkg in a state a non-technical installer cannot clear,
    and the one thing they cannot do is open a terminal to fix it.
  * retries get backoff and journal entries, which is the difference between
    "it didn't work" and a diagnosable fault.

The bootstrap file is deleted the moment enrollment succeeds. It holds a
credential, and a single-use code that has been used is only a liability.
"""

from __future__ import annotations

import logging
import time
import tomllib
from collections.abc import Callable
from pathlib import Path

from .config import EdgeConfig, EdgeIdentity
from .enrollment import enroll

log = logging.getLogger("automatt.edge.bootstrap")

BOOTSTRAP_PATH = Path("/etc/automatt/bootstrap.conf")

# Roughly a minute of quick retries, then every five minutes forever. The long
# tail matters more than the short one: the common failure is an appliance
# powered on before someone remembered to start the portal, and that gets
# fixed in hours, not seconds.
_BACKOFF_SECONDS = (5, 10, 20, 30, 60, 120, 300)


def read_bootstrap(path: Path = BOOTSTRAP_PATH) -> dict | None:
    """Returns the baked-in pairing details, or None if there are none."""
    if not path.exists():
        return None
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        log.warning("ignoring unreadable bootstrap file %s: %s", path, exc)
        return None
    code = str(data.get("pairing_code", "")).strip()
    return {**data, "pairing_code": code} if code else None


def discard_bootstrap(path: Path = BOOTSTRAP_PATH) -> None:
    """Removes a consumed pairing code. Never fatal — it is only hygiene."""
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        log.warning("could not remove %s: %s", path, exc)


def ensure_identity(
    config: EdgeConfig,
    *,
    path: Path = BOOTSTRAP_PATH,
    attempts: int | None = None,
    sleep=time.sleep,
    bootstrap: dict | None = None,
    discard: Callable[[], None] | None = None,
) -> EdgeIdentity | None:
    """
    Returns the appliance's identity, enrolling first if it has none.

    Blocks until enrollment succeeds, because an unenrolled agent has nothing
    useful to do and systemd restarting it in a tight loop would be worse than
    waiting here with backoff. `attempts` bounds that for tests.

    `bootstrap` and `discard` replace the file for an appliance whose code
    comes from somewhere else — the Home Assistant add-on's options. Pass an
    empty dict, not None, when that source has no code.
    """
    if discard is None:
        discard = lambda: discard_bootstrap(path)  # noqa: E731

    identity = EdgeIdentity.load(config.credentials_path)
    if identity:
        # Installed over an already-paired appliance: the new code is not
        # needed and must not linger on disk. (An empty `bootstrap` means the
        # caller has no code at all, so there is nothing to clear.)
        if bootstrap is None or bootstrap:
            discard()
        return identity

    if bootstrap is None:
        bootstrap = read_bootstrap(path)
    if not bootstrap:
        return None

    property_name = str(bootstrap.get("property_name") or "this property")
    log.info("not yet paired; enrolling with the code supplied for %s", property_name)

    attempt = 0
    while attempts is None or attempt < attempts:
        try:
            identity = enroll(config, bootstrap["pairing_code"])
        except Exception as exc:  # noqa: BLE001 - any failure here is retryable
            delay = _BACKOFF_SECONDS[min(attempt, len(_BACKOFF_SECONDS) - 1)]
            # An expired or already-used code will never succeed, but saying so
            # here would be a guess: the same message comes back for an
            # unreachable portal. Keep retrying and let the journal show it.
            log.warning("enrollment attempt %d failed (%s); retrying in %ds", attempt + 1, exc, delay)
            attempt += 1
            if attempts is not None and attempt >= attempts:
                break
            sleep(delay)
            continue

        log.info("paired as %s for property %s", identity.edge_id, identity.property_name or identity.property_id)
        discard()
        return identity

    return None
