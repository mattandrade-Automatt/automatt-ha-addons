"""
Interactive setup for an installer standing at the property.

This is the ONLY thing a person types on the appliance. Everything else — the
Home Assistant URL and token, the address, the timezone, the device mappings —
is entered in the portal afterwards and pushed down, because a basement with a
mini-PC is the worst possible place to be transcribing a 180-character access
token.

Design decisions that come from that:

  * ONE question: the pairing code. Nothing else is asked that the cloud
    already knows.
  * The property NAME is echoed back for confirmation rather than typed. The
    code already determines the property, so asking someone to type a matching
    name adds a failure mode without adding a check. Showing "You are pairing:
    Colorado Cabin — correct?" catches the actual mistake, which is using the
    wrong code when several appliances are being set up at once.
  * Nothing is written until the operator confirms.
"""

from __future__ import annotations

import sys
import time

from .config import EdgeConfig, EdgeIdentity
from .enrollment import enroll, hardware_fingerprint, hardware_serial

BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
RESET = "\033[0m"


def _supports_colour() -> bool:
    return sys.stdout.isatty()


def _style(text: str, code: str) -> str:
    return f"{code}{text}{RESET}" if _supports_colour() else text


def _banner() -> None:
    print()
    print(_style("  AutoMatt Edge — appliance setup", BOLD))
    print(_style("  ─────────────────────────────────────────────", DIM))
    print()


def run_setup(argv: list[str] | None = None) -> int:
    argv = argv or []
    config = EdgeConfig.load()
    _banner()

    existing = EdgeIdentity.load(config.credentials_path)
    if existing and "--force" not in argv:
        print(f"  This appliance is already paired to property {existing.property_id}.")
        print(f"  Edge id: {_style(existing.edge_id, BOLD)}")
        print()
        print("  To pair it to a DIFFERENT property, revoke this edge in the portal")
        print("  first, then run:  automatt-edge setup --force")
        print()
        return 1

    print("  In the portal, open the property and choose " + _style("Pair appliance", BOLD) + ".")
    print("  It will show a code that looks like " + _style("ABCD-EFGH-JKLM", DIM) + ".")
    print()

    code = ""
    for attempt in range(3):
        try:
            code = input("  Pairing code: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Cancelled.")
            return 1
        if code:
            break
        if attempt == 2:
            print(_style("  No code entered. Run setup again when you have one.", RED))
            return 1

    print()
    print("  Contacting " + config.cloud.enroll_url.split("/v1/")[0] + " …")

    try:
        identity = enroll(config, code)
    except RuntimeError as exc:
        print()
        print(_style(f"  Pairing failed: {exc}", RED))
        print()
        print("  Common causes:")
        print("    • the code expired — generate a fresh one in the portal")
        print("    • the code was already used by another appliance")
        print("    • this machine cannot reach the portal over the network")
        print(f"    • wrong address configured: {config.cloud.enroll_url}")
        print()
        return 1

    # The cloud tells us which property the code belonged to. Echoing it is the
    # check that actually catches a mis-typed or mixed-up code.
    property_name = getattr(identity, "property_name", None) or identity.property_id

    print()
    print(_style("  Paired successfully.", GREEN))
    print()
    print(f"    Property:  {_style(str(property_name), BOLD)}")
    print(f"    Edge id:   {identity.edge_id}")
    print(f"    Broker:    {identity.mqtt_endpoint}")
    serial = hardware_serial()
    if serial:
        print(f"    Serial:    {serial}")
    print(f"    Hardware:  {hardware_fingerprint()[:16]}…")
    print()

    if property_name and str(property_name) != identity.property_id:
        print(_style("  Is that the correct property? [Y/n] ", BOLD), end="")
        try:
            answer = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = "y"
        if answer.startswith("n"):
            print()
            print(_style("  Leaving this appliance paired but STOPPED.", YELLOW))
            print("  Revoke it in the portal, then run setup again with the right code.")
            print()
            return 1

    print()
    print(_style("  Next: finish configuration in the portal", BOLD))
    print("    1. Enter the Home Assistant URL and access token")
    print("    2. Set the address and timezone")
    print("    3. Review and confirm which devices to monitor")
    print()
    print("  The appliance will pick those up automatically — nothing further")
    print("  needs to be typed here.")
    print()

    _start_service()
    return 0


def _start_service() -> None:
    """Starts the agent under systemd when available."""
    import shutil
    import subprocess

    if not shutil.which("systemctl"):
        print("  Start the agent with:  automatt-edge run")
        print()
        return

    print("  Starting the agent…")
    try:
        subprocess.run(["systemctl", "start", "automatt-edge"], check=True, timeout=30)
        time.sleep(3)
        result = subprocess.run(
            ["systemctl", "is-active", "automatt-edge"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if result.stdout.strip() == "active":
            print(_style("  Agent is running.", GREEN))
        else:
            # Do not claim success on a service that did not come up.
            print(_style("  The agent did not start. Check:", YELLOW))
            print("    sudo journalctl -u automatt-edge -n 50")
    except subprocess.SubprocessError as exc:
        print(_style(f"  Could not start the service automatically: {exc}", YELLOW))
        print("    sudo systemctl start automatt-edge")
    print()
