"""Command-line entry point for the AutoMatt Edge appliance."""

from __future__ import annotations

import argparse
import logging
import sys

from .agent import main as run_agent
from .config import EdgeConfig, EdgeIdentity
from .enrollment import enroll, hardware_fingerprint, hardware_serial
from .setup_tool import run_setup


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="automatt-edge")
    sub = parser.add_subparsers(dest="command", required=True)

    setup_parser = sub.add_parser(
        "setup", help="pair this appliance (the only step done on the device)"
    )
    setup_parser.add_argument("--force", action="store_true", help="re-pair an enrolled appliance")

    sub.add_parser("run", help="run the agent (this is what systemd starts)")

    enroll_parser = sub.add_parser("enroll", help="exchange a pairing code for an identity")
    enroll_parser.add_argument("code", help="the pairing code shown in the portal")
    enroll_parser.add_argument("--force", action="store_true", help="replace an existing identity")

    sub.add_parser("status", help="show enrollment and hardware identity")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-5s %(message)s")
    config = EdgeConfig.load()

    if args.command == "setup":
        return run_setup(["--force"] if args.force else [])

    if args.command == "run":
        return run_agent()

    if args.command == "enroll":
        existing = EdgeIdentity.load(config.credentials_path)
        if existing and not args.force:
            # Re-enrolling silently would strand the previous identity: it
            # would keep its broker credential while nothing used it.
            print(f"Already enrolled as {existing.edge_id}. Use --force to replace.")
            return 1
        try:
            identity = enroll(config, args.code)
        except RuntimeError as exc:
            print(f"Enrollment failed: {exc}")
            return 1
        print(f"Enrolled as {identity.edge_id} for property {identity.property_id}.")
        print("Start the agent with: sudo systemctl start automatt-edge")
        return 0

    if args.command == "status":
        identity = EdgeIdentity.load(config.credentials_path)
        print(f"root:         {config.root}")
        print(f"home assistant: {config.home_assistant.url}")
        print(f"enrolled:     {'yes' if identity else 'no'}")
        if identity:
            print(f"edge id:      {identity.edge_id}")
            print(f"property id:  {identity.property_id}")
            print(f"broker:       {identity.mqtt_endpoint}")
        print(f"serial:       {hardware_serial() or 'unavailable'}")
        print(f"fingerprint:  {hardware_fingerprint()[:16]}…")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
