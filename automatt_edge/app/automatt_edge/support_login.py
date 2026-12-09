"""
The Home Assistant login AutoMatt staff use while remote access is open.

With remote access open, staff can open the property's Home Assistant screen
over the support network (ADR-0020). They sign in as their own user, never as
the customer: an "AutoMatt Support" administrator that exists only for this.

It exists only while the window is open. Opening creates it with a fresh
random password; closing deletes it, which also ends every session it had.
So a password shown on the portal is worthless once the window closes.

It is created and deleted rather than kept and given a new password, because
Home Assistant lets only its OWNER change another user's password. The
token an add-on gets (the Supervisor's) is an administrator, not the owner,
and so is the token on many Ubuntu appliances; creating and deleting users
needs only an administrator.
"""

from __future__ import annotations

import logging
import secrets
import string
from typing import Any

log = logging.getLogger("automatt.edge.support_login")

NAME = "AutoMatt Support"
USERNAME = "automatt-support"
ADMIN_GROUP = "system-admin"

# Letters and digits only: read aloud or copied from the portal without
# surprises. 20 of them is ~119 bits.
_ALPHABET = string.ascii_letters + string.digits


def new_password(length: int = 20) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


def support_users(users: list[dict]) -> list[dict]:
    """Our users among HA's, by name — never a system user, never the customer's."""
    return [u for u in users if not u.get("system_generated") and u.get("name") == NAME]


async def _remove_all(ha: Any) -> int:
    users = await ha.request({"type": "config/auth/list"})
    found = support_users(users if isinstance(users, list) else [])
    for user in found:
        # Deleting the user deletes its credentials and ends its sessions.
        await ha.request({"type": "config/auth/delete", "user_id": user["id"]})
    return len(found)


async def enable(ha: Any) -> dict:
    """
    A fresh support user with a fresh password. Returns what staff need to
    sign in: {"username", "password"}.

    Raises RuntimeError with HA's reason when it cannot (most often: the
    token the appliance uses is not an administrator's).
    """
    # Whatever is left from an earlier window goes first, so the username is
    # free and only one support user ever exists.
    await _remove_all(ha)
    password = new_password()
    created = await ha.request({
        "type": "config/auth/create",
        "name": NAME,
        "group_ids": [ADMIN_GROUP],
        # Staff arrive over the support network, which Home Assistant does
        # not count as local.
        "local_only": False,
    })
    user_id = ((created or {}).get("user") or {}).get("id")
    if not user_id:
        raise RuntimeError("Home Assistant did not create the support user")
    try:
        await ha.request({
            "type": "config/auth_provider/homeassistant/create",
            "user_id": user_id,
            "username": USERNAME,
            "password": password,
        })
    except Exception:
        # A user nobody can sign in as is only clutter in the customer's list.
        await ha.request({"type": "config/auth/delete", "user_id": user_id})
        raise
    log.info("created the AutoMatt Support login in Home Assistant")
    return {"username": USERNAME, "password": password}


async def disable(ha: Any) -> bool:
    """Deletes the support login. True when there was one to delete."""
    removed = await _remove_all(ha)
    if removed:
        log.info("deleted the AutoMatt Support login")
    return removed > 0
