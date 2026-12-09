"""
The Home Assistant login AutoMatt staff use while remote access is open.

With remote access open, staff can open the property's Home Assistant screen
over the support network (ADR-0020). They sign in as their own user, never as
the customer: an "AutoMatt Support" administrator that exists only for this.

It is usable only while the window is open. Opening sets a fresh random
password and activates the user; closing replaces the password with one
nobody knows and deactivates it, which also invalidates every session it had.
So a password shown on the portal is worthless once the window closes, and the
customer sees exactly one extra user in their Home Assistant, named for what
it is.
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


def find_support_user(users: list[dict]) -> dict | None:
    """Our user among HA's, by name — never a system user, never the customer's."""
    for user in users:
        if user.get("system_generated"):
            continue
        if user.get("name") == NAME:
            return user
    return None


def has_password_login(user: dict) -> bool:
    return any((c or {}).get("type") == "homeassistant" for c in user.get("credentials") or [])


async def enable(ha: Any) -> dict:
    """
    Activates the support user with a fresh password. Returns what staff
    need to sign in: {"username", "password"}.

    Raises RuntimeError with HA's reason when it cannot (most often: the
    token the appliance uses is not an administrator's).
    """
    password = new_password()
    users = await ha.request({"type": "config/auth/list"})
    user = find_support_user(users if isinstance(users, list) else [])
    if user is None:
        created = await ha.request({
            "type": "config/auth/create",
            "name": NAME,
            "group_ids": [ADMIN_GROUP],
            # Staff arrive over the support network, which Home Assistant
            # does not count as local.
            "local_only": False,
        })
        user_id = ((created or {}).get("user") or {}).get("id")
        if not user_id:
            raise RuntimeError("Home Assistant did not create the support user")
        await ha.request({
            "type": "config/auth_provider/homeassistant/create",
            "user_id": user_id,
            "username": USERNAME,
            "password": password,
        })
        log.info("created the AutoMatt Support user in Home Assistant")
    else:
        user_id = user["id"]
        await ha.request({
            "type": "config/auth/update",
            "user_id": user_id,
            "is_active": True,
            "group_ids": [ADMIN_GROUP],
            "local_only": False,
        })
        if has_password_login(user):
            await ha.request({
                "type": "config/auth_provider/homeassistant/admin_change_password",
                "user_id": user_id,
                "password": password,
            })
        else:
            await ha.request({
                "type": "config/auth_provider/homeassistant/create",
                "user_id": user_id,
                "username": USERNAME,
                "password": password,
            })
    return {"username": USERNAME, "password": password}


async def disable(ha: Any) -> bool:
    """
    Makes the support login unusable. True when there was one to disable.

    The password is replaced before the user is deactivated, so even a
    failure halfway leaves nothing anyone knows.
    """
    users = await ha.request({"type": "config/auth/list"})
    user = find_support_user(users if isinstance(users, list) else [])
    if user is None:
        return False
    if has_password_login(user):
        await ha.request({
            "type": "config/auth_provider/homeassistant/admin_change_password",
            "user_id": user["id"],
            "password": new_password(40),
        })
    await ha.request({"type": "config/auth/update", "user_id": user["id"], "is_active": False})
    log.info("disabled the AutoMatt Support login")
    return True
