"""
HomeAutomationAdapter — Home Assistant implementation (SDR §5, §8).

Everything above this module speaks in capabilities and normalized events.
This is the only file that knows Home Assistant exists, which is what makes
the SDR's adapter-first requirement real rather than aspirational: a Matter or
vendor adapter is a sibling of this file, not a rewrite.

Connection strategy: the WebSocket API, not REST polling. HA pushes
`state_changed` events, so the edge learns about a leak the moment it happens
instead of up to a poll interval later — and a poll loop across hundreds of
entities is work the appliance should not be doing continuously.
"""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.request
import urllib.error
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

try:
    import websockets
except ImportError:  # pragma: no cover - surfaced at startup, not at import
    websockets = None  # type: ignore[assignment]

log = logging.getLogger(__name__)

StateHandler = Callable[[str, dict[str, Any]], Awaitable[None]]


@dataclass(slots=True)
class HaEntity:
    entity_id: str
    domain: str
    device_class: str | None
    unit_of_measurement: str | None
    friendly_name: str | None
    sample_state: str | None
    entity_category: str | None
    disabled: bool
    area: str | None
    device_id: str | None


@dataclass(slots=True)
class HaDevice:
    device_id: str
    name: str | None
    manufacturer: str | None
    model: str | None
    area: str | None
    via_device_id: str | None
    entities: list[HaEntity]


class HomeAssistantAdapter:
    """Talks to one Home Assistant instance over its WebSocket API."""

    def __init__(self, url: str, token: str, verify_tls: bool = True, ws_url: str | None = None):
        # Both forms are kept. State streaming runs over the WebSocket, but
        # camera stills are binary and come from the REST proxy, which needs
        # the original http(s) origin rather than the ws(s) one. `ws_url` is
        # for the Supervisor's proxy, whose WebSocket is not under /api.
        self._base_url = url.rstrip("/")
        self._ws_url = ws_url or (
            url.rstrip("/").replace("http://", "ws://").replace("https://", "wss://") + "/api/websocket"
        )
        self._token = token
        self._verify_tls = verify_tls
        self._connection: Any = None
        self._message_id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._state_handler: StateHandler | None = None
        self._reader_task: asyncio.Task | None = None
        self.connected = False
        self.ha_version: str | None = None

    # --- lifecycle ---------------------------------------------------------

    async def connect(self) -> None:
        if websockets is None:
            raise RuntimeError("websockets is not installed; run pip install -r edge/requirements.txt")

        self._connection = await websockets.connect(self._ws_url, max_size=8 * 1024 * 1024)

        # HA sends auth_required first, then expects auth, then auth_ok.
        greeting = json.loads(await self._connection.recv())
        if greeting.get("type") != "auth_required":
            raise RuntimeError(f"unexpected greeting from Home Assistant: {greeting.get('type')}")
        self.ha_version = greeting.get("ha_version")

        await self._connection.send(json.dumps({"type": "auth", "access_token": self._token}))
        result = json.loads(await self._connection.recv())
        if result.get("type") != "auth_ok":
            # Do not log the token or the message body — an auth failure
            # response can echo material we must not write to journald.
            raise RuntimeError("Home Assistant rejected the access token")

        self.connected = True
        self._reader_task = asyncio.create_task(self._read_loop())
        log.info("connected to Home Assistant %s", self.ha_version)

    async def camera_snapshot(self, entity_id: str, timeout: float = 20.0) -> bytes | None:
        """
        Fetches a single still from a camera entity.

        Uses the REST camera proxy rather than the WebSocket the rest of this
        adapter runs on, because the WebSocket API carries JSON and this is
        binary. `camera_proxy` is also the one path that works identically for
        every camera platform — Ring, Frigate, an ONVIF stream, a generic MJPEG
        URL — so the product needs no per-integration handling.

        Returns None when Home Assistant has no current image, which is normal
        for a battery doorbell that is asleep.
        """
        base = self._base_url.rstrip("/")
        url = f"{base}/api/camera_proxy/{entity_id}"
        request = urllib.request.Request(
            url, headers={"Authorization": f"Bearer {self._token}"}
        )

        def fetch() -> bytes | None:
            context = None
            if url.startswith("https") and not self._verify_tls:
                context = ssl._create_unverified_context()
            try:
                with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                    if response.status != 200:
                        return None
                    return response.read()
            except urllib.error.HTTPError as exc:
                if exc.code in (404, 500):
                    # 500 is what Home Assistant returns for a camera that
                    # cannot produce an image right now. Not an error worth
                    # raising — the caller reports it as unavailable.
                    return None
                raise

        return await asyncio.to_thread(fetch)

    async def close(self) -> None:
        self.connected = False
        if self._reader_task:
            self._reader_task.cancel()
        if self._connection:
            await self._connection.close()

    # --- request/response --------------------------------------------------

    async def _send(self, message: dict) -> dict:
        self._message_id += 1
        message_id = self._message_id
        message["id"] = message_id

        future: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[message_id] = future
        await self._connection.send(json.dumps(message))

        try:
            # A hung request must not wedge the agent forever.
            return await asyncio.wait_for(future, timeout=30)
        finally:
            self._pending.pop(message_id, None)

    async def _read_loop(self) -> None:
        try:
            async for raw in self._connection:
                message = json.loads(raw)
                kind = message.get("type")

                if kind == "result":
                    future = self._pending.get(message["id"])
                    if future and not future.done():
                        future.set_result(message)
                elif kind == "event":
                    await self._handle_event(message)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            # Losing the socket is normal (HA restarts, network blips). The
            # supervisor reconnects; it must not take the process down.
            log.warning("Home Assistant connection lost: %s", exc)
            self.connected = False
        else:
            # A NORMAL close (Home Assistant restarting or updating) ends the
            # loop without an exception. Missing this left ME WE "connected"
            # with no events for 18 hours on 11 December: the supervisor never
            # reconnected and the heartbeat kept saying all was well.
            log.warning("Home Assistant closed the connection")
            self.connected = False

    async def _handle_event(self, message: dict) -> None:
        if not self._state_handler:
            return
        data = message.get("event", {}).get("data", {})
        entity_id = data.get("entity_id")
        new_state = data.get("new_state")
        if entity_id and new_state:
            await self._state_handler(entity_id, new_state)

    # --- capabilities ------------------------------------------------------

    async def subscribe_state_changes(self, handler: StateHandler) -> None:
        self._state_handler = handler
        await self._send({"type": "subscribe_events", "event_type": "state_changed"})
        log.info("subscribed to state_changed")

    async def get_states(self) -> list[dict]:
        result = await self._send({"type": "get_states"})
        return result.get("result", [])

    async def discover(self) -> tuple[list[HaDevice], list[HaEntity]]:
        """
        Walks HA's device and entity registries plus current states.

        Returns devices with their entities, and separately the entities that
        have no parent device — plenty of template and helper entities have
        none, and they are still mappable.
        """
        devices_result = await self._send({"type": "config/device_registry/list"})
        entities_result = await self._send({"type": "config/entity_registry/list"})
        areas_result = await self._send({"type": "config/area_registry/list"})
        states = {s["entity_id"]: s for s in await self.get_states()}

        area_names = {a["area_id"]: a["name"] for a in areas_result.get("result", [])}
        device_rows = devices_result.get("result", [])
        entity_rows = entities_result.get("result", [])

        device_area = {
            d["id"]: area_names.get(d.get("area_id")) for d in device_rows
        }

        by_device: dict[str, list[HaEntity]] = {}
        orphans: list[HaEntity] = []

        for row in entity_rows:
            entity_id = row["entity_id"]
            state = states.get(entity_id, {})
            attributes = state.get("attributes", {})
            device_id = row.get("device_id")

            entity = HaEntity(
                entity_id=entity_id,
                domain=entity_id.split(".", 1)[0],
                device_class=row.get("device_class") or attributes.get("device_class"),
                unit_of_measurement=attributes.get("unit_of_measurement"),
                friendly_name=attributes.get("friendly_name") or row.get("name"),
                sample_state=state.get("state"),
                entity_category=row.get("entity_category"),
                disabled=bool(row.get("disabled_by")),
                # An entity's own area wins; otherwise it inherits its device's.
                area=area_names.get(row.get("area_id")) or device_area.get(device_id or ""),
                device_id=device_id,
            )

            if device_id:
                by_device.setdefault(device_id, []).append(entity)
            else:
                orphans.append(entity)

        devices = [
            HaDevice(
                device_id=row["id"],
                name=row.get("name_by_user") or row.get("name"),
                manufacturer=row.get("manufacturer"),
                model=row.get("model"),
                area=device_area.get(row["id"]),
                via_device_id=row.get("via_device_id"),
                entities=by_device.get(row["id"], []),
            )
            for row in device_rows
            # A device with no entities is not mappable and would only be noise
            # on the review screen.
            if by_device.get(row["id"])
        ]

        return devices, orphans

    async def automation_config(self, entity_id: str) -> dict | None:
        """
        An automation's configuration (triggers, conditions, actions).

        None when HA has none to give: an automation that failed to load, or
        one whose definition HA does not expose. The portal then shows the
        automation without explaining it, which is still useful.
        """
        result = await self._send({"type": "automation/config", "entity_id": entity_id})
        if not result.get("success"):
            return None
        config = (result.get("result") or {}).get("config")
        return config if isinstance(config, dict) else None

    # --- automations: history, validation, saving (ADR-0019) ---------------

    async def request(self, message: dict) -> Any:
        """
        One WebSocket command whose answer is needed: the result, or a
        RuntimeError carrying Home Assistant's own message.
        """
        result = await self._send(dict(message))
        if not result.get("success"):
            error = result.get("error") or {}
            raise RuntimeError(str(error.get("message") or error.get("code") or "Home Assistant refused")[:300])
        return result.get("result")

    def version_at_least(self, year: int, month: int) -> bool:
        """Whether the connected HA is `year.month` or newer ("2024.10.3" -> (2024, 10))."""
        try:
            major, minor = (int(part) for part in str(self.ha_version or "").split(".")[:2])
        except ValueError:
            return True  # dev builds and unknown versions: assume current
        return (major, minor) >= (year, month)

    async def automation_traces(self, config_id: str) -> list[dict]:
        """The runs HA kept for one automation (the last five unless configured otherwise)."""
        result = await self.request({"type": "trace/list", "domain": "automation", "item_id": config_id})
        return result if isinstance(result, list) else []

    async def validate_automation(self, sections: dict) -> dict:
        """HA's own verdict on triggers, conditions and actions, without saving anything."""
        result = await self.request({"type": "validate_config", **sections})
        return result if isinstance(result, dict) else {}

    async def _rest(self, method: str, path: str, body: dict | None = None, timeout: float = 30.0) -> tuple[int, Any]:
        """
        A REST call to HA's API. Returns (status, decoded body).

        The automation config API is REST only. On an add-on the base is the
        Supervisor's proxy (http://supervisor/core), which forwards /api/….
        """
        url = f"{self._base_url}{path}"
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
            method=method,
        )

        def send() -> tuple[int, Any]:
            context = None
            if url.startswith("https") and not self._verify_tls:
                context = ssl._create_unverified_context()
            try:
                with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                    raw = response.read().decode("utf-8")
                    status = response.status
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", "replace")
                status = exc.code
            try:
                return status, json.loads(raw) if raw else None
            except ValueError:
                return status, raw

        return await asyncio.to_thread(send)

    async def automation_config_by_id(self, config_id: str) -> dict | None:
        """The stored configuration of an editor automation, or None if HA has no such id."""
        status, body = await self._rest("GET", f"/api/config/automation/config/{config_id}")
        if status == 404:
            return None
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(_rest_error(status, body))
        return body

    async def save_automation(self, config_id: str, config: dict) -> None:
        """
        Writes one automation through HA's config API.

        HA validates it, writes automations.yaml and reloads only that
        automation — the same path its own editor takes. A refusal raises with
        HA's explanation ("Message malformed: …").
        """
        status, body = await self._rest("POST", f"/api/config/automation/config/{config_id}", config)
        if status != 200:
            raise RuntimeError(_rest_error(status, body))

    async def delete_automation(self, config_id: str) -> None:
        status, body = await self._rest("DELETE", f"/api/config/automation/config/{config_id}")
        if status not in (200, 404):
            raise RuntimeError(_rest_error(status, body))

    async def call_service(
        self, domain: str, service: str, entity_id: str, data: dict | None = None
    ) -> bool:
        """
        Invokes a service. Returns whether HA ACCEPTED the call.

        Acceptance is not confirmation: the caller must still observe the
        device's own state change before reporting success (SDR §8.2).
        """
        result = await self._send(
            {
                "type": "call_service",
                "domain": domain,
                "service": service,
                "service_data": {"entity_id": entity_id, **(data or {})},
            }
        )
        return bool(result.get("success"))


def _rest_error(status: int, body: Any) -> str:
    """HA's explanation of a refused REST call, never more than one line of it."""
    if isinstance(body, dict) and body.get("message"):
        return str(body["message"])[:300]
    if status == 401:
        return "Home Assistant refused the token (the config API needs an administrator)"
    return f"Home Assistant answered HTTP {status}"
