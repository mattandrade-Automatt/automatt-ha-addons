"""
AutoMatt Edge agent — the supervisor.

Wires the modules together and, more importantly, keeps them running. An
appliance in someone's basement gets no operator attention, so every failure
mode here has to be survivable without a human:

  * Home Assistant restarts       -> reconnect with backoff, keep queueing
  * Internet or broker goes away  -> keep observing, buffer, replay on return
  * A malformed HA state          -> drop that one reading, not the process
  * The cloud changes the manifest-> apply it live, no restart

The one thing it must never do is lose an observation it accepted. Everything
durable goes into the SQLite outbox BEFORE any publish is attempted, so a
crash between observing and sending loses nothing (SDR §11, OFF-002).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import ssl
import sys
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any

import paho.mqtt.client as mqtt

from . import diagnostics, haos
from .bootstrap import ensure_identity
from .config import EdgeConfig, EdgeIdentity
from .ha_adapter import HomeAssistantAdapter
from .mapping import MappingEngine
from .store import (
    PRIORITY_CRITICAL,
    PRIORITY_DIAGNOSTIC,
    PRIORITY_EVENT,
    PRIORITY_STATE,
    EdgeStore,
)

log = logging.getLogger("automatt.edge")

SCHEMA_VERSION = 1

# Six hours. Frequent enough that a fix reaches a fleet the same day,
# infrequent enough that a thousand appliances are not a load problem.
UPDATE_CHECK_SECONDS = 6 * 60 * 60

# Capabilities whose events must overtake a backlog when a link recovers.
CRITICAL_CAPABILITIES = {"leak", "smoke_co", "access", "contact"}


def _agent_version() -> str:
    """The running release, read from the package rather than a constant."""
    from . import __version__

    return __version__


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class EdgeAgent:
    def __init__(self, config: EdgeConfig, identity: EdgeIdentity):
        self.config = config
        self.identity = identity
        self.store = EdgeStore(config.database_path)
        self.mapping = MappingEngine()
        self.ha = HomeAssistantAdapter(
            config.home_assistant.url,
            config.home_assistant.token,
            config.home_assistant.verify_tls,
            config.home_assistant.ws_url,
        )
        self.client: mqtt.Client | None = None
        self.broker_connected = False
        self.broker_reconnects = 0
        self._running = True
        self.property_name: str | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._started_at = time.monotonic()

    # --- topics ------------------------------------------------------------

    def _topic(self, channel: str, suffix: str = "") -> str:
        base = f"properties/{self.identity.property_id}/edge/{self.identity.edge_id}/{channel}"
        return f"{base}/{suffix}" if suffix else base

    # --- broker ------------------------------------------------------------

    def _connect_broker(self) -> None:
        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=self.identity.edge_id,
            clean_session=True,
        )
        client.username_pw_set(self.identity.mqtt_username, self.identity.mqtt_password)

        endpoint = self.identity.mqtt_endpoint
        use_tls = endpoint.startswith("mqtts://")
        if use_tls:
            client.tls_set(
                ca_certs=self.config.cloud.tls_ca_file,
                cert_reqs=ssl.CERT_REQUIRED,
            )

        # Last Will: if this process dies or the link drops uncleanly, the
        # broker publishes offline on our behalf. Without it the cloud waits
        # out the full heartbeat timeout before noticing.
        client.will_set(
            self._topic("heartbeat"),
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "property_id": self.identity.property_id,
                    "edge_id": self.identity.edge_id,
                    "online": False,
                    "reason": "lwt",
                    "observed_at": now_iso(),
                }
            ),
            qos=1,
            retain=True,
        )

        client.on_connect = self._on_broker_connect
        client.on_disconnect = self._on_broker_disconnect
        client.on_message = self._on_broker_message

        host, port = self._parse_endpoint(endpoint)
        # Paho reconnects on its own with backoff; the agent keeps observing
        # and queueing throughout, which is the whole point of the outbox.
        client.reconnect_delay_set(min_delay=1, max_delay=120)
        client.connect_async(host, port, keepalive=max(30, self.config.heartbeat_interval_seconds * 2))
        client.loop_start()
        self.client = client

    @staticmethod
    def _parse_endpoint(endpoint: str) -> tuple[str, int]:
        rest = endpoint.split("://", 1)[1] if "://" in endpoint else endpoint
        host, _, port = rest.partition(":")
        default = 8883 if endpoint.startswith("mqtts://") else 1883
        return host, int(port or default)

    def _on_broker_connect(self, client, _userdata, _flags, reason_code, _properties=None):
        if reason_code != 0:
            log.error("broker refused the connection: %s", reason_code)
            return
        self.broker_connected = True
        log.info("connected to broker")
        client.subscribe(self._topic("command", "#"), qos=1)
        client.subscribe(self._topic("config", "manifest"), qos=1)
        client.subscribe(self._topic("config", "provisioning"), qos=1)
        client.subscribe(self._topic("config", "maintenance"), qos=1)
        client.subscribe(self._topic("config", "camera"), qos=1)

        # Hand the startup heartbeat to the event loop rather than sending it
        # here. This callback runs on paho's thread, and the heartbeat reads
        # the SQLite outbox for its queue depth — a connection owned by the
        # thread that built it. Calling it inline raised ProgrammingError and
        # killed paho's network thread, so the appliance paired, connected,
        # and then never announced itself.
        if self._loop:
            self._loop.call_soon_threadsafe(self._publish_heartbeat, "startup")
            # Back from an outage: the cloud marked our readings stale while we
            # were gone, and sensors that did not change will never resend on
            # their own. The retained manifest normally triggers this too, but
            # a broker that lost it (new server, wiped volume) would not.
            if self.broker_reconnects > 0:
                asyncio.run_coroutine_threadsafe(self._prime_states(publish=True), self._loop)

    def _on_broker_disconnect(self, _client, _userdata, _flags, reason_code, _properties=None):
        self.broker_connected = False
        self.broker_reconnects += 1
        log.warning("broker disconnected (%s); buffering locally", reason_code)

    def _on_broker_message(self, _client, _userdata, message):
        # Callbacks run on paho's thread; hand work to the event loop rather
        # than doing async I/O here.
        if not self._loop:
            return
        try:
            payload = json.loads(message.payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            log.warning("undecodable message on %s", message.topic)
            return

        if "/command/" in message.topic:
            asyncio.run_coroutine_threadsafe(self._handle_command(payload), self._loop)
        elif message.topic.endswith("/config/manifest"):
            asyncio.run_coroutine_threadsafe(self._handle_manifest(payload), self._loop)
        elif message.topic.endswith("/config/provisioning"):
            asyncio.run_coroutine_threadsafe(self._handle_provisioning(payload), self._loop)
        elif message.topic.endswith("/config/maintenance"):
            asyncio.run_coroutine_threadsafe(self._handle_maintenance(payload), self._loop)
        elif message.topic.endswith("/config/camera"):
            asyncio.run_coroutine_threadsafe(self._handle_camera(payload), self._loop)

    # --- outbound ----------------------------------------------------------

    def _enqueue(self, topic: str, payload: dict, priority: int, retain: bool = False) -> None:
        """
        Durably queues a message. Publishing is a separate concern.

        Writing first is what makes the agent crash-safe: an observation that
        was accepted is on disk before anything is attempted over the network.
        """
        event_id = payload.get("event_id") or str(uuid.uuid4())
        self.store.enqueue(event_id, topic, {"payload": payload, "retain": retain}, priority)

    async def _drain(self) -> None:
        """Publishes queued messages, oldest and most urgent first."""
        if not (self.client and self.broker_connected):
            return

        batch = self.store.pending(limit=200)
        if not batch:
            return

        delivered: list[str] = []
        for message in batch:
            envelope = message.payload
            info = self.client.publish(
                message.topic,
                json.dumps(envelope["payload"]),
                qos=1,
                retain=bool(envelope.get("retain")),
            )
            if info.rc == mqtt.MQTT_ERR_SUCCESS:
                delivered.append(message.event_id)
            else:
                self.store.mark_failed(message.event_id)

        self.store.mark_sent(delivered)
        if delivered:
            log.debug("published %d queued message(s)", len(delivered))

    def _publish_heartbeat(self, reason: str = "periodic") -> None:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "property_id": self.identity.property_id,
            "edge_id": self.identity.edge_id,
            "online": True,
            "reason": reason,
            "observed_at": now_iso(),
            "agent_version": _agent_version(),
            "ha_connected": self.ha.connected,
            "ha_version": self.ha.ha_version,
            "broker_reconnects": self.broker_reconnects,
            "queue_depth": self.store.depth(),
            "hardware_fingerprint": self._fingerprint,
            "host": self._host_metrics(),
        }
        # Omit rather than send null. The contract marks these optional, and
        # an appliance that has not reached Home Assistant yet has no version
        # to report — which is the NORMAL state between pairing and the
        # operator entering a token. Sending null made the cloud reject every
        # heartbeat in that window, so a freshly-paired appliance never showed
        # as online and the setup looked like it had failed.
        payload = {key: value for key, value in payload.items() if value is not None}

        # Heartbeats are retained and describe NOW, so they are published
        # directly rather than queued — replaying a stale heartbeat after an
        # outage would assert liveness that was not true.
        if self.client and self.broker_connected:
            self.client.publish(
                self._topic("heartbeat"), json.dumps(payload), qos=1, retain=True
            )

    def _host_metrics(self) -> dict:
        metrics: dict[str, Any] = {"uptime_seconds": int(time.monotonic() - self._started_at)}
        try:
            import shutil

            usage = shutil.disk_usage(str(self.config.root))
            metrics["disk_pct"] = round(usage.used / usage.total * 100, 1)
        except OSError:
            pass
        try:
            with open("/proc/meminfo", encoding="utf-8") as handle:
                info = {
                    line.split(":")[0]: int(line.split()[1])
                    for line in handle
                    if ":" in line
                }
            total = info.get("MemTotal", 0)
            available = info.get("MemAvailable", 0)
            if total:
                metrics["memory_pct"] = round((total - available) / total * 100, 1)
        except OSError:
            pass
        return metrics

    # --- inbound -----------------------------------------------------------

    async def _handle_provisioning(self, message: dict) -> None:
        """
        Applies Home Assistant settings pushed from the portal.

        This is what lets an installer type only a pairing code: the URL and
        token arrive here afterwards, over the edge's own authenticated
        connection.

        The settings are cached to disk with 0600 because this message is NOT
        retained — a reboot during a cloud outage would otherwise leave the
        appliance unable to reach the Home Assistant sitting next to it.
        """
        self.property_name = message.get("property_name") or self.property_name

        ha = message.get("home_assistant")
        if self.config.home_assistant.managed:
            # The add-on reaches Home Assistant through the Supervisor. A
            # portal-side setting from before the move to an add-on must not
            # point it back at an address and token it no longer needs.
            return
        if not ha:
            log.info("provisioning received, but Home Assistant is not configured yet")
            return

        changed = (
            ha["url"] != self.config.home_assistant.url
            or ha["token"] != self.config.home_assistant.token
        )

        self.config.home_assistant.url = ha["url"]
        self.config.home_assistant.token = ha["token"]
        self.config.home_assistant.verify_tls = ha.get("verify_tls", True)
        self._persist_ha_settings(ha)

        if not changed and self.ha.connected:
            return

        log.info("Home Assistant settings updated; reconnecting to %s", ha["url"])
        # Replace the adapter wholesale: its URL and token are set at
        # construction, and reusing a half-configured connection is how you end
        # up authenticated against the wrong instance.
        await self.ha.close()
        self.ha = HomeAssistantAdapter(
            ha["url"], ha["token"], ha.get("verify_tls", True)
        )

    def _persist_ha_settings(self, ha: dict) -> None:
        """Caches provisioning locally so a reboot does not need the cloud."""
        path = self.config.root / "credentials" / "provisioning.json"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(ha, indent=2), encoding="utf-8")
            # Contains the customer's Home Assistant token.
            os.chmod(path, 0o600)
        except OSError as exc:
            log.warning("could not cache provisioning locally: %s", exc)

    def _load_cached_provisioning(self) -> None:
        path = self.config.root / "credentials" / "provisioning.json"
        if self.config.home_assistant.managed or not path.exists():
            return
        try:
            ha = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        self.config.home_assistant.url = ha.get("url", self.config.home_assistant.url)
        self.config.home_assistant.token = ha.get("token", self.config.home_assistant.token)
        self.config.home_assistant.verify_tls = ha.get("verify_tls", True)
        self.ha = HomeAssistantAdapter(
            self.config.home_assistant.url,
            self.config.home_assistant.token,
            self.config.home_assistant.verify_tls,
        )
        log.info("restored cached Home Assistant settings for %s", self.config.home_assistant.url)

    async def _handle_manifest(self, manifest: dict) -> None:
        count = self.mapping.load_manifest(manifest)
        self.store.put("manifest", manifest)
        log.info("applied manifest v%s with %d mapping(s)", self.mapping.manifest_version, count)
        # Seed the cache so the first state change can emit COMPLETE state
        # rather than a single signal — and publish, because anything newly
        # mapped has no state in the cloud yet.
        await self._prime_states(publish=True)

    async def _prime_states(self, publish: bool = False) -> None:
        """
        Loads current readings for every mapped entity.

        `publish` makes the difference between seeding the cache and telling
        the cloud. Every caller publishes now: after a manifest change a newly
        mapped sensor has no state in the cloud at all, and after any outage
        (a reboot, Home Assistant restarting, the internet or the server going
        away) the cloud has marked our readings stale. Either way, waiting for
        the device to change on its own means a presence sensor in an empty
        room, or a door nobody opens, shows as nothing for hours. The reading
        is already in hand here — send it, past any throttle or deadband.
        """
        if not self.ha.connected:
            return
        wanted = self.mapping.subscribed_entities
        for state in await self.ha.get_states():
            if state["entity_id"] not in wanted:
                continue
            self.mapping.record_entity_state(state["entity_id"], state)
            if publish:
                await self._on_ha_state(state["entity_id"], state, force=True)

    # --- cameras -----------------------------------------------------------

    async def _handle_camera(self, message: dict) -> None:
        """
        Fetches one still from Home Assistant and uploads it.

        The image goes out over HTTPS to a signed URL carried in this request,
        NOT back through the broker. A JPEG exceeds the broker's packet limit,
        and even when it fits it would sit in the same outbox as leak alerts —
        a photograph must never delay a flood.
        """
        request_id = message.get("request_id")
        entity_id = message.get("entity_id")
        upload_url = message.get("upload_url")
        if not (request_id and entity_id and upload_url):
            return

        expires_at = message.get("expires_at")
        if expires_at:
            try:
                if datetime.fromisoformat(expires_at) < datetime.now(timezone.utc):
                    # The upload token is already worthless; taking the picture
                    # would only waste the camera's time.
                    log.info("ignoring expired snapshot request %s", request_id)
                    return
            except ValueError:
                pass

        max_bytes = int(message.get("max_bytes") or 3 * 1024 * 1024)
        log.info("snapshot requested for %s", entity_id)

        try:
            image = await self.ha.camera_snapshot(entity_id)
        except Exception as exc:  # noqa: BLE001
            self._camera_result(request_id, entity_id, "unavailable", error=str(exc)[:300])
            return

        if image is None:
            self._camera_result(request_id, entity_id, "unavailable",
                                error="Home Assistant returned no image")
            return

        if len(image) > max_bytes:
            # Refused rather than truncated or re-encoded: the agent vendors no
            # image library on purpose, and half a JPEG is worse than none.
            # A camera with a lower-resolution substream entity is the fix.
            self._camera_result(
                request_id, entity_id, "too_large",
                error=f"{len(image)} bytes exceeds the {max_bytes} byte limit",
            )
            return

        try:
            await asyncio.to_thread(self._upload_snapshot, upload_url, image)
        except Exception as exc:  # noqa: BLE001
            self._camera_result(request_id, entity_id, "failed", error=str(exc)[:300])
            return

        self._camera_result(request_id, entity_id, "uploaded", size=len(image))

    def _upload_snapshot(self, url: str, image: bytes) -> None:
        request = urllib.request.Request(
            url, data=image, method="POST",
            headers={"content-type": "image/jpeg", "content-length": str(len(image))},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            if response.status >= 300:
                raise RuntimeError(f"upload rejected with HTTP {response.status}")

    def _camera_result(
        self,
        request_id: str,
        entity_id: str,
        status: str,
        size: int | None = None,
        error: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "property_id": self.identity.property_id,
            "edge_id": self.identity.edge_id,
            "request_id": request_id,
            "entity_id": entity_id,
            "observed_at": now_iso(),
            "status": status,
        }
        if size is not None:
            payload["bytes"] = size
        if error:
            payload["error_message"] = error[:300]
            log.warning("snapshot %s for %s: %s", status, entity_id, error)

        # Diagnostic priority: the outcome of a photograph must never overtake
        # an actual event.
        self._enqueue(self._topic("event", "camera"), payload, PRIORITY_DIAGNOSTIC)

    # --- remote maintenance ------------------------------------------------
    #
    # The appliance is meant to run headless in a cupboard for years. Every
    # operation an operator would otherwise need physical access for lives
    # here, reachable from the portal over a channel the edge already reads.

    async def _handle_maintenance(self, message: dict) -> None:
        task_id = message.get("task_id")
        action = message.get("action", "")

        expires_at = message.get("expires_at")
        if expires_at:
            try:
                if datetime.fromisoformat(expires_at) < datetime.now(timezone.utc):
                    # Same rule as device commands: a task that arrived through
                    # an outage no longer reflects anyone's intent, and a stale
                    # "restart" replayed on every reconnect is a restart loop.
                    log.info("ignoring expired maintenance task %s (%s)", task_id, action)
                    return
            except ValueError:
                pass

        log.info("maintenance task %s: %s", task_id, action)

        handlers = {
            "diagnostics": self._task_diagnostics,
            "rediscover": self._task_rediscover,
            "reconnect_ha": self._task_reconnect_ha,
            "update": self._task_update,
            "restart": self._task_restart,
        }
        handler = handlers.get(action)
        if handler is None:
            self._publish_diagnostics(
                task_id=task_id, result="unsupported", error_message="unknown action: " + str(action)
            )
            return

        try:
            await handler(message)
        except Exception as exc:  # noqa: BLE001
            # Reporting the failure IS the feature. A maintenance action that
            # fails silently leaves somebody driving to the property to find
            # out why nothing happened.
            log.exception("maintenance task %s (%s) failed", task_id, action)
            self._publish_diagnostics(task_id=task_id, result="failed", error_message=str(exc)[:500])
        else:
            self._publish_diagnostics(task_id=task_id, result="ok")

    async def _task_diagnostics(self, _message: dict) -> None:
        """Report only. The caller publishes the report either way."""
        return None

    async def _task_rediscover(self, _message: dict) -> None:
        if not self.ha.connected:
            raise RuntimeError("Home Assistant is not connected")
        await self._prime_states(publish=True)
        await self.publish_discovery()

    async def _task_reconnect_ha(self, _message: dict) -> None:
        # Closing is enough: the supervisor reconnects with backoff, reprimes
        # state and republishes discovery. Reconnecting here would race it.
        await self.ha.close()
        log.info("dropped the Home Assistant connection; the supervisor will reconnect")

    async def _task_update(self, message: dict) -> None:
        if not self.config.self_update:
            raise RuntimeError("this appliance is a Home Assistant add-on; update it from the add-on store")
        manifest_url = message.get("manifest_url") or self._manifest_url()
        if not manifest_url:
            raise RuntimeError("no release manifest URL configured")
        version = await asyncio.to_thread(self._run_update, manifest_url)
        if version:
            log.info("updated to %s; restarting to run it", version)
            # The new code is on disk and `current` points at it, but this
            # process is still the old one. Exit cleanly and let systemd start
            # the new release.
            await self._restart_process(delay=2.0)

    async def _task_restart(self, _message: dict) -> None:
        await self._restart_process(delay=1.0)

    async def _restart_process(self, delay: float) -> None:
        """
        Exits so systemd restarts the unit.

        Deliberately not "systemctl restart": the agent runs as an
        unprivileged account with no rights over its own unit, and granting
        them so it could restart itself would open a larger hole than this
        closes. Restart=always already does the job, and a clean exit publishes
        offline and drains the queue on the way out.
        """

        async def stop() -> None:
            await asyncio.sleep(delay)
            # In the add-on, an exit would leave the add-on stopped; the
            # Supervisor restarts it instead, stopping this process cleanly
            # with SIGTERM on the way.
            if haos.in_addon() and await asyncio.to_thread(haos.restart_self):
                return
            await self.shutdown()

        asyncio.ensure_future(stop())

    def _manifest_url(self) -> str | None:
        """Derives the release feed from the enrollment URL."""
        enroll = self.config.cloud.enroll_url
        if not enroll:
            return None
        base = enroll.split("/v1/edge/enroll")[0]
        return base + "/v1/edge/releases/latest"

    def _run_update(self, manifest_url: str) -> str | None:
        # Imported here so a missing "cryptography" breaks updates only, never
        # startup. An appliance that cannot verify a release has to keep
        # running the one it has (SEC-007).
        from .updater import Updater

        updater = Updater(
            root=self.config.root,
            public_key_path=self.config.root / "edge" / "config" / "release.pub",
            current_version=_agent_version(),
        )
        return updater.update(manifest_url)

    async def _update_loop(self) -> None:
        """
        Checks for a signed release on a schedule.

        This is what makes "never touch the appliance again" true rather than
        aspirational: in the normal case an update happens with nobody doing
        anything at all. The portal pushing an update task is the exception,
        for a fix that cannot wait for the next check.

        A portal that publishes no manifest makes this a no-op, so the loop is
        safe to run long before there is a release channel to feed it.
        """
        # Staggered so a fleet that all booted after the same power cut does
        # not check in lockstep.
        await asyncio.sleep(300 + (hash(self.identity.edge_id) % 600))
        while self._running:
            if self.config.self_update and self._auto_update_enabled():
                manifest_url = self._manifest_url()
                if manifest_url:
                    try:
                        version = await asyncio.to_thread(self._run_update, manifest_url)
                        if version:
                            log.info("auto-updated to %s; restarting", version)
                            await self._restart_process(delay=2.0)
                            return
                    except Exception as exc:  # noqa: BLE001
                        # Never fatal. The appliance keeps the release it has
                        # and the failure surfaces in the next diagnostics.
                        log.warning("automatic update check failed: %s", exc)
            await asyncio.sleep(UPDATE_CHECK_SECONDS)

    def _auto_update_enabled(self) -> bool:
        # Opt-out rather than opt-in: an appliance nobody visits must not sit
        # on old code because nobody remembered to switch updates on.
        return os.environ.get("AUTOMATT_AUTO_UPDATE", "1") not in ("0", "false", "no")

    def _publish_diagnostics(
        self,
        *,
        task_id: str | None = None,
        result: str | None = None,
        error_message: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "property_id": self.identity.property_id,
            "edge_id": self.identity.edge_id,
            "observed_at": now_iso(),
            "agent_version": _agent_version(),
            "python_version": diagnostics.python_version(),
            "home_assistant": {
                "connected": self.ha.connected,
                "url": self.config.home_assistant.url,
                "entity_count": len(self.mapping.subscribed_entities),
            },
            "broker": {
                "connected": self.broker_connected,
                "reconnects": self.broker_reconnects,
                "endpoint": self.identity.mqtt_endpoint,
            },
            "queue": {"depth": self.store.depth()},
        }
        if task_id:
            payload["task_id"] = task_id
        if result:
            payload["result"] = result
        if error_message:
            payload["error_message"] = error_message[:500]

        os_name = diagnostics.os_release()
        if os_name:
            payload["os_release"] = os_name
        host = diagnostics.host_report(self.config.root)
        if host:
            payload["host"] = host

        # Diagnostic priority: a health report must never displace a leak.
        self._enqueue(self._topic("event", "diagnostics"), payload, PRIORITY_DIAGNOSTIC)

    async def _handle_command(self, command: dict) -> None:
        """
        Executes one command and reports every transition (SDR §8.2).

        `executing` means the service call was made. `confirmed` means the
        DEVICE reported the change. Collapsing those two would let a jammed
        lock report success.
        """
        command_id = command.get("command_id")
        if not command_id:
            return

        expires_at = command.get("expires_at")
        if expires_at and datetime.fromisoformat(expires_at) < datetime.now(timezone.utc):
            # Never execute a command that arrived after its window — it may
            # have been queued through an outage and no longer reflects intent.
            self._ack(command_id, "rejected", error_code="expired")
            return

        mapping = self.mapping.get(command.get("mapping_id", ""))
        if not mapping:
            self._ack(command_id, "rejected", error_code="unknown_mapping")
            return

        action = command.get("action", "")
        params = command.get("params") or {}
        self._ack(command_id, "acknowledged")

        service = _service_for(mapping.capability, action)
        if not service:
            self._ack(command_id, "failed", error_code="unsupported_action")
            return

        domain, service_name, entity_signal, extra = service
        entity_id = mapping.bindings.get(entity_signal)
        if not entity_id:
            self._ack(command_id, "failed", error_code="unbound_signal")
            return

        self._ack(command_id, "executing")
        try:
            accepted = await self.ha.call_service(
                domain, service_name, entity_id, {**extra, **_service_params(action, params)}
            )
        except Exception as exc:  # noqa: BLE001
            self._ack(command_id, "failed", error_code="ha_error", error_message=str(exc)[:200])
            return

        if not accepted:
            self._ack(command_id, "failed", error_code="ha_rejected")
            return

        # Wait for the device's own state to change. A service call that
        # succeeded is not a door that locked.
        confirmed = await self._await_confirmation(mapping, action, entity_id)
        if confirmed is None:
            self._ack(command_id, "timed_out", error_code="no_state_change")
        else:
            self._ack(command_id, "confirmed", observed_state=confirmed)

    async def _await_confirmation(
        self, mapping, action: str, entity_id: str, timeout: float = 20.0
    ) -> dict | None:
        expected = _expected_value(mapping.capability, action)
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            await asyncio.sleep(1.0)
            for state in await self.ha.get_states():
                if state["entity_id"] != entity_id:
                    continue
                self.mapping.record_entity_state(entity_id, state)
                results = self.mapping.on_state_change(entity_id, state)
                if results:
                    payload = results[0]["state"]
                    if expected is None or payload.get(_signal_for(mapping.capability)) == expected:
                        return payload
        return None

    def _ack(
        self,
        command_id: str,
        state: str,
        error_code: str | None = None,
        error_message: str | None = None,
        observed_state: dict | None = None,
    ) -> None:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "property_id": self.identity.property_id,
            "edge_id": self.identity.edge_id,
            "command_id": command_id,
            "state": state,
            "at": now_iso(),
        }
        if error_code:
            payload["error_code"] = error_code
        if error_message:
            payload["error_message"] = error_message
        if observed_state is not None:
            payload["observed_state"] = observed_state

        # Acks are queued like any other durable message: if the link drops
        # mid-command the cloud still learns the outcome on reconnect.
        self._enqueue(self._topic("ack", command_id), payload, PRIORITY_EVENT)

    # --- state pipeline ----------------------------------------------------

    async def _on_ha_state(self, entity_id: str, state: dict, force: bool = False) -> None:
        try:
            results = self.mapping.on_state_change(entity_id, state, force=force)
        except Exception as exc:  # noqa: BLE001
            # One malformed reading must not stop the pipeline for the house.
            log.warning("could not map %s: %s", entity_id, exc)
            return

        for result in results:
            payload = {
                "schema_version": SCHEMA_VERSION,
                "event_id": str(uuid.uuid4()),
                "property_id": self.identity.property_id,
                "edge_id": self.identity.edge_id,
                "mapping_id": result["mapping_id"],
                "capability": result["capability"],
                "capability_key": result["capability_key"],
                "observed_at": now_iso(),
                "quality": "ok",
                "state": result["state"],
                "source": {"entity_id": result["source_entity_id"]},
            }
            priority = (
                PRIORITY_CRITICAL
                if result["capability"] in CRITICAL_CAPABILITIES
                else PRIORITY_STATE
            )
            self._enqueue(
                self._topic("state", result["capability_key"]),
                payload,
                priority,
                retain=True,
            )

    async def publish_discovery(self) -> int:
        devices, orphans = await self.ha.discover()
        payload = {
            "schema_version": SCHEMA_VERSION,
            "property_id": self.identity.property_id,
            "edge_id": self.identity.edge_id,
            "discovered_at": now_iso(),
            "ha_version": self.ha.ha_version,
            "devices": [
                {
                    "device_id": d.device_id,
                    "name": d.name,
                    "manufacturer": d.manufacturer,
                    "model": d.model,
                    "area": d.area,
                    "via_device_id": d.via_device_id,
                    "entities": [_entity_json(e) for e in d.entities],
                }
                for d in devices
            ],
            "orphan_entities": [_entity_json(e) for e in orphans],
        }
        self._enqueue(self._topic("discovery", "inventory"), payload, PRIORITY_DIAGNOSTIC)
        log.info("queued discovery inventory: %d devices", len(devices))
        return len(devices)

    # --- run loop ----------------------------------------------------------

    async def run(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._fingerprint = _fingerprint()

        self._load_cached_provisioning()

        cached = self.store.get("manifest")
        if cached:
            # Start from the last known manifest so a reboot during an outage
            # still streams the right signals instead of nothing.
            self.mapping.load_manifest(cached)
            log.info("restored cached manifest v%s", self.mapping.manifest_version)

        self._connect_broker()
        await asyncio.gather(
            self._ha_supervisor(),
            self._heartbeat_loop(),
            self._drain_loop(),
            self._maintenance_loop(),
            self._update_loop(),
        )

    async def _ha_supervisor(self) -> None:
        """Keeps the HA connection alive across restarts, with backoff."""
        delay = 1.0
        while self._running:
            try:
                # A freshly-paired appliance has no Home Assistant credentials
                # until the portal sends them. That is a normal state, not an
                # error: keep heartbeating so the property shows as online and
                # awaiting configuration rather than looking broken.
                if not self.config.home_assistant.token:
                    await asyncio.sleep(5)
                    continue
                if not self.ha.connected:
                    await self.ha.connect()
                    await self.ha.subscribe_state_changes(self._on_ha_state)
                    await self._prime_states(publish=True)
                    await self.publish_discovery()
                    delay = 1.0
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning("Home Assistant unavailable (%s); retrying in %.0fs", exc, delay)
                await asyncio.sleep(delay)
                delay = min(60.0, delay * 2)

    async def _heartbeat_loop(self) -> None:
        while self._running:
            self._publish_heartbeat()
            await asyncio.sleep(self.config.heartbeat_interval_seconds)

    async def _drain_loop(self) -> None:
        while self._running:
            try:
                await self._drain()
            except Exception as exc:  # noqa: BLE001
                log.error("drain failed: %s", exc)
            await asyncio.sleep(1.0)

    async def _maintenance_loop(self) -> None:
        while self._running:
            await asyncio.sleep(300)
            removed = self.store.prune(
                self.config.queue_max_events, self.config.queue_max_age_hours
            )
            if removed:
                log.info("pruned %d queued message(s)", removed)

    async def shutdown(self) -> None:
        log.info("shutting down")
        self._running = False
        if self.client and self.broker_connected:
            self.client.publish(
                self._topic("heartbeat"),
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "property_id": self.identity.property_id,
                        "edge_id": self.identity.edge_id,
                        "online": False,
                        "reason": "shutdown",
                        "observed_at": now_iso(),
                    }
                ),
                qos=1,
                retain=True,
            )
            await self._drain()
            self.client.loop_stop()
            self.client.disconnect()
        await self.ha.close()
        self.store.close()


def _entity_json(entity) -> dict:
    return {
        "entity_id": entity.entity_id,
        "domain": entity.domain,
        "device_class": entity.device_class,
        "unit_of_measurement": entity.unit_of_measurement,
        "friendly_name": entity.friendly_name,
        "sample_state": entity.sample_state,
        "entity_category": entity.entity_category,
        "disabled": entity.disabled,
        "area": entity.area,
    }


def _fingerprint() -> str:
    from .enrollment import hardware_fingerprint

    return hardware_fingerprint()


def _service_for(capability: str, action: str):
    """Maps a capability action onto an HA service call."""
    table = {
        ("access", "lock"): ("lock", "lock", "locked", {}),
        ("access", "unlock"): ("lock", "unlock", "locked", {}),
        ("light", "turn_on"): ("light", "turn_on", "on", {}),
        ("light", "turn_off"): ("light", "turn_off", "on", {}),
        ("switch", "turn_on"): ("switch", "turn_on", "on", {}),
        ("switch", "turn_off"): ("switch", "turn_off", "on", {}),
        ("hvac", "set_temperature"): ("climate", "set_temperature", "temperature", {}),
        ("hvac", "set_mode"): ("climate", "set_hvac_mode", "temperature", {}),
    }
    return table.get((capability, action))


def _service_params(action: str, params: dict) -> dict:
    if action == "set_temperature" and "temperature" in params:
        return {"temperature": params["temperature"]}
    if action == "set_mode" and "mode" in params:
        return {"hvac_mode": params["mode"]}
    if action == "set_brightness" and "brightness" in params:
        return {"brightness_pct": params["brightness"]}
    return {}


def _signal_for(capability: str) -> str:
    return {"access": "locked", "light": "on", "switch": "on", "hvac": "temperature"}.get(
        capability, "state"
    )


def _expected_value(capability: str, action: str):
    if capability == "access":
        return action == "lock"
    if capability in ("light", "switch"):
        return action == "turn_on"
    # A thermostat converges over minutes, so there is no single value to wait
    # for — accept the first reported state change instead.
    return None


def main() -> int:
    config = EdgeConfig.load()
    logging.basicConfig(
        level=getattr(logging, config.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-5s %(name)s %(message)s",
    )

    # Pairs itself if the package that installed it carried a code. Blocks
    # with backoff rather than exiting, so an appliance that boots before the
    # portal is reachable joins on its own once it is — nobody has to come
    # back to the machine.
    if haos.in_addon():
        # The pairing code is typed into the add-on's options rather than baked
        # into a package, and cleared from them once it has been used.
        options = haos.load_options()
        identity = ensure_identity(
            config,
            bootstrap=haos.pairing_bootstrap(options) or {},
            discard=lambda: haos.clear_pairing_code(options),
        )
        if not identity:
            log.error("not paired yet. Enter the pairing code from the portal in this add-on's configuration, then restart it.")
            return 1
    else:
        identity = ensure_identity(config)
    if not identity:
        log.error("not enrolled and no pairing code supplied. Install the package built for this property in the portal.")
        return 1

    agent = EdgeAgent(config, identity)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    # systemd sends SIGTERM on stop and on restart; a clean shutdown publishes
    # offline and drains the queue rather than relying on the Last Will.
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: asyncio.ensure_future(agent.shutdown()))
        except NotImplementedError:
            pass  # Windows

    try:
        loop.run_until_complete(agent.run())
    except KeyboardInterrupt:
        loop.run_until_complete(agent.shutdown())
    finally:
        loop.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
