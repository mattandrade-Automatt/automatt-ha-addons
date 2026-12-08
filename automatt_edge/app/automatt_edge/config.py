"""
Edge configuration and durable credential storage.

Two kinds of state live here and they are deliberately separate:

  * CONFIG   — operator-supplied, in /opt/automatt/edge/config/edge.toml
  * IDENTITY — issued by the cloud at enrollment, written to
               /opt/automatt/credentials/ with 0600

Keeping them apart means an operator can edit config freely without any risk
of corrupting the machine identity, and a credential rotation never rewrites
human-edited files (SDR §6.3, SEC-004).
"""

from __future__ import annotations

import json
import os
import stat
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import haos

DEFAULT_ROOT = Path(os.environ.get("AUTOMATT_EDGE_ROOT", "/opt/automatt"))


@dataclass(slots=True)
class HomeAssistantConfig:
    url: str = "http://localhost:8123"
    # A long-lived access token.
    #
    # This is normally PUSHED FROM THE PORTAL rather than configured here, so
    # an installer never transcribes it at the property. That means the cloud
    # holds it — encrypted at rest, and delivered on a non-retained topic.
    #
    # The trade is deliberate: the cloud can already unlock doors at this
    # property, so custody of the HA token does not meaningfully widen what a
    # cloud compromise allows, and it removes the single worst step of a
    # basement installation. Setting it in edge.toml still works and takes
    # precedence until the portal sends one.
    token: str = ""
    verify_tls: bool = True
    # Only set when the WebSocket is not at <url>/api/websocket, which is the
    # case behind the Supervisor's proxy.
    ws_url: str | None = None
    # True when the platform supplies the connection (a Home Assistant OS
    # add-on). Settings pushed from the portal are then ignored: it has no
    # token for this Home Assistant, and needs none.
    managed: bool = False


@dataclass(slots=True)
class CloudConfig:
    enroll_url: str = "https://api.automatt.tech/v1/edge/enroll"
    mqtt_url: str = ""
    tls_ca_file: str | None = None
    # The broker over port 443, for networks that block 8883. None derives it
    # from enroll_url (agent.fallback_endpoint); an empty string turns it off.
    mqtt_fallback_url: str | None = None


@dataclass(slots=True)
class EdgeIdentity:
    """Issued once at enrollment. Everything here comes from the cloud."""

    edge_id: str
    property_id: str
    mqtt_username: str
    mqtt_password: str
    mqtt_endpoint: str
    # Echoed by the setup tool so an installer can confirm they used the right
    # code. Optional because an older identity file will not have it.
    property_name: str | None = None

    @classmethod
    def load(cls, path: Path) -> "EdgeIdentity | None":
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        # Ignore unknown keys so a newer cloud cannot break an older agent.
        known = {f for f in cls.__slots__}
        return cls(**{k: v for k, v in data.items() if k in known})

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # asdict(), not __dict__: this is a slots dataclass and slotted
        # instances have no __dict__ at all. Reading it raised AttributeError
        # AFTER the cloud had already consumed the single-use pairing code,
        # which is the worst possible moment to fail — the appliance had an
        # identity it could never write down, and the code could not be reused.
        path.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        # The credential is the device's identity; anything readable by other
        # local users is a credential leak on a shared appliance.
        try:
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            # Windows and some mounts do not support POSIX modes. Not fatal,
            # but the operator should know the file is not locked down.
            pass


@dataclass(slots=True)
class EdgeConfig:
    root: Path = DEFAULT_ROOT
    home_assistant: HomeAssistantConfig = field(default_factory=HomeAssistantConfig)
    cloud: CloudConfig = field(default_factory=CloudConfig)
    heartbeat_interval_seconds: int = 30
    queue_max_events: int = 50_000
    queue_max_age_hours: int = 72
    log_level: str = "INFO"
    # The agent's own signed updater. Off in the add-on, which is updated
    # from the add-on store instead.
    self_update: bool = True

    @property
    def credentials_path(self) -> Path:
        return self.root / "credentials" / "identity.json"

    @property
    def database_path(self) -> Path:
        return self.root / "data" / "edge.db"

    @property
    def manifest_path(self) -> Path:
        return self.root / "data" / "manifest.json"

    @classmethod
    def load(cls, path: Path | None = None) -> "EdgeConfig":
        if path is None and haos.in_addon():
            return cls.from_addon(haos.load_options())

        root = DEFAULT_ROOT
        config_path = path or root / "edge" / "config" / "edge.toml"

        if not config_path.exists():
            return cls(root=root)

        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
        ha = raw.get("home_assistant", {})
        cloud = raw.get("cloud", {})

        # The HA token may be supplied by file rather than inline, so it can be
        # kept out of a config file that an operator might paste into a ticket.
        # A missing file is the normal case when the token comes from the
        # portal instead, not a reason to refuse to start.
        token = ha.get("token", "")
        token_file = ha.get("token_file")
        if token_file and Path(token_file).exists():
            token = Path(token_file).read_text(encoding="utf-8").strip()

        return cls(
            root=Path(raw.get("root", root)),
            home_assistant=HomeAssistantConfig(
                url=ha.get("url", "http://localhost:8123"),
                token=token,
                verify_tls=ha.get("verify_tls", True),
            ),
            cloud=CloudConfig(
                enroll_url=cloud.get("enroll_url", CloudConfig.enroll_url),
                mqtt_url=cloud.get("mqtt_url", ""),
                tls_ca_file=cloud.get("tls_ca_file"),
                mqtt_fallback_url=cloud.get("mqtt_fallback_url"),
            ),
            heartbeat_interval_seconds=int(raw.get("heartbeat_interval_seconds", 30)),
            queue_max_events=int(raw.get("queue_max_events", 50_000)),
            queue_max_age_hours=int(raw.get("queue_max_age_hours", 72)),
            log_level=raw.get("log_level", "INFO"),
        )

    @classmethod
    def from_addon(cls, options: dict, root: Path = haos.DATA_ROOT) -> "EdgeConfig":
        """Settings for the Home Assistant OS add-on (see haos.py)."""
        return cls(
            root=root,
            home_assistant=HomeAssistantConfig(
                url=haos.CORE_URL,
                token=haos.supervisor_token(),
                ws_url=haos.CORE_WEBSOCKET_URL,
                managed=True,
            ),
            cloud=CloudConfig(enroll_url=haos.enroll_url(str(options.get("portal_url") or ""))),
            log_level=str(options.get("log_level") or "info").upper(),
            self_update=False,
        )
