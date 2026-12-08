"""
Mapping engine: HA entity state -> normalized AutoMatt event.

The manifest from the cloud is the ONLY source of what gets published
(MAP-001). This module holds the reverse index — entity_id -> the mappings and
signals that entity feeds — so an inbound `state_changed` is O(1) rather than a
scan over every mapping.

It also holds the throttling the manifest asks for. Without it, a power meter
reporting every second would publish 86,400 messages a day for a value nobody
charts at that resolution.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class Mapping:
    mapping_id: str
    capability: str
    capability_key: str
    bindings: dict[str, str]
    min_interval_seconds: int = 0
    deadband: dict[str, float] = field(default_factory=dict)
    enabled: bool = True


class MappingEngine:
    def __init__(self) -> None:
        self._mappings: dict[str, Mapping] = {}
        self._by_entity: dict[str, list[tuple[Mapping, str]]] = {}
        # Last published value per (mapping, signal), for deadband comparison.
        self._last_values: dict[str, Any] = {}
        self._last_published: dict[str, float] = {}
        # Latest known value of every bound entity, so a partial update can
        # still publish a COMPLETE capability state.
        self._entity_values: dict[str, Any] = {}
        self.manifest_version = 0

    def load_manifest(self, manifest: dict) -> int:
        """Replaces the active mapping set. Returns how many are enabled."""
        self._mappings.clear()
        self._by_entity.clear()
        self.manifest_version = int(manifest.get("manifest_version", 0))

        for raw in manifest.get("mappings", []):
            if not raw.get("enabled", True):
                continue
            mapping = Mapping(
                mapping_id=raw["mapping_id"],
                capability=raw["capability"],
                capability_key=raw["capability_key"],
                bindings=raw.get("bindings", {}),
                min_interval_seconds=int(raw.get("min_interval_seconds", 0)),
                deadband=raw.get("deadband") or {},
            )
            self._mappings[mapping.mapping_id] = mapping
            for signal, entity_id in mapping.bindings.items():
                self._by_entity.setdefault(entity_id, []).append((mapping, signal))

        return len(self._mappings)

    @property
    def subscribed_entities(self) -> set[str]:
        return set(self._by_entity.keys())

    def record_entity_state(self, entity_id: str, state: dict) -> None:
        """Caches a value so later partial updates can emit complete state."""
        self._entity_values[entity_id] = _coerce(entity_id, state)

    def on_state_change(
        self, entity_id: str, state: dict, now: float | None = None, force: bool = False
    ) -> list[dict]:
        """
        Translates one HA state change into zero or more capability states.

        Zero is the common and correct case: most entities in a home are not
        mapped, and an unmapped entity must never produce cloud traffic.

        `force` skips throttling and deadbands. It is for a resync, where the
        point is to resend a value precisely because it has NOT changed.
        """
        targets = self._by_entity.get(entity_id)
        if not targets:
            return []

        now = now or time.time()
        self._entity_values[entity_id] = _coerce(entity_id, state)

        results: list[dict] = []
        seen: set[str] = set()

        for mapping, signal in targets:
            if mapping.mapping_id in seen:
                continue

            if not force and not self._should_publish(mapping, signal, now):
                continue

            payload = self._build_state(mapping)
            if payload is None:
                continue

            seen.add(mapping.mapping_id)
            self._last_published[mapping.mapping_id] = now
            results.append(
                {
                    "mapping_id": mapping.mapping_id,
                    "capability": mapping.capability,
                    "capability_key": mapping.capability_key,
                    "state": payload,
                    "source_entity_id": entity_id,
                }
            )

        return results

    def _should_publish(self, mapping: Mapping, signal: str, now: float) -> bool:
        last = self._last_published.get(mapping.mapping_id, 0.0)
        if mapping.min_interval_seconds and now - last < mapping.min_interval_seconds:
            return False

        threshold = mapping.deadband.get(signal)
        if threshold is not None:
            entity_id = mapping.bindings.get(signal)
            new_value = self._entity_values.get(entity_id or "")
            key = f"{mapping.mapping_id}:{signal}"
            old_value = self._last_values.get(key)
            if isinstance(new_value, (int, float)) and isinstance(old_value, (int, float)):
                if abs(new_value - old_value) < threshold:
                    return False
            self._last_values[key] = new_value

        return True

    def _build_state(self, mapping: Mapping) -> dict | None:
        """
        Assembles the full signal group for a capability.

        Every bound signal is included from cache, not just the one that
        changed: the cloud stores a capability's state as a whole, so emitting
        a partial object would blank out the signals that did not move.
        """
        state: dict[str, Any] = {}
        for signal, entity_id in mapping.bindings.items():
            if entity_id in self._entity_values:
                state[signal] = self._entity_values[entity_id]

        if not state:
            return None
        # Home Assistant's "unavailable" and "unknown" arrive here as None.
        # A device with no value at all is not available, whatever its last
        # reading was: saying otherwise lets the cloud read silence as "closed".
        state.setdefault("available", any(value is not None for value in state.values()))
        return state

    def mapping_for_entity(self, entity_id: str) -> Mapping | None:
        targets = self._by_entity.get(entity_id)
        return targets[0][0] if targets else None

    def get(self, mapping_id: str) -> Mapping | None:
        return self._mappings.get(mapping_id)


# Home Assistant reports everything as a string. These are the conversions that
# matter for the capability model; anything else stays a string rather than
# being coerced into a wrong type.
_TRUE = {"on", "true", "home", "open", "wet", "detected", "unlocked"}
_FALSE = {"off", "false", "not_home", "closed", "dry", "clear", "locked"}


def _coerce(entity_id: str, state: dict) -> Any:
    raw = state.get("state")
    if raw in (None, "unknown", "unavailable"):
        return None

    domain = entity_id.split(".", 1)[0]

    # A lock's semantics are inverted relative to a binary sensor: "locked" is
    # the TRUE case for the `locked` signal.
    if domain == "lock":
        return raw == "locked"
    if domain == "climate":
        attributes = state.get("attributes", {})
        return attributes.get("current_temperature")
    if domain in ("binary_sensor", "switch", "light", "input_boolean"):
        lowered = str(raw).lower()
        if lowered in _TRUE:
            return True
        if lowered in _FALSE:
            return False

    try:
        return float(raw) if "." in str(raw) else int(raw)
    except (TypeError, ValueError):
        return raw
