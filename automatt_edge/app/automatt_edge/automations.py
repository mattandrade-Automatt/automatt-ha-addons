"""
Home Assistant automations, as the portal sees them.

Automations are written and run in Home Assistant; AutoMatt never runs one of
its own. The portal is a window onto them: which exist, whether each is on,
when it last ran, and in plain terms what sets it off and what it does. The
one thing it can change is the on/off switch, which is HA's own
automation.turn_on / turn_off.

This module only turns HA's state and configuration into that summary. It is
pure, so it is tested without a Home Assistant.
"""

from __future__ import annotations

from typing import Any

DOMAIN = "automation"

# Bounds, so one enormous automation cannot make the report too large for the
# broker. The portal shows a summary, not the full configuration.
MAX_PARTS = 12
MAX_ENTITIES = 12
MAX_DETAIL = 120


def is_automation(entity_id: str) -> bool:
    return entity_id.startswith(DOMAIN + ".")


def summarize(state: dict, config: dict | None) -> dict:
    """One automation: its switch, its last run, and what it watches and does."""
    attributes = state.get("attributes") or {}
    value = state.get("state")
    summary: dict[str, Any] = {
        "entity_id": state["entity_id"],
        "name": str(attributes.get("friendly_name") or state["entity_id"])[:200],
        "enabled": value == "on",
        # unavailable: HA could not load it (a YAML error, a missing
        # integration). Shown as such rather than as "off".
        "available": value in ("on", "off"),
        "last_triggered": attributes.get("last_triggered") or None,
    }
    if attributes.get("mode"):
        summary["mode"] = str(attributes["mode"])[:40]
    if config:
        if config.get("description"):
            summary["description"] = str(config["description"])[:500]
        summary["triggers"] = [_trigger(t) for t in _listed(config, "triggers", "trigger")][:MAX_PARTS]
        summary["conditions"] = [_condition(c) for c in _listed(config, "conditions", "condition")][:MAX_PARTS]
        actions: list[dict] = []
        _collect_actions(_listed(config, "actions", "action"), actions)
        summary["actions"] = actions[:MAX_PARTS * 2]
    return summary


def _listed(config: dict, key: str, legacy: str) -> list[dict]:
    """HA renamed trigger/condition/action to plurals in 2024.10; both exist in the wild."""
    value = config.get(key, config.get(legacy))
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    return [item for item in items if isinstance(item, dict)]


def _entities(*values: Any) -> list[str]:
    found: list[str] = []
    for value in values:
        if isinstance(value, str):
            items = [value]
        elif isinstance(value, list):
            items = [v for v in value if isinstance(v, str)]
        else:
            continue
        for item in items:
            # Comma-separated strings are valid HA syntax too.
            for entity in item.split(","):
                entity = entity.strip()
                if "." in entity and entity not in found:
                    found.append(entity)
    return found[:MAX_ENTITIES]


def _text(value: Any) -> str | None:
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, dict):
        # A duration: {"minutes": 10} -> "10 minutes"
        parts = [f"{v} {k}" for k, v in value.items() if v]
        return ", ".join(parts)[:MAX_DETAIL] or None
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)[:MAX_DETAIL]
    return str(value)[:MAX_DETAIL]


def _detail(**pairs: Any) -> str | None:
    words = [f"{key} {text}" for key, value in pairs.items() if (text := _text(value))]
    return "; ".join(words)[:MAX_DETAIL] or None


def _trigger(trigger: dict) -> dict:
    kind = str(trigger.get("trigger") or trigger.get("platform") or "unknown")[:40]
    part: dict[str, Any] = {"kind": kind, "entities": _entities(trigger.get("entity_id"))}
    if kind == "state":
        detail = _detail(**{"from": trigger.get("from"), "to": trigger.get("to"), "for": trigger.get("for")})
    elif kind == "numeric_state":
        detail = _detail(above=trigger.get("above"), below=trigger.get("below"), **{"for": trigger.get("for")})
    elif kind == "time":
        at = trigger.get("at")
        part["entities"] = _entities(at) if isinstance(at, str) and "." in at else []
        detail = _detail(at=at if not part["entities"] else None)
    elif kind == "time_pattern":
        detail = _detail(hours=trigger.get("hours"), minutes=trigger.get("minutes"), seconds=trigger.get("seconds"))
    elif kind == "sun":
        detail = _detail(at=trigger.get("event"), offset=trigger.get("offset"))
    elif kind == "device":
        detail = _detail(type=trigger.get("type"), domain=trigger.get("domain"))
    elif kind == "zone":
        part["entities"] = _entities(trigger.get("entity_id"), trigger.get("zone"))
        detail = _detail(event=trigger.get("event"))
    elif kind == "event":
        detail = _detail(event=trigger.get("event_type"))
    else:
        detail = None
    if detail:
        part["detail"] = detail
    return part


def _condition(condition: dict) -> dict:
    kind = str(condition.get("condition") or "unknown")[:40]
    part: dict[str, Any] = {"kind": kind, "entities": _entities(condition.get("entity_id"))}
    if kind == "state":
        detail = _detail(**{"is": condition.get("state"), "for": condition.get("for")})
    elif kind == "numeric_state":
        detail = _detail(above=condition.get("above"), below=condition.get("below"))
    elif kind == "time":
        detail = _detail(after=condition.get("after"), before=condition.get("before"), weekday=condition.get("weekday"))
    elif kind in ("and", "or", "not"):
        nested = condition.get("conditions") or []
        detail = f"{len(nested)} conditions" if isinstance(nested, list) else None
    else:
        detail = None
    if detail:
        part["detail"] = detail
    return part


def _collect_actions(actions: list[dict], out: list[dict]) -> None:
    """Service calls, including those inside choose / if / repeat / parallel blocks."""
    for action in actions:
        if len(out) >= MAX_PARTS * 2:
            return
        service = action.get("action") or action.get("service")
        if isinstance(service, str) and "." in service:
            target = action.get("target") if isinstance(action.get("target"), dict) else {}
            data = action.get("data") if isinstance(action.get("data"), dict) else {}
            part: dict[str, Any] = {
                "service": service[:80],
                "entities": _entities(action.get("entity_id"), target.get("entity_id"), data.get("entity_id")),
            }
            detail = _service_detail(data)
            if detail:
                part["detail"] = detail
            out.append(part)
        elif action.get("delay") is not None:
            out.append({"service": "delay", "entities": [], "detail": _text(action["delay"])})
        elif action.get("type") and action.get("device_id"):
            # A device action from the visual editor.
            out.append({
                "service": f"{action.get('domain', 'device')}.{action['type']}"[:80],
                "entities": _entities(action.get("entity_id")),
            })
        for key in ("sequence", "then", "else", "default", "parallel"):
            nested = action.get(key)
            if isinstance(nested, dict):
                nested = [nested]
            if isinstance(nested, list):
                _collect_actions([n for n in nested if isinstance(n, dict)], out)
        choose = action.get("choose")
        if isinstance(choose, dict):
            choose = [choose]
        if isinstance(choose, list):
            for option in choose:
                if isinstance(option, dict):
                    _collect_actions(_listed(option, "sequence", "sequence"), out)
        repeat = action.get("repeat")
        if isinstance(repeat, dict):
            _collect_actions(_listed(repeat, "sequence", "sequence"), out)


def _service_detail(data: dict) -> str | None:
    """The values that say what the call does: a temperature, a mode, a brightness."""
    interesting = {
        "temperature": "to",
        "target_temp_high": "high",
        "target_temp_low": "low",
        "hvac_mode": "mode",
        "preset_mode": "preset",
        "brightness_pct": "brightness %",
        "message": "message",
        "title": "title",
    }
    return _detail(**{label: data.get(key) for key, label in interesting.items() if key in data})
