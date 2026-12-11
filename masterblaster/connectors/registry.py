"""Connector registry. Adding a SIEM = implement the interfaces and register the class here (or via an entry point).

Built-in connectors are registered lazily by module path so the core never imports SIEM code it does not use.
Third-party connectors can register through the ``masterblaster.connectors`` entry-point group.
"""
from __future__ import annotations

import importlib
from importlib.metadata import entry_points
from typing import Any

from .base import Connector

_BUILTIN = {
    "fake": "masterblaster.connectors.fake.connector:FakeConnector",
    "sekoia": "masterblaster.connectors.sekoia.connector:SekoiaConnector",
    "elastic": "masterblaster.connectors.elastic.connector:ElasticConnector",
}
_registered: dict[str, type] = {}


def register(siem_type: str, cls: type) -> None:
    _registered[siem_type] = cls


def _load(path: str) -> type:
    module, _, attr = path.partition(":")
    return getattr(importlib.import_module(module), attr)


def _discover() -> dict[str, str | type]:
    found: dict[str, str | type] = dict(_BUILTIN)
    for ep in entry_points(group="masterblaster.connectors"):
        found.setdefault(ep.name, ep.value)
    found.update(_registered)
    return found


def available() -> list[str]:
    return sorted(_discover())


def connector_class(siem_type: str) -> type:
    target = _discover().get(siem_type)
    if target is None:
        raise KeyError(f"Unknown SIEM type '{siem_type}'. Available: {available()}")
    return _load(target) if isinstance(target, str) else target


def create(siem_type: str, settings: dict[str, Any], *, allow_writes: bool = False) -> Connector:
    return connector_class(siem_type)(settings=settings, allow_writes=allow_writes)
