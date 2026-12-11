"""The canonical schema: identity records (masterblaster/schema/identity.yml), host / endpoint records
(host.yml) and the SIEM's alerts (alert.yml), loaded as one. Loading, validation, internal record keys.

Public names are what mappings fill and what sources may post; ``to_internal`` turns a public record into the record
shape the collector and aggregator consume (docs/IDENTITY_SCHEMA.md, docs/HOST_SCHEMA.md, docs/ALERT_SCHEMA.md).
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from functools import cache
from importlib import resources
from typing import Any

import yaml

from .countries import ISO_CODES

RECORD_TYPE = {"sign_in": "signin", "auth_method": "auth_method", "risk": "risk",          # internal record "type"
               "group_membership": "group_change", "app_consent": "app_consent",
               "account_change": "account_change",
               "process": "process", "network_connection": "netconn", "logon": "auth",   # host.yml (1.x names)
               "alert": "alert", "alert_asset": "alert_asset"}                             # alert.yml

# 1.x common/resolve.py classify_identity_alias (records keep the alias type 1.x assigned)
_SID_RE = re.compile(r"(?i)^S-\d(-\d+){2,}$")
_ENTRA_OBJECT_ID_RE = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def classify_identity(value: str) -> str:
    v = value.strip()
    if _SID_RE.match(v):
        return "sid"
    if _ENTRA_OBJECT_ID_RE.match(v):
        return "entra_object_id"
    if _EMAIL_RE.match(v):
        return "email"
    return "sam"


# one schema: identity, host (endpoint), SIEM alerts, directory posture. The file stem is the records' namespace.
SCHEMA_FILES = ("identity.yml", "host.yml", "alert.yml", "posture.yml")
IDENTITY_STREAMS = ("sign_in", "directory_change")


@cache
def schema() -> dict[str, Any]:
    out: dict[str, Any] = {"records": {}}
    for name in SCHEMA_FILES:
        doc = yaml.safe_load(resources.files("masterblaster.schema").joinpath(name).read_text(encoding="utf-8"))
        for key, value in doc.items():
            if key == "records":
                clash = set(out["records"]) & set(value)
                if clash:
                    raise ValueError(f"record kinds defined twice: {sorted(clash)}")
                for rec in value.values():
                    rec["namespace"] = name.removesuffix(".yml")
                out["records"].update(value)
            elif key != "version":
                out[key] = value
    return out


def namespace(kind: str) -> str:
    """identity | host | alert | posture: which part of the schema (and which posted-field prefix,
    masterblaster.<namespace>.*) a record kind belongs to."""
    return schema()["records"][kind]["namespace"]


def kinds() -> list[str]:
    return list(schema()["records"])


def fields(kind: str) -> dict[str, dict[str, Any]]:
    return schema()["records"][kind]["fields"]


def allowed(kind: str, name: str) -> list[str] | None:
    spec = fields(kind)[name]
    if "values" in spec:
        return list(spec["values"])
    if "values_from" in spec:
        return list(schema()[spec["values_from"]])
    return None


def collect(kind: str) -> str:
    """summary: grouped and counted by the SIEM; events: read one by one (change logs)."""
    return schema()["records"][kind].get("collect", "summary")


def stream(kind: str) -> str:
    """The canonical stream that collects this kind by default (identity kinds: sign_in, or directory_change for
    change logs; host kinds name theirs)."""
    rec = schema()["records"][kind]
    return rec.get("stream") or ("directory_change" if collect(kind) == "events" else "sign_in")


def yields_to(kind: str) -> tuple[str, ...]:
    """Kinds that win over this one: an event a source maps to one of them is not also read as this kind by a
    generic (fallback) source."""
    return tuple(schema()["records"][kind].get("yields_to", ()))


def is_identity(kind: str) -> bool:
    return "identity" in fields(kind)


def role(kind: str, name: str) -> str:
    return fields(kind)[name].get("role", "detail")


def internal_key(kind: str, name: str) -> str:
    return fields(kind)[name].get("internal", name)


def validate(kind: str, rec: dict[str, Any]) -> list[str]:
    """Problems with a PUBLIC record (empty list = valid). Null is always allowed for optional fields."""
    if kind not in schema()["records"]:
        return [f"unknown record kind {kind!r}"]
    spec, errors = fields(kind), []
    for name in rec:
        if name not in spec:
            errors.append(f"{kind}.{name}: not in the schema")
    for name, f in spec.items():
        value = rec.get(name)
        if value is None or value == "":
            if f.get("required"):
                errors.append(f"{kind}.{name}: required")
            continue
        t = f.get("type")
        ok = True
        if t == "bool":
            ok = isinstance(value, bool)
        elif t == "int":
            lo, hi = f.get("range", (value, value)) if isinstance(value, int) else (0, 0)
            ok = (isinstance(value, int) and not isinstance(value, bool) and value in (f.get("values") or [value])
                  and lo <= value <= hi)
        elif t == "list":
            ok = isinstance(value, list) and all(isinstance(x, str) for x in value)
        elif t == "timestamp":
            try:
                datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except ValueError:
                ok = False
        elif t == "ip":
            try:
                ipaddress.ip_address(str(value))
            except ValueError:
                ok = False
        elif t == "country":
            ok = str(value) in ISO_CODES
        elif t == "enum":
            ok = str(value) in (allowed(kind, name) or [])
        if not ok:
            errors.append(f"{kind}.{name}: {value!r} is not a valid {t}")
    return errors


def to_internal(kind: str, rec: dict[str, Any]) -> dict[str, Any]:
    """PUBLIC record -> the collector's record (``type`` + internal keys). identity_type is derived when missing."""
    out: dict[str, Any] = {"type": RECORD_TYPE[kind]}
    for name, value in rec.items():
        if value is not None and value != "":          # unknown stays absent: consumers read defaults with .get
            out[internal_key(kind, name)] = value
    if "identity_type" in fields(kind) and not rec.get("identity_type") and rec.get("identity"):
        out[internal_key(kind, "identity_type")] = classify_identity(str(rec["identity"]))
    return out
