"""Elastic telemetry <-> MasterBlaster canonical telemetry records (docs/TELEMETRY.md).

``to_record`` reads documents shaped like Elastic's own integrations (ECS: Elastic Defend / Windows Security for
endpoint data, the Azure integration's ``azure.signinlogs`` for Entra sign-ins). Facts ECS has no field for (MFA
freshness, ASN type, sign-in stream for non-Azure sources, the EDR agent id of a logon's source) are read from the
``masterblaster.telemetry`` extension when present. ``to_document`` is the exact inverse, used by the demo loader;
tests assert the round trip is lossless.
"""
from __future__ import annotations

import re
from typing import Any

from masterblaster.connectors.base import CanonicalStream

SIGNIN_CATEGORY = {"interactive": "SignInLogs", "non_interactive": "NonInteractiveUserSignInLogs",
                   "service_principal": "ServicePrincipalSignInLogs", "managed_identity": "ManagedIdentitySignInLogs"}
SIGNIN_STREAM = {v: k for k, v in SIGNIN_CATEGORY.items()}
_ASN = re.compile(r"^AS(\d+)$", re.I)
_EXT_SIGNIN = ("platform", "asn_type", "mfa_satisfied", "mfa_method", "mfa_strength", "mfa_fresh_challenge",
               "conditional_access_applied", "is_legacy_auth")


def _get(doc: dict, path: str, default=None):
    node: Any = doc
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def _first(value):
    return value[0] if isinstance(value, list) and value else value


def _set(doc: dict, path: str, value) -> None:
    if value is None:
        return
    node = doc
    parts = path.split(".")
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


# --- queries -------------------------------------------------------------------------------------------------------


def stream_filter(stream: CanonicalStream) -> list[dict]:
    if stream == CanonicalStream.PROCESS_START:
        return [{"term": {"event.category": "process"}}, {"term": {"event.type": "start"}}]
    if stream == CanonicalStream.NETWORK_CONNECTION:
        return [{"term": {"event.category": "network"}}, {"exists": {"field": "network.direction"}}]
    if stream == CanonicalStream.AUTHENTICATION:
        return [{"term": {"event.category": "authentication"}}, {"exists": {"field": "host.name"}},
                {"bool": {"must_not": {"term": {"event.dataset": "azure.signinlogs"}}}}]
    if stream == CanonicalStream.SIGN_IN:
        return [{"term": {"event.dataset": "azure.signinlogs"}}]
    raise NotImplementedError(f"Elastic telemetry has no {stream} stream yet")


# --- document -> record --------------------------------------------------------------------------------------------


def _user(doc: dict) -> str | None:
    name, domain = _get(doc, "user.name"), _get(doc, "user.domain")
    if name and domain and "\\" not in name and "@" not in name:
        return f"{domain}\\{name}"
    return name


def _hash(doc: dict) -> str | None:
    for algo in ("sha256", "sha1", "md5"):
        if _get(doc, f"process.hash.{algo}"):
            return _get(doc, f"process.hash.{algo}")
    return None


def to_record(stream: CanonicalStream, doc: dict) -> dict | None:
    """One Elastic document -> one canonical record, or None if it lacks what the stream needs."""
    ts = doc.get("@timestamp")
    host_id = _get(doc, "host.id") or _get(doc, "host.name")
    hostname = _get(doc, "host.name") or host_id
    os = _get(doc, "host.os.full") or _get(doc, "host.os.name")
    if stream == CanonicalStream.PROCESS_START:
        image = _get(doc, "process.executable")
        if not (ts and host_id and image):
            return None
        return {"type": "process", "timestamp": ts, "host_id": host_id, "hostname": hostname, "os": os,
                "image_path": image, "parent_path": _get(doc, "process.parent.executable"),
                "command_line": _get(doc, "process.command_line"), "user": _user(doc), "hash": _hash(doc)}
    if stream == CanonicalStream.NETWORK_CONNECTION:
        inbound = _first(_get(doc, "network.direction")) in ("inbound", "ingress")
        local, remote = ("destination", "source") if inbound else ("source", "destination")
        if not (ts and host_id and _get(doc, f"{local}.port") is not None):
            return None
        return {"type": "netconn", "timestamp": ts, "host_id": host_id, "hostname": hostname, "os": os,
                "local_addr": _get(doc, f"{local}.ip") or _get(doc, f"{local}.address"),
                "local_port": int(_get(doc, f"{local}.port")),
                "remote_addr": _get(doc, f"{remote}.ip") or _get(doc, f"{remote}.address"),
                "remote_port": int(_get(doc, f"{remote}.port") or 0),
                "direction": "inbound" if inbound else "outbound", "owning_process": _get(doc, "process.name")}
    if stream == CanonicalStream.AUTHENTICATION:
        account = _user(doc)
        if not (ts and host_id and account):
            return None
        logon = _get(doc, "winlog.event_data.LogonType") or _get(doc, "winlog.logon.type")
        logon_type = int(logon) if str(logon or "").isdigit() else _LOGON_NAMES.get(str(logon or "").lower())
        source = (_get(doc, "masterblaster.telemetry.source_host_id") or _get(doc, "source.domain")
                  or _get(doc, "source.ip"))
        outcome = _first(_get(doc, "event.outcome")) or "success"
        return {"type": "auth", "timestamp": ts, "account": account, "dest_host_id": host_id,
                "dest_hostname": hostname, "source_host_id": source, "logon_type": logon_type,
                "result": "success" if outcome == "success" else "failure"}
    if stream == CanonicalStream.SIGN_IN:
        props = _get(doc, "azure.signinlogs.properties", {}) or {}
        if props.get("user_principal_name"):
            alias, alias_type = props["user_principal_name"], "upn"
        elif props.get("service_principal_id") or props.get("user_id"):
            alias, alias_type = props.get("service_principal_id") or props.get("user_id"), "entra_object_id"
        else:
            alias, alias_type = _get(doc, "user.email") or _get(doc, "user.name"), "upn"
        if not (ts and alias):
            return None
        ext = _get(doc, "masterblaster.telemetry", {}) or {}
        asn_num = _get(doc, "source.as.number")
        record = {"type": "signin", "timestamp": ts, "identity_alias": alias, "identity_alias_type": alias_type,
                  "platform": ext.get("platform", "entra_id"),
                  "stream": SIGNIN_STREAM.get(_get(doc, "azure.signinlogs.category"),
                                              ext.get("stream", "interactive")),
                  "ip_address": _get(doc, "source.ip"),
                  "asn": f"AS{asn_num}" if asn_num is not None else ext.get("asn"),
                  "country": _get(doc, "source.geo.country_iso_code"),
                  "user_agent": _get(doc, "user_agent.original"), "client_app_type": props.get("client_app_used"),
                  "app_id": props.get("app_id"), "app_name": props.get("app_display_name"),
                  "device_id": _get(props, "device_detail.device_id")}
        record.update({k: ext[k] for k in _EXT_SIGNIN if k in ext})
        return record
    raise NotImplementedError(f"Elastic telemetry has no {stream} stream yet")


_LOGON_NAMES = {"interactive": 2, "network": 3, "batch": 4, "service": 5, "unlock": 7, "networkcleartext": 8,
                "newcredentials": 9, "remoteinteractive": 10, "cachedinteractive": 11}


# --- record -> document (demo loader; exact inverse of to_record) -------------------------------------------------


def to_document(record: dict, customer_key: str, customer_field: str = "organization.id",
                hostnames: dict[str, str] | None = None) -> tuple[CanonicalStream, dict]:
    doc: dict[str, Any] = {"@timestamp": record["timestamp"]}
    _set(doc, customer_field, customer_key)
    kind = record.get("type", "signin")
    if kind in ("process", "netconn"):
        _set(doc, "host.id", record["host_id"])
        _set(doc, "host.name", record["hostname"])
        _set(doc, "host.os.full", record.get("os"))
    if kind == "process":
        doc["event"] = {"kind": "event", "category": ["process"], "type": ["start"],
                        "dataset": "endpoint.events.process"}
        _set(doc, "process.executable", record["image_path"])
        _set(doc, "process.parent.executable", record.get("parent_path") or None)
        _set(doc, "process.command_line", record.get("command_line"))
        _set(doc, "user.name", record.get("user"))
        h = record.get("hash")
        if h:
            _set(doc, f"process.hash.{ {32: 'md5', 40: 'sha1'}.get(len(h), 'sha256') }", h)
        return CanonicalStream.PROCESS_START, doc
    if kind == "netconn":
        inbound = record["direction"] == "inbound"
        doc["event"] = {"kind": "event", "category": ["network"], "type": ["connection"],
                        "dataset": "endpoint.events.network"}
        local, remote = ("destination", "source") if inbound else ("source", "destination")
        _set(doc, "network.direction", "inbound" if inbound else "outbound")
        _set(doc, f"{local}.ip", record["local_addr"])
        _set(doc, f"{local}.port", int(record["local_port"]))
        _set(doc, f"{remote}.ip", record["remote_addr"])
        _set(doc, f"{remote}.port", int(record["remote_port"]))
        _set(doc, "process.name", record.get("owning_process"))
        return CanonicalStream.NETWORK_CONNECTION, doc
    if kind == "auth":
        doc["event"] = {"kind": "event", "category": ["authentication"], "type": ["start"], "code": "4624",
                        "dataset": "system.security", "outcome": record.get("result", "success")}
        _set(doc, "host.id", record["dest_host_id"])
        _set(doc, "host.name", record["dest_hostname"])
        _set(doc, "user.name", record["account"])
        if record.get("logon_type") is not None:
            _set(doc, "winlog.event_data.LogonType", str(record["logon_type"]))
        src = record.get("source_host_id")
        if src:
            _set(doc, "masterblaster.telemetry.source_host_id", src)
            name = (hostnames or {}).get(src)
            _set(doc, "source.domain", name.split(".")[0] if name else None)
        return CanonicalStream.AUTHENTICATION, doc
    # sign-in (Azure integration shape)
    doc["event"] = {"kind": "event", "category": ["authentication"], "dataset": "azure.signinlogs",
                    "outcome": "success"}
    stream = record.get("stream", "interactive")
    _set(doc, "azure.signinlogs.category", SIGNIN_CATEGORY[stream])
    props: dict[str, Any] = {}
    if record.get("identity_alias_type", "upn") == "entra_object_id":
        props["service_principal_id" if stream == "service_principal" else "user_id"] = record["identity_alias"]
    else:
        props["user_principal_name"] = record["identity_alias"]
        _set(doc, "user.email", record["identity_alias"])
    for key, field in (("client_app_type", "client_app_used"), ("app_id", "app_id"), ("app_name", "app_display_name")):
        if record.get(key) is not None:
            props[field] = record[key]
    if record.get("device_id"):
        props["device_detail"] = {"device_id": record["device_id"]}
    props["is_interactive"] = stream == "interactive"
    doc["azure"]["signinlogs"]["properties"] = props
    _set(doc, "source.ip", record.get("ip_address"))
    m = _ASN.match(record.get("asn") or "")
    ext = {k: record[k] for k in _EXT_SIGNIN if k in record}
    if m:
        _set(doc, "source.as.number", int(m.group(1)))
    elif record.get("asn"):
        ext["asn"] = record["asn"]
    _set(doc, "source.geo.country_iso_code", record.get("country"))
    _set(doc, "user_agent.original", record.get("user_agent"))
    doc.setdefault("masterblaster", {})["telemetry"] = ext
    return CanonicalStream.SIGN_IN, doc
