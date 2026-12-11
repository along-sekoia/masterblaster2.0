# ruff: noqa: E501  (1.x reference kept byte-for-byte apart from imports)
"""TEST-ONLY reference: MasterBlaster 1.x worker/adapters/sekoia_common.py @ 568a6d1, unchanged except imports.
Used to prove the 2.0 Sekoia mapping (connectors/sekoia/telemetry.py) yields the same events. Never imported by the app.
"""
from __future__ import annotations

import logging
from datetime import UTC, datetime

from masterblaster.connectors.sekoia.telemetry import classify_identity_alias  # 1.x common/resolve.py, copied
from masterblaster.machine.canonical import (
    AuthEvent,
    AuthMethodEvent,
    LogonType,
    NetConnEvent,
    NormalizedBatch,
    ProcessEvent,
    SignInEvent,
)

logger = logging.getLogger(__name__)

# Real Azure Monitor diagnostic-setting category names for Entra ID sign-in logs --
# not Sekoia-specific, this is how Azure itself names these streams. The dedicated
# Entra intake preserves the raw category under azuread.category.
STREAM_CATEGORY = {
    "interactive": "SignInLogs",
    "non_interactive": "NonInteractiveUserSignInLogs",
    "service_principal": "ServicePrincipalSignInLogs",
    "managed_identity": "ManagedIdentitySignInLogs",
}

_LEGACY_AUTH_PROTOCOLS = {"ropc"}

# Microsoft Defender's DeviceLogonEvents table (event.dataset:"device_logon_events")
# reports LogonType as Windows' own friendly string name, not the numeric code raw
# Security-Auditing events use -- confirmed live ("LogonType": "Interactive").
# Keyed by the string lowercased with underscores/spaces stripped, matched against
# LogonType's own member names normalized the same way, so both sides stay in sync.
_LOGON_TYPE_BY_NAME = {lt.name.replace("_", "").lower(): lt for lt in LogonType}

# CrowdStrike's own convention for NetworkConnectIP4/6 ConnectionDirection.
_CROWDSTRIKE_DIRECTION = {0: "inbound", 1: "outbound"}


def _parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _timestamp(record: dict) -> datetime:
    raw = record.get("timestamp") or record.get("@timestamp")
    return _parse_ts(raw)


def _get(record: dict, key: str, default=None):
    """Flat lookup -- keys in a real event ARE dotted strings, not a nested path to
    traverse. Kept as a named helper (rather than bare .get()) so the many call sites
    below read the same way and the flat-vs-nested distinction stays documented."""
    return record.get(key, default)


def _category_is(record: dict, category: str) -> bool:
    """event.category is a plain string on live records (not the array the docs'
    illustrative sample shows) -- handle both defensively."""
    val = record.get("event.category")
    if val is None:
        return False
    if isinstance(val, list):
        return category in val
    return val == category


def _host_id_and_hostname(record: dict) -> tuple[str, str]:
    """host.id (present directly on both Defender and CrowdStrike records) is the
    best host_id equivalent; agent.id and crowdstrike.host_id are the same value in
    practice but kept as fallbacks for intakes that only populate one."""
    hostname = _get(record, "host.name") or _get(record, "log.hostname") or "unknown-host"
    host_id = (
        _get(record, "host.id")
        or _get(record, "agent.id")
        or _get(record, "crowdstrike.host_id")
        or hostname
    )
    return host_id, hostname


def is_process_event(record: dict) -> bool:
    return _category_is(record, "process")


def is_network_event(record: dict) -> bool:
    return _category_is(record, "network")


def is_azuread_signin(record: dict) -> bool:
    return _get(record, "azuread.category") is not None


def is_office365_signin(record: dict) -> bool:
    """No azuread.* intake, but shaped like an Office 365 / Entra sign-in audit
    record -- confirmed live shape (service.name=AzureActiveDirectory,
    office365.record_type present) rather than documented."""
    return _get(record, "office365.record_type") is not None and (
        _get(record, "service.name") == "AzureActiveDirectory" or _get(record, "office365.auth.request_type") is not None
    )


def is_local_auth_event(record: dict) -> bool:
    return (
        _category_is(record, "authentication")
        and not is_azuread_signin(record)
        and not is_office365_signin(record)
    )


def has_process_fields(record: dict) -> bool:
    """True for any record carrying process context, regardless of event.category --
    covers CrowdStrike detections/Vertex events that don't set event.category at all."""
    return _get(record, "process.name") is not None or _get(record, "process.executable") is not None


def has_crowdstrike_network_fields(record: dict) -> bool:
    return _get(record, "crowdstrike.network_accesses.LocalAddress") is not None


def map_process_record(batch: NormalizedBatch, record: dict) -> datetime:
    ts = _timestamp(record)
    host_id, hostname = _host_id_and_hostname(record)

    executable = _get(record, "process.executable") or _get(record, "process.name")
    parent_executable = _get(record, "process.parent.executable") or _get(record, "process.parent.name")

    batch.process_events.append(
        ProcessEvent(
            host_id=host_id,
            hostname=hostname,
            image_path=executable or "unknown",
            parent_path=parent_executable,
            command_line=_get(record, "process.command_line"),
            user=_get(record, "user.name"),
            hash=_get(record, "process.hash.sha256") or _get(record, "file.hash.sha256"),
            timestamp=ts,
            os=_get(record, "host.os.type"),
        )
    )
    return ts


def map_netconn_record(batch: NormalizedBatch, record: dict) -> datetime:
    """Two shapes confirmed live: standard ECS source.*/destination.* fields, and
    CrowdStrike's embedded crowdstrike.network_accesses.* fields on a detection
    record. Skips the record (rather than guessing) if neither is fully present."""
    ts = _timestamp(record)
    host_id, hostname = _host_id_and_hostname(record)

    if has_crowdstrike_network_fields(record):
        local_addr = _get(record, "crowdstrike.network_accesses.LocalAddress")
        local_port = _get(record, "crowdstrike.network_accesses.LocalPort")
        remote_addr = _get(record, "crowdstrike.network_accesses.RemoteAddress")
        remote_port = _get(record, "crowdstrike.network_accesses.RemotePort")
        direction = _CROWDSTRIKE_DIRECTION.get(_get(record, "crowdstrike.network_accesses.ConnectionDirection"), "inbound")
        owning_process = _get(record, "process.name")
    else:
        local_addr = _get(record, "source.ip") or _get(record, "server.ip")
        local_port = _get(record, "source.port") or _get(record, "server.port")
        remote_addr = _get(record, "destination.ip") or _get(record, "client.ip")
        remote_port = _get(record, "destination.port") or _get(record, "client.port")
        direction = _get(record, "network.direction") or "inbound"
        owning_process = _get(record, "process.name")

    if local_addr is None or local_port is None or remote_addr is None or remote_port is None:
        logger.debug("skipping network event missing addr/port fields")
        return ts

    batch.netconn_events.append(
        NetConnEvent(
            host_id=host_id,
            hostname=hostname,
            local_addr=str(local_addr),
            local_port=int(local_port),
            remote_addr=str(remote_addr),
            remote_port=int(remote_port),
            direction=direction,
            owning_process=owning_process,
            timestamp=ts,
            os=_get(record, "host.os.type"),
        )
    )
    return ts


def map_local_auth_record(batch: NormalizedBatch, record: dict) -> datetime:
    """Windows-style host logon events. Two confirmed live shapes: raw
    Security-Auditing 4624/4625 (user.target.name/domain, numeric
    action.properties.LogonType -- matches the docs' windows_auth.json sample), and
    Microsoft Defender's DeviceLogonEvents table (event.dataset:"device_logon_events",
    user.target.name present but domain only at user.domain, LogonType as a Windows
    friendly-name string like "Interactive" rather than a numeric code)."""
    ts = _timestamp(record)
    dest_host_id, dest_hostname = _host_id_and_hostname(record)

    outcome = _get(record, "event.outcome", "success")
    account = _get(record, "user.target.name")
    domain = _get(record, "user.target.domain") or _get(record, "user.domain")
    if account and domain and domain not in ("-", ""):
        account = f"{domain}\\{account}"

    logon_type_raw = _get(record, "action.properties.LogonType")
    logon_type = None
    if logon_type_raw:
        raw = str(logon_type_raw)
        if raw.isdigit():
            try:
                logon_type = LogonType(int(raw))
            except ValueError:
                logon_type = None
        else:
            # Defender's DeviceLogonEvents shape: "Interactive", "NetworkCleartext", etc.
            logon_type = _LOGON_TYPE_BY_NAME.get(raw.replace("_", "").replace(" ", "").lower())

    workstation = _get(record, "action.properties.WorkstationName")
    source_host_id = workstation if workstation and workstation not in ("-", "") else None

    if not account:
        logger.debug("skipping auth event with no user.target.name")
        return ts

    batch.auth_events.append(
        AuthEvent(
            account=account,
            dest_host_id=dest_host_id,
            dest_hostname=dest_hostname,
            source_host_id=source_host_id,
            logon_type=logon_type,
            result="success" if outcome == "success" else "failure",
            timestamp=ts,
        )
    )
    return ts


def map_signin_record(batch: NormalizedBatch, record: dict, stream: str) -> datetime:
    """Entra ID sign-ins via the dedicated Azure-Event-Hub intake (azuread.*
    fields) -- confirmed against the docs' sign-in_activity.json sample."""
    ts = _timestamp(record)

    alias = _get(record, "user.email") or _get(record, "user.id")
    if not alias:
        logger.debug("skipping sign-in event with no user identity")
        return ts
    alias_type = classify_identity_alias(alias)

    auth_details = _get(record, "azuread.authenticationDetails") or []
    mfa_requirement = _get(record, "azuread.properties.authenticationRequirement")

    mfa_method = None
    mfa_fresh_challenge = None
    mfa_satisfied = mfa_requirement == "multiFactorAuthentication"
    for step in auth_details:
        if not step.get("succeeded"):
            continue
        method = step.get("authenticationMethod") or ""
        detail = (step.get("authenticationStepResultDetail") or "").lower()
        requirement = step.get("authenticationStepRequirement") or ""
        if requirement and requirement != "Primary authentication":
            mfa_satisfied = True
        mfa_method = method or mfa_method
        mfa_fresh_challenge = "claim in the token" not in detail and "previously satisfied" not in method.lower()

    conditional_access_raw = _get(record, "azuread.properties.conditionalAccessStatus")
    conditional_access_applied = {"success": True, "failure": False, "notApplied": False}.get(conditional_access_raw)

    protocol = _get(record, "azuread.properties.authenticationProtocol")

    batch.signin_events.append(
        SignInEvent(
            identity_alias=alias,
            identity_alias_type=alias_type,
            platform="entra_id",
            stream=stream,
            timestamp=ts,
            ip_address=_get(record, "source.ip"),
            asn=None,
            asn_type=None,
            country=_get(record, "source.geo.country_iso_code") or _get(record, "source.geo.country_name"),
            user_agent=_get(record, "user_agent.original"),
            client_app_type=protocol,
            app_id=_get(record, "azuread.properties.appId"),
            app_name=_get(record, "azuread.properties.appDisplayName"),
            device_id=None,
            mfa_satisfied=mfa_satisfied,
            mfa_method=mfa_method,
            mfa_fresh_challenge=mfa_fresh_challenge,
            conditional_access_applied=conditional_access_applied,
            is_legacy_auth=protocol in _LEGACY_AUTH_PROTOCOLS,
        )
    )

    if mfa_method:
        batch.authmethod_events.append(
            AuthMethodEvent(
                identity_alias=alias,
                identity_alias_type=alias_type,
                method=mfa_method,
                strength="adequate",
                timestamp=ts,
            )
        )

    return ts


def map_office365_signin_record(batch: NormalizedBatch, record: dict, stream: str) -> datetime:
    """Entra/O365 sign-ins ingested via the generic Office 365 audit intake
    (office365.*/service.name=AzureActiveDirectory) -- confirmed live against a real
    tenant, not documented on docs.sekoia.com. No authenticationRequirement /
    authenticationDetails equivalent is available in this shape, so MFA
    satisfied/fresh-challenge are left unknown (None) rather than guessed -- this
    intake genuinely carries less identity-security detail than the dedicated one.
    """
    ts = _timestamp(record)

    alias = _get(record, "user.email") or _get(record, "user.id") or _get(record, "user.name")
    if not alias:
        logger.debug("skipping o365 sign-in event with no user identity")
        return ts
    alias_type = classify_identity_alias(alias)

    batch.signin_events.append(
        SignInEvent(
            identity_alias=alias,
            identity_alias_type=alias_type,
            platform="entra_id",
            stream=stream,
            timestamp=ts,
            ip_address=_get(record, "source.ip"),
            asn=None,
            asn_type=None,
            country=_get(record, "source.geo.country_iso_code"),
            user_agent=_get(record, "user_agent.original"),
            client_app_type=_get(record, "office365.context.client.name"),
            app_id=_get(record, "office365.context.client.id"),
            app_name=_get(record, "office365.context.client.name"),
            device_id=None,
            mfa_satisfied=None,
            mfa_method=None,
            mfa_fresh_challenge=None,
            conditional_access_applied=None,
            is_legacy_auth=False,
        )
    )
    return ts
