"""Canonical telemetry RECORDS -> canonical events: MasterBlaster 1.x worker/adapters/edr_common.py and
entra_common.py @ 568a6d1, merged and unchanged except imports.

Every TelemetrySource connector returns records in exactly this shape (docs/TELEMETRY.md). Vendor parsing lives in
the connector; nothing downstream of here knows which SIEM, EDR or IdP produced a record.
"""
from __future__ import annotations

import logging
from datetime import UTC, datetime

from .canonical import (
    AuthEvent,
    LogonType,
    NetConnEvent,
    NormalizedBatch,
    OAuthGrantEvent,
    ProcessEvent,
    RoleAssignmentEvent,
    SignInEvent,
)

logger = logging.getLogger(__name__)


def parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt

def append_record(batch: NormalizedBatch, record: dict) -> datetime:
    """Appends `record` (generic EDR export shape, discriminated by `type`) onto `batch`
    and returns its timestamp, so callers can track the max timestamp seen for the
    watermark cursor."""
    ts = parse_ts(record["timestamp"])
    rtype = record.get("type")

    if rtype == "process":
        batch.process_events.append(
            ProcessEvent(
                host_id=record["host_id"],
                hostname=record["hostname"],
                image_path=record["image_path"],
                parent_path=record.get("parent_path") or None,
                command_line=record.get("command_line"),
                user=record.get("user"),
                hash=record.get("hash"),
                timestamp=ts,
                os=record.get("os"),
            )
        )
    elif rtype == "netconn":
        batch.netconn_events.append(
            NetConnEvent(
                host_id=record["host_id"],
                hostname=record["hostname"],
                local_addr=record["local_addr"],
                local_port=int(record["local_port"]),
                remote_addr=record["remote_addr"],
                remote_port=int(record["remote_port"]),
                direction=record["direction"],
                owning_process=record.get("owning_process"),
                timestamp=ts,
                os=record.get("os"),
            )
        )
    elif rtype == "auth":
        logon_type_raw = record.get("logon_type")
        logon_type = LogonType(int(logon_type_raw)) if logon_type_raw is not None else None
        batch.auth_events.append(
            AuthEvent(
                account=record["account"],
                dest_host_id=record["dest_host_id"],
                dest_hostname=record["dest_hostname"],
                source_host_id=record.get("source_host_id"),
                logon_type=logon_type,
                result=record.get("result", "success"),
                timestamp=ts,
            )
        )
    else:
        logger.warning("unknown EDR record type: %s", rtype)

    return ts


def append_signin_record(batch: NormalizedBatch, record: dict) -> datetime:
    """Appends a SignInEvent onto `batch` (2.0: its MFA details are not kept: they stay in the SIEM).
    Returns the sign-in timestamp for watermark tracking."""
    ts = parse_ts(record["timestamp"])

    batch.signin_events.append(
        SignInEvent(
            identity_alias=record["identity_alias"],
            identity_alias_type=record.get("identity_alias_type", "upn"),
            platform=record.get("platform", "entra_id"),
            stream=record.get("stream", "interactive"),
            timestamp=ts,
            ip_address=record.get("ip_address"),
            asn=record.get("asn"),
            asn_type=record.get("asn_type"),
            country=record.get("country"),
            user_agent=record.get("user_agent"),
            client_app_type=record.get("client_app_type"),
            app_id=record.get("app_id"),
            app_name=record.get("app_name"),
            device_id=record.get("device_id"),
            mfa_satisfied=record.get("mfa_satisfied"),
            mfa_method=record.get("mfa_method"),
            mfa_fresh_challenge=record.get("mfa_fresh_challenge"),
            conditional_access_applied=record.get("conditional_access_applied"),
            is_legacy_auth=bool(record.get("is_legacy_auth", False)),
        )
    )

    return ts


def append_role_record(batch: NormalizedBatch, record: dict) -> None:
    batch.role_events.append(
        RoleAssignmentEvent(
            identity_alias=record["identity_alias"],
            identity_alias_type=record.get("identity_alias_type", "upn"),
            role_name=record["role_name"],
            assignment_type=record.get("assignment_type", "active"),
            timestamp=parse_ts(record["timestamp"]) if record.get("timestamp") else datetime.now(UTC),
        )
    )


def append_oauth_grant_record(batch: NormalizedBatch, record: dict) -> None:
    batch.oauth_grant_events.append(
        OAuthGrantEvent(
            app_id=record["app_id"],
            sp_id=record["sp_id"],
            scopes=record.get("scopes", []),
            consent_type=record.get("consent_type"),
            granted_by=record.get("granted_by"),
            timestamp=parse_ts(record["timestamp"]) if record.get("timestamp") else None,
        )
    )
