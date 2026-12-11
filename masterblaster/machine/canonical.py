"""Canonical normalized event shapes (SS4). Ported unchanged from MasterBlaster 1.x common/canonical.py @ 568a6d1.

All vendor-specific parsing happens in worker/adapters/*. Everything downstream of an
adapter -- normalization, aggregation, the API -- deals only in these shapes and must
never know which EDR or IdP produced a record.

These are transient, in-memory objects. They are never written to the database as-is:
SS12 is explicit that there is no raw event storage. The aggregator folds them into facts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class LogonType(IntEnum):
    """Windows logon type codes, used directly as bit-shift amounts in the logon_types
    bitmask fact column (SS5)."""

    INTERACTIVE = 2
    NETWORK = 3
    BATCH = 4
    SERVICE = 5
    UNLOCK = 7
    NETWORK_CLEARTEXT = 8
    NEW_CREDENTIALS = 9
    REMOTE_INTERACTIVE = 10
    CACHED_INTERACTIVE = 11
    CACHED_REMOTE_INTERACTIVE = 12
    CACHED_UNLOCK = 13

    @property
    def bit(self) -> int:
        return 1 << int(self)


LOGON_TYPE_IMPLIES_CACHED_CREDENTIAL = {
    LogonType.INTERACTIVE,
    LogonType.REMOTE_INTERACTIVE,
    LogonType.CACHED_INTERACTIVE,
    LogonType.CACHED_REMOTE_INTERACTIVE,
    LogonType.UNLOCK,
    LogonType.CACHED_UNLOCK,
}


def decode_logon_types(bits: int) -> list[str]:
    """SS6: logon type changes what "access" means and must be visible -- network
    logons (type 3) largely don't imply cached credential material, interactive and
    RemoteInteractive do."""
    return [lt.name for lt in LogonType if bits & lt.bit]


def logon_types_imply_cached_credential(bits: int) -> bool:
    return any(bits & lt.bit for lt in LOGON_TYPE_IMPLIES_CACHED_CREDENTIAL)


@dataclass
class ProcessEvent:
    host_id: str
    hostname: str
    image_path: str
    parent_path: str | None  # None => sensor didn't report it (SS4 fidelity gap)
    command_line: str | None
    user: str | None
    hash: str | None
    timestamp: datetime
    os: str | None = None
    account: str | None = None  # MasterBlaster 2.0: the (domain) account that ran it; links host <-> account
    count: int = 1  # MasterBlaster 2.0: events this stands for (a summary row); 0 = state only
    first_seen: datetime | None = None  # MasterBlaster 2.0: earliest of those events (summary rows)


@dataclass
class NetConnEvent:
    host_id: str
    hostname: str
    local_addr: str
    local_port: int
    remote_addr: str
    remote_port: int
    direction: str  # 'inbound' | 'outbound'
    owning_process: str | None
    timestamp: datetime
    os: str | None = None
    count: int = 1  # MasterBlaster 2.0: events this stands for (a summary row); 0 = state only
    first_seen: datetime | None = None  # MasterBlaster 2.0: earliest of those events (summary rows)


@dataclass
class AuthEvent:
    account: str
    dest_host_id: str
    dest_hostname: str
    source_host_id: str | None  # None when the sensor didn't attribute a source host
    logon_type: LogonType | None
    result: str  # 'success' | 'failure'
    timestamp: datetime
    count: int = 1  # MasterBlaster 2.0: events this stands for (a summary row); 0 = state only
    first_seen: datetime | None = None  # MasterBlaster 2.0: earliest of those events (summary rows)


@dataclass
class SignInEvent:
    """Entra / Google Workspace interactive & non-interactive sign-ins."""

    identity_alias: str  # UPN, email, or SAM depending on source -- resolved downstream
    identity_alias_type: str  # 'upn' | 'email'
    platform: str  # e.g. 'entra_id', 'google_workspace'
    stream: str  # 'interactive' | 'non_interactive' | 'service_principal' | 'managed_identity'
    timestamp: datetime
    ip_address: str | None
    asn: str | None
    asn_type: str | None
    country: str | None
    user_agent: str | None
    client_app_type: str | None
    app_id: str | None
    app_name: str | None
    device_id: str | None
    mfa_satisfied: bool | None
    mfa_method: str | None
    mfa_fresh_challenge: bool | None
    conditional_access_applied: bool | None
    is_legacy_auth: bool = False
    device_name: str | None = None  # MasterBlaster 2.0: the device signed in from (links host <-> account)
    display_name: str | None = None  # MasterBlaster 2.0: the person's name as the identity provider has it
    count: int = 1  # MasterBlaster 2.0: events this stands for (a summary row); 0 = state only
    first_seen: datetime | None = None  # MasterBlaster 2.0: earliest of those events (summary rows)


@dataclass
class AuthMethodEvent:
    identity_alias: str
    identity_alias_type: str
    method: str
    strength: str  # 'phishing_resistant' | 'adequate' | 'weak'
    timestamp: datetime


@dataclass
class RoleAssignmentEvent:
    """SS3 lists 'assigned roles' as in-customer identity context -- deliberately just
    privileged-role and PIM-eligibility flags, not full entitled-access expansion
    (that's the out-of-customer cut in SS3)."""

    identity_alias: str
    identity_alias_type: str
    role_name: str
    assignment_type: str  # 'active' | 'eligible'
    timestamp: datetime


@dataclass
class OAuthGrantEvent:
    app_id: str
    sp_id: str
    scopes: list[str] = field(default_factory=list)
    consent_type: str | None = None
    granted_by: str | None = None
    timestamp: datetime | None = None


@dataclass
class RiskEvent:
    """An identity-protection risk detection (2.0; Entra ID Protection ``UserRiskEvents``)."""
    identity_alias: str
    risk_type: str                     # e.g. impossibleTravel, unfamiliarFeatures, leakedCredentials
    timestamp: datetime
    level: str | None = None           # low | medium | high | none
    state: str | None = None           # atRisk | confirmedCompromised | remediated | dismissed | confirmedSafe ...
    detail: str | None = None
    timing: str | None = None          # realtime | offline
    ip_address: str | None = None
    country: str | None = None
    count: int = 1
    first_seen: datetime | None = None


@dataclass
class GroupChangeEvent:
    """An identity added to / removed from a group (2.0; directory audit logs, e.g. Office 365)."""
    identity_alias: str
    identity_alias_type: str
    change: str                        # added | removed
    timestamp: datetime
    group_id: str | None = None
    group_name: str | None = None
    actor: str | None = None
    count: int = 1                     # a grouped summary row stands for this many changes
    first_seen: datetime | None = None


@dataclass
class AccountChangeEvent:
    """An account created / deleted / updated / enabled / disabled, or its password changed or reset (2.0)."""
    identity_alias: str
    identity_alias_type: str
    change: str
    timestamp: datetime
    properties: list[str] = field(default_factory=list)      # names only
    account_enabled: bool | None = None
    actor: str | None = None


@dataclass
class NormalizedBatch:
    """What an adapter hands off to the aggregator after one pull."""

    process_events: list[ProcessEvent] = field(default_factory=list)
    netconn_events: list[NetConnEvent] = field(default_factory=list)
    auth_events: list[AuthEvent] = field(default_factory=list)
    signin_events: list[SignInEvent] = field(default_factory=list)
    authmethod_events: list[AuthMethodEvent] = field(default_factory=list)
    oauth_grant_events: list[OAuthGrantEvent] = field(default_factory=list)
    role_events: list[RoleAssignmentEvent] = field(default_factory=list)
    risk_events: list[RiskEvent] = field(default_factory=list)
    group_change_events: list[GroupChangeEvent] = field(default_factory=list)
    account_change_events: list[AccountChangeEvent] = field(default_factory=list)
