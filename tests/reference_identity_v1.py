"""REFERENCE ONLY (tests): the hand-written Entra / Office 365 / risk mapping that the identity mappings
(masterblaster/normalization/sources/entra_id.yml, office365.yml) replaced on 2026-11-22. Kept verbatim so tests
prove the mappings produce the same records from the same events (tests/test_identity_mapping.py)."""
from __future__ import annotations

from masterblaster.normalization.schema import classify_identity as classify_identity_alias

STREAM_CATEGORY = {"interactive": "SignInLogs", "non_interactive": "NonInteractiveUserSignInLogs",
                   "service_principal": "ServicePrincipalSignInLogs", "managed_identity": "ManagedIdentitySignInLogs"}
CATEGORY_STREAM = {v: k for k, v in STREAM_CATEGORY.items()}
_LEGACY_AUTH_PROTOCOLS = {"ropc"}
_STEP = "azuread.authenticationDetails."


def _ts(ev: dict) -> str:
    return ev.get("timestamp") or ev.get("@timestamp")


def _auth_steps(ev: dict) -> list[dict]:
    steps = ev.get("azuread.authenticationDetails")
    if isinstance(steps, list):
        return [s for s in steps if isinstance(s, dict)]
    flat = {k[len(_STEP):]: v for k, v in ev.items() if k.startswith(_STEP)}
    return [flat] if flat else []


def is_office365_signin(ev: dict) -> bool:
    return ev.get("office365.record_type") is not None and (
        ev.get("service.name") == "AzureActiveDirectory" or ev.get("office365.auth.request_type") is not None)


def risk_record(ev: dict) -> dict | None:
    alias = ev.get("user.email") or ev.get("user.id")
    kind = ev.get("azuread.properties.riskEventType") or ev.get("event.reason")
    if not alias or not kind:
        return None
    return {"type": "risk", "timestamp": _ts(ev), "identity_alias": alias, "risk_type": kind,
            "level": ev.get("azuread.properties.riskLevel"), "state": ev.get("azuread.properties.riskState"),
            "detail": ev.get("azuread.properties.riskDetail"),
            "timing": ev.get("azuread.properties.detectionTimingType"), "ip_address": ev.get("source.ip"),
            "country": ev.get("source.geo.country_iso_code")}


def azuread_signin_record(ev: dict, stream: str) -> dict | None:
    alias = ev.get("user.email") or ev.get("user.id")
    if not alias:
        return None
    mfa_method, fresh = None, None
    satisfied = ev.get("azuread.properties.authenticationRequirement") == "multiFactorAuthentication"
    for step in _auth_steps(ev):
        if str(step.get("succeeded")).lower() not in ("true", "1"):
            continue
        method = step.get("authenticationMethod") or ""
        detail = (step.get("authenticationStepResultDetail") or "").lower()
        requirement = step.get("authenticationStepRequirement") or ""
        if requirement and requirement != "Primary authentication":
            satisfied = True
        mfa_method = method or mfa_method
        fresh = "claim in the token" not in detail and "previously satisfied" not in method.lower()
    protocol = ev.get("azuread.properties.authenticationProtocol")
    device = ev.get("host.name")
    return {"type": "signin", "timestamp": _ts(ev), "identity_alias": alias,
            "device_name": device if device and device != "unknown-host" else None,
            "display_name": ev.get("user.full_name"),
            "identity_alias_type": classify_identity_alias(alias), "platform": "entra_id", "stream": stream,
            "ip_address": ev.get("source.ip"), "asn": None, "asn_type": None,
            "country": ev.get("source.geo.country_iso_code") or ev.get("source.geo.country_name"),
            "user_agent": ev.get("user_agent.original"), "client_app_type": protocol,
            "app_id": ev.get("azuread.properties.appId"), "app_name": ev.get("azuread.properties.appDisplayName"),
            "device_id": None, "mfa_satisfied": satisfied, "mfa_method": mfa_method, "mfa_fresh_challenge": fresh,
            "conditional_access_applied": {"success": True, "failure": False, "notApplied": False}.get(
                ev.get("azuread.properties.conditionalAccessStatus")),
            "is_legacy_auth": protocol in _LEGACY_AUTH_PROTOCOLS}


def office365_signin_record(ev: dict, stream: str = "interactive") -> dict | None:
    alias = ev.get("user.email") or ev.get("user.id") or ev.get("user.name")
    if not alias:
        return None
    return {"type": "signin", "timestamp": _ts(ev), "identity_alias": alias, "display_name": ev.get("user.full_name"),
            "identity_alias_type": classify_identity_alias(alias), "platform": "entra_id", "stream": stream,
            "ip_address": ev.get("source.ip"), "asn": None, "asn_type": None,
            "country": ev.get("source.geo.country_iso_code"), "user_agent": ev.get("user_agent.original"),
            "client_app_type": ev.get("office365.context.client.name"),
            "app_id": ev.get("office365.context.client.id"), "app_name": ev.get("office365.context.client.name"),
            "device_id": None, "mfa_satisfied": None, "mfa_method": None, "mfa_fresh_challenge": None,
            "conditional_access_applied": None, "is_legacy_auth": False}


def v1_identity_records(ev: dict) -> list[dict]:
    """What the replaced code produced for one Sekoia event (sign-in stream + Office 365 branch)."""
    cat = ev.get("azuread.category")
    if cat == "UserRiskEvents":
        rec = risk_record(ev)
    elif cat is not None:
        rec = azuread_signin_record(ev, CATEGORY_STREAM.get(cat, "interactive"))
    elif is_office365_signin(ev):
        rec = office365_signin_record(ev)
    else:
        return []
    return [rec] if rec else []
