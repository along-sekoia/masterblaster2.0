"""The approved Business Context vocabulary (docs/BUSINESS_VOCABULARY.md) as code. Fixed lists only."""
from __future__ import annotations

CRITICALITY = ("tier0", "critical", "high", "standard", "low")
CRITICALITY_RANK = {c: i for i, c in enumerate(CRITICALITY)}          # lower = more critical

ASSET_ROLES = ("domain_controller", "server", "workstation", "network_device", "security_tool", "scanner",
               "backup", "hypervisor", "remote_access_gateway", "other")
IDENTITY_TYPES = ("standard_user", "it_admin", "executive_vip", "service_account", "shared_account", "break_glass",
                  "msp_technician", "vendor", "contractor")
SENSITIVITY = ("regulated_pii", "regulated_payment", "regulated_health", "regulated_financial", "confidential",
               "internal")
APP_TRUST = ("approved", "prohibited", "under_review")
CONTEXT_KINDS = ("maintenance_window", "travel", "change_project", "open_case", "general_note")
RULE_WHO = ("identity_type", "identity", "group")
RULE_TARGET = ("asset_role", "criticality", "host", "application")
LOGON_TYPES = ("interactive", "remote_interactive", "network", "service", "batch")

# Which labels apply to which entity type
LABEL_FIELDS = {
    "host": ("criticality", "asset_role", "sensitivity", "business_owner", "technical_owner", "department", "notes"),
    "identity": ("criticality", "identity_type", "business_owner", "department", "notes"),
    "application": ("criticality", "trust", "sensitivity", "business_owner", "technical_owner", "department",
                    "notes"),
}

# Identity types that raise the minimum criticality of the identity
CRITICALITY_FLOOR = {"it_admin": "high", "executive_vip": "critical", "break_glass": "tier0"}


def effective_criticality(criticality: str | None, identity_type: str | None = None) -> str:
    """The stricter of the curated criticality and the identity type's floor (default ``standard``)."""
    values = [criticality or "standard"]
    if identity_type in CRITICALITY_FLOOR:
        values.append(CRITICALITY_FLOOR[identity_type])
    return min(values, key=lambda c: CRITICALITY_RANK[c])


def needs_soc_approval(field: str, value, *, is_soc: bool) -> bool:
    """Partner changes that must be approved by the SOC before they take effect."""
    if is_soc:
        return False
    if field == "criticality" and value in ("tier0", "critical"):
        return True
    return field == "identity_type" and value == "break_glass"


# Mapping of imported business-context values onto the vocabulary (docs/BUSINESS_VOCABULARY.md, "Mapping imported data")
IMPORT_APP_TRUST = {"whitelist": "approved", "blacklist": "prohibited", "pending": "under_review"}
IMPORT_USER_TYPE = {"User": "standard_user", "IT": "it_admin", "Executive": "executive_vip"}
IMPORT_SYSTEM = {   # category -> (asset_role, criticality or None)
    "DC": ("domain_controller", "tier0"), "Server": ("server", None), "PC": ("workstation", None),
    "Network": ("network_device", None), "IVS": ("scanner", None), "Other": ("other", None),
}
