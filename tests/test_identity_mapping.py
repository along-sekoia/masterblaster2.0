"""Identity normalization: the canonical schema, the per-source mappings, and their two contracts.

1. Same records as the code they replaced: Entra ID / Office 365 / risk through the mappings == the hand-written
   v1 mapping (tests/reference_identity_v1.py), event by event.
2. Native == raw for every mapping, drafts included: SOL generated from a mapping folds to exactly what its raw
   events give (the query catalog's parity contract, tests/test_summaries.py).
Plus: every record a mapping makes is valid against the schema, draft sources never leak into log-ons, and the
schema doc lists every field.
"""
from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path

import pytest

from masterblaster.connectors.base import CanonicalStream
from masterblaster.connectors.catalog import LogicalQuery
from masterblaster.connectors.sekoia import summaries
from masterblaster.connectors.sekoia import telemetry as st
from masterblaster.normalization import mapping as idmap
from masterblaster.normalization import schema as sch
from masterblaster.normalization.countries import to_iso
from tests import reference_identity_v1 as v1
from tests.test_summaries import CUSTOMER, NOW, FakeSekoia, fold, iso, make_events, raw_records, sekoia

UA = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"


def draft_events() -> list[dict]:
    """Events shaped as Sekoia's intake parsers emit them (fields from the format definitions, 2026-11-22)."""
    t0, evs = NOW - timedelta(days=1), []
    for i in range(12):                                           # Okta: sessions, SSO, MFA verifications, risk
        who = ("ann", "Ann Lee") if i % 2 else ("bob", "Bob Ray")
        base = {"sekoiaio.intake.dialect": "okta", "user.email": f"{who[0]}@corp.example",
                "user.name": f"{who[0]}@corp.example", "user.id": f"00u{who[0]}", "user.full_name": who[1],
                "source.ip": f"203.0.113.{i}", "source.geo.country_name": "France" if i % 3 else "Spain",
                "source.as.number": 3215, "user_agent.original": UA, "event.outcome": "success",
                "okta.system.authentication_context.authentication.provider": "OKTA_AUTHENTICATION_PROVIDER"}
        evs.append({**base, "timestamp": iso(t0 + timedelta(minutes=20 * i)), "event.action": "user.session.start",
                    "event.category": ["session"],
                    **({"okta.system.debug.risk.level": "HIGH", "okta.system.debug.risk.reasons": "New Geo-Location"}
                       if i == 5 else {"okta.system.debug.risk.level": "LOW"})})
        evs.append({**base, "timestamp": iso(t0 + timedelta(minutes=20 * i + 1)),
                    "event.action": "user.authentication.auth_via_mfa", "event.category": ["authentication"],
                    "okta.system.authentication_context.credential.type": "OTP" if i % 4 else "SMS"})
        evs.append({**base, "timestamp": iso(t0 + timedelta(minutes=20 * i + 2)),
                    "event.action": "user.authentication.sso", "event.category": ["authentication"],
                    "okta.system.target.id": "0oa-sf", "okta.system.target.displayName": "Salesforce"})
    for i in range(8):                                            # Google Workspace login audit
        params = [{"name": "login_type", "value": "google_password"},
                  {"name": "login_challenge_method", "multiValue": ["password", "google_authenticator"]},
                  {"name": "is_second_factor", "boolValue": i % 2 == 0}]
        evs.append({"sekoiaio.intake.dialect": "google workspace / chromeos", "network.application": "login",
                    "timestamp": iso(t0 + timedelta(minutes=33 * i)), "user.email": "cyd@corp.example",
                    "user.id": "1098", "source.ip": f"198.51.100.{i}",
                    "event.action": "login_success" if i != 3 else "suspicious_login",
                    "google.report.parameters_all": params})
    for i in range(6):                                            # Duo authentication log
        evs.append({"sekoiaio.intake.dialect": "cisco duo security", "event.dataset": "auth_log",
                    "event.category": ["authentication"], "timestamp": iso(t0 + timedelta(minutes=41 * i)),
                    "user.name": "dan", "user.email": "dan@corp.example", "source.ip": "192.0.2.4",
                    "source.geo.country_name": "United States", "host.name": "LAPTOP-9",
                    "event.outcome": "success" if i % 3 else "failure"})
    for i in range(3):                                            # posted in the schema itself
        evs.append({"masterblaster.identity.record": "sign_in", "timestamp": iso(t0 + timedelta(minutes=7 * i)),
                    "masterblaster.identity.sign_in.identity": "eve@corp.example",
                    "masterblaster.identity.sign_in.platform": "other",
                    "masterblaster.identity.sign_in.country": "DE",
                    "masterblaster.identity.sign_in.app_name": "Payroll",
                    "masterblaster.identity.sign_in.mfa_satisfied": True,
                    "masterblaster.identity.sign_in.mfa_method": "fido2",
                    "masterblaster.identity.sign_in.mfa_strength": "phishing_resistant"})
    return evs


def public(kind: str, internal: dict) -> dict:
    """Internal record -> public schema record (for validation)."""
    back = {sch.internal_key(kind, n): n for n in sch.fields(kind)}
    return {back[k]: v for k, v in internal.items() if k in back}


KIND = {v: k for k, v in sch.RECORD_TYPE.items()}


# --- schema and mapping files ---------------------------------------------------------------------------------------
def test_every_mapping_loads_and_fits_the_schema_and_sol():
    ms = idmap.for_siem("sekoia")
    assert {m.source for m in ms} >= {"entra_id", "office365", "okta", "google_workspace", "duo", "masterblaster",
                                      "ecs_endpoint", "crowdstrike_falcon"}
    for m in ms:
        assert m.status in ("verified", "draft") and m.records
        for rm in m.records:
            if sch.is_identity(rm.kind):
                assert "identity" in rm.fields, f"{m.source}/{rm.kind}: no identity"
            assert all(f in rm.fields for f, s in sch.fields(rm.kind).items()
                       if s.get("required") and f not in ("timestamp", "platform")), f"{m.source}/{rm.kind}"
    for specs in summaries.SPECS.values():
        assert all(len(sp.keys) <= summaries.MAX_KEYS for sp in specs)


def test_bad_mappings_are_refused():
    doc = {"source": "x", "platform": "okta", "siems": {"sekoia": {"recognize": {"field": "a", "eq": "b"},
                                                                    "records": {"sign_in": {"fields": {"nope": 1}}}}}}
    with pytest.raises(ValueError, match="not in the schema"):
        idmap._parse(doc, "sekoia", doc["siems"]["sekoia"])
    doc["platform"] = "made_up"
    doc["siems"]["sekoia"]["records"] = {"sign_in": {"fields": {"identity": {"from": "user.email"}}}}
    with pytest.raises(ValueError, match="platform"):
        idmap._parse(doc, "sekoia", doc["siems"]["sekoia"])


def test_schema_validation():
    good = {"identity": "a@b.example", "platform": "okta", "timestamp": iso(NOW), "country": "FR",
            "sign_in_type": "interactive", "app_name": "Payroll"}
    assert sch.validate("sign_in", good) == []
    bad = {**good, "country": "France", "sign_in_type": "sideways", "mfa_satisfied": True, "extra": 1}
    errs = " ".join(sch.validate("sign_in", bad))
    for word in ("country", "sign_in_type", "mfa_satisfied", "extra"):    # MFA details are not in the schema
        assert word in errs
    assert "required" in " ".join(sch.validate("sign_in", {"platform": "okta"}))
    assert (to_iso("France"), to_iso("fr"), to_iso("United States of America"), to_iso("Atlantis")) == (
        "FR", "FR", "US", "Atlantis")


# --- contract 1: same records as the replaced hand-written mapping --------------------------------------------------
SNAPSHOT = {"ip_address", "client_app_type", "is_legacy_auth", "mfa_satisfied", "mfa_method", "mfa_fresh_challenge",
            "conditional_access_applied"}       # the v1 code kept these per sign-in; 2.0 leaves them in the SIEM


def _norm(rec: dict) -> dict:
    out = {k: v for k, v in rec.items() if v is not None and not (rec.get("type") == "signin" and k in SNAPSHOT)}
    if "country" in out:
        out["country"] = to_iso(out["country"])
    return out


def _mapped(ev: dict) -> list[dict]:
    stream = CanonicalStream.SIGN_IN if ev.get("azuread.category") else CanonicalStream.AUTHENTICATION
    return [r for r in st.to_records(stream, "", ev) if r["type"] in ("signin", "risk")]


LOGON_OPS = ("UserLoggedIn", "UserLoginFailed")


def test_entra_and_office365_mappings_equal_the_replaced_code():
    events = [e for e in make_events() if e.get("azuread.category") or (
        v1.is_office365_signin(e) and (e.get("event.action") or e.get("action.name")) in LOGON_OPS)]
    edge = [{"timestamp": iso(NOW), "azuread.category": "SignInLogs", "user.id": "only-an-id"},
            {"timestamp": iso(NOW), "azuread.category": "SignInLogs", "user.email": "a@b.example",
             "host.name": "unknown-host", "azuread.properties.authenticationProtocol": "ropc",
             "azuread.properties.conditionalAccessStatus": "notApplied", "source.geo.country_name": "France"},
            {"timestamp": iso(NOW), "azuread.category": "UserRiskEvents", "user.email": "a@b.example",
             "event.reason": "leakedCredentials"},
            {"timestamp": iso(NOW), "azuread.category": "SignInLogs"},                     # no identity: no record
            {"timestamp": iso(NOW), "office365.record_type": 15, "office365.auth.request_type": "Login:login",
             "action.name": "UserLoggedIn", "user.name": "legacy-user"}]
    assert len(events) > 300
    for ev in events + edge:
        assert [_norm(r) for r in _mapped(ev)] == [_norm(r) for r in v1.v1_identity_records(ev)], ev


def test_office365_directory_operations_are_not_sign_ins():
    """Tightened 2026-11-22: the replaced code took every AzureActiveDirectory audit record for a sign-in."""
    directory = [e for e in make_events() if e.get("office365.record_type") == 8]
    assert len(directory) == 20 and all(v1.v1_identity_records(e) for e in directory)      # the old behaviour
    for ev in directory:
        assert st.to_records(CanonicalStream.AUTHENTICATION, "", ev) == []
        kinds = [r["type"] for r in st.to_records(CanonicalStream.DIRECTORY_CHANGE, "", ev)]
        action = ev["event.action"]
        assert kinds == (["account_change"] if action == "Update user" else ["app_consent"] if "Consent" in action
                         else ["group_change"])


def test_raw_terms_never_overlap():
    """An event matched by two raw search terms of one stream would be read, and counted, twice."""
    for stream in (CanonicalStream.SIGN_IN, CanonicalStream.DIRECTORY_CHANGE):
        terms = st.STREAM_TERMS[stream]
        for ev in make_events() + draft_events():
            hits = [t for t in terms if FakeSekoia.dork(ev, t)]
            assert len(hits) <= 1, (stream, hits, ev)


def test_office365_directory_records():
    recs = [r for ev in make_events() if ev.get("office365.record_type") == 8
            for r in st.to_records(CanonicalStream.DIRECTORY_CHANGE, "", ev)]
    groups = [r for r in recs if r["type"] == "group_change"]
    assert len(groups) == 7 and {r["change"] for r in groups} == {"added", "removed"}
    assert groups[0] == {**groups[0], "identity_alias": "ann@corp.example", "group_name": "Domain-Admins-Cloud",
                         "group_id": "g-adm", "actor": "admin@corp.example"}
    consents = [r for r in recs if r["type"] == "app_consent"]
    assert [(r["app_id"], r["sp_id"], r["admin_consent"], r["permissions"]) for r in consents] == [
        ("app-7", "sp-7", False, "Mail.Read offline_access"), ("app-8", "sp-8", False, "Mail.Read offline_access"),
        ("app-9", "sp-9", True, "Mail.Read offline_access")]


@pytest.mark.parametrize("row_cap", [10_000, 2])
def test_directory_changes_native_equals_raw(row_cap, monkeypatch):
    monkeypatch.setattr(summaries, "ROW_CAP", row_cap)          # the fake SIEM truncates at this cap, as SOL does
    c = sekoia(FakeSekoia(make_events() + draft_events(), row_cap=row_cap))
    raw = fold(raw_records(c, CanonicalStream.DIRECTORY_CHANGE), weighted=False)
    s = c.summarize(CUSTOMER, LogicalQuery.DIRECTORY_CHANGES, NOW - timedelta(days=7), NOW + timedelta(seconds=1))
    assert s.complete and len(s.records) == 28 and fold(s.records, weighted=True) == raw     # O365 20 + Entra 8


def test_entra_audit_and_account_changes():
    recs = [r for ev in make_events() if ev.get("azuread.category") == "AuditLogs"
            for r in st.to_records(CanonicalStream.DIRECTORY_CHANGE, "", ev)]
    groups = [(r["identity_alias"], r["change"], r.get("group_id"), r.get("group_name"), r["actor"])
              for r in recs if r["type"] == "group_change"]
    assert groups == [("ann@corp.example", "added", "g-ops", "Ops", "Helpdesk Admin"),
                      ("bob@corp.example", "added", "g-ops", "Ops", "Helpdesk Admin"),
                      ("cyd@corp.example", "added", "g-ops", "Ops", "Helpdesk Admin"),
                      ("ann@corp.example", "removed", "g-ops", "Ops", "Helpdesk Admin")]     # "null" ignored
    acct = [(r["change"], r.get("properties"), r.get("account_enabled")) for r in recs if r["type"] == "account_change"]
    assert acct == [("created", "AccountEnabled,UserType", True), ("created", "AccountEnabled,UserType", True),
                    ("password_changed", None, None), ("password_changed", None, None)]   # flattened, typed entry
    o365 = [(r.get("properties"), r.get("account_enabled")) for ev in make_events()
            if ev.get("event.action") == "Update user"
            for r in st.to_records(CanonicalStream.DIRECTORY_CHANGE, "", ev)]
    assert o365.count(("PhoneNumber", None)) == 4 and ("AccountEnabled,Department", False) in o365
    assert o365.count((None, None)) == 5


# --- every record a mapping makes is valid against the schema -------------------------------------------------------
def test_every_mapped_record_is_valid():
    events = draft_events() + [e for e in make_events() if e.get("azuread.category") or e.get("office365.record_type")]
    seen = set()
    for ev in events:
        for m in idmap.for_siem("sekoia"):
            for rec in m.to_records(ev):
                kind = KIND[rec["type"]]
                seen.add((m.source, kind))
                errs = [e for e in sch.validate(kind, public(kind, rec))
                        if not e.startswith(f"{kind}.country")]       # Entra may report a raw country name
                assert errs == [], (m.source, rec, errs)
    assert seen >= {("okta", "sign_in"), ("okta", "auth_method"), ("okta", "risk"), ("google_workspace", "sign_in"),
                    ("google_workspace", "risk"), ("duo", "sign_in"), ("masterblaster", "sign_in"),
                    ("entra_id", "sign_in"), ("entra_id", "risk"), ("office365", "sign_in"),
                    ("office365", "group_membership"), ("office365", "app_consent")}


def test_draft_mappings_make_the_expected_records():
    by = {}
    for ev in draft_events():
        for rec in st.identity_records("sign_in", ev):
            by.setdefault((rec["type"], rec.get("platform") or rec["identity_alias"]), []).append(rec)
    okta = by[("signin", "okta")]
    assert len(okta) == 24 and {r["country"] for r in okta} == {"FR", "ES"}               # names -> ISO
    assert {r.get("app_name") for r in okta} == {None, "Salesforce"} and okta[0]["asn"] == 3215
    mfa = by[("auth_method", "ann@corp.example")] + by[("auth_method", "bob@corp.example")]
    assert {(r["method"], r["strength"]) for r in mfa} == {("otp", "adequate"), ("sms", "weak")}
    risk = by[("risk", "ann@corp.example")]
    assert [(r["risk_type"], r["level"], r["state"]) for r in risk] == [("New Geo-Location", "high", "atRisk")]
    g = by[("signin", "google_workspace")]
    assert len(g) == 7 and g[0]["identity_alias"] == "cyd@corp.example" and not set(g[0]) & SNAPSHOT
    assert [r["risk_type"] for r in by[("risk", "cyd@corp.example")]] == ["suspicious_login"]
    duo = by[("signin", "duo")]
    assert len(duo) == 6 and duo[0]["country"] == "US" and duo[0]["device_name"] == "LAPTOP-9"
    posted = by[("signin", "other")]
    assert len(posted) == 3 and posted[0]["app_name"] == "Payroll" and posted[0]["country"] == "DE"


def test_identity_sources_never_count_as_logons():
    for ev in draft_events():
        assert st.to_records(CanonicalStream.AUTHENTICATION, "", ev) == []
    fake = FakeSekoia(draft_events())
    for spec in summaries.SPECS[LogicalQuery.LOGON_SUMMARY]:
        if spec.kinds == ("logon",):
            assert not [e for e in draft_events() if fake.sol_filter(e, spec.cond)], spec.cond


# --- contract 2: native == raw for every mapping, drafts included ---------------------------------------------------
@pytest.mark.parametrize("row_cap", [10_000, 3])
def test_native_equals_raw_for_every_identity_source(row_cap, monkeypatch):
    monkeypatch.setattr(summaries, "ROW_CAP", row_cap)
    events = draft_events() + make_events()
    c = sekoia(FakeSekoia(events, row_cap=row_cap))
    raw = fold(raw_records(c, CanonicalStream.SIGN_IN), weighted=False)
    native = []
    for q in (LogicalQuery.SIGNIN_SUMMARY, LogicalQuery.RISK_SUMMARY):
        s = c.summarize(CUSTOMER, q, NOW - timedelta(days=7), NOW + timedelta(seconds=1))
        assert s.complete
        native += s.records
    assert fold(native, weighted=True) == raw


def test_absent_sources_cost_one_query_each():
    fake = FakeSekoia(make_events())                       # Entra / Office 365 only
    sols, run = [], fake.run_sol
    fake.run_sol = lambda q, communities=None: (sols.append(q), run(q, communities))[1]
    sekoia(fake).summarize(CUSTOMER, LogicalQuery.SIGNIN_SUMMARY, NOW - timedelta(days=7), NOW)
    assert len([q for q in sols if '"okta"' in q]) == 1    # the presence count only, no summaries


# --- the doc lists every field ---------------------------------------------------------------------------------------
def test_schema_doc_lists_every_field():
    docs = Path(__file__).resolve().parents[1] / "docs"
    for kind in sch.kinds():
        name_of = f"{sch.namespace(kind).upper()}_SCHEMA.md"       # identity / host / alert / posture
        doc = (docs / name_of).read_text(encoding="utf-8")
        section = doc.split(f"`{kind}`", 1)
        assert len(section) == 2, f"{kind} missing from docs/{name_of}"
        for name in sch.fields(kind):
            assert re.search(rf"\| `{name}` \|", doc), f"{kind}.{name} missing from docs/{name_of}"
