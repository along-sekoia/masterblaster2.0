"""Context importer (CSV export) against a real PostgreSQL (skipped without MB_TEST_DATABASE_URL). Example data only."""
import csv
import io

import pytest
from sqlalchemy import func, select

from masterblaster.business.context_import import ImportError_, _host_tokens, import_context, read_csv
from masterblaster.business.models import ContextItem, EntityLabel
from masterblaster.core import tenancy
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Application, Host, Identity, KnownAddress

SYSTEM = Actor.system("test")
COLUMNS = ["id", "client", "type", "subtype", "value", "notes", "approval", "deleted", "state", "valid_from",
           "valid_until", "case_number", "case_rule", "is_active", "author", "created_at", "updated_at",
           "updated_by", "version"]
ROWS = [
    ("APP-1", "Alpha Corp", "application", "whitelist", "AnyDesk.exe", "approved remote tool"),
    ("APP-2", "alpha corp", "application", "blacklist", "evil.exe", ""),
    ("USR-1", "Alpha Corp", "user", "IT", "ALPHA\\jdoe", "helpdesk lead"),
    ("USR-2", "Alpha Corp", "user", "Executive", "ceo@alpha.example", ""),
    ("SYS-1", "Alpha Corp", "system", "DC", "ALPHA-DC01 / 10.0.0.5", ""),
    ("SYS-2", "Alpha Corp", "system", "Server", "Exchange Server", "on-prem mail"),
    ("SYS-3", "Alpha Corp", "system", "IP", "203.0.113.10", "office egress"),
    ("SYS-4", "Alpha Corp", "system", "IVS", "198.51.100.7", "scanner"),
    ("IMP-1", "Alpha Corp", "important_note", "", "Pen test this week", "", "2026-01-01T00:00:00Z",
     "2026-01-08T00:00:00Z"),
    ("MNT-1", "Alpha Corp", "note", "", "Uses Okta for SSO", ""),
    ("ACS-1", "Alpha Corp", "case_note", "", "Suspicious sign-ins from abroad", "", "", "", "CASE-42", "Impossible "
     "travel", "false"),
    ("APP-3", "Alpha Corp", "application", "pending", "old.exe", "", "", "", "", "", "", "true"),     # deleted
    ("APP-4", "Beta Unknown", "application", "whitelist", "x.exe", ""),
    ("APP-5", "Gamma Ltd", "application", "whitelist", "gamma-tool.exe", ""),
]


def _csv(rows=ROWS) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS)
    w.writeheader()
    for r in rows:
        zid, client, typ, sub, value, notes, *rest = r
        vf, vu, case, rule, active, deleted = (list(rest) + [""] * 6)[:6]
        if zid == "APP-3":
            deleted = "true"
        w.writerow({"id": zid, "client": client, "type": typ, "subtype": sub, "value": value, "notes": notes,
                    "approval": "approved", "deleted": deleted or "false", "valid_from": vf, "valid_until": vu,
                    "case_number": case, "case_rule": rule, "is_active": active or "true", "author": "analyst"})
    return buf.getvalue()


@pytest.fixture
async def tenant(engines, box):
    async with scoped_session(engines["app"], all_customers=True) as s:
        t = await tenancy.create_tenant(s, box, SYSTEM, name="T", siem_type="fake",
                                        settings={"customers": "alpha,gamma", "region": "eu", "api_key": "k" * 24})
        await tenancy.sync_customers(s, box, SYSTEM, t)
    return t


async def _count(engines, model):
    async with scoped_session(engines["app"], all_customers=True) as s:
        return await s.scalar(select(func.count()).select_from(model))


def test_parsing_helpers():
    assert _host_tokens("ALPHA-DC01 / 10.0.0.5") == (["ALPHA-DC01"], ["10.0.0.5"])
    assert _host_tokens("Exchange Server") == ([], [])
    assert _host_tokens("mail.alpha.example") == (["mail.alpha.example"], [])
    with pytest.raises(ImportError_):
        read_csv("a,b\n1,2\n")


async def test_dry_run_keeps_nothing_then_apply_is_idempotent(engines, tenant):
    # fake connector names customers "Customer <id>"; map client names explicitly
    mapping = {"Alpha Corp": "alpha", "Gamma Ltd": "gamma"}
    dry = await import_context(engines["app"], SYSTEM, "T", _csv(), mapping=mapping)
    assert dry.applied is False and dry.counts["application created"] == 3
    assert await _count(engines, Application) == 0 and await _count(engines, ContextItem) == 0

    first = await import_context(engines["app"], SYSTEM, "T", _csv().encode(), mapping=mapping, apply=True)
    assert first.counts["application created"] == 3 and first.counts["identity created"] == 2
    assert first.counts["host created"] == 1 and first.counts["known addresses created"] == 2, first.skipped
    assert first.counts["general_note created"] == 2 and first.counts["open_case created"] == 1
    assert first.counts["skipped: deleted or dismissed at the source"] == 1
    assert dict(first.unmatched_clients) == {"Beta Unknown": 1}
    assert any(s.startswith("SYS-2:") and "no hostname" in s for s in first.skipped)

    async with scoped_session(engines["app"], all_customers=True) as s:
        dc = await s.scalar(select(Host))
        label = await s.scalar(select(EntityLabel).where(EntityLabel.entity_id == dc.id))
        assert (label.asset_role, label.criticality) == ("domain_controller", "tier0")
        jdoe = await s.scalar(select(Identity).where(Identity.display_name.ilike("%jdoe%")))
        assert (await s.scalar(select(EntityLabel.identity_type).where(EntityLabel.entity_id == jdoe.id))) == "it_admin"
        kinds = sorted((await s.scalars(select(KnownAddress.kind))).all())
        assert kinds == ["other", "scanner"]
        case = await s.scalar(select(ContextItem).where(ContextItem.kind == "open_case"))
        assert case.case_id == "CASE-42" and case.closed and "Impossible travel" in case.body
        label.criticality = "critical"                                   # curated after the import

    again = await import_context(engines["app"], SYSTEM, "T", _csv(), mapping=mapping, apply=True)
    assert again.counts["application matched"] == 3 and "application created" not in again.counts
    assert again.counts["context already imported"] == 3 and "known addresses created" not in again.counts
    assert await _count(engines, ContextItem) == 3
    async with scoped_session(engines["app"], all_customers=True) as s:
        dc = await s.scalar(select(Host))
        assert (await s.scalar(select(EntityLabel.criticality).where(EntityLabel.entity_id == dc.id))) == "critical"


async def test_unknown_tenant_is_rejected(engines, tenant):
    with pytest.raises(ImportError_):
        await import_context(engines["app"], SYSTEM, "nope", _csv())
