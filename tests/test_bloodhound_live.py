"""Live BloodHound CE (the LOCAL dev instance, dev/bloodhound): baseline, a directory change, a judged posture change.

Skipped unless MB_TEST_BH_URL / MB_TEST_BH_TOKEN_ID / MB_TEST_BH_TOKEN_KEY are set. MasterBlaster itself only READS
BloodHound; this test also UPLOADS a tiny SharpHound file to the dev instance to create the change it then detects.
"""
import json
import os
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from masterblaster.core import tenancy
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.sources import service as sources
from masterblaster.sources.bloodhound import BloodHoundClient

pytestmark = pytest.mark.bloodhound_live
SYSTEM = Actor.system("test")


@pytest.fixture
def bh_settings():
    url, tid, key = (os.environ.get(k) for k in ("MB_TEST_BH_URL", "MB_TEST_BH_TOKEN_ID", "MB_TEST_BH_TOKEN_KEY"))
    if not (url and tid and key):
        pytest.skip("MB_TEST_BH_URL / MB_TEST_BH_TOKEN_ID / MB_TEST_BH_TOKEN_KEY not set (live BloodHound skipped)")
    return {"url": url, "token_id": tid, "token_key": key, "stale_days": "100000"}


def upload(client: BloodHoundClient, kind: str, data: list[dict]) -> None:
    job = client._request("POST", "/api/v2/file-upload/start")["data"]["id"]
    body = json.dumps({"data": data, "meta": {"methods": 0, "type": kind, "count": len(data), "version": 5}}).encode()
    client._request("POST", f"/api/v2/file-upload/{job}", body)
    client._request("POST", f"/api/v2/file-upload/{job}/end")


def wait_idle(client: BloodHoundClient) -> None:
    time.sleep(5)
    for _ in range(120):
        if client._request("GET", "/api/v2/datapipe/status").get("data", {}).get("status") == "idle":
            jobs = client._request("GET", "/api/v2/file-upload?sort_by=-id&limit=3").get("data", [])
            if all(j.get("status") not in (0, 1, 6, 7) for j in jobs):
                return
        time.sleep(3)
    raise TimeoutError("BloodHound still ingesting")


async def test_live_directory_change_becomes_judged_posture_change(engines, box, bh_settings):
    client = BloodHoundClient(bh_settings["url"], bh_settings["token_id"], bh_settings["token_key"])
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"BH-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": "phantom"})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(Customer).where(Customer.tenant_id == tenant.id))
        admin = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=secrets.token_urlsafe(16), soc_role="admin")
    ctx = await context_for(engines["app"], admin)
    async with scoped_session(engines["app"], all_customers=True) as s:
        src = await sources.add_source(s, box, ctx, customer.id, kind="bloodhound_ce", name="local BH",
                                       settings=bh_settings)

    first = await sources.run_source(engines["app"], box, src.id, client=client)
    assert first.error is None, first.error
    assert first.stats["baseline"] and first.changes == 0 and first.stats["facts"] > 500

    domains = client.cypher("MATCH (d:Domain) RETURN d")["nodes"].values()    # the collected domain (not trusts)
    domain = next(d for d in domains if d.get("properties", {}).get("collected"))
    dsid, dom = domain["objectId"], domain["properties"]["name"]
    run = uuid.uuid4().hex[:6].upper()
    user_sid, now = f"{dsid}-{900000 + int(run, 16) % 99999}", int(time.time())
    upload(client, "users", [{
        "ObjectIdentifier": user_sid, "IsDeleted": False, "IsACLProtected": False, "Aces": [], "SPNTargets": [],
        "HasSIDHistory": [], "AllowedToDelegate": [], "PrimaryGroupSID": f"{dsid}-513",
        "Properties": {"name": f"MBT{run}@{dom}", "domain": dom, "domainsid": dsid,
                       "samaccountname": f"mbt{run.lower()}", "enabled": True, "hasspn": True,
                       "serviceprincipalnames": [f"http/mbt{run.lower()}.{dom.lower()}"], "whencreated": now,
                       "pwdlastset": now, "lastlogontimestamp": now}}])
    upload(client, "groups", [{
        "ObjectIdentifier": f"{dsid}-512", "IsDeleted": False, "IsACLProtected": False, "Aces": [],
        "Members": [{"ObjectIdentifier": user_sid, "ObjectType": "User"}],
        "Properties": {"name": f"DOMAIN ADMINS@{dom}", "domain": dom, "domainsid": dsid}}, {
        "ObjectIdentifier": f"{dsid}-{800000 + int(run, 16) % 99999}", "IsDeleted": False, "IsACLProtected": False,
        "Aces": [], "Members": [{"ObjectIdentifier": user_sid, "ObjectType": "User"}],
        "Properties": {"name": f"MBT-PROJECT{run}@{dom}", "domain": dom, "domainsid": dsid}}])
    wait_idle(client)

    second = await sources.run_source(engines["app"], box, src.id, client=client,
                                      now=datetime.now(UTC) + timedelta(minutes=1))
    assert second.error is None, second.error
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        from masterblaster.sources.models import PostureChange
        mine = [c for c in (await s.scalars(select(PostureChange))).all()
                if c.subject.upper() == f"MBT{run}@{dom}"]
    kinds = {c.kind for c in mine}
    assert kinds >= {"privileged_membership_added", "kerberoastable_enabled", "object_created",
                     "group_membership_added"}, kinds
    ordinary = {c.object: c for c in mine if c.kind == "group_membership_added"}
    assert f"MBT-PROJECT{run}@{dom}" in ordinary and ordinary[f"MBT-PROJECT{run}@{dom}"].severity_hint == "low"
    assert not any(o.startswith("DOMAIN USERS@") for o in ordinary)                  # catch-all groups ignored
    groups = {c.object: c for c in mine if c.kind == "privileged_membership_added"}
    da = groups[f"DOMAIN ADMINS@{dom}"]           # and the groups it nests into (resolved by BloodHound)
    assert da.severity_hint == "critical" and not da.expected
    print(f"\n  live BloodHound: baseline {first.stats['facts']} facts; change run: {second.changes} change(s): "
          f"{sorted(kinds)}; privileged groups {sorted(groups)}; groups {sorted(ordinary)}; "
          f"memberships pulled {second.stats.get('group_memberships')}")
