"""Build the dummy-data roster: active endpoints and users per customer, from the SIEM's own telemetry (READ ONLY:
Sekoia search jobs through the stored connection). Output: dev/dummydata/roster.json (git-ignored).

    docker compose run --rm -T -v "$PWD/dev:/dev-tools" api python /dev-tools/dummydata/build_roster.py \
        --workspace "<workspace name>" [--days 7]
"""
import argparse
import asyncio
import json
import re
from collections import defaultdict
from datetime import UTC, datetime

from sqlalchemy import select

from masterblaster.connectors.base import CanonicalStream
from masterblaster.core.config import load_settings
from masterblaster.core.db import make_engine, scoped_session
from masterblaster.core.models import Scope, Tenant
from masterblaster.core.secrets import SecretBox
from masterblaster.core.tenancy import connector_for
from masterblaster.machine.collect import connector_scope

STREAMS = (CanonicalStream.PROCESS_START, CanonicalStream.NETWORK_CONNECTION, CanonicalStream.AUTHENTICATION,
           CanonicalStream.SIGN_IN)
BUILTIN = re.compile(r"^(system|local service|network service|anonymous logon|dwm-\d+|umfd-\d+|-|unknown.*)$", re.I)


def short_host(name: str) -> str:
    n = (name or "").strip().lower()
    return n if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", n) else n.split(".", 1)[0]


def split_user(raw: str) -> tuple[str | None, str | None, str | None]:
    """(sam, domain, upn) from a DOMAIN-backslash-user, user@domain or bare user string."""
    r = (raw or "").strip()
    if not r or BUILTIN.match(r) or r.endswith("$"):
        return None, None, None
    if "\\" in r:
        dom, user = r.split("\\", 1)
        return (None, None, None) if BUILTIN.match(user) or user.endswith("$") else (user.lower(), dom.upper(), None)
    if "@" in r:
        return r.split("@", 1)[0].lower(), None, r.lower()
    return r.lower(), None, None


async def main(workspace: str, days: int, max_pages: int) -> None:
    st = load_settings()
    engine = make_engine(st.database_url)
    box = SecretBox(st.encryption_keys)
    async with scoped_session(engine, all_scopes=True) as s:
        scopes = [sc for sc in (await s.scalars(select(Scope))).all()
                  if (sc.attributes or {}).get("parent_name") == workspace]
        tenants = {t.id: t for t in (await s.scalars(select(Tenant))).all()}
    if not scopes:
        raise SystemExit(f"no customers in workspace {workspace!r}")
    until = datetime.now(UTC)
    out = {"workspace": workspace, "built_at": until.isoformat(), "window_days": days, "customers": []}
    for sc in sorted(scopes, key=lambda x: x.name):
        connector = connector_for(tenants[sc.tenant_id], box)
        connector.backfill_days = days
        connector.interval_minutes = 0
        hosts: dict[str, dict] = defaultdict(lambda: {"events": 0, "fqdn": set(), "os": set(), "last_seen": ""})
        users: dict[str, dict] = defaultdict(lambda: {"events": 0, "domains": set(), "upn": set(), "last_seen": ""})
        counts = {}
        for stream in STREAMS:
            cursor, n = None, 0
            for _ in range(max_pages):
                page = await asyncio.to_thread(connector.fetch, connector_scope(sc), stream, cursor, until, 1000)
                for rec in page.items:
                    n += 1
                    ts = str(rec.get("timestamp") or "")
                    for h in (rec.get("hostname"), rec.get("dest_hostname")):
                        if h and h != "unknown-host":
                            e = hosts[short_host(h)]
                            e["events"] += 1
                            e["last_seen"] = max(e["last_seen"], ts)
                            if "." in h and not re.fullmatch(r"[\d.]+", h):
                                e["fqdn"].add(h.lower())
                            if rec.get("os"):
                                e["os"].add(rec["os"])
                    for u in (rec.get("user"), rec.get("account"), rec.get("identity_alias")):
                        sam, dom, upn = split_user(u)
                        if sam and not re.fullmatch(r"[0-9a-f-]{36}", sam):
                            e = users[sam]
                            e["events"] += 1
                            e["last_seen"] = max(e["last_seen"], ts)
                            if dom:
                                e["domains"].add(dom)
                            if upn:
                                e["upn"].add(upn)
                cursor = page.next_cursor
                if page.exhausted:
                    break
            counts[str(stream)] = n
        domains = defaultdict(int)
        for u in users.values():
            for d in u["domains"]:
                domains[d] += 1
        out["customers"].append({
            "name": sc.name, "community_uuid": sc.external_id, "records_read": counts,
            "ad_domains": sorted(domains, key=lambda d: -domains[d]),
            "endpoints": [{"name": k, **{**v, "fqdn": sorted(v["fqdn"]), "os": sorted(v["os"])}}
                          for k, v in sorted(hosts.items(), key=lambda kv: -kv[1]["events"])],
            "users": [{"sam": k, **{**v, "domains": sorted(v["domains"]), "upn": sorted(v["upn"])}}
                      for k, v in sorted(users.items(), key=lambda kv: -kv[1]["events"])]})
        print(f"{sc.name}: {len(hosts)} endpoints, {len(users)} users from {counts}", flush=True)
    path = "/dev-tools/dummydata/roster.json"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    print("written", path)
    await engine.dispose()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--max-pages", type=int, default=10)
    a = ap.parse_args()
    asyncio.run(main(a.workspace, a.days, a.max_pages))
