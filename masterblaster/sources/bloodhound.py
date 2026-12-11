"""BloodHound CE as a direct per-customer source (READ ONLY): directory state -> posture facts (the directory-source
adapter for BloodHound: facts in the posture schema, masterblaster/schema/posture.yml; contract: directory.py).

Client auth is MasterBlaster 1.x bloodhound_ce_client.py @ 568a6d1 (the chained HMAC-SHA256 "bhesignature" scheme
from SpecterOps' reference client). Endpoints used, all reads: GET /api/version, POST /api/v2/graphs/cypher (read
queries), GET /api/v2/{computers|users|groups}/{id}/{controllers|admin-rights|members}?type=list (paged).

What is pulled (docs/POSTURE_CHANGES.md):
- every Computer / User / Group / AZUser node (one Cypher query each): flags and timestamps;
- for every Tier Zero object: its resolved controllers, and for Tier Zero groups their (nested-resolved) members;
- for hosts and identities MasterBlaster already knows (bounded like 1.x): controllers and admin rights;
- Entra role assignments (AZUser -AZHasRole-> AZRole edges, one Cypher query);
- every group membership (one Cypher query over MemberOf edges, nesting resolved here): ``group_member`` facts for
  ordinary groups (privileged groups stay ``member_of``, resolved by BloodHound). Catch-all groups (Domain Users,
  Domain Computers, Everyone, Authenticated Users, ...) are left out: everyone is in them.
Objects whose BloodHound ``lastseen`` is older than ``stale_days`` are ignored (CE keeps deleted objects).
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import time
from typing import Any

import httpx

from masterblaster.scheduler import checkpoint

from .directory import DirectoryKind, Fact, PullResult, register

PAGE = 200
NODE_QUERIES = {"Computer": "MATCH (c:Computer) RETURN c", "User": "MATCH (u:User) RETURN u",
                "Group": "MATCH (g:Group) RETURN g", "AZUser": "MATCH (u:AZUser) RETURN u"}
ROLE_QUERY = "MATCH (u:AZUser)-[r:AZHasRole]->(role:AZRole) RETURN u, r, role"
PRIVILEGED_GROUP_RIDS = {"512", "516", "518", "519", "544", "548", "549", "551"}   # DA, DCs, SA, EA, Admins, AO, SO, BO
MEMBERSHIP_QUERY = "MATCH (m)-[r:MemberOf]->(g:Group) RETURN m, r, g"
ENTRA_MEMBERSHIP_QUERY = "MATCH (m)-[r:AZMemberOf]->(g:AZGroup) RETURN m, r, g"
OWNS_QUERY = ("MATCH (u:AZUser)-[r:AZOwns]->(t) WHERE t:AZApp OR t:AZServicePrincipal OR t:AZGroup "
              "RETURN u, r, t")
SP_ROLE_QUERY = "MATCH (sp:AZServicePrincipal)-[r:AZHasRole]->(role:AZRole) RETURN sp, r, role"
AZURE_CONTROL_QUERY = "MATCH (p)-[r:AZOwner|AZUserAccessAdministrator]->(t) RETURN p, r, t"
ENTRA_KINDS = ("entra_group_member", "owns", "app_role", "azure_control")
MEMBERSHIP_KINDS = ("member_of", "group_member", "entra_group_member")     # facts that put someone in a group
BROAD_GROUP_RIDS = {"513", "514", "515"}                      # Domain Users, Domain Guests, Domain Computers
BROAD_GROUP_SIDS = ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-546", "S-1-5-4", "S-1-5-2")


class BloodHoundError(RuntimeError):
    pass


def _attrs(**kw) -> tuple:
    return tuple(sorted((k, v) for k, v in kw.items() if v is not None))


def epoch_to_iso(value) -> str | None:
    """AD timestamps arrive as Unix epoch seconds; 0 or negative means "never" (1.x _epoch_to_dt)."""
    if not value or not isinstance(value, int | float) or value <= 0:
        return None
    try:
        return dt.datetime.fromtimestamp(value, tz=dt.UTC).isoformat()
    except (ValueError, OSError):
        return None


class BloodHoundClient:
    def __init__(self, url: str, token_id: str, token_key: str, *, transport: httpx.BaseTransport | None = None,
                 verify: bool = True):
        self.url, self.token_id, self.token_key = url.rstrip("/"), token_id, token_key
        self._http = httpx.Client(timeout=60, transport=transport, verify=verify)

    def signed_headers(self, method: str, uri: str, body: bytes | None) -> dict[str, str]:
        digester = hmac.new(self.token_key.encode(), None, hashlib.sha256)
        digester.update(f"{method}{uri}".encode())
        digester = hmac.new(digester.digest(), None, hashlib.sha256)
        when = dt.datetime.now().astimezone().isoformat("T")
        digester.update(when[:13].encode())
        digester = hmac.new(digester.digest(), None, hashlib.sha256)
        if body is not None:
            digester.update(body)
        return {"User-Agent": "masterblaster/2", "Authorization": f"bhesignature {self.token_id}",
                "RequestDate": when, "Signature": base64.b64encode(digester.digest()).decode(),
                "Content-Type": "application/json"}

    RETRYABLE = frozenset({429, 500, 502, 503, 504})
    RETRIES = 4
    retry_base = 2.0

    def _request(self, method: str, uri: str, body: bytes | None = None) -> dict:
        """One read (every BloodHound call MasterBlaster makes is a read). Transient failures (429, 5xx, network
        errors) retry with back-off; with a resume checkpoint (scheduler) each answer is saved, so a pull that
        stopped half-way asks only for what it had not read yet."""
        store = checkpoint.current() if uri != "/api/version" else None
        key = checkpoint.key_of("bloodhound", self.url, method, uri, body.decode() if body else None)
        if store and (saved := store.get(key)) is not None:
            return saved
        for attempt in range(1, self.RETRIES + 1):
            try:
                resp = self._http.request(method, f"{self.url}{uri}",
                                          headers=self.signed_headers(method, uri, body), content=body)
            except httpx.TransportError as exc:
                if attempt == self.RETRIES:
                    raise BloodHoundError(f"BloodHound {method} {uri.split('?')[0]} -> {type(exc).__name__}") from exc
                time.sleep(self.retry_base * 2 ** (attempt - 1))
                continue
            if resp.status_code in self.RETRYABLE and attempt < self.RETRIES:
                time.sleep(self.retry_base * 2 ** (attempt - 1))
                continue
            break
        if resp.status_code == 404 and method == "POST" and uri.endswith("/cypher"):
            out = {"data": {"nodes": {}, "edges": []}}           # CE answers 404 when a query matches nothing
        elif resp.status_code >= 400:
            raise BloodHoundError(f"BloodHound {method} {uri.split('?')[0]} -> HTTP {resp.status_code}: "
                                  f"{resp.text[:200]}")
        else:
            out = resp.json() if resp.content else {}
        if store:
            store.put(key, out)
        return out

    def version(self) -> str:
        return self._request("GET", "/api/version").get("data", {}).get("server_version", "unknown")

    def cypher(self, query: str) -> dict:
        body = json.dumps({"query": query, "include_properties": True}).encode()
        data = self._request("POST", "/api/v2/graphs/cypher", body).get("data", {}) or {}
        return {"nodes": data.get("nodes", {}) or {}, "edges": data.get("edges", []) or []}

    def related(self, entity_type: str, object_id: str, relationship: str) -> list[dict]:
        out: list[dict] = []
        skip = 0
        while True:
            payload = self._request("GET", f"/api/v2/{entity_type}/{object_id}/{relationship}?type=list"
                                           f"&skip={skip}&limit={PAGE}")
            page = payload.get("data", []) or []
            out.extend(page)
            skip += len(page)
            if not page or skip >= payload.get("count", len(out)):
                return out


ENTITY_PATH = {"Computer": "computers", "User": "users", "Group": "groups"}


def _fresh(node: dict, cutoff: dt.datetime) -> bool:
    seen = node.get("lastSeen") or node.get("properties", {}).get("lastseen")
    if not seen:
        return True
    try:
        when = dt.datetime.fromisoformat(str(seen).replace("Z", "+00:00"))
    except ValueError:
        return True
    return (when if when.tzinfo else when.replace(tzinfo=dt.UTC)) >= cutoff


def _privileged_group(node: dict) -> bool:
    oid = str(node.get("objectId") or "")
    return bool(node.get("isTierZero")) or oid.rsplit("-", 1)[-1] in PRIVILEGED_GROUP_RIDS


def pull(client: BloodHoundClient, *, known_host, known_identity, stale_days: float = 30,
         now: dt.datetime | None = None) -> PullResult:
    """Read the directory. ``known_host(name)`` / ``known_identity(name, sam_with_domain)`` say whether MasterBlaster
    already knows an object (bounds the per-object relationship calls, like 1.x)."""
    now = now or dt.datetime.now(dt.UTC)
    cutoff = now - dt.timedelta(days=stale_days)
    res = PullResult(server_version=client.version())
    nodes: dict[str, dict[str, dict]] = {}
    for label, query in NODE_QUERIES.items():
        found = client.cypher(query)["nodes"]
        nodes[label] = {k: n for k, n in found.items() if _fresh(n, cutoff)}
        res.stats[f"{label.lower()}s"] = len(nodes[label])
        res.stats[f"{label.lower()}s_stale_skipped"] = len(found) - len(nodes[label])
    facts = res.facts

    def name(n: dict) -> str:
        return n.get("properties", {}).get("name") or n.get("label") or n.get("objectId", "")

    for n in nodes["Computer"].values():
        p, host = n.get("properties", {}), name(n)
        for flag, on in (("domain_controller", p.get("isdc")), ("tier_zero", n.get("isTierZero")),
                         ("unconstrained_delegation", p.get("unconstraineddelegation") and not p.get("isdc"))):
            if on:
                facts.add(Fact("flag", host, flag, "host"))
        facts.add(Fact("principal", host, "", "host", attrs=_attrs(
            created=epoch_to_iso(p.get("whencreated")), enabled=p.get("enabled"), tier_zero=bool(n.get("isTierZero")))))
    for n in nodes["User"].values():
        p, user = n.get("properties", {}), name(n)
        privileged = bool(p.get("admincount") or n.get("isTierZero"))
        for flag, on in (("tier_zero", n.get("isTierZero")), ("admin_count", p.get("admincount")),
                         ("kerberoastable", p.get("hasspn") and p.get("enabled", True)),
                         ("asrep_roastable", p.get("dontreqpreauth") and p.get("enabled", True))):
            if on:
                facts.add(Fact("flag", user, flag, "identity"))
        facts.add(Fact("principal", user, "", "identity", attrs=_attrs(
            created=epoch_to_iso(p.get("whencreated")), password_set=epoch_to_iso(p.get("pwdlastset")),
            enabled=p.get("enabled"), privileged=privileged, sam=p.get("samaccountname"),
            domain=p.get("domain"), upn=p.get("userprincipalname"))))

    # resolved controllers and members of Tier Zero objects / privileged groups
    calls = 0
    for label in ("Computer", "User", "Group"):
        for n in nodes[label].values():
            target, oid = name(n), n.get("objectId")
            tier0 = bool(n.get("isTierZero"))
            known = (known_host(target) if label == "Computer"
                     else known_identity(target, _sam(n)) if label == "User" else False)
            if not oid or not (tier0 or known or (label == "Group" and _privileged_group(n))):
                continue
            res.covered.add(target.strip().lower())       # relationships read for it (see posture: coverage)
            ttype = {"Computer": "host", "User": "identity", "Group": "group"}[label]
            for c in client.related(ENTITY_PATH[label], oid, "controllers"):
                calls += 1
                if c.get("name"):
                    facts.add(Fact("controls", c["name"], target, _kind(c), ttype, _attrs(tier0=tier0)))
            if label == "Group" and (tier0 or _privileged_group(n)):
                for m in client.related("groups", oid, "members"):
                    if m.get("name"):
                        facts.add(Fact("member_of", m["name"], target, _kind(m), "group", _attrs(tier0=tier0)))
            if label == "User" and known:
                for h in client.related("users", oid, "admin-rights"):
                    if h.get("name"):
                        facts.add(Fact("admin_to", target, h["name"], "identity", "host"))
    res.stats["relationship_calls"] = calls

    # Entra roles (one query; every assignment, not only known users: a new Global Administrator always matters)
    graph = client.cypher(ROLE_QUERY)
    for e in graph["edges"]:
        u, r = graph["nodes"].get(str(e.get("source"))), graph["nodes"].get(str(e.get("target")))
        if u and r and _fresh(u, cutoff):
            upn = u.get("properties", {}).get("userprincipalname") or name(u)
            facts.add(Fact("entra_role", upn, r.get("properties", {}).get("displayname") or name(r), "identity",
                           "other", _attrs(tier0=bool(r.get("isTierZero")))))
    # every group membership: one query, nesting resolved here (a user in A, A in B -> member of A and B)
    for member, group, direct in memberships(client.cypher(MEMBERSHIP_QUERY), cutoff):
        facts.add(Fact("group_member", name(member), name(group), _node_type(member), "group",
                       _attrs(direct=direct)))
    res.stats["group_memberships"] = sum(1 for f in facts if f.kind == "group_member")
    _entra(client, facts, cutoff)
    res.stats["entra_facts"] = sum(1 for f in facts if f.kind in ENTRA_KINDS)
    res.stats["facts"] = len(facts)
    return res


def _az_name(n: dict) -> str:
    p = n.get("properties", {})
    return p.get("userprincipalname") or p.get("displayname") or p.get("name") or n.get("label") or ""


def _az_kind(n: dict) -> str:
    return (n.get("kind") or next(iter(n.get("kinds") or []), "") or "").lower()


AZ_TIER0_TARGETS = {"azmanagementgroup", "azsubscription", "aztenant"}


def _entra(client: BloodHoundClient, facts: set[Fact], cutoff: dt.datetime) -> None:
    """AzureHound data in BloodHound: Entra group membership (nesting resolved), ownership of app registrations /
    service principals / groups, service principals' directory roles, and Azure RBAC control (Owner / User Access
    Administrator) over management groups, subscriptions, resource groups, key vaults and other resources."""
    for member, group, direct in memberships(client.cypher(ENTRA_MEMBERSHIP_QUERY), cutoff,
                                             member_kinds={"azuser": "identity", "azdevice": "host"},
                                             group_kind="azgroup", edge="AZMemberOf",
                                             skip=lambda g: False):
        facts.add(Fact("entra_group_member", _az_name(member), _az_name(group), _az_kind_type(member), "group",
                       _attrs(direct=direct, tier0=bool(group.get("isTierZero")))))
    for query, kind in ((OWNS_QUERY, "owns"), (SP_ROLE_QUERY, "app_role"), (AZURE_CONTROL_QUERY, "azure_control")):
        graph = client.cypher(query)
        for e in graph["edges"]:
            s_, t = graph["nodes"].get(str(e.get("source"))), graph["nodes"].get(str(e.get("target")))
            if not (s_ and t and _fresh(s_, cutoff)):
                continue
            target_kind = _az_kind(t)
            tier0 = bool(t.get("isTierZero")) or (kind == "azure_control" and target_kind in AZ_TIER0_TARGETS)
            right = e.get("kind") or e.get("label") or ""
            facts.add(Fact(kind, _az_name(s_), _az_name(t), _az_kind_type(s_), "other",
                           _attrs(target_kind=target_kind.removeprefix("az"), right=right.removeprefix("AZ"),
                                  tier0=tier0)))


def _az_kind_type(n: dict) -> str:
    return {"azuser": "identity", "azdevice": "host", "azgroup": "group"}.get(_az_kind(n), "other")


def _node_type(node: dict) -> str:
    kinds = {k.lower() for k in node.get("kinds") or []} | {(node.get("kind") or node.get("label") or "").lower()}
    for kind, out in (("user", "identity"), ("computer", "host"), ("group", "group")):
        if kind in kinds:
            return out
    return "other"


def broad_group(node: dict) -> bool:
    """Groups everyone is in: membership says nothing (and every new account would 'join' them)."""
    oid = str(node.get("objectId") or node.get("properties", {}).get("objectid") or "").upper()
    return oid.endswith(BROAD_GROUP_SIDS) or ("-S-1-5-21-" in f"-{oid}" and oid.rsplit("-", 1)[-1] in BROAD_GROUP_RIDS)


def _ad_skip(group: dict) -> bool:
    return _privileged_group(group) or broad_group(group)


def memberships(graph: dict, cutoff: dt.datetime, *, member_kinds: dict[str, str] | None = None,
                group_kind: str = "group", edge: str = "MemberOf",
                skip=_ad_skip) -> list[tuple[dict, dict, bool]]:
    """(member, group, direct) for every member (AD: user / computer) and every group it is in, directly or through
    nested groups. AD: privileged and catch-all groups are excluded (privileged: ``member_of`` facts), and so are
    groups reached only through a privileged group (joining Domain Admins is already reported, critical) or through
    a catch-all group (Domain Users is in a few built-in groups: every new account would "join" them). Entra passes
    its own kinds and keeps every group (Tier Zero is flagged on the fact instead)."""
    kinds = member_kinds or {"user": "identity", "computer": "host"}

    def kind_of(n: dict) -> str:
        names = {k.lower() for k in n.get("kinds") or []} | {(n.get("kind") or n.get("label") or "").lower()}
        return next((kinds[k] for k in kinds if k in names), "group" if group_kind in names else "other")
    nodes = graph.get("nodes") or {}
    parents: dict[str, set[str]] = {}
    for e in graph.get("edges") or []:
        if (e.get("kind") or e.get("label")) in (None, edge):
            parents.setdefault(str(e.get("source")), set()).add(str(e.get("target")))
    out = []
    for nid, node in nodes.items():
        if kind_of(node) not in ("identity", "host") or not _fresh(node, cutoff):
            continue
        direct, seen, todo = parents.get(nid, set()), set(), list(parents.get(nid, set()))
        while todo:
            gid = todo.pop()
            if gid in seen:
                continue
            seen.add(gid)
            if gid in nodes and not skip(nodes[gid]):                     # see docstring
                todo.extend(parents.get(gid, ()))
        for gid in seen:
            group = nodes.get(gid)
            if group and kind_of(group) == "group" and not skip(group):
                out.append((node, group, gid in direct))
    return out


def _kind(item: dict) -> str:
    label = (item.get("label") or item.get("kind") or "").lower()
    return {"user": "identity", "computer": "host", "group": "group", "azuser": "identity"}.get(label, "other")


def _sam(node: dict) -> str | None:
    p = node.get("properties", {})
    if p.get("samaccountname") and p.get("domain"):
        return f"{p['domain'].split('.', 1)[0]}\\{p['samaccountname']}"
    return None


def _build(values: dict[str, Any], transport=None) -> BloodHoundClient:
    return BloodHoundClient(values["url"], values["token_id"], values["token_key"], transport=transport,
                            verify=str(values.get("verify_tls", "true")).lower() != "false")


KIND = register(DirectoryKind("bloodhound_ce", "BloodHound CE / Enterprise",
                              ("url", "token_id", "stale_days", "verify_tls", "membership_alerts"), ("token_key",),
                              _build, pull))
