"""Derived fields (SS7): role, exposure, importance components, and the precomputed prose summary.

The rules and wording are MasterBlaster 1.x worker/derive.py and worker/prose.py @ 568a6d1, unchanged (the optional
LLM polish of 1.x is not ported: summaries are deterministic templates). Recompute runs over what a batch touched;
``recompute_customer`` is the periodic full pass that catches cross-source drift (e.g. an identity becoming privileged).
"""
from __future__ import annotations

import uuid

from sqlalchemy import distinct, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.models import Host, Identity
from masterblaster.sources.models import PostureFact

from .models import HostFact, HostListener, HostProcessSeen, HostUserSeen, IdentityFact, IdentityPlatformSeen

WEB_PROCESSES = {"w3wp.exe", "nginx", "nginx.exe", "httpd", "httpd.exe", "apache2"}
DATABASE_PROCESSES = {"sqlservr.exe", "sqlservr", "mysqld", "mysqld.exe", "postgres", "postgres.exe", "oracle.exe"}
DATABASE_CLIENT_PROCESSES = {"sqlcmd.exe", "mysql.exe", "mysql", "psql", "psql.exe", "sqlplus", "sqlplus.exe"}
WORKSTATION_PROCESSES = {
    "outlook.exe", "teams.exe", "chrome.exe", "firefox.exe", "msedge.exe", "winword.exe", "excel.exe", "powerpnt.exe",
}
DEV_PROCESSES = {"git.exe", "git", "docker.exe", "dockerd", "cl.exe", "gcc", "clang", "javac"}
DC_PROCESSES = {"lsass.exe", "ntdsutil.exe", "dfsrs.exe", "ntfrs.exe"}
DC_LISTENER_PORTS = {88, 389, 464, 636, 3268, 3269}
HYPERVISOR_PROCESSES = {"vmms.exe", "vmwp.exe", "vmcompute.exe", "kvm", "qemu-system-x86_64"}
BACKUP_PROCESSES = {"veeam.backup.service.exe", "networker", "nsrd", "backupexec.exe", "commvault"}
CI_RUNNER_PROCESSES = {"github-actions-runner", "gitlab-runner", "jenkins.exe", "jenkins-agent"}


def _basename_lower(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def derive_role(process_basenames: set[str], listener_ports: set[int]) -> str:
    """SS7: DC, hypervisor, backup, and CI runner are worth detecting specifically
    before falling back to the coarser web/database/dev/workstation buckets."""
    if process_basenames & DC_PROCESSES or len(listener_ports & DC_LISTENER_PORTS) >= 2:
        return "domain_controller"
    if process_basenames & HYPERVISOR_PROCESSES:
        return "hypervisor"
    if process_basenames & BACKUP_PROCESSES:
        return "backup"
    if process_basenames & CI_RUNNER_PROCESSES:
        return "ci_runner"
    if process_basenames & WEB_PROCESSES:
        return "web_server"
    if process_basenames & DATABASE_PROCESSES:
        return "database_server"
    if process_basenames & DEV_PROCESSES:
        return "dev"
    if process_basenames & WORKSTATION_PROCESSES:
        return "workstation"
    return "unknown"


def derive_exposure(listeners: list[dict]) -> str:
    """SS7: inbound sessions from non-RFC1918 sources, or 0.0.0.0 listeners with an
    external peer observed. Ephemeral ports are already filtered out at write time.
    An observed external peer is exposure regardless of bind address -- wildcard bind
    just makes it more likely, it isn't a precondition."""
    if not listeners:
        return "unknown"
    if any(listener["external_peer_seen"] for listener in listeners):
        return "public"
    return "internal"


ROLE_LABELS = {
    "web_server": "a web server",
    "database_server": "a database server",
    "domain_controller": "a domain controller",
    "hypervisor": "a hypervisor",
    "backup": "a backup server",
    "ci_runner": "a CI runner",
    "dev": "a developer workstation",
    "workstation": "a workstation",
    "unknown": "an unclassified host",
}


def render_host_summary(
    hostname: str,
    os: str | None,
    role: str,
    exposure: str,
    listener_count: int,
    observed_app_count: int,
    top_accounts: list[dict],
) -> str:
    role_label = ROLE_LABELS.get(role, role)
    os_part = f"{os} " if os else ""
    exposure_part = {
        "public": "publicly reachable",
        "internal": "reachable only internally",
        "unknown": "with no observed listeners",
    }[exposure]

    sentence = f"{os_part}{hostname} is {role_label}, {exposure_part}."

    if top_accounts:
        names = ", ".join(a["account"] for a in top_accounts[:3])
        extra = f" and {len(top_accounts) - 3} more" if len(top_accounts) > 3 else ""
        sentence += f" Recent accounts observed: {names}{extra}."
    else:
        sentence += " No account activity observed on this host yet."

    return sentence


def render_identity_summary(
    canonical_id: str,
    upn: str | None,
    privileged: bool,
    pim_eligible: bool,
    platforms: list[dict],
    host_touch_count: int,
) -> str:
    display = upn or canonical_id
    parts = [f"{display} has authenticated to {host_touch_count} host(s) in the observed history."]

    if platforms:
        plat_desc = ", ".join(f"{p['platform']} (n={p['count']})" for p in platforms)
        parts.append(f"Platforms: {plat_desc}.")

    if privileged:
        parts.append("Holds an active privileged directory role.")
    if pim_eligible:
        parts.append("Is PIM-eligible for a privileged role (not currently active).")

    return " ".join(parts)


# --- recompute (2.0 storage) ---------------------------------------------------------------------------------------


async def recompute_host(session: AsyncSession, host_id: uuid.UUID) -> None:
    fact = await session.get(HostFact, host_id)
    host = await session.get(Host, host_id)
    if fact is None or host is None:
        return
    paths = (await session.scalars(select(HostProcessSeen.normalized_path)
                                   .where(HostProcessSeen.host_id == host_id))).all()
    listeners = (await session.scalars(select(HostListener).where(HostListener.host_id == host_id))).all()
    process_basenames = {_basename_lower(p) for p in paths}
    listener_ports = {li.port for li in listeners}
    role = derive_role(process_basenames, listener_ports)
    ad_flags = set((await session.scalars(select(PostureFact.object_key).where(
        PostureFact.subject_entity_id == host_id, PostureFact.kind == "flag", PostureFact.present.is_(True)))).all())
    if "domain_controller" in ad_flags:
        role = "domain_controller"           # directory ground truth beats the process/port heuristic (1.x)
    exposure = derive_exposure([{"external_peer_seen": li.external_peer_seen} for li in listeners])
    user_count = await session.scalar(select(func.count()).select_from(HostUserSeen)
                                      .where(HostUserSeen.host_id == host_id))
    admin_count = await session.scalar(
        select(func.count(distinct(HostUserSeen.identity_id)))
        .join(IdentityFact, IdentityFact.identity_id == HostUserSeen.identity_id)
        .where(HostUserSeen.host_id == host_id, IdentityFact.privileged.is_(True)))
    components = []
    if exposure == "public":
        components.append("public_facing")
    if admin_count:
        components.append(f"{admin_count}_admin_accounts")
    if role == "domain_controller":
        components.append("domain_controller")
    if "unconstrained_delegation" in ad_flags:
        components.append("unconstrained_delegation")
    if "tier_zero" in ad_flags:
        components.append("tier_zero")
    if process_basenames & DATABASE_CLIENT_PROCESSES:
        components.append("database_client")
    top = (await session.execute(select(HostUserSeen.account, HostUserSeen.last_seen, HostUserSeen.event_count)
                                 .where(HostUserSeen.host_id == host_id)
                                 .order_by(HostUserSeen.last_seen.desc()).limit(5))).all()
    summary = render_host_summary(hostname=host.display_name, os=fact.os, role=role, exposure=exposure,
                                  listener_count=len(listeners), observed_app_count=len(process_basenames),
                                  top_accounts=[{"account": a, "last_seen": ls, "event_count": n} for a, ls, n in top])
    await session.execute(update(HostFact).where(HostFact.host_id == host_id).values(
        derived_role=role, exposure=exposure, user_count=user_count, observed_app_count=len(process_basenames),
        importance_components=components, summary=summary, last_updated=func.now()))


async def recompute_identity(session: AsyncSession, identity_id: uuid.UUID) -> None:
    fact = await session.get(IdentityFact, identity_id)
    ident = await session.get(Identity, identity_id)
    if fact is None or ident is None:
        return
    platforms = (await session.execute(select(IdentityPlatformSeen.platform, IdentityPlatformSeen.count)
                                       .where(IdentityPlatformSeen.identity_id == identity_id))).all()
    host_touch_count = await session.scalar(select(func.count()).select_from(HostUserSeen)
                                            .where(HostUserSeen.identity_id == identity_id))
    evidence = (await session.execute(select(PostureFact.kind, PostureFact.object_key, PostureFact.attrs).where(
        PostureFact.subject_entity_id == identity_id, PostureFact.present.is_(True)))).all()
    privileged = fact.privileged or any(
        (k == "flag" and o in ("tier_zero", "admin_count")) or (k == "member_of")
        or (k == "entra_group_member" and (a or {}).get("tier0"))
        or (k == "entra_role" and (a or {}).get("tier0") and (a or {}).get("assignment", "active") == "active")
        for k, o, a in evidence)
    summary = render_identity_summary(canonical_id=ident.canonical_id, upn=fact.upn, privileged=privileged,
                                      pim_eligible=fact.pim_eligible,
                                      platforms=[{"platform": p, "count": c} for p, c in platforms],
                                      host_touch_count=host_touch_count)
    await session.execute(update(IdentityFact).where(IdentityFact.identity_id == identity_id).values(
        summary=summary, privileged=privileged, last_updated=func.now()))


async def recompute(session: AsyncSession, hosts: set[uuid.UUID], identities: set[uuid.UUID]) -> None:
    for identity_id in identities:           # first: host importance counts privileged identities
        await recompute_identity(session, identity_id)
    for host_id in hosts:
        await recompute_host(session, host_id)


async def recompute_customer(session: AsyncSession, customer_id: uuid.UUID) -> None:
    """Full pass (1.x recompute_all_*): derived fields depend on facts another source wrote later."""
    hosts = set((await session.scalars(select(HostFact.host_id).where(HostFact.customer_id == customer_id))).all())
    identities = set((await session.scalars(select(IdentityFact.identity_id)
                                            .where(IdentityFact.customer_id == customer_id))).all())
    await recompute(session, hosts, identities)
