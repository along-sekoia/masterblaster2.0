"""Operator commands.

    docker compose run --rm api python -m masterblaster.cli create-admin --email soc-admin@example.com
    docker compose run --rm api python -m masterblaster.cli set-password --email soc-admin@example.com

The password is read from the MB_ADMIN_PASSWORD environment variable or prompted for (never a command-line argument,
which would land in shell history and process listings).
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import getpass
import json
import os
import sys

from sqlalchemy import func, select

from masterblaster.core.access import MIN_PASSWORD, create_user, hash_password
from masterblaster.core.audit import Actor, record
from masterblaster.core.config import load_settings
from masterblaster.core.db import make_engine, scoped_session
from masterblaster.core.models import AppUser


async def create_admin(email: str, password: str) -> str:
    engine = make_engine(load_settings().database_url)
    try:
        async with scoped_session(engine, all_customers=True) as s:
            if await s.scalar(select(AppUser.id).where(func.lower(AppUser.email) == email.lower())):
                return f"{email} already exists; nothing changed"
            await create_user(s, Actor.system("cli"), email=email, password=password, soc_role="admin")
        return f"created SOC admin {email}"
    finally:
        await engine.dispose()


async def set_password(email: str, password: str) -> str:
    """Operator reset (also signs out the user's browser sessions: the session version changes)."""
    engine = make_engine(load_settings().database_url)
    try:
        async with scoped_session(engine, all_customers=True) as s:
            user = await s.scalar(select(AppUser).where(func.lower(AppUser.email) == email.lower()))
            if user is None:
                return f"no user {email}; nothing changed"
            user.password_hash = hash_password(password)
            record(s, Actor.system("cli"), "set_password", "app_user", user.id)
        return f"password updated for {email}"
    finally:
        await engine.dispose()


def _ask_password() -> str | None:
    password = os.environ.get("MB_ADMIN_PASSWORD")
    if not password:
        password = getpass.getpass("New password: ")
        if getpass.getpass("Repeat it: ") != password:
            print("passwords do not match", file=sys.stderr)
            return None
    if len(password) < MIN_PASSWORD:
        print(f"password must be at least {MIN_PASSWORD} characters", file=sys.stderr)
        return None
    return password


async def _demo_telemetry(args) -> int:
    """Index MasterBlaster 1.x's sample telemetry into an Elastic TEST stack for one customer (platform write:
    needs platform writes on for that connection)."""
    from importlib import resources

    from masterblaster.core.models import Customer, Tenant
    from masterblaster.core.secrets import SecretBox
    from masterblaster.core.tenancy import connector_for

    settings = load_settings()
    engine = make_engine(settings.database_url)
    try:
        async with scoped_session(engine, all_customers=True) as s:
            tenant = await s.scalar(select(Tenant).where(Tenant.name == args.tenant))
            if tenant is None or tenant.siem_type != "elastic":
                print("no Elastic connection with that name", file=sys.stderr)
                return 2
            customer = await s.scalar(select(Customer).where(Customer.tenant_id == tenant.id,
                                                             Customer.external_id == args.customer))
            if customer is None:
                print("no such customer on that connection (sync customers first)", file=sys.stderr)
                return 2
            connector = connector_for(tenant, SecretBox(settings.encryption_keys))
        base = resources.files("masterblaster.machine").joinpath("demo_data")
        records = []
        for name in ("edr_events.jsonl", "entra_signins.jsonl"):
            records += [json.loads(x) for x in base.joinpath(name).read_text(encoding="utf-8").splitlines() if x]
        from masterblaster.machine.collect import connector_customer
        n = await asyncio.to_thread(connector.load_demo_telemetry, connector_customer(customer), records,
                                    args.namespace)
        print(f"indexed {n} demo events for {customer.name} (namespace {args.namespace})")
        return 0
    finally:
        await engine.dispose()


def read_mapping(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return {r["client"]: r["external_id"] for r in csv.DictReader(fh) if r.get("client")}


async def _import_context(args) -> int:
    from masterblaster.business.context_import import import_context

    engine = make_engine(load_settings().database_url)
    try:
        with open(args.file, "rb") as fh:
            report = await import_context(engine, Actor.system("import"), args.tenant, fh.read(),
                                          mapping=read_mapping(args.map), apply=args.apply)
    finally:
        await engine.dispose()
    print(json.dumps(report.as_dict(), indent=2))
    if not args.apply:
        print("dry run: nothing was kept. Re-run with --apply to import.", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="masterblaster.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("create-admin", help="create a SOC administrator (first sign-in)")
    p.add_argument("--email", required=True)
    r = sub.add_parser("set-password", help="set a user's password (prompted twice)")
    r.add_argument("--email", required=True)
    z = sub.add_parser("import", help="import a business-context CSV export (dry run unless --apply)")
    z.add_argument("--tenant", required=True, help="name of the tenant whose customers to fill")
    z.add_argument("--file", required=True, help="the business-context CSV export")
    z.add_argument("--map", help="optional CSV with columns client,external_id for names that differ")
    z.add_argument("--apply", action="store_true", help="keep the changes (default: dry run, nothing kept)")
    d = sub.add_parser("demo-telemetry", help="index 1.x sample telemetry into an Elastic test stack (platform write)")
    d.add_argument("--tenant", required=True, help="name of the Elastic tenant")
    d.add_argument("--customer", required=True, help="customer id (customer external id) to tag the events with")
    d.add_argument("--namespace", default="mbdemo", help="data stream namespace (default mbdemo)")
    args = parser.parse_args(argv)

    if args.command == "import":
        return asyncio.run(_import_context(args))

    if args.command == "demo-telemetry":
        return asyncio.run(_demo_telemetry(args))

    password = _ask_password()
    if password is None:
        return 2
    if args.command == "create-admin":
        print(asyncio.run(create_admin(args.email.strip(), password)))
    elif args.command == "set-password":
        print(asyncio.run(set_password(args.email.strip(), password)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
