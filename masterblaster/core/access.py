"""Users, roles and the access context that turns a user into a correctly-scoped database session.

* SOC users (``soc_role`` viewer/editor/admin) see every customer.
* Partner users (``partner_role`` partner_viewer/editor/admin) see only the customers assigned to their partner —
  enforced here AND by row-level security in the database.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from .audit import Actor, record
from .db import scoped_session
from .models import PARTNER_ROLES, SOC_ROLES, AppUser, Customer, Partner

EDIT_ROLES = {"editor", "admin", "partner_editor", "partner_admin"}
ADMIN_ROLES = {"admin"}                       # SOC admin: tenants, partners, users everywhere
PARTNER_ADMIN_ROLES = {"partner_admin"}       # manages users of its own partner only
MIN_PASSWORD = 12


class AccessDenied(PermissionError):
    pass


# --- passwords (scrypt)


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str | None) -> bool:
    if not stored or not stored.startswith("scrypt$"):
        return False
    _, salt_b64, digest_b64 = stored.split("$")
    digest = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(digest, base64.b64decode(digest_b64))


_DUMMY_HASH = "scrypt$" + base64.b64encode(b"\0" * 16).decode() + "$" + base64.b64encode(b"\0" * 32).decode()


# --- access context


@dataclass(frozen=True)
class AccessContext:
    user_id: uuid.UUID
    email: str
    role: str
    partner_id: uuid.UUID | None
    customer_ids: frozenset[uuid.UUID] | None     # None = all customers (SOC)

    @property
    def is_soc(self) -> bool:
        return self.partner_id is None

    @property
    def actor(self) -> Actor:
        return Actor(label=self.email, user_id=self.user_id)

    def can_see(self, customer_id: uuid.UUID) -> bool:
        return self.customer_ids is None or customer_id in self.customer_ids

    def require_edit(self, customer_id: uuid.UUID) -> None:
        if self.role not in EDIT_ROLES or not self.can_see(customer_id):
            raise AccessDenied(f"{self.email} cannot edit this customer")

    def require_soc_admin(self) -> None:
        if not (self.is_soc and self.role in ADMIN_ROLES):
            raise AccessDenied(f"{self.email} is not a SOC administrator")


async def context_for(engine: AsyncEngine, user: AppUser) -> AccessContext:
    """Build the access context. Partner customer lookup runs in a system session (it must see all customer rows)."""
    if not user.is_active:
        raise AccessDenied("account disabled")
    if user.partner_id is None:
        return AccessContext(user.id, user.email, user.soc_role, None, None)
    async with scoped_session(engine, all_customers=True) as s:
        ids = frozenset((await s.scalars(select(Customer.id).where(Customer.partner_id == user.partner_id))).all())
    return AccessContext(user.id, user.email, user.partner_role, user.partner_id, ids)


@asynccontextmanager
async def session_for(engine: AsyncEngine, ctx: AccessContext) -> AsyncIterator[AsyncSession]:
    """The ONLY way request handlers should open a session: row-level security follows the user's access."""
    if ctx.customer_ids is None:
        async with scoped_session(engine, all_customers=True) as s:
            yield s
    else:
        async with scoped_session(engine, customer_ids=ctx.customer_ids) as s:   # may be empty -> sees nothing
            yield s


# --- users


async def authenticate(session: AsyncSession, email: str, password: str) -> AppUser | None:
    user = await session.scalar(select(AppUser).where(func.lower(AppUser.email) == email.strip().lower()))
    if user is None or not user.is_active:
        verify_password(password, _DUMMY_HASH)   # same cost either way: no account enumeration by timing
        return None
    return user if verify_password(password, user.password_hash) else None


async def create_user(session: AsyncSession, by: AccessContext | Actor, *, email: str, password: str,
                      soc_role: str | None = None, partner: Partner | None = None,
                      partner_role: str | None = None, display_name: str | None = None) -> AppUser:
    """SOC admins create anyone; partner admins only users of their own partner."""
    if (soc_role is None) == (partner is None):
        raise ValueError("a user is either SOC (soc_role) or partner (partner + partner_role)")
    if soc_role is not None and soc_role not in SOC_ROLES:
        raise ValueError(f"soc_role must be one of {SOC_ROLES}")
    if partner is not None and partner_role not in PARTNER_ROLES:
        raise ValueError(f"partner_role must be one of {PARTNER_ROLES}")
    if isinstance(by, AccessContext):
        allowed = (by.is_soc and by.role in ADMIN_ROLES) or (
            by.role in PARTNER_ADMIN_ROLES and partner is not None and partner.id == by.partner_id)
        if not allowed:
            raise AccessDenied(f"{by.email} cannot create this user")
        actor = by.actor
    else:
        actor = by
    user = AppUser(email=email.strip(), display_name=display_name, password_hash=hash_password(password),
                   soc_role=soc_role, partner_id=partner.id if partner else None, partner_role=partner_role)
    session.add(user)
    await session.flush()
    record(session, actor, "create", "app_user", user.id,
           after={"email": user.email, "soc_role": soc_role, "partner_id": user.partner_id,
                  "partner_role": partner_role})
    return user
