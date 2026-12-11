"""Personal API tokens for the REST API.

The full token is shown once, at creation. Only its SHA-256 is stored; a token acts as its user with exactly the
user's access (row-level security included) and stops working when revoked or when the user is deactivated.
"""
from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .access import AccessContext, AccessDenied
from .audit import record
from .models import ApiToken, AppUser

PREFIX = "mb2_"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def create_token(session: AsyncSession, ctx: AccessContext, name: str) -> tuple[ApiToken, str]:
    name = (name or "").strip()
    if not name:
        raise ValueError("token name is required")
    token = PREFIX + secrets.token_urlsafe(32)
    row = ApiToken(user_id=ctx.user_id, name=name[:200], token_hash=_hash(token), prefix=token[:12])
    session.add(row)
    await session.flush()
    record(session, ctx.actor, "create", "api_token", row.id, after={"name": row.name, "prefix": row.prefix})
    return row, token


async def list_tokens(session: AsyncSession, ctx: AccessContext) -> list[ApiToken]:
    return list((await session.scalars(select(ApiToken).where(ApiToken.user_id == ctx.user_id)
                                       .order_by(ApiToken.created_at.desc()))).all())


async def revoke_token(session: AsyncSession, ctx: AccessContext, token_id: uuid.UUID) -> None:
    row = await session.get(ApiToken, token_id)
    if row is None or row.user_id != ctx.user_id:
        raise AccessDenied("not your token")
    if not row.revoked:
        row.revoked = True
        record(session, ctx.actor, "revoke", "api_token", row.id, after={"prefix": row.prefix})


async def user_for_token(session: AsyncSession, token: str) -> AppUser | None:
    if not token.startswith(PREFIX):
        return None
    row = await session.scalar(select(ApiToken).where(ApiToken.token_hash == _hash(token),
                                                      ApiToken.revoked.is_(False)))
    if row is None:
        return None
    user = await session.get(AppUser, row.user_id)
    if user is None or not user.is_active:
        return None
    row.last_used_at = datetime.now(UTC)
    return user
