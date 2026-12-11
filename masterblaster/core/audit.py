"""Append-only audit log. Every change made through core services is recorded here."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from .models import AuditLog


@dataclass(frozen=True)
class Actor:
    """Who is making a change: a signed-in user, or a system component (worker, importer, ...)."""
    label: str
    user_id: uuid.UUID | None = None

    @classmethod
    def system(cls, component: str) -> Actor:
        return cls(label=f"system:{component}")


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [_jsonable(v) for v in value]
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return str(value)


def record(session: AsyncSession, actor: Actor, action: str, entity_type: str, entity_id: Any = None, *,
           customer_id: uuid.UUID | None = None, before: dict | None = None, after: dict | None = None) -> None:
    """Add an audit row to the current transaction. Secrets must never be passed in ``before``/``after``."""
    session.add(AuditLog(customer_id=customer_id, actor_user_id=actor.user_id, actor_label=actor.label, action=action,
                         entity_type=entity_type, entity_id=str(entity_id) if entity_id is not None else None,
                         before=_jsonable(before), after=_jsonable(after)))
