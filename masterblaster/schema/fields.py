"""Loader and validator for schema/fields.yml — the single definition of masterblaster.context.* fields."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

FIELDS_FILE = Path(__file__).with_name("fields.yml")
TYPES = {"keyword", "text", "long", "float", "boolean", "date", "ip", "array", "object"}


class SchemaError(ValueError):
    pass


@dataclass(frozen=True)
class Field:
    name: str
    type: str
    description: str
    since: int


@dataclass(frozen=True)
class EcsField:
    name: str
    type: str


@dataclass(frozen=True)
class FieldSet:
    version: int
    namespace: str
    fields: tuple[Field, ...]
    ecs: tuple[EcsField, ...] = ()

    def names(self) -> list[str]:
        return [f.name for f in self.fields]

    def get(self, name: str) -> Field:
        for f in self.fields:
            if f.name == name:
                return f
        raise KeyError(name)


def parse(text: str) -> FieldSet:
    doc = yaml.safe_load(text) or {}
    version, namespace = doc.get("version"), doc.get("namespace")
    if not isinstance(version, int) or not namespace:
        raise SchemaError("fields.yml needs an integer 'version' and a 'namespace'")
    seen: set[str] = set()
    out = []
    for i, raw in enumerate(doc.get("fields") or []):
        name, ftype = raw.get("name"), raw.get("type")
        desc, since = (raw.get("description") or "").strip(), raw.get("since")
        where = f"field #{i + 1} ({name})"
        if not name or not name.startswith(namespace + "."):
            raise SchemaError(f"{where}: name must start with '{namespace}.'")
        if name in seen:
            raise SchemaError(f"{where}: duplicate name")
        if ftype not in TYPES:
            raise SchemaError(f"{where}: type must be one of {sorted(TYPES)}")
        if not desc:
            raise SchemaError(f"{where}: description is required")
        if not isinstance(since, int) or not 1 <= since <= version:
            raise SchemaError(f"{where}: 'since' must be between 1 and {version}")
        # a field must not also be the parent of another field (e.g. 'a.b' keyword and 'a.b.c')
        seen.add(name)
        out.append(Field(name, ftype, desc, since))
    for f in out:
        for g in out:
            if g.name.startswith(f.name + ".") and f.type != "object":
                raise SchemaError(f"{f.name} is a {f.type} but also the parent of {g.name}")
    ecs = []
    for raw in doc.get("ecs") or []:
        name, ftype = raw.get("name"), raw.get("type")
        if not name or name.startswith(namespace + ".") or ftype not in TYPES or name in {e.name for e in ecs}:
            raise SchemaError(f"invalid ecs entry {raw!r}")
        ecs.append(EcsField(name, ftype))
    return FieldSet(version, namespace, tuple(out), tuple(ecs))


@lru_cache(maxsize=1)
def load() -> FieldSet:
    return parse(FIELDS_FILE.read_text(encoding="utf-8"))
