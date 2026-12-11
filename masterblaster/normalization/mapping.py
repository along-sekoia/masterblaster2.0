"""Source mappings: how one source's events become canonical records (docs/ADDING_A_SOURCE.md).

Identity sources (Entra ID, Okta, ...) and host / endpoint sources (an EDR, Windows logs, ...) alike: a mapping is
data, not code: ``masterblaster/normalization/sources/<source>.yml``. Per SIEM it says how to recognize the source's
events, which canonical records (schema: identity.yml + host.yml) they make, and where each canonical field comes
from. The same mapping drives both collection paths, so they cannot drift apart:

  raw events   ``SiemMapping.to_records(ev)`` builds the records from one event
  summaries    the SIEM translator generates its grouped queries from ``recognize`` / ``when`` and the fields' paths
               (Sekoia: ``connectors/sekoia/summaries.py``), grouping by the paths of dimension fields only

Field spec keys (all optional; a field with none of from / value / fn stays unknown):
  from         path or list of paths: the first non-empty value wins
  value        constant
  fn           named function of the whole event (FUNCTIONS); with ``output`` when it returns several fields
  map          value table applied to what was read (keys compared as lower-case strings)
  match        compact: also ignore "_" and spaces when looking a value up in ``map`` (RemoteInteractive ==
               remote_interactive == "Remote Interactive")
  default      used when nothing was read, or when ``map`` has no entry (``map_only: true``)
  missing      used when nothing was read (takes precedence over ``default`` then)
  null_values  values that mean "unknown" (e.g. "unknown-host")
  transform    country (-> ISO 3166-1 alpha-2) | lower | upper | bool | int | str | timestamp (epoch or ISO ->
               ISO UTC) | str_list | join (list -> "a,b") | unwrap ('"x"' / '["x"]' -> 'x')

SIEM alerts (schema alert.yml) use the same files: ``api_records`` flattens an alert API object to dotted keys and
maps it like an event.

Record keys: ``when`` (condition), ``fields``, ``collect_with`` (stream; default: the source's, else the schema's),
``status``, ``each`` (paths of parallel list fields: one record per item, e.g. CrowdStrike's network accesses).

Source key ``fallback: true``: a generic source (e.g. any EDR's events in ECS) that reads only the events no other
source claims for the same stream, or for a kind its record yields to (schema ``yields_to``). A specific source added
later takes its events over without touching the generic one.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from importlib import resources
from typing import Any

import yaml

from . import schema as sch
from .countries import to_iso

# --- conditions ------------------------------------------------------------------------------------------------------
# A condition is {all: [..]} | {any: [..]} | {not: cond} | {field: path, eq|ne|in|exists: ...}


def _value(ev: dict, path: str):
    v = ev.get(path)
    return None if v == "" else v


def _str_eq(actual, expected) -> bool:
    if isinstance(actual, list):
        return any(_str_eq(a, expected) for a in actual)
    return actual is not None and str(actual) == str(expected)


def cond_eval(c: dict | None, ev: dict) -> bool:
    if not c:
        return True
    if "all" in c:
        return all(cond_eval(x, ev) for x in c["all"])
    if "any" in c:
        return any(cond_eval(x, ev) for x in c["any"])
    if "not" in c:
        return not cond_eval(c["not"], ev)
    v = _value(ev, c["field"])
    if "eq" in c:
        return _str_eq(v, c["eq"])
    if "ne" in c:
        return not _str_eq(v, c["ne"])
    if "in" in c:
        return any(_str_eq(v, x) for x in c["in"])
    if "exists" in c:
        return (v is not None) == bool(c["exists"])
    raise ValueError(f"bad condition {c!r}")


def cond_fields(c: dict | None) -> list[str]:
    if not c:
        return []
    if "all" in c or "any" in c:
        return [f for x in c.get("all", c.get("any", [])) for f in cond_fields(x)]
    if "not" in c:
        return cond_fields(c["not"])
    return [c["field"]]


# --- functions: the few things a value table cannot express ----------------------------------------------------------
def list_items(ev: dict, path: str) -> list[dict]:
    """A list-of-objects field in either shape the SIEM returns it: a list, or, when it held ONE item, flattened into
    ``path.<key>`` scalar fields (Sekoia SOL select does this, seen 2026-11-22)."""
    items = ev.get(path)
    if isinstance(items, list):
        return [i for i in items if isinstance(i, dict)]
    if isinstance(items, dict):
        return [items]
    prefix = path + "."
    flat = {k[len(prefix):]: v for k, v in ev.items() if k.startswith(prefix)}
    return [flat] if flat else []


def list_names(ev: dict, args: list) -> str | None:
    """Comma-joined names of the items of list field ``args[0]`` (name key ``args[1]``, default "name"), skipping
    typed items (e.g. Entra's {type: targetedUser} entry): the properties a directory change touched."""
    key = args[1] if len(args) > 1 else "name"
    names = sorted({str(i[key]) for i in list_items(ev, args[0]) if i.get(key) and not i.get("type")})
    return ",".join(names) or None


def list_param(ev: dict, args: list) -> Any:
    """Value of the item named ``args[1]`` in the list field ``args[0]``. Defaults fit Google's parameters_all
    ({name, value | boolValue | intValue | multiValue}); ``args[2]`` / ``args[3]`` override the name and value keys,
    e.g. Office 365 modified_properties: [path, Group.DisplayName, Name, NewValue]."""
    items = list_items(ev, args[0])
    if not items:
        return None
    name_key = args[2] if len(args) > 2 else "name"
    value_keys = [args[3]] if len(args) > 3 else ["value", "boolValue", "intValue", "multiValue"]
    for item in items:
        if isinstance(item, dict) and item.get(name_key) == args[1]:
            for key in value_keys:
                if item.get(key) not in (None, ""):
                    return item[key]
    return None


def _paths(v) -> list[str]:
    return [v] if isinstance(v, str) else list(v or [])


def _first(ev: dict, paths) -> Any:
    for p in _paths(paths):
        v = _value(ev, p)
        if v is not None:
            return v
    return None


def domain_account(ev: dict, args: dict) -> str | None:
    """An account as ``DOMAIN\\user``: ``user`` / ``domain`` (a path or paths, the first value wins; a domain "-" means
    none). Options: ``upn_as_is`` (a user with "@" keeps no domain), ``skip_machine`` (``name$`` is no person),
    ``skip_domains`` (e.g. NT AUTHORITY: built-in, not people; case-insensitive)."""
    user = _first(ev, args["user"])
    if not user:
        return None
    user, domain = str(user), _first(ev, args.get("domain"))
    domain = str(domain) if domain not in (None, "-") else None
    if args.get("skip_machine") and user.endswith("$"):
        return None
    if (domain or "").lower() in {str(d).lower() for d in args.get("skip_domains", [])}:
        return None
    if not domain or (args.get("upn_as_is") and "@" in user):
        return user
    return f"{domain}\\{user}"


def values_under(ev: dict, args: list) -> list[str] | None:
    """The distinct non-empty scalar values of every field under ``args[0]`` (e.g. an asset's ``props``: its agent
    ids, emails, ...), sorted."""
    prefix = args[0] + "."
    out = {str(v).strip() for k, v in ev.items() if k.startswith(prefix) and isinstance(v, str | int)
           and not isinstance(v, bool) and str(v).strip()}
    return sorted(out) or None


@dataclass(frozen=True)
class Function:
    run: Callable[[dict, Any], Any]
    inputs: Callable[[Any], list[str]]           # event paths it reads (the summary queries must select them)


FUNCTIONS: dict[str, Function] = {
    "list_param": Function(list_param, lambda args: [args[0]]),
    "list_names": Function(list_names, lambda args: [args[0]]),
    "domain_account": Function(domain_account, lambda args: _paths(args["user"]) + _paths(args.get("domain"))),
    "values_under": Function(values_under, lambda args: [args[0]]),
}


# --- field specs -----------------------------------------------------------------------------------------------------
@dataclass
class FieldSpec:
    name: str
    paths: list[str] = field(default_factory=list)
    value: Any = None
    has_value: bool = False
    fn: str | None = None
    args: Any = field(default_factory=list)
    output: str | None = None
    table: dict[str, Any] | None = None
    compact: bool = False
    map_only: bool = False
    default: Any = None
    missing: Any = None
    has_missing: bool = False
    null_values: tuple = ()
    transform: str | None = None

    @classmethod
    def parse(cls, name: str, spec: Any) -> FieldSpec:
        if not isinstance(spec, dict):
            return cls(name, value=spec, has_value=True)
        fn = spec.get("fn")
        args: Any = []
        if isinstance(fn, dict):
            fn, args = fn["name"], fn.get("args", [])
            args = dict(args) if isinstance(args, dict) else list(args)
        if fn and fn not in FUNCTIONS:
            raise ValueError(f"{name}: unknown function {fn!r}")
        if spec.get("transform") and spec["transform"] not in _TRANSFORMS:
            raise ValueError(f"{name}: unknown transform {spec['transform']!r}")
        compact = spec.get("match") == "compact"
        table = spec.get("map")
        return cls(name, paths=_paths(spec.get("from")), value=spec.get("value"), has_value="value" in spec, fn=fn,
                   args=args, output=spec.get("output"),
                   table={_key(k, compact): v for k, v in table.items()} if table else None, compact=compact,
                   map_only=bool(spec.get("map_only")), default=spec.get("default"),
                   missing=spec.get("missing"), has_missing="missing" in spec,
                   null_values=tuple(str(x) for x in spec.get("null_values", [])), transform=spec.get("transform"))

    def reads(self) -> list[str]:
        return self.paths + (FUNCTIONS[self.fn].inputs(self.args) if self.fn else [])

    def get(self, ev: dict, cache_fn: dict) -> Any:
        if self.has_value:
            return self.value
        v = None
        if self.fn:
            key = (self.fn, repr(self.args))
            if key not in cache_fn:
                cache_fn[key] = FUNCTIONS[self.fn].run(ev, self.args)
            v = cache_fn[key]
            if self.output:
                v = v.get(self.output) if isinstance(v, dict) else None
        if v is not None and str(v) in self.null_values:
            v = None
        for p in self.paths:                       # the first path with a real value (placeholders skipped)
            if v is not None:
                break
            v = _value(ev, p)
            if v is not None and str(v) in self.null_values:
                v = None
        if v is None and self.has_missing:
            v = self.missing
        elif v is not None and self.table is not None:
            hit = self.table.get(_key(v, self.compact), _MISS)
            v = (self.default if self.map_only else v) if hit is _MISS else hit
        elif v is None:
            v = self.default
        if v is not None and self.transform:
            v = _TRANSFORMS[self.transform](v)
        return v


def _key(v, compact: bool) -> str:
    k = str(v).lower()
    return k.replace("_", "").replace(" ", "") if compact else k


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None                                # unreadable: unknown (a required field then drops the record)


def _timestamp(v) -> str | None:
    """Epoch seconds (or milliseconds) or ISO 8601 -> ISO 8601 UTC."""
    if isinstance(v, int | float) and not isinstance(v, bool):
        return datetime.fromtimestamp(v / 1000 if v > 1e11 else v, UTC).isoformat()
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).isoformat()


_MISS = object()
_TRANSFORMS: dict[str, Callable[[Any], Any]] = {
    "country": to_iso, "lower": lambda v: str(v).lower(), "upper": lambda v: str(v).upper(),
    "bool": lambda v: v if isinstance(v, bool) else _strip(v).lower() in ("true", "1", "yes"),
    "int": _int, "str": str, "timestamp": _timestamp,
    "str_list": lambda v: [str(x) for x in (v if isinstance(v, list) else [v]) if str(x).strip()],
    "join": lambda v: ",".join(map(str, v)) if isinstance(v, list) else v,
    "unwrap": lambda v: _strip(v) or None,
}


def _strip(v) -> str:
    """Entra audit values arrive JSON-wrapped: '[true]', '"Finance-Users"', '["Member"]'."""
    return str(v).strip().strip("[]").strip().strip('"')


# --- records and mappings --------------------------------------------------------------------------------------------
@dataclass
class RecordMap:
    kind: str                         # a schema record kind
    when: dict | None
    fields: dict[str, FieldSpec]
    collect_with: str = "sign_in"     # canonical stream whose collection reads this record
    status: str | None = None         # overrides the source's status for this record (e.g. draft on a verified source)
    each: tuple[str, ...] = ()        # parallel list fields: one record per item
    yields: tuple = ()                # fallback sources only: the sources whose events this record leaves alone
    collect: str | None = None        # overrides the schema's ``collect`` for this source (events -> summary)

    @property
    def per_event(self) -> bool:
        """Read event by event (change logs), not grouped (schema ``collect: events``, unless this source's record
        says ``collect: summary``: its fields are single values, so the SIEM can group them)."""
        return (self.collect or sch.collect(self.kind)) == "events"

    def _items(self, ev: dict) -> list[dict]:
        """The event, or one event per item of the ``each`` lists (single values: one item, as raw search returns
        a one-access CrowdStrike event; lists: as SOL returns it)."""
        if not self.each:
            return [ev]
        values = {p: ev.get(p) for p in self.each}
        width = max((len(v) for v in values.values() if isinstance(v, list)), default=0)
        if not width:
            return [ev]
        out = []
        for i in range(width):
            one = dict(ev)
            for p, v in values.items():
                one[p] = (v[i] if i < len(v) else None) if isinstance(v, list) else v
            out.append(one)
        return out

    def build(self, ev: dict, platform: str | None, check_when: bool = True) -> list[dict[str, Any]]:
        """One event -> PUBLIC records (none: not this record, or a required field is missing)."""
        if check_when and not cond_eval(self.when, ev):
            return []
        out = []
        for item in self._items(ev):
            cache_fn: dict = {}
            rec = {name: spec.get(item, cache_fn) for name, spec in self.fields.items()}
            if "timestamp" in sch.fields(self.kind):
                rec["timestamp"] = rec.get("timestamp") or item.get("timestamp") or item.get("@timestamp")
            if "platform" in sch.fields(self.kind) and not rec.get("platform"):
                rec["platform"] = platform
            if all(rec.get(n) not in (None, "") for n, f in sch.fields(self.kind).items() if f.get("required")):
                out.append(rec)
        return out

    def field_paths(self, roles: tuple[str, ...]) -> list[str]:
        """Event paths the fields of the given roles read (no condition paths), in a stable order."""
        out: list[str] = []
        for name, spec in self.fields.items():      # the time is never a group-by field (summaries keep first/last)
            if name != "timestamp" and sch.role(self.kind, name) in roles:
                out += [p for p in spec.reads() if p not in ("timestamp", "@timestamp")]
        return list(dict.fromkeys(out + list(self.each)))

    def paths(self, roles: tuple[str, ...]) -> list[str]:
        """Event paths needed to fill the fields of the given roles plus ``when``, in a stable order."""
        return list(dict.fromkeys(cond_fields(self.when) + self.field_paths(roles)))


@dataclass
class SiemMapping:
    """One source as seen through one SIEM."""
    source: str
    title: str
    platform: str | None
    status: str                        # verified (checked on real events) | draft (from the parser definition only)
    siem: str
    collect_with: str                  # canonical stream whose collection reads these events
    recognize: dict
    records: list[RecordMap]
    raw_terms: dict[str, list[str]]    # per stream: SIEM search terms for the raw path (superset; recognize filters)
    fallback: bool = False             # generic: reads only what no other source claims (see the module doc)
    dialects: tuple[str, ...] = ()     # the SIEM's intake dialects this source arrives as (presence in one query)

    def terms(self, stream: str) -> list[str]:
        return self.raw_terms.get(stream, [])

    def matches(self, ev: dict) -> bool:
        return cond_eval(self.recognize, ev)

    def kinds_in(self, stream: str) -> tuple[str, ...]:
        return tuple(rm.kind for rm in self.records if rm.collect_with == stream)

    def to_records(self, ev: dict, kinds: tuple[str, ...] | None = None, *,
                   prefiltered: bool = False) -> list[dict[str, Any]]:
        """One event -> internal records (``schema.to_internal``) of every record kind it makes. ``prefiltered``:
        the SIEM already applied ``recognize`` / ``when`` / the fallback exclusions (a grouped summary row, which
        carries only the fields the records read)."""
        if not prefiltered and not self.matches(ev):
            return []
        out = []
        for rm in self.records:
            if kinds and rm.kind not in kinds:
                continue
            if not prefiltered and any(other.matches(ev) for other in rm.yields):
                continue
            out += [sch.to_internal(rm.kind, rec) for rec in rm.build(ev, self.platform, check_when=not prefiltered)]
        return out

    def identity_paths(self, rm: RecordMap) -> list[str]:
        return rm.fields["identity"].paths if "identity" in rm.fields else []


def _parse(doc: dict, siem: str, body: dict) -> SiemMapping:
    records = []
    default = body.get("collect_with")
    for kind, spec in (body.get("records") or {}).items():
        if kind not in sch.kinds():
            raise ValueError(f"{doc['source']}: unknown record kind {kind!r}")
        unknown = set(spec.get("fields", {})) - set(sch.fields(kind))
        if unknown:
            raise ValueError(f"{doc['source']}/{kind}: fields not in the schema: {sorted(unknown)}")
        records.append(RecordMap(kind, spec.get("when"), {
            name: FieldSpec.parse(name, s) for name, s in spec.get("fields", {}).items()},
            spec.get("collect_with") or default or sch.stream(kind), spec.get("status"), tuple(spec.get("each", ())),
            collect=spec.get("collect")))
    platform = doc.get("platform")
    needs_platform = any("platform" in sch.fields(rm.kind) for rm in records)
    if (platform is not None or needs_platform) and platform not in sch.schema()["platforms"]:
        raise ValueError(f"{doc['source']}: platform must be one of {sch.schema()['platforms']}")
    default = default or (records[0].collect_with if records else "sign_in")
    terms = body.get("raw_terms") or []          # a list (the source's default stream) or {stream: [terms]}
    terms = {k: list(v) for k, v in terms.items()} if isinstance(terms, dict) else {default: list(terms)}
    return SiemMapping(doc["source"], doc.get("title", doc["source"]), platform, body.get("status", "draft"),
                       siem, default, body["recognize"], records, terms, bool(body.get("fallback")),
                       tuple(body.get("dialects") or ()))


POSTED = ("identity", "host")      # schema namespaces whose records can be posted as events (alerts come from the
                                   # SIEM's alert API, directory posture from directory sources: neither is an event)


def canonical_mapping_doc() -> dict:
    """The ``masterblaster`` source: events posted already in the schema, as masterblaster.<namespace>.<record>.<field>
    plus masterblaster.<namespace>.record = <record kind> (namespace identity or host). Generated from the schema, so
    it never falls behind."""
    records: dict[str, dict] = {}
    for kind in sch.kinds():
        ns = sch.namespace(kind)
        if ns not in POSTED:
            continue
        fields: dict[str, dict] = {}
        for name, spec in sch.fields(kind).items():
            fields[name] = {"from": f"masterblaster.{ns}.{kind}.{name}"}
            if spec.get("type") in ("country", "int"):
                fields[name]["transform"] = spec["type"]
        records[kind] = {"when": {"field": f"masterblaster.{ns}.record", "eq": kind}, "collect_with": sch.stream(kind),
                         "fields": fields}
    streams = list(dict.fromkeys(r["collect_with"] for r in records.values()))
    return {"source": "masterblaster", "title": "Posted in the MasterBlaster schema", "platform": "other",
            "siems": {"sekoia": {
                "status": "verified",
                "recognize": {"any": [{"field": f"masterblaster.{ns}.record", "exists": True} for ns in POSTED]},
                "raw_terms": {stream: [f'masterblaster.{sch.namespace(k)}.record:"{k}"' for k, r in records.items()
                                       if r["collect_with"] == stream] for stream in streams},
                "records": records}}}


@cache
def mappings() -> tuple[dict, ...]:
    docs = []
    for f in sorted(resources.files("masterblaster.normalization").joinpath("sources").iterdir(), key=lambda p: p.name):
        if f.name.endswith(".yml"):
            docs.append(yaml.safe_load(f.read_text(encoding="utf-8")))
    return tuple(docs) + (canonical_mapping_doc(),)


def _claims(m: SiemMapping, rm: RecordMap) -> bool:
    """Does source ``m`` claim the events ``rm`` (a fallback record) would otherwise read?"""
    return any(o.collect_with == rm.collect_with or o.kind in sch.yields_to(rm.kind) for o in m.records)


@cache
def for_siem(siem: str) -> tuple[SiemMapping, ...]:
    """Every source mapping available on this SIEM (sources without a block for it are not collected there).
    Generic (fallback) sources first, so their raw search terms keep their place when a specific source is added."""
    ms = [_parse(doc, siem, doc["siems"][siem]) for doc in mappings() if siem in (doc.get("siems") or {})]
    for m in ms:
        if m.fallback:
            for rm in m.records:
                rm.yields = tuple(o for o in ms if o is not m and not o.fallback and _claims(o, rm))
    return tuple(sorted(ms, key=lambda m: not m.fallback))


def collected_with(siem: str, stream: str) -> tuple[SiemMapping, ...]:
    """Sources with at least one record read by this canonical stream."""
    return tuple(m for m in for_siem(siem) if m.kinds_in(stream))


def flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    """A nested API object -> flat dotted keys, the shape mappings read ({"urgency": {"value": 80}} ->
    {"urgency.value": 80}). Lists stay values."""
    out: dict[str, Any] = {}
    for k, v in (obj or {}).items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


def api_records(siem: str, kind: str, obj: dict[str, Any]) -> list[dict[str, Any]]:
    """One object from the SIEM's API (an alert, an asset) -> internal records of this kind, through every mapping of
    the SIEM that recognizes it."""
    ev = flatten(obj)
    return [r for m in for_siem(siem) if kind in (rm.kind for rm in m.records) for r in m.to_records(ev, (kind,))]
