"""Generate the Sekoia custom format (parser, taxonomy, smart descriptions) from schema/fields.yml.

Transport note: Sekoia's parser cannot reference a key named ``@timestamp``, so the connector copies it to
``timestamp`` when publishing and the parser maps it back.
"""
from __future__ import annotations

from typing import Any

from masterblaster.schema.fields import FieldSet, load

FORMAT_NAME = "MasterBlaster Context"
FORMAT_SLUG = "masterblaster-context"
FORMAT_DESCRIPTION = (
    "Context published by MasterBlaster 2.0 (Machine Derived + Business Context): business records, entity "
    "profiles, blast radius and posture changes, as enrichment events (event.dataset = masterblaster.context).")
# Sekoia taxonomy types; text/ip are stored as keyword, objects as dict
TAXONOMY_TYPE = {"keyword": "keyword", "text": "keyword", "long": "long", "float": "float", "boolean": "boolean",
                 "date": "date", "ip": "keyword", "array": "array", "object": "dict"}
SKIP_ECS = {"@timestamp", "message"}   # @timestamp mapped from `timestamp`; Sekoia keeps the raw event in `message`


def _ref(path: str) -> str:
    return "{{parsed.message." + path + "}}"


def parser(fs: FieldSet | None = None) -> dict[str, Any]:
    fs = fs or load()
    ecs = {"@timestamp": _ref("timestamp")}
    ecs.update({f.name: _ref(f.name) for f in fs.ecs if f.name not in SKIP_ECS})
    context = {f.name: _ref(f.name) for f in fs.fields}
    return {
        "name": FORMAT_SLUG,
        "pipeline": [
            {"name": "parsed", "external": {"name": "json.parse-json"}},
            {"name": "ecs"},
            {"name": "context"},
        ],
        "stages": {
            "ecs": {"actions": [{"set": ecs}]},
            "context": {"actions": [{"set": context}]},
        },
    }


def taxonomy(fs: FieldSet | None = None) -> list[dict[str, str]]:
    fs = fs or load()
    return [{"name": f.name, "type": TAXONOMY_TYPE[f.type], "description": f.description} for f in fs.fields]


def smart_descriptions(fs: FieldSet | None = None) -> list[dict[str, Any]]:
    ns = (fs or load()).namespace
    ds = {"field": "event.dataset", "value": ns}
    return [
        {"value": "{" + ns + ".summary}", "conditions": [ds, {"field": f"{ns}.summary"}]},
        {"value": "Posture change ({" + ns + ".change.kind}): {" + ns + ".change.subject} → {" + ns
                  + ".change.object} [expected: {" + ns + ".expected}, severity hint: {" + ns + ".severity_hint}]",
         "conditions": [ds, {"field": f"{ns}.type", "value": "posture_change"}, {"field": f"{ns}.change.kind"}]},
        {"value": "{" + ns + ".value} — {" + ns + ".guidance}",
         "conditions": [ds, {"field": f"{ns}.guidance"}, {"field": f"{ns}.value"}]},
    ]


def format_body(community_uuid: str | None = None, fs: FieldSet | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"name": FORMAT_NAME, "slug": FORMAT_SLUG, "description": FORMAT_DESCRIPTION,
                            "parser": parser(fs), "taxonomy": taxonomy(fs)}
    if community_uuid:
        body["community_uuid"] = community_uuid
    return body
