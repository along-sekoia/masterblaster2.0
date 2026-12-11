"""Generate Elasticsearch artefacts (component template, index template, ingest pipeline) from schema/fields.yml.

Layout: one data stream per customer, ``logs-masterblaster.context-<customer>``, all matching one index template that
composes the generated mappings and runs the MasterBlaster ingest pipeline.
"""
from __future__ import annotations

import re
from typing import Any

from masterblaster.schema.fields import FieldSet, load

COMPONENT_TEMPLATE = "masterblaster-context@mappings"
INDEX_TEMPLATE = "masterblaster-context"
PIPELINE = "masterblaster-context"
DATA_STREAM_PREFIX = "logs-masterblaster.context-"
TEMPLATE_PRIORITY = 300            # above the built-in logs-*-* template (100)

MAPPING = {
    "keyword": {"type": "keyword", "ignore_above": 1024},
    "text": {"type": "text"},
    "long": {"type": "long"},
    "float": {"type": "float"},
    "boolean": {"type": "boolean"},
    "date": {"type": "date"},
    "ip": {"type": "ip"},
    "array": {"type": "keyword", "ignore_above": 1024},   # Elasticsearch arrays are implicit
    "object": {"type": "flattened"},                      # free-form before/after state, no mapping explosion
}


def data_stream_for(customer_external_id: str) -> str:
    """Data stream namespaces must be lowercase and may not contain '-' (type-dataset-namespace convention)."""
    ns = re.sub(r"[^a-z0-9_]", "_", customer_external_id.lower()).strip("_")[:90] or "default"
    return DATA_STREAM_PREFIX + ns


def _insert(props: dict, dotted: str, mapping: dict) -> None:
    parts = dotted.split(".")
    node = props
    for part in parts[:-1]:
        node = node.setdefault(part, {"properties": {}})["properties"]
    node[parts[-1]] = dict(mapping)


def mappings(fs: FieldSet | None = None) -> dict[str, Any]:
    fs = fs or load()
    props: dict[str, Any] = {}
    for f in fs.ecs:
        _insert(props, f.name, MAPPING[f.type])
    for f in fs.fields:
        _insert(props, f.name, MAPPING[f.type])
    _insert(props, "event.ingested", MAPPING["date"])     # set by the ingest pipeline
    return {"dynamic": "false", "properties": props}


def component_template(fs: FieldSet | None = None) -> dict[str, Any]:
    fs = fs or load()
    return {"template": {"mappings": mappings(fs)},
            "_meta": {"managed_by": "masterblaster", "schema_version": fs.version}}


def index_template(fs: FieldSet | None = None) -> dict[str, Any]:
    fs = fs or load()
    return {
        "index_patterns": [DATA_STREAM_PREFIX + "*"],
        "data_stream": {},
        "priority": TEMPLATE_PRIORITY,
        "composed_of": [COMPONENT_TEMPLATE],
        "template": {"settings": {"index.default_pipeline": PIPELINE}},
        "_meta": {"managed_by": "masterblaster", "schema_version": fs.version},
    }


def ingest_pipeline(fs: FieldSet | None = None) -> dict[str, Any]:
    fs = fs or load()
    return {
        "description": "MasterBlaster context events",
        "processors": [
            {"set": {"field": "event.ingested", "value": "{{{_ingest.timestamp}}}"}},
            {"set": {"field": "event.dataset", "value": fs.namespace, "override": False}},
            {"set": {"field": "event.kind", "value": "enrichment", "override": False}},
        ],
        "_meta": {"managed_by": "masterblaster", "schema_version": fs.version},
    }
