"""Connector schema artefacts are generated from fields.yml and must cover every field."""
import pytest

from masterblaster.connectors.elastic import schema as es
from masterblaster.connectors.elastic.connector import render_kql
from masterblaster.connectors.sekoia import schema as sk
from masterblaster.schema.fields import load

FS = load()


def _lookup(props: dict, dotted: str) -> dict:
    node = {"properties": props}
    for part in dotted.split("."):
        node = node["properties"][part]
    return node


def test_sekoia_parser_maps_every_field():
    p = sk.parser()
    context = p["stages"]["context"]["actions"][0]["set"]
    ecs = p["stages"]["ecs"]["actions"][0]["set"]
    assert set(context) == set(FS.names())
    assert all(v == "{{parsed.message." + k + "}}" for k, v in context.items())
    assert ecs["@timestamp"] == "{{parsed.message.timestamp}}"          # transported as `timestamp`
    assert "message" not in ecs                                        # Sekoia keeps the raw event there
    assert {f.name for f in FS.ecs} - {"@timestamp", "message"} <= set(ecs)


def test_sekoia_taxonomy_types():
    tax = {t["name"]: t["type"] for t in sk.taxonomy()}
    assert set(tax) == set(FS.names())
    assert tax["masterblaster.context.expected"] == "boolean"
    assert tax["masterblaster.context.change.before"] == "dict"
    assert tax["masterblaster.context.guidance"] == "keyword"
    assert set(tax.values()) <= {"keyword", "long", "float", "boolean", "date", "array", "dict"}


def test_sekoia_smart_descriptions_reference_real_fields():
    import re

    known = set(FS.names()) | {f.name for f in FS.ecs}
    for sd in sk.smart_descriptions():
        for ref in re.findall(r"\{([^}]+)\}", sd["value"]):
            assert ref in known, ref
        for cond in sd["conditions"]:
            assert cond["field"] in known, cond


@pytest.mark.elastic
def test_elastic_mappings_cover_every_field():
    props = es.mappings()["properties"]
    for f in FS.fields:
        assert _lookup(props, f.name) == es.MAPPING[f.type], f.name
    for f in FS.ecs:
        assert _lookup(props, f.name)["type"] == es.MAPPING[f.type]["type"], f.name
    assert _lookup(props, "event.ingested")["type"] == "date"
    assert _lookup(props, "masterblaster.context.change.before")["type"] == "flattened"
    assert es.mappings()["dynamic"] == "false"


@pytest.mark.elastic
def test_elastic_templates_and_naming():
    tpl = es.index_template()
    assert tpl["index_patterns"] == ["logs-masterblaster.context-*"] and tpl["priority"] > 100
    assert tpl["composed_of"] == [es.COMPONENT_TEMPLATE]
    assert tpl["template"]["settings"]["index.default_pipeline"] == es.PIPELINE
    assert es.component_template()["_meta"]["schema_version"] == FS.version
    assert es.data_stream_for("681E0B9B-4a50 Corp!") == "logs-masterblaster.context-681e0b9b_4a50_corp"
    assert es.data_stream_for("---") == "logs-masterblaster.context-default"


@pytest.mark.elastic
def test_kql_rendering():
    assert render_kql([{"field": "a", "value": False}, {"field": "b", "op": "in", "value": ["x", "y"]},
                       {"field": "c", "op": "exists"}]) == 'a : false and b : ("x" or "y") and c : *'
