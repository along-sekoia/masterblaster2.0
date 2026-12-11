import pytest

from masterblaster.schema.fields import SchemaError, load, parse


def test_fields_file_is_valid_and_keeps_v1_fields():
    fs = load()
    assert fs.namespace == "masterblaster.context" and fs.version == 4
    assert "masterblaster.context.customer_id" in fs.names() and "masterblaster.context.scope_id" not in fs.names()
    v1 = [f for f in fs.fields if f.since == 1]
    assert len(v1) == 36, "all fields proven live in production must stay (renaming breaks already-indexed events)"
    for name in ("masterblaster.context.guidance", "masterblaster.context.match_keys",
                 "masterblaster.context.expected", "masterblaster.context.severity_hint",
                 "masterblaster.context.change.kind"):
        assert name in fs.names()
    assert fs.get("masterblaster.context.expected").type == "boolean"


@pytest.mark.parametrize("bad, message", [
    ("version: 2\nnamespace: ns\nfields:\n  - {name: other.x, type: keyword, since: 1, description: d}", "start"),
    ("version: 2\nnamespace: ns\nfields:\n  - {name: ns.x, type: weird, since: 1, description: d}", "type"),
    ("version: 2\nnamespace: ns\nfields:\n  - {name: ns.x, type: keyword, since: 1, description: d}\n"
     "  - {name: ns.x, type: keyword, since: 1, description: d}", "duplicate"),
    ("version: 2\nnamespace: ns\nfields:\n  - {name: ns.x, type: keyword, since: 3, description: d}", "since"),
    ("version: 2\nnamespace: ns\nfields:\n  - {name: ns.x, type: keyword, since: 1, description: ''}", "description"),
    ("version: 2\nnamespace: ns\nfields:\n  - {name: ns.x, type: keyword, since: 1, description: d}\n"
     "  - {name: ns.x.y, type: keyword, since: 1, description: d}", "parent"),
])
def test_invalid_schemas_are_rejected(bad, message):
    with pytest.raises(SchemaError, match=message):
        parse(bad)
