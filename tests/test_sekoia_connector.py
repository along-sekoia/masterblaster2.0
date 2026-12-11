from datetime import UTC, datetime

import pytest

from masterblaster.connectors.base import ProvisioningDisabled
from masterblaster.connectors.sekoia import schema
from masterblaster.connectors.sekoia.connector import ProvisioningError, SekoiaConnector
from masterblaster.schema.fields import load
from tests.contract.connector_contract import ConnectorContract
from tests.fakes.sekoia_api import API, INTAKE, FakeSekoia


def connector(fake: FakeSekoia, allow_writes: bool, **extra) -> SekoiaConnector:
    settings = {"region": "USA1", "api_key": "test-key", "api_url": API, "intake_url": INTAKE, **extra}
    return SekoiaConnector(settings, allow_writes=allow_writes, transport=fake.transport, poll_seconds=0)


class TestSekoiaContract(ConnectorContract):
    """The same contract every SIEM connector must pass, against the fake Sekoia API."""

    @pytest.fixture
    def make_connector(self):
        fake = FakeSekoia()
        return lambda allow_writes: connector(fake, allow_writes, parent_community="parent-0")


def test_directory_lists_customers_as_sub_communities():
    fake = FakeSekoia(subs=("c1", "c2", "c3"))
    customers = {s.external_id: s for s in connector(fake, False).list_customers()}
    assert set(customers) == {"c1", "c2", "c3"}                       # the MSSP parent is not a customer
    assert customers["c2"].parent_external_id == "parent-0"
    only_subs = connector(fake, False, parent_community="parent-0").list_customers()
    assert {s.external_id for s in only_subs} == {"c1", "c2", "c3"}


def test_plan_only_reads():
    fake = FakeSekoia()
    plan = connector(fake, False).plan(connector(fake, False).list_customers()[0])
    assert plan.to_create == ["format", "intake"] and plan.exists == {"entity": "entity-comm-a"}
    assert {m for m, _ in fake.requests} == {"GET"}


def test_writes_refused_before_any_change():
    fake = FakeSekoia()
    c = connector(fake, False)
    customer = c.list_customers()[0]
    with pytest.raises(ProvisioningDisabled):
        c.apply(customer, c.plan(customer))
    assert {m for m, _ in fake.requests} == {"GET"} and fake.formats == {} and fake.intakes == {}


def test_apply_creates_format_from_fields_yml_and_intake_on_existing_entity():
    fake = FakeSekoia()
    c = connector(fake, True)
    customer = c.list_customers()[0]
    dest = c.apply(customer, c.plan(customer))
    fmt = fake.formats[dest.reference["format"]]
    assert fmt["name"] == "MasterBlaster Context" and fmt["community_uuid"] == customer.external_id
    assert {t["name"] for t in fmt["taxonomy"]} == set(load().names())
    assert fake.smart[dest.reference["format"]] == schema.smart_descriptions()
    intake = fake.intakes[dest.reference["intake"]]
    assert intake["entity_uuid"] == "entity-comm-a" and intake["name"] == "MasterBlaster"
    assert dest.secret == intake["intake_key"]


def test_outdated_format_is_updated_in_place():
    fake = FakeSekoia()
    fid = fake.seed_format("comm-a", ["masterblaster.context.record_id"])   # an old, smaller schema
    c = connector(fake, True)
    customer = c.list_customers()[0]
    plan = c.plan(customer)
    assert "format_update" in plan.to_create and plan.exists["format"] == fid
    c.apply(customer, plan)
    assert ("PUT", f"/v1/ingest/formats/{fid}/") in fake.requests
    assert len(fake.formats) == 1 and {t["name"] for t in fake.formats[fid]["taxonomy"]} == set(load().names())


def test_community_without_entity_is_reported_not_guessed():
    fake = FakeSekoia(no_entity=("comm-a",))
    c = connector(fake, True)
    customer = c.list_customers()[0]
    plan = c.plan(customer)
    assert any("no entity" in n for n in plan.notes)
    with pytest.raises(ProvisioningError):
        c.apply(customer, plan)
    assert fake.formats == {} and fake.intakes == {}


def test_publish_and_verify_with_intake_key():
    fake = FakeSekoia()
    c = connector(fake, True)
    customer = c.list_customers()[0]
    dest = c.apply(customer, c.plan(customer))
    ev = {"@timestamp": datetime.now(UTC).isoformat(), "masterblaster": {"context": {"snapshot_id": "s1"}}}
    assert len(c.publish(customer, dest, [ev] * 150)) == 150            # batched (100 + 50)
    assert c.count(customer, "s1", datetime(2000, 1, 1, tzinfo=UTC)) == 150
    assert sum(1 for m, p in fake.requests if p == "/jsons") == 2


def test_parse_preview_uses_generated_parser():
    fake = FakeSekoia()
    out = connector(fake, False).parse_preview([{"@timestamp": "2026-01-01T00:00:00Z"}])
    assert out[0]["fields"] == ["context", "ecs"]


def test_render_rules_to_sekoia_query():
    c = connector(FakeSekoia(), False)
    rendered = c.render_rules([{"name": "Unexpected critical change", "severity": "high", "conditions": [
        {"field": "event.dataset", "value": "masterblaster.context"},
        {"field": "masterblaster.context.expected", "value": False},
        {"field": "masterblaster.context.severity_hint", "op": "in", "value": ["high", "critical"]}]}])
    assert rendered[0]["query"] == ('event.dataset:"masterblaster.context" AND masterblaster.context.expected:false'
                                    ' AND masterblaster.context.severity_hint:("high" OR "critical")')
