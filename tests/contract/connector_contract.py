"""The connector contract: every SIEM connector must pass these checks.

Usage from a connector's own test module::

    from tests.contract.connector_contract import ConnectorContract

    class TestElasticContract(ConnectorContract):
        @pytest.fixture
        def make_connector(self): ...   # returns callable(allow_writes: bool) -> connector

Checks only run for capabilities the connector declares.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from masterblaster.connectors.base import Capability, Connector, ProvisioningDisabled


def _event(snapshot_id: str) -> dict:
    return {
        "@timestamp": datetime.now(UTC).isoformat(),
        "event": {"kind": "enrichment", "dataset": "masterblaster.context", "action": "contract_test"},
        "masterblaster": {"context": {"type": "contract_test", "snapshot_id": snapshot_id}},
    }


class ConnectorContract:
    @pytest.fixture
    def make_connector(self):  # pragma: no cover - overridden by each connector's test class
        raise NotImplementedError

    def test_identity(self, make_connector):
        c = make_connector(False)
        assert isinstance(c, Connector)
        assert c.siem_type
        assert isinstance(c.capabilities(), set)
        assert all(f.name for f in type(c).settings_schema())

    def test_directory_lists_distinct_customers(self, make_connector):
        c = make_connector(False)
        if Capability.DIRECTORY not in c.capabilities():
            pytest.skip("no directory")
        customers = c.list_customers()
        assert len({s.external_id for s in customers}) == len(customers)

    def test_gated_writes_refuse_by_default(self, make_connector):
        c = make_connector(False)
        customer = c.list_customers()[0]
        caps = c.capabilities()
        if Capability.PROVISION in caps:
            plan = c.plan(customer)
            if not plan.ready:
                with pytest.raises(ProvisioningDisabled):
                    c.apply(customer, plan)
        if Capability.DETECTION_RULES_APPLY in caps:
            with pytest.raises(ProvisioningDisabled):
                c.apply_rules(customer, [])
        if Capability.AGENT_GUIDANCE_APPLY in caps:
            with pytest.raises(ProvisioningDisabled):
                c.apply_guidance(customer, "x")

    def test_provisioning_is_idempotent(self, make_connector):
        c = make_connector(True)
        if Capability.PROVISION not in c.capabilities():
            pytest.skip("no provisioning")
        customer = c.list_customers()[0]
        first = c.apply(customer, c.plan(customer))
        again = c.plan(customer)
        assert again.ready, "after provisioning, the plan must report nothing left to create"
        assert c.apply(customer, again).reference == first.reference

    def test_publish_then_verify_round_trip(self, make_connector):
        c = make_connector(True)
        caps = c.capabilities()
        if not {Capability.PUBLISH, Capability.VERIFY, Capability.PROVISION} <= caps:
            pytest.skip("needs publish + verify + provision")
        customer = c.list_customers()[0]
        dest = c.apply(customer, c.plan(customer))
        snap = f"contract-{uuid.uuid4().hex[:8]}"
        ids = c.publish(customer, dest, [_event(snap) for _ in range(3)])
        assert len(ids) == 3
        assert c.count(customer, snap, datetime(2000, 1, 1, tzinfo=UTC)) == 3

    def test_customer_isolation(self, make_connector):
        c = make_connector(True)
        caps = c.capabilities()
        if not {Capability.PUBLISH, Capability.VERIFY, Capability.PROVISION} <= caps or len(c.list_customers()) < 2:
            pytest.skip("needs two customers with publish + verify")
        a, b = c.list_customers()[:2]
        dest_a = c.apply(a, c.plan(a))
        snap = f"iso-{uuid.uuid4().hex[:8]}"
        c.publish(a, dest_a, [_event(snap)])
        assert c.count(b, snap, datetime(2000, 1, 1, tzinfo=UTC)) == 0
        with pytest.raises(ValueError):
            c.publish(b, dest_a, [_event(snap)])   # a destination is bound to its customer

    def test_publish_refused_without_writes(self, make_connector):
        writer = make_connector(True)
        if not {Capability.PUBLISH, Capability.PROVISION} <= writer.capabilities():
            pytest.skip("needs publish + provision")
        customer = writer.list_customers()[0]
        dest = writer.apply(customer, writer.plan(customer))
        with pytest.raises(ProvisioningDisabled):
            make_connector(False).publish(customer, dest, [_event("refused")])
