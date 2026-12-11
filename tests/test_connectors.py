from datetime import UTC

import pytest

from masterblaster.connectors import ProvisioningDisabled, available, create
from masterblaster.connectors.base import CanonicalStream, Capability
from tests.contract.connector_contract import ConnectorContract


class TestFakeConnectorContract(ConnectorContract):
    """The fake connector must satisfy the same contract every real SIEM connector will."""

    @pytest.fixture
    def make_connector(self):
        return lambda allow_writes: create("fake", {"customers": ["a", "b"]}, allow_writes=allow_writes)


def test_registry_lists_fake_and_rejects_unknown():
    assert "fake" in available()
    with pytest.raises(KeyError):
        create("not-a-siem", {})


def test_writes_off_by_default():
    c = create("fake", {})
    assert c.allow_writes is False
    with pytest.raises(ProvisioningDisabled):
        c.push_criticality(c.list_customers()[0], [])


def test_telemetry_paging_with_opaque_cursor():
    from datetime import datetime

    c = create("fake", {})
    customer = c.list_customers()[0]
    c.add_telemetry(customer, CanonicalStream.AUTHENTICATION, [{"n": i} for i in range(5)])
    page1 = c.fetch(customer, CanonicalStream.AUTHENTICATION, None, datetime.now(UTC), limit=3)
    page2 = c.fetch(customer, CanonicalStream.AUTHENTICATION, page1.next_cursor, datetime.now(UTC), limit=3)
    assert [e["n"] for e in page1.items] == [0, 1, 2] and not page1.exhausted
    assert [e["n"] for e in page2.items] == [3, 4] and page2.exhausted


def test_core_never_imports_a_siem():
    """Guard rail: only masterblaster/connectors/<siem>/ may mention a SIEM by name in imports."""
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parent.parent / "masterblaster"
    offenders = []
    for path in root.rglob("*.py"):
        rel = path.relative_to(root).as_posix()
        if rel.startswith("connectors/"):
            continue
        text = path.read_text(encoding="utf-8")
        if re.search(r"^\s*(from|import)\s+[\w.]*(sekoia|elastic|splunk|sentinel)", text, re.M | re.I):
            offenders.append(rel)
    assert offenders == [], f"SIEM-specific imports outside connectors/: {offenders}"


def test_capabilities_are_declared():
    assert Capability.PUBLISH in create("fake", {}).capabilities()
