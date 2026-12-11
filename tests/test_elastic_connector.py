"""Elastic connector: unit tests (mocked HTTP) + the full contract suite live against the local stack."""
import base64
import json
import os
import secrets
import uuid
from datetime import UTC, datetime

import httpx
import pytest

from masterblaster.connectors.base import Customer, Destination, ProvisioningDisabled
from masterblaster.connectors.elastic.connector import ElasticConnector, ElasticError
from tests.contract.connector_contract import ConnectorContract

URL = "http://es.test:9200"
FAKE_KEY = base64.b64encode(secrets.token_bytes(12)).decode()   # generated per run: no key literals in the repo

pytestmark = pytest.mark.elastic          # the whole Elastic connector (on hold: see conftest)


def mock_es(record: list, *, existing: bool = False, bulk_errors: bool = False):
    def handle(req: httpx.Request) -> httpx.Response:
        record.append((req.method, req.url.path, req.headers.get("authorization", "")))
        p = req.url.path
        if req.method == "GET":
            if p == "/_security/api_key":
                return httpx.Response(200, json={"api_keys": [{"id": "k1"}] if existing else []})
            if not existing:
                return httpx.Response(404, json={})
            if p.startswith("/_component_template/"):
                return httpx.Response(200, json={"component_templates": [
                    {"component_template": {"_meta": {"schema_version": 2}}}]})
            return httpx.Response(200, json={"ok": True})
        if p == "/_security/api_key":
            return httpx.Response(200, json={"id": "k1", "encoded": FAKE_KEY})
        if p.endswith("/_bulk"):
            lines = req.content.decode().strip().split("\n")
            n = len(lines) // 2
            items = [{"create": ({"error": {"type": "mapper_parsing_exception"}} if bulk_errors else
                                 {"_id": f"d{i}", "status": 201})} for i in range(n)]
            return httpx.Response(200, json={"errors": bulk_errors, "items": items})
        return httpx.Response(200, json={"acknowledged": True})
    return httpx.MockTransport(handle)


def make(record, allow_writes=False, **kw):
    return ElasticConnector({"url": URL, "username": "elastic", "password": "x", "customers": "acme,globex"},
                            allow_writes=allow_writes, transport=mock_es(record, **kw))


def test_static_directory():
    assert [s.external_id for s in make([]).list_customers()] == ["acme", "globex"]


def test_plan_is_read_only_and_lists_everything_missing():
    rec = []
    plan = make(rec).plan(Customer("acme", "acme"))
    assert plan.to_create == ["component_template", "pipeline", "index_template", "data_stream", "api_key"]
    assert {m for m, _, _ in rec} == {"GET"}


def test_apply_refused_without_writes():
    rec = []
    c = make(rec)
    with pytest.raises(ProvisioningDisabled):
        c.apply(Customer("acme", "acme"), c.plan(Customer("acme", "acme")))
    assert {m for m, _, _ in rec} == {"GET"}


def test_apply_creates_customerd_key_and_publishes_with_it():
    rec = []
    c = make(rec, allow_writes=True)
    customer = Customer("acme", "acme")
    dest = c.apply(customer, c.plan(customer))
    assert dest.reference == {"data_stream": "logs-masterblaster.context-acme", "api_key_id": "k1"}
    assert dest.secret == FAKE_KEY
    ids = c.publish(customer, dest, [{"@timestamp": "2026-01-01T00:00:00Z"}] * 3)
    assert len(ids) == 3
    bulk = [r for r in rec if r[1].endswith("/_bulk")][0]
    assert bulk[1] == "/logs-masterblaster.context-acme/_bulk"
    assert bulk[2] == f"ApiKey {FAKE_KEY}"              # scoped key, not the admin credentials


def test_bulk_errors_raise():
    c = make([], allow_writes=True, existing=True, bulk_errors=True)
    customer = Customer("acme", "acme")
    dest = Destination(customer, {"data_stream": "logs-masterblaster.context-acme"}, secret=FAKE_KEY)
    with pytest.raises(ElasticError, match="rejected"):
        c.publish(customer, dest, [{"@timestamp": "2026-01-01T00:00:00Z"}])


def test_publish_never_falls_back_to_admin_credentials():
    rec = []
    c = make(rec, allow_writes=True, existing=True)
    customer = Customer("acme", "acme")
    with pytest.raises(ElasticError, match="no customer API key"):
        c.publish(customer, Destination(customer, {"data_stream": "x"}, secret=None), [{"@timestamp": "t"}])
    assert not any(p.endswith("/_bulk") for _, p, _ in rec)


# --- live, against the local Elastic stack -----------------------------------------------------------------------


@pytest.fixture
def live_elastic():
    url, password = os.environ.get("MB_TEST_ELASTIC_URL"), os.environ.get("MB_TEST_ELASTIC_PASSWORD")
    if not url or not password:
        pytest.skip("MB_TEST_ELASTIC_URL / MB_TEST_ELASTIC_PASSWORD not set (live Elastic tests skipped)")
    run = uuid.uuid4().hex[:8]
    customers = f"ct_{run}_a,ct_{run}_b"
    settings = {"url": url, "username": "elastic", "password": password, "customers": customers}
    yield settings
    admin = httpx.Client(auth=("elastic", password), timeout=30)   # clean up everything this run created
    admin.delete(f"{url}/_data_stream/logs-masterblaster.context-ct_{run}_*")
    keys = admin.get(f"{url}/_security/api_key", params={"owner": "true"}).json()   # name filter has no wildcards
    ids = [k["id"] for k in keys.get("api_keys", [])
           if not k.get("invalidated") and f"ct_{run}_" in k.get("name", "")]
    if ids:
        admin.request("DELETE", f"{url}/_security/api_key", content=json.dumps({"ids": ids}),
                      headers={"Content-Type": "application/json"})


class TestElasticContractLive(ConnectorContract):
    @pytest.fixture
    def make_connector(self, live_elastic):
        return lambda allow_writes: ElasticConnector(live_elastic, allow_writes=allow_writes)


def test_live_round_trip_is_mapped_and_searchable(live_elastic):
    c = ElasticConnector(live_elastic, allow_writes=True)
    customer = c.list_customers()[0]
    dest = c.apply(customer, c.plan(customer))
    ev = {"@timestamp": datetime.now(UTC).isoformat(), "event": {"action": "context_upsert"},
          "host": {"ip": ["203.0.113.7"]},
          "masterblaster": {"context": {"snapshot_id": "live-1", "expected": False, "severity_hint": "high",
                                        "change": {"before": {"any": "shape"}}}}}
    c.publish(customer, dest, [ev])
    assert c.count(customer, "live-1", datetime(2000, 1, 1, tzinfo=UTC)) == 1
    admin = httpx.Client(auth=("elastic", live_elastic["password"]), timeout=30)
    ds = dest.reference["data_stream"]
    hit = admin.post(f"{live_elastic['url']}/{ds}/_search", json={"query": {"bool": {"filter": [
        {"term": {"masterblaster.context.expected": False}},
        {"term": {"host.ip": "203.0.113.0/24"}}]}}}).json()["hits"]["hits"]
    assert len(hit) == 1                                    # typed mappings: boolean + ip range search work
    doc = hit[0]["_source"]
    assert doc["event"]["dataset"] == "masterblaster.context" and "ingested" in doc["event"]   # ingest pipeline ran
    with pytest.raises(httpx.HTTPError):   # the scoped key cannot write to another customer's data stream
        other = c.list_customers()[1]
        other_dest = c.apply(other, c.plan(other))
        r = httpx.post(f"{live_elastic['url']}/{other_dest.reference['data_stream']}/_doc",
                       headers={"Authorization": f"ApiKey {dest.secret}"}, json={"@timestamp": ev["@timestamp"]})
        r.raise_for_status()
