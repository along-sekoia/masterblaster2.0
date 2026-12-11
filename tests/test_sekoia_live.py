"""Live Sekoia checks — READ-ONLY. Skipped unless MB_TEST_SEKOIA_API_KEY is set.

The connector runs with writes disabled, so any platform-changing call would raise instead of happening.
Calls made: list communities/sub-communities, read formats/intakes/entities, the format *parse* endpoint (validates,
stores nothing), and an event search job (verification). No identifiers live in this file: the test customer and the
snapshot to count come from environment variables.

  MB_TEST_SEKOIA_API_KEY   API key (read access is enough)
  MB_TEST_SEKOIA_REGION    e.g. USA1
  MB_TEST_SEKOIA_CUSTOMER     community uuid of an approved test customer
  MB_TEST_SEKOIA_SNAPSHOT  (optional) a snapshot id already delivered to that customer
  MB_TEST_SEKOIA_SNAPSHOT_COUNT  (optional) its expected event count
"""
import os
from datetime import UTC, datetime, timedelta

import pytest

from masterblaster.connectors.base import Customer, ProvisioningDisabled
from masterblaster.connectors.sekoia.connector import SekoiaConnector
from masterblaster.schema.fields import load

pytestmark = pytest.mark.sekoia_live


@pytest.fixture(scope="module")
def live():
    key = os.environ.get("MB_TEST_SEKOIA_API_KEY")
    if not key:
        pytest.skip("MB_TEST_SEKOIA_API_KEY not set (live Sekoia checks skipped)")
    c = SekoiaConnector({"region": os.environ.get("MB_TEST_SEKOIA_REGION", "FRA1"), "api_key": key},
                        allow_writes=False)
    return c, os.environ.get("MB_TEST_SEKOIA_CUSTOMER")


def test_directory(live):
    c, customer_id = live
    customers = c.list_customers()
    assert customers, "the key sees no communities"
    print(f"\n  directory: {len(customers)} communities, "
          f"{sum(1 for s in customers if s.parent_external_id)} of them sub-communities")
    if customer_id:
        assert customer_id in {s.external_id for s in customers}


def test_plan_is_read_only(live):
    c, customer_id = live
    if not customer_id:
        pytest.skip("MB_TEST_SEKOIA_CUSTOMER not set")
    plan = c.plan(Customer(customer_id, "test customer"))
    print(f"\n  plan: exists={sorted(plan.exists)} to_create={plan.to_create} notes={plan.notes}")
    if not plan.ready:
        with pytest.raises(ProvisioningDisabled):     # proves nothing would be written with writes off
            c.apply(Customer(customer_id, "test customer"), plan)


def test_generated_parser_on_the_platform(live):
    c, _ = live
    ev = {"@timestamp": datetime.now(UTC).isoformat(), "message": "MasterBlaster parser check",
          "event": {"kind": "enrichment", "dataset": "masterblaster.context", "action": "context_upsert"},
          "user": {"name": "parser.check@example.com"}, "related": {"user": ["parser.check"]},
          "masterblaster": {"context": {"type": "posture_change", "state": "active", "expected": False,
                                        "severity_hint": "high", "impact": ["object:tier0"],
                                        "change": {"kind": "tier0_control_added", "subject": "parser.check",
                                                   "object": "dc01", "before": {"controllers": 1}},
                                        "snapshot_id": "parser-check", "customer_id": "parser-check"}}}
    out = c.parse_preview([ev])[0]
    ctx = out.get("masterblaster", {}).get("context", {})
    status = out.get("sekoiaio", {}).get("intake", {}).get("parsing_status")
    print(f"\n  parse: status={status} context_fields={sorted(ctx)}")
    assert status == "success"
    assert ctx.get("severity_hint") == "high" and ctx.get("expected") is False
    assert ctx.get("change", {}).get("kind") == "tier0_control_added"
    assert out.get("user", {}).get("name") == "parser.check@example.com"
    assert "@timestamp" in out


def test_verify_counts_a_delivered_snapshot(live):
    c, customer_id = live
    snap = os.environ.get("MB_TEST_SEKOIA_SNAPSHOT")
    if not (customer_id and snap):
        pytest.skip("MB_TEST_SEKOIA_CUSTOMER / MB_TEST_SEKOIA_SNAPSHOT not set")
    n = c.count(Customer(customer_id, "test customer"), snap, datetime.now(UTC) - timedelta(days=30))
    print(f"\n  verify: snapshot has {n} event(s) in the platform")
    expected = os.environ.get("MB_TEST_SEKOIA_SNAPSHOT_COUNT")
    if expected:
        assert n == int(expected)


def test_fields_yml_is_what_the_plan_compares_against():
    assert len(load().names()) >= 36


def test_telemetry_reads(live):
    """Phase 5b: each telemetry stream of the test customer, last 24 h, a few pages. Search jobs only (reads)."""
    from masterblaster.connectors.base import CanonicalStream
    from masterblaster.machine.collect import to_batch

    c, customer_id = live
    if not customer_id:
        pytest.skip("MB_TEST_SEKOIA_CUSTOMER not set")
    c.backfill_days = 1
    customer = Customer(customer_id, "test customer")
    now = datetime.now(UTC)
    for stream in (CanonicalStream.PROCESS_START, CanonicalStream.NETWORK_CONNECTION,
                   CanonicalStream.AUTHENTICATION, CanonicalStream.SIGN_IN):
        cursor, records, pages = None, [], 0
        while pages < 5:
            page = c.fetch(customer, stream, cursor, now, limit=200)
            records += page.items
            cursor, pages = page.next_cursor, pages + 1
            if page.exhausted:
                break
        batch = to_batch(stream, records)                    # every record translates without error
        kinds = {r["type"] for r in records}
        print(f"\n  telemetry {stream}: {len(records)} records {sorted(kinds)} in {pages} page(s); "
              f"batch p={len(batch.process_events)} n={len(batch.netconn_events)} a={len(batch.auth_events)} "
              f"s={len(batch.signin_events)}")


def test_agent_reads(live):
    """Phase 7 (reads only): rules that can carry a runbook, one runbook, and the AI agent's verdicts in the pilot."""
    from datetime import UTC, datetime, timedelta

    from masterblaster.agents.guidance import BLOCK_START

    c, customer_id = live
    rules = c.list_rules()
    assert rules and all(r["uuid"] for r in rules)
    runbook = c.get_runbook(rules[0]["uuid"])
    print(f"\n  agents: {len(rules)} rules readable; first runbook {len(runbook)} chars, "
          f"MasterBlaster block present: {BLOCK_START in runbook}")
    if not customer_id:
        return
    now = datetime.now(UTC)
    window = f"{(now - timedelta(days=7)):%Y-%m-%dT%H:%M:%S.000Z},{now:%Y-%m-%dT%H:%M:%S.999Z}"
    alerts = c._paged("/v1/sic/alerts", **{"match[community_uuid]": customer_id, "date[updated_at]": window})
    verdicts = [a for a in alerts if (a.get("verdict") or {}).get("analysis")
                or (a.get("verdict") or {}).get("updated_by")]
    by = {}
    for a in verdicts:
        kind = a["verdict"].get("updated_by_type") or "unknown"
        by[kind] = by.get(kind, 0) + 1
    print(f"  pilot evidence (7 days): {len(alerts)} alerts, {len(verdicts)} with a verdict, by {by}")
