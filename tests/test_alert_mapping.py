"""SIEM alerts through the canonical schema (masterblaster/schema/alert.yml, docs/ALERT_SCHEMA.md): the Sekoia alert
and asset API objects become valid ``alert`` / ``alert_asset`` records through sources/siem_alerts.yml, with the
SIEM's statuses turned into open / closed."""
from __future__ import annotations

from masterblaster.normalization import mapping as idmap
from masterblaster.normalization import schema as sch
from tests.test_identity_mapping import public

# shapes of GET /v1/sic/alerts items and GET /v2/asset-management/assets/{uuid} (values replaced by examples)
SEKOIA_ALERT = {
    "uuid": "a-0001", "short_id": "ALexample1", "title": "Suspicious PowerShell", "community_uuid": "c-1",
    "rule": {"uuid": "r-1", "name": "PowerShell download cradle"}, "urgency": {"current_value": 82, "value": 60,
                                                                               "display": "Major"},
    "status": {"uuid": "s-1", "name": "Acknowledged"}, "created_at": 1763800000, "updated_at": 1763803600,
    "first_seen_at": "2026-11-22T08:26:40Z", "last_seen_at": "2026-11-22T09:00:00.123456Z",
    "assets": ["as-1", "as-2"], "source": "10.0.0.5", "target": None}
SEKOIA_ASSET = {"uuid": "as-1", "name": "laptop-0001", "type": "host", "category": "computer",
                "community_uuid": "c-1", "props": {"agent_id": "abc123", "edr_id": 4711, "empty": "", "on": True}}


def one(kind, obj):
    recs = idmap.api_records("sekoia", kind, obj)
    assert len(recs) == 1, recs
    assert sch.validate(kind, public(kind, recs[0])) == [], recs[0]
    return recs[0]


def test_sekoia_alert_becomes_a_canonical_alert():
    a = one("alert", SEKOIA_ALERT)
    assert {k: a[k] for k in ("id", "short_id", "rule", "urgency", "state", "status", "assets")} == {
        "id": "a-0001", "short_id": "ALexample1", "rule": "PowerShell download cradle", "urgency": 82,
        "state": "open", "status": "Acknowledged", "assets": ["as-1", "as-2"]}
    assert a["created_at"].startswith("2025-") or a["created_at"].startswith("2026-")      # epoch -> ISO UTC
    assert a["last_seen"] == "2026-11-22T09:00:00.123456+00:00"
    for status, state in (("Closed", "closed"), ("Rejected", "closed"), ("Pending", "open"), ("Ongoing", "open")):
        assert one("alert", {**SEKOIA_ALERT, "status": {"name": status}})["state"] == state
    assert one("alert", {**SEKOIA_ALERT, "status": None})["state"] == "open"
    bare = one("alert", {"uuid": "a-2", "short_id": "AL2"})                           # unknown stays unknown
    assert bare["state"] == "open" and "urgency" not in bare and "assets" not in bare


def test_sekoia_asset_becomes_a_canonical_alert_asset():
    a = one("alert_asset", SEKOIA_ASSET)
    assert (a["id"], a["name"], a["type"], a["ids"]) == ("as-1", "laptop-0001", "host", ["4711", "abc123"])
    assert one("alert_asset", {**SEKOIA_ASSET, "type": "account"})["type"] == "account"
    assert one("alert_asset", {**SEKOIA_ASSET, "type": "network"})["type"] == "other"
    assert idmap.api_records("sekoia", "alert", SEKOIA_ASSET) == []                  # an asset is not an alert
    assert idmap.api_records("sekoia", "alert_asset", SEKOIA_ALERT) == []


def test_alert_schema_is_shared_by_every_siem_block():
    """One file, one block per SIEM: every block that maps alerts maps both kinds."""
    doc = next(d for d in idmap.mappings() if d["source"] == "siem_alerts")
    for siem, block in doc["siems"].items():
        assert set(block["records"]) == {"alert", "alert_asset"}, siem
