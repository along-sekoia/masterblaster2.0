"""Directory posture through the canonical schema (masterblaster/schema/posture.yml, docs/POSTURE_SCHEMA.md):
every fact a directory source returns is a posture record; facts outside the schema never reach a snapshot; a new
directory tool plugs in through the registry and shares everything after the pull."""
from __future__ import annotations

from datetime import UTC, datetime

from masterblaster.normalization import schema as sch
from masterblaster.sources import bloodhound as bh
from masterblaster.sources import directory
from masterblaster.sources.directory import Fact, checked, from_record, to_record
from tests.test_posture import mock_bloodhound

NOW = datetime(2026, 9, 1, tzinfo=UTC)


def test_every_bloodhound_fact_is_a_posture_record():
    c = bh.BloodHoundClient("http://bh.test", "id", "key", transport=mock_bloodhound([]))
    res = bh.pull(c, known_host=lambda n: True, known_identity=lambda n, sam: True, now=NOW)
    good, bad = checked(res.facts)
    assert bad == [] and good == res.facts
    kinds = {f.kind for f in res.facts}
    assert kinds >= {"principal", "flag", "controls", "member_of", "admin_to", "entra_role", "group_member",
                     "entra_group_member", "owns", "app_role", "azure_control"}
    assert {k for k in sch.kinds() if sch.namespace(k) == "posture"} == kinds          # the schema, exactly


def test_records_round_trip_with_public_names():
    f = Fact("azure_control", "anna@corp.example", "Tenant Root Group", "identity", "other",
             (("right", "Owner"), ("target_kind", "managementgroup"), ("tier0", True)))
    rec = to_record(f)
    assert rec == {"subject": "anna@corp.example", "object": "Tenant Root Group", "subject_type": "identity",
                   "object_type": "other", "right": "Owner", "target_kind": "managementgroup", "tier_zero": True}
    assert sch.validate("azure_control", rec) == [] and from_record("azure_control", rec) == f


def test_facts_outside_the_schema_are_dropped():
    good, bad = checked({Fact("flag", "WS1", "not_a_flag", "host"), Fact("teleport", "a", "b"),
                         Fact("principal", "WS1", "", "host", attrs=(("enabled", "yes"),)),
                         Fact("flag", "WS1", "tier_zero", "host")})
    assert good == {Fact("flag", "WS1", "tier_zero", "host")} and len(bad) == 3


def test_a_directory_tool_registers_and_shares_the_pipeline(monkeypatch):
    """A made-up tool: its adapter returns schema records; the service builds and pulls it through the registry."""
    def pull(client, *, known_host, known_identity, stale_days, now):
        recs = [("principal", {"subject": "ann@corp.example", "subject_type": "identity", "privileged": True}),
                ("entra_role", {"subject": "ann@corp.example", "object": "Global Administrator",
                                "subject_type": "identity", "object_type": "other", "tier_zero": True})]
        return directory.PullResult(facts={from_record(k, r) for k, r in recs}, server_version=client)
    kind = directory.DirectoryKind("acme_directory", "Acme directory", ("url",), ("token",),
                                   lambda values, transport: f"acme {values['url']}", pull)
    monkeypatch.setitem(directory.REGISTRY, kind.kind, kind)
    client = directory.REGISTRY["acme_directory"].build({"url": "https://acme.test", "token": "t"}, None)
    res = directory.REGISTRY["acme_directory"].pull(client, known_host=None, known_identity=None, stale_days=30,
                                                    now=NOW)
    good, bad = checked(res.facts)
    assert bad == [] and {f.kind for f in good} == {"principal", "entra_role"}
    role = next(f for f in good if f.kind == "entra_role")
    assert role.attr_dict == {"tier0": True}                 # internal keys: posture.py / derive.py read these
