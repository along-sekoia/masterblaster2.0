"""The host / identity page's "What to know" sentences and the gaps-first ordering (pure functions, no database)."""
from datetime import UTC, datetime
from types import SimpleNamespace

from masterblaster.api import views


def _host(accounts, alerts=()):
    return {"known": True, "accounts": accounts, "alerts": list(alerts)}


def test_gaps_first_orders_uncovered_then_covered_then_noise():
    rows = [{"account": "ok", "expected": True}, {"account": "noise", "excluded": "machine account"},
            {"account": "gap", "expected": False}]
    assert [r["account"] for r in views.gaps_first(rows)] == ["gap", "ok", "noise"]


def test_brief_puts_what_nobody_explained_first():
    observed = _host([{"account": "svc_backup", "expected": False}, {"account": "a.martin", "expected": True},
                      {"account": "DC01$", "excluded": "machine"}],
                     alerts=[{"open": True, "rule": "LSASS access"}, {"open": False, "rule": "old"}])
    window = SimpleNamespace(kind="maintenance", title="CHG-2231", valid_until=datetime(2026, 12, 12, 18, tzinfo=UTC))
    reach = [{"level": "tier0", "hosts": [{"host": "dc02"}], "uncovered": 0},
             {"level": "high", "hosts": [{"host": "fs-02"}, {"host": "fs-03"}], "uncovered": 1}]
    changes = [{"expected": False, "guidance": "Domain Admins gained svc_deploy"}]
    brief = views.entity_brief("host", label=SimpleNamespace(criticality="tier0"), ledger=[], observed=observed,
                               posture={"changes": changes}, reach=reach, context=[window], pending=1, window=30)
    kinds = [b["kind"] for b in brief]
    assert kinds == sorted(kinds, key=["gap", "info", "quiet"].index)
    text = " ".join(b["text"] for b in brief)
    assert "1 of the 2 accounts that logged on in 30 days is not covered by a rule: svc_backup." in text
    assert "1 directory change nobody explained; latest: Domain Admins gained svc_deploy." in text
    assert "1 open alert names this host: LSASS access." in text
    assert "“CHG-2231” is active until Sat 12 Dec, 18:00 UTC" in text
    assert "1 label change is waiting for SOC approval." in text
    assert "reach 3 hosts, 1 of them Tier 0." in text


def test_brief_says_when_nothing_is_unexplained_or_nothing_is_known():
    calm = views.entity_brief("identity", label=SimpleNamespace(), ledger=[], observed={"known": True, "hosts": []},
                              posture=None, reach=[], context=[], pending=0, window=7)
    assert calm == [{"kind": "quiet", "text": "Nothing unexplained: what was declared fits what was observed."}]
    unknown = views.entity_brief("host", label=None, ledger=[], observed={"known": False}, posture=None, reach=[],
                                 context=[], pending=0, window=30)
    assert [b["kind"] for b in unknown] == ["gap", "quiet"]
    assert "Nobody has labelled this host yet" in unknown[0]["text"]


def _row(name, label=None, crit="standard"):
    return SimpleNamespace(entity=SimpleNamespace(id=name, display_name=name), label=label, criticality=crit)


def test_attention_reasons_for_hosts_and_identities():
    dc = _row("dc01", SimpleNamespace(identity_type=None), "high")
    assert views.attention("host", dc, {"derived_role": "domain_controller"}) == [
        "Looks like a domain controller, not Tier 0"]
    assert views.attention("host", _row("web"), {"important": True, "exposure": "public"}, 2) == [
        "Looks important, not labelled", "Internet-facing, not labelled", "2 directory changes nobody explained"]
    assert views.attention("host", _row("t0", SimpleNamespace(), "tier0"), {"derived_role": "domain_controller"}) == []
    admin = _row("adm", SimpleNamespace(identity_type="standard_user"))
    assert views.attention("identity", admin, {"privileged": True}) == ["Privileged, labelled a standard user"]
    assert views.attention("identity", _row("x"), {"privileged": True}) == ["Privileged, no identity type"]


def test_list_views_put_the_most_critical_needs_first():
    rows = [_row("a-std"), _row("b-t0", SimpleNamespace(identity_type=None), "tier0"),
            _row("c-calm", SimpleNamespace())]
    observed = {"a-std": {"privileged": True}, "b-t0": {"privileged": True}}
    split = views.list_views("identity", rows, observed, {})
    assert [r.entity.id for r in split["rows"]["attention"]] == ["b-t0", "a-std"]
    assert split["default"] == "attention" and [r.entity.id for r in split["rows"]["unlabelled"]] == ["a-std"]
    assert [r.entity.id for r in split["rows"]["crown"]] == ["b-t0"]
    apps = views.list_views("application", rows, {}, {})
    assert "attention" not in apps["rows"] and apps["default"] == "all"
