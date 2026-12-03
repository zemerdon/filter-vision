"""Root-owned active custom deletion never bypasses legacy signatures."""
from __future__ import annotations

import json
import os
import sqlite3

import pytest

from filter_vision.bulk_rule_management import (
    delete_root_approved_rules, RuleManagementError)
from filter_vision.rule_activation import (
    read_approvals, source_digest, _write_root_policy)
from filter_vision.managed_rules import read_managed, _write as write_managed
from test_rule_activation import approved_fixture


def prepared(approved_fixture):
    store, policy, ap = approved_fixture
    mp = ap.parent / "managed.json"
    with store.db() as con:
        selected = [dict(con.execute(
            "SELECT * FROM rules WHERE id=?", (rid,)).fetchone())
                    for rid in (24, 25)]
    approvals = [
        {"id": row["id"], "sha256": source_digest(row), "accounts": [1, 2]}
        for row in selected]
    managed = {"legacy": [], "custom": [{
        "id": 24, "sha256": approvals[0]["sha256"],
        "override": {"kind": "sender_domain", "field": "From",
                     "pattern": "campaign.example.invalid",
                     "label": "Synthetic override"},
    }]}
    _write_root_policy(ap, approvals)
    write_managed(mp, managed)
    return store, policy, ap, mp, approvals, managed


def snapshot(store, ap, mp):
    with store.db() as con:
        rows = [dict(r) for r in con.execute("SELECT * FROM rules ORDER BY id")]
        scopes = [tuple(r) for r in con.execute(
            "SELECT * FROM rule_scopes ORDER BY rule_id,account_id")]
        audits = [tuple(r) for r in con.execute(
            "SELECT event,detail FROM audit_events ORDER BY id")]
    return rows, scopes, audits, read_approvals(ap), read_managed(mp)


def delete(store, policy, ap, mp, approvals, ids=(24, 25)):
    entries = [{"id": a["id"], "sha256": a["sha256"]}
               for a in approvals if a["id"] in ids]
    return delete_root_approved_rules(
        store, entries, [1, 2],
        managed_path=mp, approvals_path=ap,
        policy_loader=lambda: policy)


def test_root_deletes_active_custom_and_draft_in_same_transaction(approved_fixture):
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    result = delete(store, policy, ap, mp, approvals)
    assert "2 custom rule(s) deleted" in result
    with store.db() as con:
        ids = {r[0] for r in con.execute("SELECT id FROM rules")}
        assert ids == set(range(1, 23))
        assert con.execute(
            "SELECT COUNT(*) FROM rule_scopes").fetchone()[0] == 44
        assert con.execute(
            "SELECT event FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()[0] \
            == "root_rules_bulk_deleted"
    assert read_approvals(ap) == []
    assert read_managed(mp) == {"legacy": [], "custom": []}
    # The existing immutable two-account legacy SHA checks still pass.
    from filter_vision.live import _active_rules
    for account in policy["accounts"]:
        assert len(_active_rules(
            store, account, policy, include_extra=False)[1]) == 22


def test_legacy_mixed_batch_is_rejected_atomically(approved_fixture):
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    with store.db() as con:
        original = dict(con.execute(
            "SELECT * FROM rules WHERE id=1").fetchone())
    before = snapshot(store, ap, mp)
    with pytest.raises(RuleManagementError, match="Imported signatures"):
        delete_root_approved_rules(
            store, [
                {"id": 24, "sha256": approvals[0]["sha256"]},
                {"id": 1, "sha256": source_digest(original)}],
            [1, 2], managed_path=mp, approvals_path=ap,
            policy_loader=lambda: policy)
    assert snapshot(store, ap, mp) == before


def test_selected_stale_sha_and_forged_ids_fail_closed(approved_fixture):
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    before = snapshot(store, ap, mp)
    for entries in (
        [{"id": 24, "sha256": "a" * 64}],
        [{"id": 24, "sha256": approvals[0]["sha256"]}] * 2,
        [{"id": True, "sha256": approvals[0]["sha256"]}],
        [{"id": 24, "sha256": approvals[0]["sha256"], "kind": "legacy"}],
    ):
        with pytest.raises(RuleManagementError):
            delete_root_approved_rules(
                store, entries, [1, 2],
                managed_path=mp, approvals_path=ap,
                policy_loader=lambda: policy)
        assert snapshot(store, ap, mp) == before


def test_root_approval_revocation_rolls_back_if_managed_write_fails(
        approved_fixture, monkeypatch):
    import filter_vision.managed_rules as managed_mod
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    before = snapshot(store, ap, mp)
    original_write = managed_mod._write
    def failure(*args, **kwargs):
        raise managed_mod.ManagedError("Synthetic second-sidecar write failure")
    monkeypatch.setattr(managed_mod, "_write", failure)
    with pytest.raises(managed_mod.ManagedError):
        delete(store, policy, ap, mp, approvals)
    monkeypatch.setattr(managed_mod, "_write", original_write)
    assert snapshot(store, ap, mp) == before


def test_both_root_sidecars_rollback_when_sqlite_delete_fails(
        approved_fixture):
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    with store.db() as con:
        con.execute("""
          CREATE TRIGGER fail_selected_delete BEFORE DELETE ON rules
          WHEN OLD.id=25 BEGIN
          SELECT RAISE(ABORT, 'synthetic sqlite delete failure');
          END
        """)
    before = snapshot(store, ap, mp)
    with pytest.raises(sqlite3.Error):
        delete(store, policy, ap, mp, approvals)
    assert snapshot(store, ap, mp) == before


def test_current_protected_policy_and_sidecar_must_match(approved_fixture):
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    before = snapshot(store, ap, mp)
    # Even if selected SHA is current, any unrelated protected approval
    # pointing to an altered source must stop an entire deletion.
    with store.db() as con:
        con.execute("UPDATE rules SET pattern='tampered.example.net' WHERE id=25")
    with pytest.raises(RuleManagementError, match="Existing root approval is invalid"):
        delete(store, policy, ap, mp, approvals, ids=(24,))
    assert read_approvals(ap) == before[3]


def test_unprivileged_root_control_cannot_direct_delete(approved_fixture, monkeypatch):
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    with pytest.raises(RuleManagementError, match="Root approval required"):
        delete(store, policy, ap, mp, approvals, ids=(24,))
    assert read_approvals(ap) == approvals


def test_real_root_control_queue_consumes_approved_deletion(
        approved_fixture, monkeypatch, tmp_path):
    """Exercise schema-5 request file -> root consumer -> SQLite + sidecars."""
    import filter_vision.control as control
    import filter_vision.live as live
    import filter_vision.rule_activation as activation
    import filter_vision.managed_rules as managed
    import grp
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    monkeypatch.setattr(live, "load_policy", lambda: policy)
    monkeypatch.setattr(activation, "EXTRA_POLICY", ap)
    monkeypatch.setattr(managed, "MANAGED_PATH", mp)
    monkeypatch.setattr(control, "service_status", lambda: {
        "service": {"ActiveState": "inactive"}, "scan_running": False})
    monkeypatch.setattr(grp, "getgrnam",
                        lambda name: grp.getgrgid(os.getgid()))

    entries = [{"id": 24, "sha256": approvals[0]["sha256"]}]
    batch_id = "a" * 24
    assert control.request_rules_bulk(
        store.directory, entries, [1, 2], "rules-delete", batch_id)
    queued = json.loads(
        (store.directory / control.REQUEST).read_text())
    assert queued["schema"] == 5
    assert queued["action"] == "rules-delete"
    assert queued["entries"] == entries
    status_dir = tmp_path / "control-status"
    control.consume_request(store.directory,
                            uid=os.getuid(), status_dir=status_dir)
    assert not (store.directory / control.REQUEST).exists()
    status = json.loads((status_dir / "status.json").read_text())
    assert status["state"] == "success"
    assert status["action"] == "rules-delete"
    assert status["batch_id"] == batch_id
    assert "1 custom rule(s) deleted" in status["detail"]
    with store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM rules WHERE id=24").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM rules WHERE id=25").fetchone()[0] == 1
        assert con.execute(
            "SELECT COUNT(*) FROM rules WHERE kind='legacy_raw_header'"
        ).fetchone()[0] == 22
        assert con.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0] == 44
    assert {a["id"] for a in read_approvals(ap)} == {25}
    assert read_managed(mp)["custom"] == []


def test_root_queue_records_failed_status_on_stale_sha(
        approved_fixture, monkeypatch, tmp_path):
    import filter_vision.control as control
    import filter_vision.live as live
    import filter_vision.rule_activation as activation
    import filter_vision.managed_rules as managed
    import grp
    store, policy, ap, mp, approvals, _ = prepared(approved_fixture)
    before = snapshot(store, ap, mp)
    monkeypatch.setattr(live, "load_policy", lambda: policy)
    monkeypatch.setattr(activation, "EXTRA_POLICY", ap)
    monkeypatch.setattr(managed, "MANAGED_PATH", mp)
    monkeypatch.setattr(control, "service_status", lambda: {
        "service": {"ActiveState": "inactive"}, "scan_running": False})
    monkeypatch.setattr(grp, "getgrnam",
                        lambda name: grp.getgrgid(os.getgid()))
    fake = [{"id": 24, "sha256": "a" * 64}]
    assert control.request_rules_bulk(
        store.directory, fake, [1, 2], "rules-delete", "b" * 24)
    with pytest.raises(control.ControlError, match="Protected bulk rule transition rejected"):
        control.consume_request(
            store.directory, uid=os.getuid(), status_dir=tmp_path / "status")
    status = json.loads((tmp_path / "status/status.json").read_text())
    assert status["state"] == "failed"
    assert status["action"] == "rules-delete"
    assert snapshot(store, ap, mp)[:2] == before[:2]
    assert read_approvals(ap) == before[3]
    assert read_managed(mp) == before[4]
    # The root helper records only that an attempt was rejected, not a
    # success event and never records matcher contents or auth credentials.
    with store.db() as con:
        assert con.execute(
            "SELECT COUNT(*) FROM audit_events "
            "WHERE event='root_rules_bulk_deleted'").fetchone()[0] == 0


def test_partial_approved_account_scope_can_be_deleted(approved_fixture):
    store, policy, ap, mp, approvals, managed = prepared(approved_fixture)
    approvals[0]["accounts"] = [1]
    _write_root_policy(ap, approvals)
    # One rule approved only for account #1; removal must revoke it and
    # preserve every other custom rule and original imported signature.
    assert "1 custom rule(s) deleted" in delete(
        store, policy, ap, mp, approvals, ids=(24,))
    assert [x["id"] for x in read_approvals(ap)] == [25]
    with store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM rules WHERE id=24").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0] == 44
