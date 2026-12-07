"""Encrypted 2 GiB rolling spam evidence, read-only historical rule review."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from filter_vision.storage import Store
from filter_vision import message_archive as archive
from filter_vision.historical_evidence import historical_report


def sample(i, marker="batch2026:stable-sender730"):
    header = (
        f"From: Spam{i} <spam{i}@campaign{i}.example.org>\r\n"
        f"Subject: Rotating spam offer {i}\r\n"
        f"Feedback-ID: chunk{i}:{marker}\r\n"
        f"X-Campaign-ID: rotate{i}:{marker}\r\n"
    ).encode()
    mime = header + b"\r\n" + f"Body content for synthetic spam {i}".encode()
    return header, mime


def setup_store(tmp_path):
    store = Store(tmp_path / "data")
    with store.db() as con:
        for aid in (1, 2):
            con.execute(
                "INSERT INTO accounts(id,label,provider,host,port,username,"
                "folder,interval_minutes,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (aid, f"Synthetic {aid}", "outlook",
                 "outlook.office365.com", 993,
                 f"fake{aid}@outlook.invalid", "Junk", 30, 1))
    return store


def save(store, i, *, complete=True, rules=None, confirm=True):
    header, mime = sample(i)
    action = store.record_pending_action(
        1 if i % 2 else 2, 100 + i, rules or [1, 2],
        {"from": "synthetic", "subject": "private preview"},
        raw_header=header, source_prefix=mime[:32768],
        complete_mime=mime if complete else None,
    )
    if confirm:
        store.mark_action_deleted(action)
    return action, header, mime


def test_archive_is_encrypted_uses_existing_activity_key_and_restarts(tmp_path):
    store = setup_store(tmp_path)
    assert archive.stats(store)["count"] == 0
    action, header, mime = save(store, 1)
    record_paths = list((store.directory / archive.ARCHIVE_SUBDIR).glob("*.fvh"))
    assert len(record_paths) == 1
    encrypted = record_paths[0].read_bytes()
    assert header not in encrypted and mime not in encrypted
    assert b"campaign1.example.org" not in encrypted
    assert record_paths[0].stat().st_mode & 0o777 == 0o600
    assert record_paths[0].parent.stat().st_mode & 0o777 == 0o700
    assert archive.stats(store)["count"] == 1
    reopened = Store(store.directory)
    rows, info = archive.recent_headers(reopened)
    assert info["count"] == 1 and info["sampled"] == 1
    assert rows[0]["action_id"] == action
    assert rows[0]["header"] == header and rows[0]["complete"] is True
    assert info["bytes"] < archive.MAX_CIPHERTEXT_BYTES


def test_partial_archive_honestly_marked_and_header_is_complete(tmp_path):
    store = setup_store(tmp_path)
    _, header, _ = save(store, 2, complete=False)
    rows, _ = archive.recent_headers(store)
    assert len(rows) == 1 and rows[0]["header"] == header
    assert rows[0]["complete"] is False


def test_oldest_archive_evicts_to_strict_disk_cap(tmp_path, monkeypatch):
    store = setup_store(tmp_path)
    first, _, _ = save(store, 1)
    one = archive.stats(store)["bytes"]
    monkeypatch.setattr(archive, "MAX_CIPHERTEXT_BYTES", one * 2 + 100)
    for i in range(2, 9):
        save(store, i)
        counts = archive.stats(store)
        assert counts["bytes"] <= archive.MAX_CIPHERTEXT_BYTES
        assert counts["count"] <= 2
    ids = [r["action_id"] for r in archive.recent_headers(store)[0]]
    assert first not in ids
    assert len(ids) >= 1
    with store.db() as c:
        # Activity and rule audit remain intact even after archive evictions.
        assert c.execute("SELECT count(*) FROM message_actions").fetchone()[0] == 8


def test_corrupt_authentication_fails_closed_in_readonly_report(tmp_path):
    store = setup_store(tmp_path)
    save(store, 1)
    target = next((store.directory / archive.ARCHIVE_SUBDIR).glob("*.fvh"))
    text = target.read_bytes()
    target.write_bytes(text[:-5] + b"aaaaa")
    with pytest.raises(archive.ArchiveError, match="Unreadable authenticated"):
        archive.recent_headers(store)
    assert archive.stats(store)["count"] == 1


def test_symlink_directory_and_unknown_file_never_followed(tmp_path):
    store = setup_store(tmp_path)
    root = store.directory / archive.ARCHIVE_SUBDIR
    root.symlink_to(tmp_path)
    with pytest.raises(archive.ArchiveError, match="Unsafe"):
        archive.add(store, 1, 1, 2, [1], *sample(1))
    root.unlink()
    root.mkdir(mode=0o700)
    (root / "unexpected-secret.txt").write_text("not mine")
    with pytest.raises(archive.ArchiveError, match="Unexpected file"):
        archive.stats(store)


def test_archival_write_failure_aborts_before_any_imap_delete(tmp_path, monkeypatch):
    from filter_vision.live import _scan_live, LiveSafetyError
    from test_live import LiveIMAP, SAMPLE_RULES
    store = setup_store(tmp_path)
    def failure(*args, **kwargs):
        raise archive.ArchiveError("synthetic disk is full")
    monkeypatch.setattr(archive, "add", failure)
    connection = LiveIMAP()
    with pytest.raises(LiveSafetyError, match="securely record"):
        _scan_live(connection, 1, SAMPLE_RULES, journal=store)
    assert "STORE" not in connection.commands
    assert "EXPUNGE" not in connection.commands
    with store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM message_actions").fetchone()[0] == 0


def test_historical_consolidation_uses_real_archived_headers_not_saved_rule_text(
        tmp_path, monkeypatch):
    from filter_vision import header_discovery
    store = setup_store(tmp_path)
    for i in range(1, 5):
        save(store, i)
    monkeypatch.setattr(header_discovery, "_active_policy", lambda *args: (False, {}))
    result = historical_report(store)
    assert result["stats"]["count"] == 4
    assert result["confirmed_sampled"] == 4
    assert result["unconfirmed_skipped"] == 0
    report = result["report"]
    assert report["total"] == 4 and report["groups"]
    assert any(g["value"] == "batch2026:stable-sender730"
               and g["count"] == 4 for g in report["groups"])
    assert result["original_co_matches"] == [{"rule_ids": [1, 2], "count": 4}]
    assert all("header" not in x for x in report["samples"])


def test_historical_review_excludes_pending_and_missing_action_ids(
        tmp_path, monkeypatch):
    from filter_vision import header_discovery
    store = setup_store(tmp_path)
    save(store, 1, confirm=False)
    save(store, 2, confirm=True)
    monkeypatch.setattr(header_discovery, "_active_policy", lambda *args: (False, {}))
    result = historical_report(store)
    assert result["confirmed_sampled"] == 1
    assert result["unconfirmed_skipped"] == 1
    assert result["report"]["total"] == 1
    assert not result["report"]["groups"], "One message isn't proof of shared spam"


def test_recovery_backup_key_is_preserved_but_large_archive_is_separate(tmp_path):
    from filter_vision.recovery import create_key, backup, verify
    store = setup_store(tmp_path)
    save(store, 1)
    config = tmp_path / "config"
    config.mkdir()
    key = tmp_path / "recovery.key"
    create_key(key)
    path = tmp_path / "backup.fvb"
    backup(store.directory, config, path, key)
    files = verify(path, key)
    assert "data/activity.key" in files
    assert not any(archive.ARCHIVE_SUBDIR in name for name in files)
    assert archive.stats(store)["count"] == 1


def test_interrupted_write_cleanup_and_rejection_of_dangerous_temp(tmp_path):
    store = setup_store(tmp_path)
    save(store, 1)
    root = store.directory / archive.ARCHIVE_SUBDIR
    recover = root / (".tmp-" + "a" * 24)
    recover.write_bytes(b"abandoned encrypted bytes")
    recover.chmod(0o600)
    save(store, 2)
    assert not recover.exists()
    assert archive.stats(store)["count"] == 2
    danger = root / (".tmp-" + "b" * 24)
    danger.symlink_to(tmp_path)
    with pytest.raises(archive.ArchiveError):
        save(store, 3)
