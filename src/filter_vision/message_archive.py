"""Encrypted, bounded rolling evidence of rule-matched Junk mail.

2 GiB maximum ciphertext at rest; oldest entries evicted under an exclusive
cross-process flock. The mail cleaner records BEFORE IMAP expunge. No archive
operation changes mail, approves rules, or evaluates benign safety.

The existing 64 MiB disaster-recovery format includes activity.key but DOES
NOT contain this up-to-2-GiB archive. Back up these already-encrypted files
separately with the existing activity.key to retain them across disaster
recovery. No attachments or HTML are rendered on the UI.
"""
from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import secrets
import stat
import time
from pathlib import Path

from cryptography.fernet import InvalidToken

MAX_CIPHERTEXT_BYTES = 2 * 1024 ** 3
MAX_HEADER_BYTES = 256 * 1024
MAX_CONTENT_BYTES = 2 * 1024 ** 2
MAX_FILE_BYTES = 4 * 1024 ** 2
MAX_REPORT_SAMPLES = 120
MAX_REPORT_BYTES = 24 * 1024 ** 2
MAX_FILES = 100000
MIN_FREE_BYTES = 512 * 1024 ** 2
ARCHIVE_SUBDIR = "message-archive"
FILE_RE = re.compile(r"^([0-9]{20})-([a-f0-9]{16})\.fvh$")


class ArchiveError(RuntimeError):
    pass


def _folder(store, *, create: bool):
    parent = Path(store.directory)
    if parent.is_symlink() or not parent.is_dir():
        raise ArchiveError("Unsafe message-archive parent")
    root = parent / ARCHIVE_SUBDIR
    if not root.exists() and not root.is_symlink():
        if not create:
            return None
        root.mkdir(mode=0o700)
    if root.is_symlink() or not root.is_dir():
        raise ArchiveError("Unsafe message archive directory")
    st = root.stat()
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ArchiveError("Message archive directory permissions invalid")
    return root


def _listing(root):
    paths = []
    for entry in root.iterdir():
        if entry.name == ".archive.lock":
            continue
        if re.fullmatch(r"\.tmp-[a-f0-9]{24}", entry.name):
            # An interrupted atomic write may leave temporary ciphertext.
            # It is never exposed as committed evidence and is cleaned
            # safely on the next exclusive writer, not on read-only views.
            st = entry.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or st.st_nlink != 1 or st.st_mode & 0o077
                    or st.st_size > MAX_FILE_BYTES):
                raise ArchiveError("Unsafe interrupted archive write")
            continue
        if not FILE_RE.fullmatch(entry.name):
            raise ArchiveError("Unexpected file in message archive")
        st = entry.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or st.st_uid != os.geteuid() or st.st_mode & 0o077
                or st.st_size <= 0 or st.st_size > MAX_FILE_BYTES):
            raise ArchiveError("Unsafe message archive entry")
        paths.append((entry.name, entry, st.st_size))
        if len(paths) > MAX_FILES:
            raise ArchiveError("Message archive entry count limit reached")
    paths.sort(key=lambda row: row[0])
    return paths


def _lock(root, *, exclusive=True):
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root / ".archive.lock", flags, 0o600)
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
            or st.st_mode & 0o077 or st.st_nlink != 1):
        os.close(fd)
        raise ArchiveError("Unsafe archive lock")
    fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
    return fd


def _unlock(fd):
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)


def add(store, action_id: int, account_id: int, uid: int,
        rule_ids: list[int], raw_header: bytes, prefix: bytes,
        full_message: bytes | None = None) -> None:
    """Persist an encrypted email sample BEFORE irreversible UID EXPUNGE.

    A full MIME is saved if already available and <=2 MiB; otherwise the
    original header and first 32 KiB of source mail are available. Never
    silently label partial content as full.
    """
    if (type(action_id) is not int or action_id <= 0
            or type(account_id) is not int or account_id not in (1, 2)
            or type(uid) is not int or not 1 <= uid <= 2**63 - 1
            or not isinstance(rule_ids, list) or not rule_ids
            or len(rule_ids) > 88 or
            any(type(item) is not int or item <= 0 for item in rule_ids)
            or not isinstance(raw_header, bytes) or not raw_header
            or len(raw_header) > MAX_HEADER_BYTES
            or not isinstance(prefix, bytes) or not prefix or
            len(prefix) > 32 * 1024
            or (full_message is not None and
                (not isinstance(full_message, bytes) or
                 not 0 < len(full_message) <= MAX_CONTENT_BYTES))):
        raise ArchiveError("Invalid bounded email evidence")
    root = _folder(store, create=True)
    payload = {
        "schema": 1, "action_id": action_id, "account_id": account_id,
        "uid": uid, "created_at": int(time.time()), "rule_ids": rule_ids,
        "raw_header": base64.b64encode(raw_header).decode("ascii"),
        "message": base64.b64encode(
            full_message if full_message is not None else prefix
        ).decode("ascii"),
        "complete": full_message is not None,
    }
    encrypted = store.activity_cipher.encrypt(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    if len(encrypted) > MAX_FILE_BYTES or len(encrypted) > MAX_CIPHERTEXT_BYTES:
        raise ArchiveError("Encrypted email archive entry exceeds cap")
    fd = _lock(root)
    tmp = None
    try:
        existing = _listing(root)
        # Flush safe leftovers after a process crash. Always under flock.
        for leftover in root.glob(".tmp-*"):
            if not re.fullmatch(r"\.tmp-[a-f0-9]{24}", leftover.name):
                raise ArchiveError("Unexpected interrupted archive entry")
            leftover.unlink()
        name = f"{time.time_ns():020d}-{secrets.token_hex(8)}.fvh"
        target = root / name
        if target.exists() or target.is_symlink():
            raise ArchiveError("Archive filename collision")
        # Create and flush ciphertext before discarding older evidence.
        tmp = root / (".tmp-" + secrets.token_hex(12))
        out_fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(out_fd, "wb") as out:
            out.write(encrypted)
            out.flush()
            os.fsync(out.fileno())
        available = os.statvfs(root)
        if available.f_bavail * available.f_frsize < len(encrypted) + MIN_FREE_BYTES:
            raise ArchiveError("Insufficient disk headroom to archive message safely")
        used = sum(entry[2] for entry in existing)
        while existing and (used + len(encrypted) > MAX_CIPHERTEXT_BYTES
                            or len(existing) + 1 > MAX_FILES):
            _, path, size = existing.pop(0)
            path.unlink()
            used -= size
        if used + len(encrypted) > MAX_CIPHERTEXT_BYTES:
            raise ArchiveError("Cannot fit email into bounded archive")
        os.replace(tmp, target)
        tmp = None
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except (OSError, ValueError) as exc:
        raise ArchiveError("Could not safely persist encrypted email evidence") from None
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
        _unlock(fd)


def stats(store) -> dict:
    root = _folder(store, create=False)
    if root is None:
        return {"count": 0, "bytes": 0, "max_bytes": MAX_CIPHERTEXT_BYTES}
    fd = _lock(root, exclusive=False)
    try:
        entries = _listing(root)
        return {"count": len(entries),
                "bytes": sum(row[2] for row in entries),
                "max_bytes": MAX_CIPHERTEXT_BYTES}
    finally:
        _unlock(fd)


def recent_headers(store, *, limit: int = MAX_REPORT_SAMPLES) -> tuple[list[dict], dict]:
    """Bounded, privacy-preserving historical sample extraction.

    All retained archive contents stay encrypted at rest. Only 120 recent
    original headers are decrypted transiently, capped at 24 MiB encoded.
    Missing records cannot be inferred from old short Activity previews.
    """
    if type(limit) is not int or not 1 <= limit <= MAX_REPORT_SAMPLES:
        raise ArchiveError("Invalid historical evidence limit")
    root = _folder(store, create=False)
    if root is None:
        return [], stats(store)
    fd = _lock(root, exclusive=False)
    collected, spent = [], 0
    try:
        entries = _listing(root)
        info = {"count": len(entries),
                "bytes": sum(row[2] for row in entries),
                "max_bytes": MAX_CIPHERTEXT_BYTES}
        for _, path, size in reversed(entries):
            if len(collected) >= limit or spent + size > MAX_REPORT_BYTES:
                break
            spent += size
            try:
                decrypted = store.activity_cipher.decrypt(path.read_bytes())
                record = json.loads(decrypted)
                if record.get("schema") != 1:
                    raise ValueError()
                header = base64.b64decode(record["raw_header"], validate=True)
                if not header or len(header) > MAX_HEADER_BYTES:
                    raise ValueError()
                collected.append({
                    "header": header,
                    "account_id": int(record["account_id"]),
                    "action_id": int(record["action_id"]),
                    "created_at": int(record["created_at"]),
                    "complete": record["complete"] is True,
                    "rule_ids": record["rule_ids"],
                })
            except (InvalidToken, ValueError, TypeError, KeyError):
                raise ArchiveError("Unreadable authenticated email evidence") from None
        info["sampled"] = len(collected)
        info["truncated"] = len(collected) < len(entries)
        return collected, info
    finally:
        _unlock(fd)
