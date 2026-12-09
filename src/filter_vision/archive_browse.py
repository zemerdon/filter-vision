"""Read-only, paged encrypted archive browser. No IMAP or mailbox mutation.

Only authenticated ciphertext is read; HTML bodies and MIME attachments are
never rendered. The read budget covers a bounded number of recent archive
entries per request; older records remain navigable using an opaque cursor.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
from email import policy
from email.parser import BytesHeaderParser
from email.utils import parseaddr
import json
import re

from cryptography.fernet import InvalidToken

from .history import safe_email_preview
from .message_archive import (
    _folder, _lock, _listing, _unlock, ArchiveError,
    FILE_RE, MAX_CIPHERTEXT_BYTES, MAX_CONTENT_BYTES, MAX_HEADER_BYTES,
)

BATCH_MAX = 160
MAX_READ_BYTES = 24 * 1024**2
MAX_ROWS = 50
MAX_QUERY = 90
MAX_RULE_FILTER = 2**63 - 1
MAX_DATE_LEN = 10


def _decode(store, path, expected_bytes):
    if expected_bytes > 4 * 1024**2:
        raise ArchiveError("Invalid encrypted archive entry size")
    try:
        plaintext = store.activity_cipher.decrypt(path.read_bytes())
        obj = json.loads(plaintext)
        if obj.get("schema") != 1:
            raise ArchiveError("Unsupported encrypted message archive schema")
        header = base64.b64decode(obj["raw_header"], validate=True)
        payload = base64.b64decode(obj["message"], validate=True)
        if not 0 < len(header) <= MAX_HEADER_BYTES or not 0 < len(payload) <= MAX_CONTENT_BYTES:
            raise ArchiveError("Invalid archive content bounds")
        if type(obj.get("complete")) is not bool:
            raise ArchiveError("Invalid archive completeness flag")
        if (type(obj.get("action_id")) is not int or obj["action_id"] <= 0
                or type(obj.get("account_id")) is not int
                or obj["account_id"] not in (1, 2)
                or type(obj.get("uid")) is not int or obj["uid"] <= 0
                or type(obj.get("created_at")) is not int or obj["created_at"] <= 0
                or not isinstance(obj.get("rule_ids"), list)
                or len(obj["rule_ids"]) > 88
                or any(type(i) is not int or i <= 0 for i in obj["rule_ids"])):
            raise ArchiveError("Invalid archived message metadata")
        obj["header_bytes"] = header
        obj["message_bytes"] = payload
        return obj
    except (OSError, ValueError, TypeError, KeyError, InvalidToken):
        raise ArchiveError("Encrypted archive record failed authentication or validation") from None


def _headers(obj):
    try:
        msg = BytesHeaderParser(policy=policy.default).parsebytes(
            obj["header_bytes"] + b"\r\n\r\n")
        if len(msg.defects) > 10:
            raise ValueError()
        address = parseaddr(str(msg.get("From", "")))[1].strip().lower()
        return {
            "sender": address[:180],
            "from_display": str(msg.get("From", ""))[:240],
            "subject": str(msg.get("Subject", ""))[:240],
            "date": str(msg.get("Date", ""))[:100],
        }
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ArchiveError("Malformed encrypted mail header") from None


def _date(text, *, upper=False):
    if not text:
        return None
    if len(text) != MAX_DATE_LEN or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise ArchiveError("Invalid date filter")
    try:
        day = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        raise ArchiveError("Invalid date filter") from None
    return int(day.timestamp()) + (86399 if upper else 0)


def _filters(account="", sender="", rule="", date_from="", date_to=""):
    if account not in ("", "1", "2"):
        raise ArchiveError("Invalid account filter")
    if not isinstance(sender, str) or len(sender) > MAX_QUERY:
        raise ArchiveError("Invalid sender search")
    if not isinstance(rule, str) or len(rule) > 20 or (
            rule and (not rule.isdecimal() or not 0 < int(rule) <= MAX_RULE_FILTER)):
        raise ArchiveError("Invalid rule ID filter")
    start, end = _date(date_from), _date(date_to, upper=True)
    if start and end and end < start:
        raise ArchiveError("Date filter has an invalid range")
    return {
        "account": account, "sender": sender.strip().casefold(),
        "rule": int(rule) if rule else None, "rule_text": rule,
        "date_from": date_from, "date_to": date_to,
        "start": start, "end": end,
    }


def _matches(obj, meta, filters):
    if filters["account"] and obj["account_id"] != int(filters["account"]):
        return False
    if filters["sender"] and filters["sender"] not in meta["sender"].casefold() and (
            filters["sender"] not in meta["from_display"].casefold()):
        return False
    if filters["rule"] and filters["rule"] not in obj["rule_ids"]:
        return False
    if filters["start"] and obj["created_at"] < filters["start"]:
        return False
    if filters["end"] and obj["created_at"] > filters["end"]:
        return False
    return True


def browse(store, *, account="", sender="", rule="", date_from="",
           date_to="", before=""):
    filters = _filters(account, sender, rule, date_from, date_to)
    if before and (not isinstance(before, str)
                   or len(before) > 100 or not FILE_RE.fullmatch(before)):
        raise ArchiveError("Invalid archive navigation cursor")
    root = _folder(store, create=False)
    if root is None:
        return {"stats": {"count": 0, "bytes": 0, "max_bytes": MAX_CIPHERTEXT_BYTES},
                "rows": [], "before": None, "searched": 0, "filters": filters}
    fd = _lock(root, exclusive=False)
    try:
        entries = _listing(root)
        summary = {"count": len(entries),
                   "bytes": sum(e[2] for e in entries),
                   "max_bytes": MAX_CIPHERTEXT_BYTES}
        remaining = [e for e in reversed(entries) if not before or e[0] < before]
        selected, used, cursor = [], 0, None
        for filename, path, size in remaining:
            if len(selected) >= BATCH_MAX or (selected and used + size > MAX_READ_BYTES):
                break
            selected.append((filename, _decode(store, path, size)))
            cursor = filename
            used += size
        more = bool(cursor and any(name < cursor for name, _, _ in entries))
    finally:
        _unlock(fd)
    with store.db() as con:
        accounts = {int(x["id"]): str(x["label"])[:80]
                    for x in con.execute("SELECT id,label FROM accounts")}
        ids = [obj["action_id"] for _, obj in selected]
        states = {}
        if ids:
            q = ",".join("?" for _ in ids)
            states = {int(x["id"]): str(x["state"])
                      for x in con.execute(
                          f"SELECT id,state FROM message_actions WHERE id IN ({q})", ids)}
    rows = []
    for filename, obj in selected:
        meta = _headers(obj)
        if not _matches(obj, meta, filters):
            continue
        rows.append({
            "id": filename, "subject": meta["subject"], "from_display": meta["from_display"],
            "sender": meta["sender"], "account_id": obj["account_id"],
            "account_label": accounts.get(obj["account_id"], f"Account #{obj['account_id']}"),
            "rule_ids": obj["rule_ids"], "action_id": obj["action_id"],
            "state": states.get(obj["action_id"], "unknown"),
            "complete": obj["complete"], "stored_bytes": len(obj["message_bytes"]),
            "created_at": datetime.fromtimestamp(obj["created_at"],timezone.utc).strftime(
                "%Y-%m-%d %H:%M UTC"),
        })
        if len(rows) >= MAX_ROWS:
            # Explicit pagination uses up to BATCH_MAX scanned, but current
            # filtered rows are bounded to 50; never claim the whole batch was shown.
            break
    # If we hit the displayed-results cap, preserve navigation from the last
    # displayed record rather than skipping unshown matching items.
    if len(rows) >= MAX_ROWS:
        cursor = rows[-1]["id"]
        more = any(name < cursor for name, _, _ in entries)
    return {"stats": summary, "rows": rows, "before": cursor if more else None,
            "searched": len(selected), "filters": filters,
            "has_more": more, "bounded": len(selected) < len(remaining)}


def detail(store, identifier):
    if (not isinstance(identifier, str) or
            not FILE_RE.fullmatch(identifier)):
        raise ArchiveError("Invalid archived message identifier")
    root = _folder(store, create=False)
    if root is None:
        return None
    fd = _lock(root, exclusive=False)
    try:
        found = next((item for item in _listing(root) if item[0] == identifier), None)
        if found is None:
            return None
        obj = _decode(store, found[1], found[2])
    finally:
        _unlock(fd)
    with store.db() as con:
        state = con.execute(
            "SELECT state FROM message_actions WHERE id=? AND account_id=?",
            (obj["action_id"],obj["account_id"])).fetchone()
        account = con.execute(
            "SELECT label FROM accounts WHERE id=?",
            (obj["account_id"],)).fetchone()
    meta = _headers(obj)
    try:
        preview = safe_email_preview(obj["header_bytes"], obj["message_bytes"][:32768])
    except (TypeError, ValueError, UnicodeError, RecursionError):
        preview = {"body": "(Text preview unavailable)"}
    return {
        **meta, "id": identifier, "preview": preview,
        "header_text": obj["header_bytes"].decode("utf-8", "replace"),
        "account_id": obj["account_id"], "account_label": (
            str(account[0])[:80] if account else f"Account #{obj['account_id']}"),
        "rule_ids": obj["rule_ids"], "action_id": obj["action_id"],
        "state": str(state[0]) if state else "unknown",
        "complete": obj["complete"],
        "stored_bytes": len(obj["message_bytes"]),
        "created_at": datetime.fromtimestamp(obj["created_at"],timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"),
    }
