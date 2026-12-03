"""Microsoft account onboarding, isolated from live-approved accounts."""
from __future__ import annotations

import re
import sqlite3
import time

from .storage import Store

MICROSOFT_HOST = "outlook.office365.com"
MICROSOFT_PORT = 993
MAX_PENDING = 32


class OnboardingError(ValueError):
    pass


def validate_draft(*, email: str, nickname: str, provider: str,
                   host: str, port: int, folder: str, interval: int) -> dict:
    email = email.strip().lower()
    nickname = nickname.strip()
    folder = folder.strip()
    if (provider != "outlook" or host.lower() != MICROSOFT_HOST
            or port != MICROSOFT_PORT):
        raise OnboardingError("Only secure Microsoft Outlook IMAP is supported")
    if (not 5 <= len(email) <= 254 or email.count("@") != 1
            or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_{}|~-]+@[A-Za-z0-9.-]+",
                                email)):
        raise OnboardingError("Enter a valid Microsoft email address")
    user, domain = email.rsplit("@", 1)
    labels = domain.split(".")
    if (len(labels) < 2 or len(domain) > 253
            or any(not 1 <= len(label) <= 63
                   or label.startswith("-") or label.endswith("-")
                   or not re.fullmatch(r"[a-z0-9-]+", label) for label in labels)
            or ".." in user):
        raise OnboardingError("Enter a valid Microsoft email address")
    if (nickname and (len(nickname) > 80
                      or any(ord(c) < 32 or ord(c) == 127 for c in nickname))):
        raise OnboardingError("Account nickname is invalid")
    if (not 1 <= len(folder) <= 120
            or any(ord(c) < 32 or ord(c) == 127 for c in folder)
            or not 1 <= interval <= 1440):
        raise OnboardingError("Advanced settings are invalid")
    return {
        "label": nickname or email[:80], "provider": "outlook",
        "host": MICROSOFT_HOST, "port": MICROSOFT_PORT,
        "username": email, "folder": folder, "interval_minutes": interval
    }


def create_pending(store: Store, draft: dict) -> int:
    """Create a login-only draft; no insert into immutable live account table."""
    with store.db() as con:
        con.execute("BEGIN IMMEDIATE")
        if (con.execute("SELECT 1 FROM accounts WHERE username=? COLLATE NOCASE",
                        (draft["username"],)).fetchone()
                or con.execute("SELECT 1 FROM pending_accounts "
                               "WHERE username=? COLLATE NOCASE",
                               (draft["username"],)).fetchone()):
            raise OnboardingError("This email account is already listed")
        if con.execute("SELECT COUNT(*) FROM pending_accounts").fetchone()[0] >= MAX_PENDING:
            raise OnboardingError("Maximum number of pending accounts reached")
        # Never reuse a pending ID: OAuth token files are named by ID.
        new_id = con.execute(
            "SELECT max(999,"
            "COALESCE((SELECT MAX(id) FROM accounts),999),"
            "COALESCE((SELECT MAX(id) FROM pending_accounts),999),"
            "COALESCE((SELECT seq FROM sqlite_sequence "
            "WHERE name='pending_accounts'),999))+1"
        ).fetchone()[0]
        if new_id > 10_000_000:
            raise OnboardingError("Pending account ID range exhausted")
        con.execute(
            "INSERT INTO pending_accounts(id,label,provider,host,port,username,"
            "folder,interval_minutes,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (new_id, draft["label"], draft["provider"], draft["host"],
             draft["port"], draft["username"], draft["folder"],
             draft["interval_minutes"], int(time.time())))
        con.execute(
            "INSERT INTO audit_events(created_at,event,detail) VALUES(?,?,?)",
            (int(time.time()), "pending_account_created",
             "Pending Microsoft connection created without live-policy changes"))
    return new_id


def load_account(con: sqlite3.Connection, account_id: int) -> dict | None:
    if type(account_id) is not int or account_id < 1:
        return None
    result = con.execute(
        "SELECT id,label,provider,host,port,username,folder,interval_minutes "
        "FROM accounts WHERE id=?", (account_id,)).fetchone()
    if result:
        return dict(result, pending=False)
    result = con.execute(
        "SELECT id,label,provider,host,port,username,folder,interval_minutes "
        "FROM pending_accounts WHERE id=?", (account_id,)).fetchone()
    return dict(result, pending=True) if result else None
