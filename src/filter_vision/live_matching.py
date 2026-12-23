"""Bounded live matching for explicitly root-approved nonlegacy Junk rules.

Never renders or follows message links. Body-host matches require a complete
MIME message no larger than 2 MiB, and are only considered in Junk. The raw
legacy signature matching is still handled exactly as before in live.py.
"""
from __future__ import annotations

import re
from email import policy
from email.parser import BytesHeaderParser
from email.utils import parseaddr

from .analysis import _click_destinations, MAX_FILE_BYTES, canonical_combined
from .import_legacy import legacy_matches
from .domain_family import in_domain_family



class MatchError(RuntimeError):
    pass


def _combined_conditions(rule):
    import json
    try:
        canonical = canonical_combined(rule["field"],rule["pattern"])
        if canonical != rule["pattern"]:
            raise ValueError("Noncanonical combined rule")
        return json.loads(canonical)
    except (ValueError, TypeError, KeyError, RecursionError):
        raise MatchError("Invalid combined matcher") from None


def needs_body(rule: dict) -> bool:
    if rule["kind"] == "click_destination":
        return True
    if rule["kind"] == "combined":
        return any(r["kind"]=="click_destination" for r in _combined_conditions(rule))
    return False


def prepare_header(header: bytes):
    return BytesHeaderParser(policy=policy.default).parsebytes(header+b"\r\n\r\n")


def matches(rule: dict, header: bytes, full_message: bytes | None = None, *,
            parsed_header=None, click_hosts=None) -> bool:
    kind = rule["kind"]
    if kind == "combined":
        conditions = _combined_conditions(rule)
        # Body-dependent OR is also fail-closed without complete MIME.
        if any(r["kind"]=="click_destination" for r in conditions) and full_message is None:
            return False
        results = [matches(r,header,full_message,parsed_header=parsed_header,click_hosts=click_hosts) for r in conditions]
        return all(results) if rule["field"]=="AND" else any(results)
    value = str(rule["pattern"]).casefold()
    if kind in ("legacy_raw_header", "raw_header_contains", "custom_raw_header"):
        return legacy_matches(header, rule["pattern"])
    if kind == "click_destination":
        return bool(full_message and value in (click_hosts if click_hosts is not None else _click_destinations(full_message)))
    try:
        msg = parsed_header if parsed_header is not None else prepare_header(header)
        if len(msg.defects) > 10:
            raise MatchError("Malformed mail headers")
        if kind in ("sender_exact", "sender_domain", "sender_domain_family"):
            sender = parseaddr(str(msg.get("From", "")))[1].lower()
            if kind == "sender_exact":
                return sender.casefold() == value
            if "@" not in sender:
                return False
            domain = sender.rsplit("@", 1)[-1].casefold()
            if kind == "sender_domain":
                return domain == value
            return in_domain_family(domain, value)
        if kind == "subject_exact":
            return str(msg.get("Subject", "")).strip().casefold() == value
        if kind in ("header_exact", "header_contains"):
            contents = msg.get_all(rule["field"], [])
            if kind == "header_exact":
                return any(str(h).strip().casefold() == value for h in contents)
            return any(value in str(h).casefold() for h in contents)
    except (ValueError, TypeError, UnicodeError, RecursionError) as error:
        raise MatchError("Cannot safely evaluate approved header matcher") from None
    raise MatchError("Unsupported live rule kind")


def bounded_full_message(conn, uid: bytes) -> bytes | None:
    """Read a COMPLETE message with BODY.PEEK, limited to 2 MiB.

    Oversized messages are nonmatches for body rules (not deletion candidates).
    A malformed/partial IMAP response instead halts the scan, never deletes.
    """
    kind, result = conn.uid("FETCH", uid, "(RFC822.SIZE)")
    if kind != "OK" or not result:
        raise MatchError("Cannot verify candidate email size")
    metadata = b" ".join(
        item if isinstance(item, bytes) else item[0]
        for item in result
        if isinstance(item, bytes) or
        (isinstance(item, tuple) and item and isinstance(item[0], bytes))
    )
    sizes = re.findall(rb"RFC822\.SIZE\s+([0-9]+)", metadata, re.I)
    if len(sizes) != 1:
        raise MatchError("Ambiguous candidate email size")
    size = int(sizes[0])
    if size <= 0:
        raise MatchError("Empty candidate message")
    if size > MAX_FILE_BYTES:
        return None
    # Outlook can report an RFC822.SIZE smaller OR larger than the
    # actual octet count returned by BODY.PEEK. Treat size as an early
    # oversize filter, not as a completeness boundary. Ask for one byte
    # beyond the hard ceiling; a short reply then proves EOF.
    requested = MAX_FILE_BYTES + 1
    kind, response = conn.uid("FETCH", uid, f"(BODY.PEEK[]<0.{requested}>)")
    if kind != "OK":
        raise MatchError("Bounded candidate email fetch failed")
    # Full MIME payloads may be as large as 2 MiB; the *header-only*
    # helper has a 256 KiB cap and must not be used for body bytes.
    if not isinstance(response, (tuple, list)):
        raise MatchError("Invalid complete MIME response")
    fragments = [entry[1] for entry in response
                 if isinstance(entry, tuple) and len(entry) >= 2
                 and isinstance(entry[1], bytes)]
    if len(fragments) != 1 or len(fragments[0]) > requested:
        raise MatchError("Ambiguous or oversized complete MIME response")
    payload = fragments[0]
    if not payload:
        raise MatchError("Unverifiable bounded MIME response")
    if len(payload) == requested:
        # Full-width reply is oversized or truncated, never a complete
        # bounded MIME match. Skip body-dependent rules for this message.
        return None
    # The live worker still independently re-fetches and hashes the
    # complete payload before permitting any UID STORE/EXPUNGE.
    return payload
