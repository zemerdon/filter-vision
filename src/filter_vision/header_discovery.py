"""Bounded, read-only cross-account Junk header campaign discovery.

Never loads message bodies, marks mail Seen, changes folders, mutates rules or
enqueues root approvals. Selected junk header evidence lives only during the
request; a small derived report lives in browser-bound RAM for 15 minutes.
"""
from __future__ import annotations

import copy
import imaplib
import re
import threading
import time
from collections import defaultdict

from .analysis import MAX_HEADER_BYTES, inspect_eml, validate_rule, candidate_signature
from .junk_browse import _connect, _close, _headers, BrowseError
from .legacy_fingerprints import (
    FIELD_RE, _field_is_eligible, _meaningful, _tokens, raw_evidence,
    MAX_SIGNALS_PER_SAMPLE,
)
from .live import _active_rules, load_policy, LiveSafetyError
from .live_matching import matches, MatchError, needs_body
from .managed_rules import ManagedError
from .rule_activation import ActivationError

MAX_ACCOUNTS = 2
MAX_PER_ACCOUNT = 60
MAX_HISTORICAL = 60
MAX_TOTAL = MAX_ACCOUNTS * MAX_PER_ACCOUNT + MAX_HISTORICAL
MAX_COLLECTED_HEADERS = 8 * 1024 * 1024
MAX_GROUPS = 24
MAX_CANDIDATES_EXAMINED = 400
MAX_SAMPLES_SHOWN = 12
MAX_CO_MATCHED_PAIRS = 32
MAX_RULES_PER_SAMPLE_FOR_PAIRS = 64
MAX_CONTROL_FILES = 8
MAX_CONTROL_BYTES = 10 * 1024 * 1024
TTL_SECONDS = 15 * 60
MAX_SESSIONS = 8
MIN_SCAN_INTERVAL_SECONDS = 60

# Supported narrow named-header matches. Never invent a new wildcard matcher.
NAMED_FIELDS = {
    "feedback-id": "Feedback-ID",
    "x-vmta-source": "X-VMTA-Source",
    "x-relaying-domain": "X-Relaying-Domain",
    "x-campaign-id": "X-Campaign-ID",
    "x-feedback-id": "X-Feedback-ID",
    "list-id": "List-ID",
    "reply-to": "Reply-To",
    "return-path": "Return-Path",
}


class DiscoveryError(RuntimeError):
    pass


class DiscoveryMemory:
    """Compact aggregate reports only. Never cache entire headers or MIME."""

    def __init__(self):
        self._states: dict[str, dict] = {}
        self._lock = threading.RLock()
        self._scanning = threading.Lock()
        self._last_scan = float("-inf")

    def begin_scan(self) -> bool:
        """Only one IMAP-heavy batch globally in this app worker; cool down."""
        if not self._scanning.acquire(blocking=False):
            return False
        with self._lock:
            now = time.monotonic()
            if now - self._last_scan < MIN_SCAN_INTERVAL_SECONDS:
                self._scanning.release()
                return False
            self._last_scan = now
        return True

    def finish_scan(self) -> None:
        self._scanning.release()

    def _expire(self):
        now = time.monotonic()
        for key, report in list(self._states.items()):
            if now - report["at"] > TTL_SECONDS:
                del self._states[key]

    def get(self, key: str) -> dict | None:
        with self._lock:
            self._expire()
            report = self._states.get(key)
            return copy.deepcopy(report["report"]) if report else None

    def put(self, key: str, report: dict):
        with self._lock:
            self._expire()
            if key not in self._states and len(self._states) >= MAX_SESSIONS:
                oldest = min(self._states, key=lambda item: self._states[item]["at"])
                del self._states[oldest]
            self._states[key] = {"at": time.monotonic(),
                                 "report": copy.deepcopy(report)}

    def controls(self, key: str, samples: list[bytes]) -> dict:
        if not 1 <= len(samples) <= MAX_CONTROL_FILES:
            raise DiscoveryError("Select 1–8 legitimate-message control files")
        if sum(len(item) for item in samples) > MAX_CONTROL_BYTES:
            raise DiscoveryError("Legitimate control samples exceed 10 MiB")
        with self._lock:
            self._expire()
            current = self._states.get(key)
            if not current:
                raise DiscoveryError("Header discovery expired; run it again")
            result = copy.deepcopy(current["report"])
            for group in result["groups"]:
                rule = {"kind": group["kind"], "field": group["field"],
                        "pattern": group["value"]}
                hits = 0
                try:
                    hits = sum(bool(matches(rule, raw)) for raw in samples)
                except (MatchError, ValueError, TypeError):
                    raise DiscoveryError("Could not safely compare the legitimate controls") from None
                group["controls_matched"] = hits
            # Legitimate controls are evidence, not a hidden selection filter.
            # Broad observations use the same actual live matcher when a
            # draft is available; descriptive fields remain descriptive.
            for item in result.get("observations", {}).get("items", []):
                if not item["can_save"]:
                    item["controls_matched"] = None
                    continue
                rule = {"kind": item["draft_kind"],
                        "field": item["draft_field"],
                        "pattern": item["draft_value"]}
                try:
                    item["controls_matched"] = sum(
                        bool(matches(rule, raw)) for raw in samples)
                except (MatchError, ValueError, TypeError):
                    raise DiscoveryError("Could not evaluate legitimate controls")
            for item in (result.get("campaign") or {}).get("rows",[]):
                rule = dict(kind=item["kind"],field=item["field"],pattern=item["value"])
                try:
                    item["controls_matched"] = sum(bool(matches(rule,raw)) for raw in samples)
                except (MatchError, ValueError, TypeError):
                    raise DiscoveryError("Could not evaluate legitimate controls")
            result["controls_checked"] = len(samples)
            self._states[key] = {"at": time.monotonic(), "report": result}
            return copy.deepcopy(result)


def _account_ok(account: dict) -> bool:
    return (type(account.get("id")) is int and account["id"] in (1, 2)
            and account.get("provider") == "outlook"
            and account.get("host") == "outlook.office365.com"
            and account.get("port") == 993
            and account.get("folder") == "Junk"
            and isinstance(account.get("username"), str)
            and bool(account["username"]))


def scan_headers(account: dict, token: str, *, connector=None) -> tuple[list[dict], dict]:
    """Recent 60 Junk headers for one root-approved account, never bodies.

    Uses only XOAUTH2, read-only SELECT, UID SEARCH and BODY.PEEK[HEADER].
    A missing/oversized/malformed message is skipped, not silently marked
    as part of the analysed denominator. Network failure fails the scan.
    """
    if not _account_ok(account) or not isinstance(token, str) or not token:
        raise DiscoveryError("Only approved, connected Microsoft Junk accounts can be sampled")
    connection = None
    try:
        connection, _ = _connect(account["username"], token, connector)
        kind, result = connection.uid("SEARCH", None, "ALL")
        if kind != "OK" or not result or not isinstance(result[0], bytes):
            raise DiscoveryError("Read-only Junk UID list unavailable")
        uids = result[0].split()
        if len(uids) > 100000 or any(
                not re.fullmatch(rb"[1-9][0-9]{0,18}", uid) for uid in uids):
            raise DiscoveryError("Unbounded or malformed Junk UID list")
        selected = uids[-MAX_PER_ACCOUNT:]
        samples: list[dict] = []
        skipped = 0
        used = 0
        for uid in reversed(selected):
            try:
                header = _headers(uid, connection)
                used += len(header)
                if used > MAX_COLLECTED_HEADERS:
                    raise DiscoveryError("Junk header evidence exceeds safe analysis budget")
                item = inspect_eml("Junk header.eml", header + b"\r\n\r\n")
            except (BrowseError, ValueError):
                skipped += 1
                continue
            samples.append({
                "header": header, "evidence": item["raw_header_evidence"],
                "account_id": account["id"],
                "account_label": str(account.get("label") or "Account")[:60],
                "sender": item["sender"][:150], "subject": item["subject"][:160],
            })
        return samples, {
            "account_id": account["id"],
            "account_label": str(account.get("label") or "Account")[:60],
            "examined": len(samples), "skipped": skipped,
            "total_uids": len(uids), "truncated": len(uids) > len(selected),
        }
    except (BrowseError, imaplib.IMAP4.error, OSError, TimeoutError):
        raise DiscoveryError("Could not read approved Junk headers") from None
    finally:
        if connection is not None:
            _close(connection)


def _active_policy(store, account_ids: list[int]) -> tuple[bool, dict[int, list[dict]]]:
    """Use same effective root rules as live cleaner, never stored guesses."""
    try:
        policy = load_policy()
        if not set(account_ids).issubset(set(policy["accounts"])):
            return False, {}
        result = {}
        for aid in account_ids:
            _, rules = _active_rules(store, aid, policy)
            result[aid] = rules
        return True, result
    except (LiveSafetyError, ActivationError, ManagedError, OSError, KeyError,
            ValueError, TypeError):
        return False, {}


def analyze_samples(samples: list[dict], store, stats: list[dict]) -> dict:
    """Discovery from safe, distinct header evidence with exact matcher replay.

    This is coverage of sampled Junk only, not a spam precision estimate.
    No result is eligible for automatic activation.
    """
    if not 1 <= len(samples) <= MAX_TOTAL or len(stats) > MAX_ACCOUNTS + 1:
        raise DiscoveryError("Invalid or oversized header sample collection")
    if any(not isinstance(s.get("header"), bytes)
           or not isinstance(s.get("evidence"), bytes)
           or len(s["header"]) > MAX_HEADER_BYTES
           for s in samples):
        raise DiscoveryError("Invalid header evidence")
    from .legacy_fingerprints import mailbox_identities, recipient_identities, noise_value
    recipients = recipient_identities(samples, mailbox_identities(store))
    # At most one signal per token per sample; preserve which named header
    # actually contained it. This avoids self-matches from duplicated fields.
    support: dict[tuple[str, str], set[int]] = defaultdict(set)
    raw_support: dict[str, set[int]] = defaultdict(set)
    token_fields: dict[str, set[str]] = defaultdict(set)
    for idx, sample in enumerate(samples):
        found: set[tuple[str, str]] = set()
        for line in sample["evidence"].decode("utf-8", "replace").splitlines():
            match = FIELD_RE.match(line)
            if not match:
                continue
            field = match.group(1).lower()
            if not _field_is_eligible(field):
                continue
            for token in _tokens(match.group(2)):
                if 12 <= len(token) <= 150 and _meaningful(token) and not noise_value(token,recipients):
                    found.add((field, token))
        for field, token in sorted(found, key=lambda t: (-len(t[1]), t))[
                :MAX_SIGNALS_PER_SAMPLE]:
            support[(field, token)].add(idx)
            raw_support[token].add(idx)
            token_fields[token].add(field)

    # Rank by repeated samples and fragment length, never "confidence".
    options = [
        (field, token, indices, False)
        for (field, token), indices in support.items()
        if len(indices) >= 2 and len(token) <= 150
    ]
    for token, indices in raw_support.items():
        # Raw fallback only when the same literal appears under DIFFERENT
        # eligible header names, not simply as a more permissive duplicate
        # of a scoped header condition.
        if len(indices) >= 2 and len(token_fields[token]) >= 2:
            options.append(("all raw headers", token, indices, True))
    options.sort(key=lambda x: (-len(x[2]), -len(x[1]), x[0], x[1]))

    accounts = sorted({s["account_id"] for s in samples})
    verified, active = _active_policy(store, accounts)
    known = set()
    with store.db() as con:
        from .draft_saving import saved_signatures
        known = saved_signatures(con)
    # Cache per-message existing matches on actual full headers, never
    # on raw_evidence's deliberately stripped subset.
    already: list[set[int]] = []
    if verified:
        try:
            for sample in samples:
                hit = {
                    r["id"] for r in active.get(sample["account_id"], [])
                    if not needs_body(r)
                    and matches(r, sample["header"])
                }
                already.append(hit)
        except (MatchError, ValueError, TypeError, KeyError):
            verified, active, already = False, {}, []
    # Actual *sample* co-matches of currently root-approved rules, not
    # inferred equivalence from comparing rule strings. Header-only evidence
    # cannot evaluate click_destination; unknown/inconsistent root policy
    # means no co-match claims. This is a short-lived aggregate, not an archive.
    pairs: dict[tuple[int, int], list[int]] = defaultdict(list)
    pairs_truncated = False
    if verified:
        for idx, hits in enumerate(already):
            if len(hits) > MAX_RULES_PER_SAMPLE_FOR_PAIRS:
                pairs_truncated = True
                continue
            sorted_ids = sorted(hits)
            for pos, left in enumerate(sorted_ids):
                for right in sorted_ids[pos + 1:]:
                    pairs[(left, right)].append(idx)
    rule_hits = defaultdict(set)
    if verified:
        for idx, hits in enumerate(already):
            for rid in hits:
                rule_hits[rid].add(idx)
    rule_coverage = []
    if verified:
        scoped = defaultdict(set)
        for aid, rules in active.items():
            for rule in rules:
                if not needs_body(rule):
                    scoped[rule["id"]].add(aid)
        for rid, scopes in sorted(scoped.items()):
            eligible = {i for i, sample in enumerate(samples)
                        if sample["account_id"] in scopes}
            hits = rule_hits[rid]
            rule_coverage.append({
                "rule_id": rid, "eligible": len(eligible), "matched": len(hits),
                "unique": sum(already[i] == {rid} for i in hits),
                "current": sum(samples[i].get("source") != "archived" for i in hits),
                "archived": sum(samples[i].get("source") == "archived" for i in hits),
            })
    ranked = sorted(pairs.items(),
                    key=lambda item: (-len(item[1]), item[0]))
    if len(ranked) > MAX_CO_MATCHED_PAIRS:
        pairs_truncated = True
    co_matched = [
        {"rule_ids": [left, right], "count": len(indices),
         "left_total": len(rule_hits[left]), "right_total": len(rule_hits[right]),
         "left_only": len(rule_hits[left] - rule_hits[right]),
         "right_only": len(rule_hits[right] - rule_hits[left]),
         "union_count": len(rule_hits[left] | rule_hits[right]),
         "accounts": [
             {"account_id": aid,
              "count": sum(samples[i]["account_id"] == aid for i in indices)}
             for aid in accounts
             if any(samples[i]["account_id"] == aid for i in indices)
         ]}
        for (left, right), indices in ranked[:MAX_CO_MATCHED_PAIRS]
        if len(indices) >= 2
    ]
    groups = []
    for field, token, indices, raw in options[:MAX_CANDIDATES_EXAMINED]:
        if len(groups) >= MAX_GROUPS:
            break
        kind = "raw_header_contains" if raw else "header_contains"
        rule_field = "All raw headers" if raw else NAMED_FIELDS.get(field)
        if rule_field is None:
            # A non-whitelisted custom x-header still has strong raw-fragment
            # evidence, but it is not an executable named-header condition.
            kind, rule_field = "raw_header_contains", "All raw headers"
            raw = True
        try:
            validate_rule(kind, rule_field, token)
        except ValueError:
            continue
        rule = {"kind": kind, "field": rule_field, "pattern": token}
        try:
            matched = [i for i, s in enumerate(samples)
                       if matches(rule, s["header"])]
        except (MatchError, ValueError, TypeError):
            continue
        if len(matched) < 2:
            continue
        signature = candidate_signature(kind, rule_field, token)
        # Skip many trivially nested fragments covering identical messages.
        if any(item["field"] == rule_field
               and item["kind"] == kind
               and item["matched_indices"] == matched
               and token in item["value"] for item in groups):
            continue
        senders = {samples[i]["sender"] for i in matched if samples[i]["sender"]}
        per_account = []
        for aid in accounts:
            hit = sum(samples[i]["account_id"] == aid for i in matched)
            if hit:
                per_account.append({"account_id": aid, "count": hit})
        concurrent = set.union(*(already[i] for i in matched)) if verified else set()
        groups.append({
            "token": f"c{len(groups):02d}",  # short opaque report-local ref
            "kind": kind, "field": rule_field, "value": token,
            "header_evidence": "multiple eligible headers" if raw else field,
            "matched_indices": matched, "count": len(matched),
            "sender_count": len(senders), "accounts": per_account,
            "already_saved": signature in known,
            "existing_rule_ids": sorted(concurrent)[:8],
            "already_covered": (sum(bool(already[i]) for i in matched)
                                if verified else None),
            "controls_matched": None,
            "risk": ("Raw-header-anywhere: can match another header"
                     if raw else "Specific named-header substring; review"),
        })
    from .header_observations import analyze_observations
    # Suppress ordinary infrastructure and recipient identity in discovery.
    observations = analyze_observations(samples, known, recipients=recipients)
    # Reuse exact campaign replay for a bounded subset of header scans.
    # Keep the full legacy report and its 180-sample capacity independent.
    campaign = None
    if len(samples) <= 60 and sum(len(s["header"]) for s in samples) <= 8*1024*1024:
        from .campaign_intelligence import report as campaign_report, identity
        with store.db() as con:
            campaign_known = {identity(r["kind"],r["field"],r["pattern"])
                              for r in con.execute("SELECT kind,field,pattern FROM rules")}
        extra = [(g["kind"],g["field"],g["value"],g["matched_indices"]) for g in groups]
        campaign = campaign_report(samples, active if verified else None, campaign_known,
                                   extra=extra, extract_fragments=False, recipients=recipients)
    live_count = sum(s.get("source") != "archived" for s in samples)
    archived_count = len(samples) - live_count
    # After the aggregation the caller must discard samples and headers:
    # only compact descriptions are added to a short-lived report.
    return {
        "total": len(samples), "scans": stats, "policy_verified": verified,
        "co_matched_rules": co_matched, "co_matches_truncated": pairs_truncated,
        "groups": groups, "observations": observations, "controls_checked": 0,
        "rule_coverage": rule_coverage, "campaign": campaign,
        "live_sample_count": live_count, "archived_sample_count": archived_count,
        "samples": [
            {"account_label": s["account_label"],
             "sender": s["sender"], "subject": s["subject"],
             "source": s.get("source", "current")}
            for s in samples
        ],
    }


def benign_header_bytes(filename: str, body: bytes) -> bytes:
    """Validate a benign .eml control; return header bytes only transiently."""
    if not filename.lower().endswith(".eml") or not body or len(body) > 2 * 1024 * 1024:
        raise DiscoveryError("Controls must be .eml files of at most 2 MiB each")
    split = re.search(br"\r?\n\r?\n", body)
    head = body[:split.start()] if split else body
    if len(head) > MAX_HEADER_BYTES:
        raise DiscoveryError("Legitimate control headers exceed 256 KiB")
    try:
        inspected = inspect_eml("Control.eml", head + b"\r\n\r\n")
        if not inspected["sender"]:
            raise ValueError("Missing authentic RFC 5322 From address")
    except ValueError:
        raise DiscoveryError("A legitimate control has invalid headers") from None
    return head
