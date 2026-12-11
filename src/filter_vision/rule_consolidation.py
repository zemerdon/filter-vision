"""Read-only consolidation review of existing Filter Vision rule definitions.

No mail is fetched, no rules or protected sidecars are altered and no root
approval is requested. Similar literal patterns cannot establish that a
merged or broader signature is safe against real legitimate messages.
"""
from __future__ import annotations

from collections import defaultdict
import re

from .legacy_fingerprints import _field_is_eligible, _meaningful, _tokens
from .domain_family import in_domain_family
from .live import LiveSafetyError, _active_rules, load_policy
from .managed_rules import ManagedError, effective, read_managed
from .rule_activation import ActivationError, read_approvals, source_digest

MAX_RULES = 256
MAX_DUPLICATE_GROUPS = 40
MAX_OVERLAPS = 64
MAX_FRAGMENTS = 12

RAW = frozenset(("legacy_raw_header", "custom_raw_header", "raw_header_contains"))
CONTAINS = frozenset(("header_contains",))


class ConsolidationError(RuntimeError):
    pass


def _identity(row: dict) -> tuple[str, str, str]:
    kind, field, pattern = str(row["kind"]), str(row["field"]), str(row["pattern"])
    if kind == "combined":
        return kind,field,pattern
    if kind in RAW:
        # The root cleaner's original matcher uses .lower(), not .casefold().
        return "raw_header_literal", "", pattern.lower()
    if kind == "click_destination":
        return kind, "", pattern.casefold()
    return kind, field.casefold(), pattern.casefold()


def _overlap(first: dict, second: dict) -> tuple[int, int, str] | None:
    """Return broader ID, narrower ID, documented syntactic relationship.

    Check only predicates for which the actual live matcher has a monotone
    subset relationship. Never infer header/subject equivalence across
    unrelated fields or RFC header identities from text alone.
    """
    a, b = first, second
    ai, bi = _identity(a), _identity(b)
    if ai == bi:
        return None
    if ai[0] == bi[0] == "raw_header_literal":
        reason = "Literal raw-header substring"
        av, bv = ai[-1], bi[-1]
    elif ai[0] == bi[0] == "header_contains" and ai[1] == bi[1]:
        reason = "Substring in the same named header"
        av, bv = ai[-1], bi[-1]
    else:
        if a["field"].casefold() != b["field"].casefold():
            return None
        for broad, narrow in ((a, b), (b, a)):
            if broad["kind"] == "sender_domain" and narrow["kind"] == "sender_exact":
                if ("@" in narrow["pattern"] and
                        narrow["pattern"].rsplit("@", 1)[-1].casefold()
                        == broad["pattern"].casefold()):
                    return (broad["id"], narrow["id"],
                            "Exact From domain also matches this From address")
            if broad["kind"] == "sender_domain_family":
                child = narrow["pattern"].casefold()
                if narrow["kind"] == "sender_exact" and "@" in child:
                    child = child.rsplit("@", 1)[-1]
                elif narrow["kind"] not in ("sender_exact", "sender_domain"):
                    continue
                if in_domain_family(child, broad["pattern"].casefold()):
                    return (broad["id"], narrow["id"],
                            "Whole registered domain also matches exact child "
                            "sender domains and addresses")
        return None
    if not av or not bv or av == bv:
        return None
    if av in bv:
        return a["id"], b["id"], reason
    if bv in av:
        return b["id"], a["id"], reason
    return None


def _fingerprint_source(row: dict) -> tuple[str, str] | None:
    """Extract only explicit campaign-header evidence or unscoped raw text.

    This function is deliberately not a matcher over real mail. It only
    compares already-saved rule strings and never asserts sample coverage.
    """
    kind, field, pattern = row["kind"], str(row["field"]), str(row["pattern"])
    if kind in ("header_exact", "header_contains"):
        if not _field_is_eligible(field.casefold()):
            return None
        return field.casefold(), pattern
    if kind not in RAW:
        return None
    found = re.match(r"^([A-Za-z0-9][A-Za-z0-9-]{0,79}):[ \t]*(.+)$",
                     pattern, re.S)
    if found:
        if not _field_is_eligible(found.group(1).casefold()):
            return None
        return found.group(1).casefold(), found.group(2)
    return "Unspecified raw header", pattern


def consolidate_definitions(rows: list[dict],
                            active_accounts: dict[int, set[int]] | None = None,
                            ) -> dict:
    """Bounded, deterministic report using *only* existing rule definitions."""
    if len(rows) > MAX_RULES:
        raise ConsolidationError(
            "More than 256 rules found; refusing an incomplete consolidation report")
    ids = [row["id"] for row in rows]
    if len(set(ids)) != len(ids):
        raise ConsolidationError("Duplicate rule identifiers; review unavailable")
    ordered = sorted((dict(x) for x in rows), key=lambda r: r["id"])
    by_id = {r["id"]: r for r in ordered}
    verified = active_accounts is not None
    active_accounts = {} if active_accounts is None else active_accounts

    def account_note(rule_ids: list[int]) -> str:
        if not verified:
            return "Active account scopes could not be verified."
        scopes = [set(active_accounts.get(rid, set())) for rid in rule_ids]
        shared = set.intersection(*scopes) if scopes else set()
        if shared:
            return ("Currently shared on approved account IDs: "
                    + ", ".join(str(a) for a in sorted(shared)) + ".")
        if any(scopes):
            return "No shared currently-active approved account; do not treat as redundant."
        return "These rules have no verified active approved account."

    indexed: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for item in ordered:
        indexed[_identity(item)].append(item)
    duplicates = []
    for same in indexed.values():
        if len(same) < 2:
            continue
        members = [x["id"] for x in same]
        duplicates.append({
            "ids": members, "rule": same[0],
            "scope": account_note(members),
            "identical_matcher": True,
        })
    duplicates.sort(key=lambda x: (-len(x["ids"]), x["ids"][0]))

    overlaps = []
    # Skip exact duplicates; a textual containment is only a hypothesis
    # about potential overlap, not a permission to disable a narrower rule.
    for i, first in enumerate(ordered):
        for second in ordered[i + 1:]:
            relationship = _overlap(first, second)
            if relationship is None:
                continue
            broad, narrow, reason = relationship
            overlaps.append({
                "broader": by_id[broad], "narrower": by_id[narrow],
                "reason": reason, "scope": account_note([broad, narrow]),
            })
    overlaps.sort(key=lambda x: (x["broader"]["id"], x["narrower"]["id"]))

    # A shared token across saved rules is NOT evidence that emails with that
    # token are spam. Unlike actual EML analysis, this checks only patterns.
    support: dict[tuple[str, str], set[int]] = defaultdict(set)
    for item in ordered:
        source = _fingerprint_source(item)
        if source is None:
            continue
        header, value = source
        if len(value) > 255:
            continue
        for token in _tokens(value):
            if (12 <= len(token) <= 150 and _meaningful(token)
                    and token.lower() in value.lower()):
                support[(header, token.lower())].add(item["id"])
    fragments = []
    saved_literals = {_identity(row)[-1] for row in ordered}
    for (header, fragment), members in support.items():
        if len(members) < 2 or fragment in saved_literals:
            continue
        if len({_identity(by_id[rid]) for rid in members}) < 2:
            continue
        # Raw substrings can match anywhere in a header block; even shared
        # named-header source evidence is not a safe activation proof.
        fragments.append({
            "field": header, "value": fragment,
            "ids": sorted(members), "count": len(members),
            "scope": account_note(sorted(members)),
        })
    fragments.sort(key=lambda x: (-x["count"], -len(x["value"]),
                                  x["field"], x["value"]))
    kept = []
    for item in fragments:
        if len(kept) >= MAX_FRAGMENTS:
            break
        # Prefer the longer independent signature instead of showing many
        # nested substrings for the same set of rules and header.
        if any(item["field"] == prev["field"]
               and item["ids"] == prev["ids"]
               and item["value"] in prev["value"] for prev in kept):
            continue
        kept.append(item)

    return {
        "total": len(ordered),
        "original_count": sum(x["kind"] == "legacy_raw_header" for x in ordered),
        "verified": verified,
        "active_count": (sum(bool(active_accounts.get(x["id"])) for x in ordered)
                         if verified else None),
        "duplicates": duplicates[:MAX_DUPLICATE_GROUPS],
        "duplicates_truncated": len(duplicates) > MAX_DUPLICATE_GROUPS,
        "overlaps": overlaps[:MAX_OVERLAPS],
        "overlaps_truncated": len(overlaps) > MAX_OVERLAPS,
        "fragments": kept,
    }


def read_only_report(store) -> dict:
    """Read current SQLite definitions and verified effective root-owned policy.

    If root policy is unavailable or internally inconsistent, still display
    *stored-definition-only* hypotheses, explicitly without activation claims.
    No IMAP, filesystem writing, root action queue, or SQLite mutation.
    """
    with store.db() as con:
        rows = [dict(x) for x in con.execute(
            "SELECT id,label,kind,field,pattern,enabled,action FROM rules "
            "ORDER BY id LIMIT ?", (MAX_RULES + 1,))]
    if len(rows) > MAX_RULES:
        raise ConsolidationError(
            "Too many rules for a complete report; nothing has been changed")

    active_accounts = None
    effective_rows = rows
    try:
        policy = load_policy()
        # This invokes the same immutable baseline and protected sidecar
        # validations as the live worker, but NEVER creates an IMAP connection.
        active: dict[int, set[int]] = defaultdict(set)
        for account in policy["accounts"]:
            _, verified_active = _active_rules(store, account, policy)
            for rule in verified_active:
                active[rule["id"]].add(account)
        changes = read_managed()
        overrides = {entry["id"]: entry
                     for entry in changes["legacy"] + changes["custom"]}
        originals = {r["id"]: r for r in rows}
        if any(rid not in originals for rid in overrides):
            raise ManagedError("Protected overlay references a missing rule")
        # Approved sidecars already passed the live-worker preconditions
        # above. Include effective override definitions even when disabled.
        effective_rows = [effective(item, overrides.get(item["id"]))
                          for item in rows]
        active_accounts = dict(active)
    except (LiveSafetyError, ManagedError, ActivationError, OSError, ValueError,
            TypeError, KeyError):
        # Fail closed: a partially validated policy must NEVER be described
        # as active or safely redundant. Stay useful for offline draft review.
        effective_rows = rows
        active_accounts = None
    return consolidate_definitions(effective_rows, active_accounts)
