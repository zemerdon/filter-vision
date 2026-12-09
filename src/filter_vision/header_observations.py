"""Exhaustive-but-bounded read-only observations from all available Junk headers.

Observations are not deletion recommendations. Unlike the conservative
campaign-signature detector, this includes common transit, Microsoft/Google,
authentication, From-domain and other broad evidence. Each observed token is
replayed with the exact installed matcher before advertising a disabled-draft
option. It never invents a new wildcard matcher or changes root policy.
"""
from __future__ import annotations

from collections import defaultdict
from email.utils import parseaddr
import re

from .analysis import validate_rule, candidate_signature
from .live_matching import matches, MatchError

MAX_OBSERVATIONS = 240
MAX_PER_MESSAGE_FIELDS = 320
MAX_PER_MESSAGE_TOKENS = 900
MAX_VALUE_DISPLAY = 210
MAX_HEADER_TEXT = 256 * 1024
TOKEN = re.compile(r"(?<![a-z0-9])([a-z0-9][a-z0-9._@:/+-]{5,100})(?![a-z0-9])", re.I)

CATEGORIES = {
    "sender_pattern": "Sender / domain pattern",
    "exact_value": "Repeated literal header value",
    "token": "Shared header or transport fragment",
    "field_present": "Shared header name",
}


def _unfold_fields(header: bytes):
    """Parse header fields only, never read MIME body or embedded resources."""
    text = header.decode("utf-8", "replace")
    fields = []
    name, parts = "", []
    for line in text.splitlines()[:1800]:
        if line.startswith((" ", "\t")):
            if name:
                parts.append(line.strip()[:1500])
            continue
        if name:
            fields.append((name, " ".join(parts).strip()[:1200]))
            if len(fields) >= MAX_PER_MESSAGE_FIELDS:
                break
        found = re.match(r"^([A-Za-z0-9][A-Za-z0-9-]{0,79}):\s*(.*)$", line)
        if not found:
            name, parts = "", []
            continue
        name, parts = found.group(1).lower(), [found.group(2)[:1200]]
    else:
        if name and len(fields) < MAX_PER_MESSAGE_FIELDS:
            fields.append((name, " ".join(parts).strip()[:1200]))
    return fields


def _sender_domain(fields):
    for field, value in fields:
        if field == "from":
            parsed = parseaddr(value)[1].lower()
            if parsed.count("@") == 1:
                return parsed.rsplit("@", 1)[1]
    return ""


def _risk(kind, field, value):
    if kind == "sender_pattern":
        return ("High: a shared subdomain label can be reused by unrelated "
                "organisations; this is not a registered-domain match.")
    if kind == "field_present":
        return ("High: header presence is common in legitimate email. "
                "This is descriptive only, not a supported live matcher.")
    if field.startswith(("x-ms-", "x-forefront-", "arc-", "authentication-")):
        return ("Very broad: Microsoft authentication/transport metadata "
                "frequently appears in legitimate mail.")
    if field in ("received", "return-path", "from") or "google" in value:
        return ("Broad: routing infrastructure or sender text can recur in "
                "legitimate mail; review matching evidence carefully.")
    return ("Potentially broad: repeated header text alone does not establish "
            "sender identity or a safe deletion condition.")


def analyze_observations(samples, known=None):
    """Show commonality even when there are zero safe campaign suggestions.

    Returns bounded per-session *derived* evidence; original headers remain
    transient and are discarded by caller. Reports limits explicitly.
    """
    if not 1 <= len(samples) <= 180:
        raise ValueError("Header observation sample count outside budget")
    known = known or set()
    support = defaultdict(set)
    max_field_limit_hit = 0
    max_token_limit_hit = 0
    for idx, sample in enumerate(samples):
        header = sample["header"]
        if not isinstance(header, bytes) or not 0 < len(header) <= MAX_HEADER_TEXT:
            raise ValueError("Header observation bytes outside budget")
        fields = _unfold_fields(header)
        if len(fields) >= MAX_PER_MESSAGE_FIELDS:
            max_field_limit_hit += 1
        seen = set()
        token_budget = MAX_PER_MESSAGE_TOKENS
        for field, value in fields:
            seen.add(("field_present", field, field))
            if not value:
                continue
            # Even cryptographic/authentication headers remain visible as
            # bounded observations; risk is a display label, not a filter.
            if 3 <= len(value) <= MAX_VALUE_DISPLAY:
                seen.add(("exact_value", field, value.casefold()))
            available = TOKEN.findall(value)
            if len(available) > token_budget:
                max_token_limit_hit += 1
            for token in available[:token_budget]:
                token = token.strip("._:/+-").casefold()
                if 6 <= len(token) <= 100:
                    seen.add(("token", field, token))
            token_budget = max(0, token_budget - len(available))
            if token_budget == 0:
                # Still inspect all eligible field names and short exact
                # values; skip further token expansion after budget.
                continue
        domain = _sender_domain(fields)
        if domain:
            labels = domain.split(".")
            # Include every proper subdomain prefix (not a root/wildcard).
            for count in range(1, min(len(labels) - 1, 4)):
                prefix = ".".join(labels[:count])
                if len(prefix) >= 2:
                    seen.add(("sender_pattern", "From", "@" + prefix + "."))
        # Full information is not silently lost: flag if unusually huge
        # headers reached field or token observation budgets.
        for item in seen:
            support[item].add(idx)
    ranked = [
        (key, indices) for key, indices in support.items()
        if len(indices) >= 2
    ]
    priority = {"sender_pattern": 0, "exact_value": 1, "token": 2, "field_present": 3}
    ranked.sort(key=lambda x: (
        priority[x[0][0]], -len(x[1]), -len(x[0][2]), x[0][1], x[0][2]))
    results = []
    for (kind, field, value), idxs in ranked[:MAX_OBSERVATIONS]:
        # The installed custom raw matcher allows broad arbitrary literals,
        # but the minimum 8 chars and user approval remain unchanged.
        can_save = False
        draft_kind, draft_field, draft_value = None, None, None
        if kind in ("exact_value", "token", "sender_pattern") and (
                8 <= len(value) <= 150 or kind == "sender_pattern"):
            if kind == "exact_value":
                raw_value = field + ": " + value
                candidate_value = raw_value if len(raw_value) <= 255 else value
            else:
                candidate_value = value
            try:
                validate_rule("custom_raw_header", "All raw headers", candidate_value)
                rule = {"kind": "custom_raw_header",
                        "field": "All raw headers", "pattern": candidate_value}
                real = [i for i in idxs if matches(rule, samples[i]["header"])]
                # Only offer an actionable draft when actual raw-header
                # substring matching covers the demonstrated samples.
                if len(real) >= 2 and len(real) == len(idxs):
                    can_save = True
                    draft_kind, draft_field, draft_value = (
                        "custom_raw_header", "All raw headers", candidate_value)
            except (MatchError, ValueError, TypeError):
                pass
        # Display does not depend on draftability or false-positive risk.
        results.append({
            "token": f"o{len(results):03d}",
            "category": kind, "title": CATEGORIES[kind],
            "field": field, "value": value[:MAX_VALUE_DISPLAY],
            "count": len(idxs), "matched_indices": sorted(idxs)[:180],
            "current_matches": sum(
                samples[i].get("source") != "archived" for i in idxs),
            "archived_matches": sum(
                samples[i].get("source") == "archived" for i in idxs),
            "risk": _risk(kind, field, value),
            "can_save": can_save,
            "draft_kind": draft_kind, "draft_field": draft_field,
            "draft_value": draft_value,
            "already_saved": (can_save and candidate_signature(
                draft_kind, draft_field, draft_value) in known),
            "controls_matched": None,
            "support": ("Exact raw-header substring" if can_save
                        else "Observation only; no proven available matcher"),
        })
    kinds = {
        key: sum(r["category"] == key for r in results)
        for key in CATEGORIES
    }
    return {
        "items": results, "total": len(ranked),
        "truncated": len(ranked) > len(results),
        "field_budget_hit_samples": max_field_limit_hit,
        "token_budget_hit_samples": max_token_limit_hit,
        "categories": kinds, "limit": MAX_OBSERVATIONS,
    }
