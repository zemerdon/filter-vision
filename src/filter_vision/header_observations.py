"""Noise-filtered, bounded shared campaign observations from Junk headers.

Observations are not deletion recommendations. Generic transport, authentication
and recipient identities are excluded from automatic findings. Each retained token is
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


def analyze_observations(samples, known=None, *, recipients=()):
    """Show useful commonality even when there are zero narrow suggestions.

    Returns bounded per-session *derived* evidence; original headers remain
    transient and are discarded by caller. Reports limits explicitly.
    """
    if not 1 <= len(samples) <= 180:
        raise ValueError("Header observation sample count outside budget")
    from .legacy_fingerprints import _field_is_eligible, noise_value, recipient_identities, _meaningful
    recipients = recipient_identities(samples, recipients)
    known = known or set()
    support = defaultdict(set)
    max_field_limit_hit = 0
    max_token_limit_hit = 0
    raw_texts = []
    for idx, sample in enumerate(samples):
        header = sample["header"]
        if not isinstance(header, bytes) or not 0 < len(header) <= MAX_HEADER_TEXT:
            raise ValueError("Header observation bytes outside budget")
        fields = _unfold_fields(header)
        # Same normalization as legacy_matches, cached for full-sample replay.
        raw_texts.append(header.decode("utf-8", "replace").lower())
        if len(fields) >= MAX_PER_MESSAGE_FIELDS:
            max_field_limit_hit += 1
        seen = set()
        token_budget = MAX_PER_MESSAGE_TOKENS
        token_limit_hit = False
        for field, value in fields:
            seen.add(("field_present", field, field))
            if not value:
                continue
            # Collect bounded counts before excluding routine infrastructure.
            if 3 <= len(value) <= MAX_VALUE_DISPLAY:
                seen.add(("exact_value", field, value.casefold()))
            available = TOKEN.findall(value)
            if len(available) > token_budget:
                token_limit_hit = True
            for token in available[:token_budget]:
                token = token.strip("._:/+-").casefold()
                if 6 <= len(token) <= 100:
                    seen.add(("token", field, token))
            token_budget = max(0, token_budget - len(available))
            if token_budget == 0:
                # Still inspect all eligible field names and short exact
                # values; skip further token expansion after budget.
                continue
        max_token_limit_hit += int(token_limit_hit)
        domain = _sender_domain(fields)
        if domain and not noise_value(domain, recipients):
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
    repeated = [(key, indices) for key, indices in support.items() if len(indices)>=2]
    def useful(key):
        kind,field,value=key
        if kind=="field_present" or noise_value(value,recipients):
            return False
        if kind=="sender_pattern":
            return not any(value[1:-1] == a.rsplit("@",1)[-1].split(".")[0] for a in recipients)
        if field not in ("from","subject") and not _field_is_eligible(field):
            return False
        if kind=="token" and (field=="subject" or not _meaningful(value)):
            return False
        return True
    ranked = [(key,indices) for key,indices in repeated if useful(key)]
    suppressed = len(repeated)-len(ranked)
    priority = {"sender_pattern": 0, "exact_value": 1, "token": 2, "field_present": 3}
    archived = {i for i, s in enumerate(samples) if s.get("source") == "archived"}
    ranked.sort(key=lambda x: (
        priority[x[0][0]],
        not (x[1] & archived and x[1] - archived),
        -len(x[1]), -len(x[0][2]), x[0][1], x[0][2]))
    # Guarantee every observed category a share of the bounded report.
    # Fill spare slots by the ranking after noise exclusion.
    quota = MAX_OBSERVATIONS // len(CATEGORIES)
    selected = set()
    for kind in CATEGORIES:
        selected.update(k for k,_ in [r for r in ranked if r[0][0]==kind][:quota])
    for key,_ in ranked:
        if len(selected)>=MAX_OBSERVATIONS:break
        selected.add(key)
    results = []
    for (kind, field, value), idxs in (r for r in ranked if r[0] in selected):
        # The installed custom raw matcher allows broad arbitrary literals,
        # but the minimum 8 chars and user approval remain unchanged.
        can_save = False
        replay_indices = None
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
                real = [i for i in idxs if candidate_value.lower() in raw_texts[i]]
                # Only offer an actionable draft when actual raw-header
                # substring matching covers the demonstrated samples.
                if len(real) >= 2 and len(real) == len(idxs):
                    can_save = True
                    # Exact legacy literal semantics across all sampled headers.
                    needle = candidate_value.lower()
                    replay_indices = [i for i, text in enumerate(raw_texts) if needle in text]
                    draft_kind, draft_field, draft_value = (
                        "custom_raw_header", "All raw headers", candidate_value)
            except (MatchError, ValueError, TypeError):
                pass
        # Retained evidence remains visible even without an executable matcher.
        results.append({
            "token": f"o{len(results):03d}",
            "category": kind, "title": CATEGORIES[kind],
            "field": field, "value": value[:MAX_VALUE_DISPLAY],
            "count": len(idxs), "matched_indices": sorted(idxs)[:180],
            "draft_match_count": len(replay_indices) if replay_indices is not None else None,
            "draft_extra_indices": sorted(set(replay_indices) - idxs) if replay_indices is not None else [],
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
    coverage_groups = defaultdict(list)
    for row in results:
        key = tuple(sorted(set(row["matched_indices"]) | set(row["draft_extra_indices"])))
        coverage_groups[key].append(row)
    for group in coverage_groups.values():
        for row in group:
            row["coverage_alternatives"] = len(group)
    # Keep two strongest alternatives per combined observed/replayed set.
    # Count alternatives explicitly, so the owner sees why the list shrank.
    original_count=len(results)
    retained=[]
    for group in coverage_groups.values():
        group.sort(key=lambda r:(not r["can_save"],r["already_saved"],
                                  priority[r["category"]],-len(r["value"]),r["field"],r["value"]))
        retained.extend(group[:2])
    retained_ids={r["token"] for r in retained}
    results=[r for r in results if r["token"] in retained_ids]
    kinds = {
        key: sum(r["category"] == key for r in results)
        for key in CATEGORIES
    }
    return {
        "items": results, "total": len(ranked),
        "truncated": len(ranked) > original_count,
        "suppressed": suppressed, "grouped_away": original_count-len(results),
        "raw_total": len(repeated),
        "field_budget_hit_samples": max_field_limit_hit,
        "token_budget_hit_samples": max_token_limit_hit,
        "categories": kinds, "limit": MAX_OBSERVATIONS,
        "coverage_groups": len(coverage_groups),
    }
