"""Analyze retained confirmed-deletion headers without fetching live email.

The encrypted 2 GiB archive is a separate evidence store from the root-cleaner
rules and from short-lived session scans. This report never mutates rules,
approvals, IMAP flags, accounts or archived records.
"""
from __future__ import annotations

from collections import defaultdict

from .analysis import inspect_eml
from .header_discovery import analyze_samples
from .message_archive import recent_headers, ArchiveError


def historical_report(store) -> dict:
    items, summary = recent_headers(store)
    output = {
        "stats": summary, "confirmed_sampled": 0,
        "unconfirmed_skipped": 0, "sample_limit": 120,
        "report": None, "original_co_matches": [],
    }
    if not items:
        return output
    ids = [int(item["action_id"]) for item in items]
    placeholders = ",".join("?" for _ in ids)
    with store.db() as con:
        statuses = {
            int(row["id"]): str(row["state"])
            for row in con.execute(
                "SELECT id, state FROM message_actions WHERE id IN ("
                + placeholders + ")", ids)
        }
    samples = []
    co_matches: dict[tuple[int, int], int] = defaultdict(int)
    for row in items:
        if statuses.get(row["action_id"]) != "deleted":
            output["unconfirmed_skipped"] += 1
            continue
        inspected = inspect_eml("Retained Junk header.eml",
                                row["header"] + b"\r\n\r\n")
        samples.append({
            "header": row["header"],
            "evidence": inspected["raw_header_evidence"],
            "account_id": row["account_id"],
            "account_label": f"Account #{row['account_id']}",
            "sender": inspected["sender"][:150],
            "subject": inspected["subject"][:160],
        })
        fired = sorted(set(int(id) for id in row["rule_ids"]
                           if type(id) is int and 0 < id < 2**31))
        for index, left in enumerate(fired):
            for right in fired[index + 1:]:
                co_matches[(left, right)] += 1
    output["confirmed_sampled"] = len(samples)
    output["original_co_matches"] = [
        {"rule_ids": list(pair), "count": count}
        for pair, count in sorted(co_matches.items(),
                                  key=lambda item: (-item[1], item[0]))[:32]
        if count >= 2
    ]
    if samples:
        output["report"] = analyze_samples(samples, store, [{
            "account_id": aid, "account_label": f"Account #{aid}",
            "examined": sum(s["account_id"] == aid for s in samples),
            "skipped": 0, "total_uids": 0, "truncated": False,
        } for aid in sorted({s["account_id"] for s in samples})])
    return output
