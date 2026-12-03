"""Read-only consolidation of current rules, never an activation/merge endpoint."""
from __future__ import annotations

from pathlib import Path
import tarfile

import pytest

from filter_vision.rule_consolidation import (
    ConsolidationError, consolidate_definitions, read_only_report, MAX_RULES,
)


def row(rule_id, kind, value, field="All raw headers", label="Synthetic"):
    return {"id": rule_id, "label": label, "kind": kind,
            "field": field, "pattern": value, "enabled": 0, "action": "draft"}


def test_exact_legacy_and_custom_raw_duplicates_are_review_only():
    rules = [
        row(1, "legacy_raw_header", "X-Campaign-ID: Wave-2026"),
        row(2, "custom_raw_header", "x-campaign-id: wave-2026"),
        row(3, "raw_header_contains", "X-Campaign-ID: WAVE-2026"),
        row(4, "header_contains", "wave-2026", field="Feedback-ID"),
    ]
    result = consolidate_definitions(rules, {
        1: {1, 2}, 2: {1}, 3: {2}, 4: set()
    })
    assert result["total"] == 4 and result["original_count"] == 1
    assert result["active_count"] == 3 and result["verified"]
    assert len(result["duplicates"]) == 1
    duplicate = result["duplicates"][0]
    assert duplicate["ids"] == [1, 2, 3]
    assert "No shared currently-active" in duplicate["scope"]
    assert "4" not in str(duplicate["ids"])  # different named-header semantics


def test_containment_only_for_proven_matching_semantics():
    rules = [
        row(1, "legacy_raw_header", "campaign:shared-2026"),
        row(2, "custom_raw_header", "X-Campaign-ID: before-campaign:shared-2026-after"),
        row(3, "header_contains", "batch-shared-2026", field="Feedback-ID"),
        row(4, "header_contains", "some-batch-shared-2026-campaign", field="Feedback-ID"),
        row(5, "sender_domain", "bad.example.org", field="From"),
        row(6, "sender_exact", "member@bad.example.org", field="From"),
        row(7, "sender_exact", "member@sub.bad.example.org", field="From"),
        row(8, "header_contains", "batch-shared-2026", field="X-Campaign-ID"),
        row(9, "subject_exact", "campaign:shared-2026", field="Subject"),
    ]
    report = consolidate_definitions(rules, {1: {1}, 2: {1},
                                           3: {1}, 4: {2},
                                           5: {1}, 6: {1}})
    overlaps = {(o["broader"]["id"], o["narrower"]["id"]) for o in report["overlaps"]}
    assert (1, 2) in overlaps
    assert (3, 4) in overlaps
    assert (5, 6) in overlaps
    assert (5, 7) not in overlaps  # sender_domain is exact, NOT suffix DNS
    assert (3, 8) not in overlaps  # different header name
    assert (1, 9) not in overlaps  # cannot conflate raw and Subject
    no_shared = next(o for o in report["overlaps"]
                     if o["broader"]["id"] == 3)
    assert "No shared currently-active" in no_shared["scope"]


def test_distinct_rule_header_fragment_hypotheses_do_not_claim_mail_coverage():
    rules = [
        row(10, "legacy_raw_header", "X-Campaign-ID: wave1:batch7302:sender824:campaignshift"),
        row(11, "custom_raw_header", "X-Campaign-ID: wave2:batch7302:sender824:campaignshift"),
        row(12, "header_exact", "wave3:batch7302:sender824:campaignshift",
            field="X-VMTA-Source"),
        row(13, "legacy_raw_header", "Received: wave3:batch7302:sender824:campaignshift"),
    ]
    report = consolidate_definitions(rules)
    found = [x for x in report["fragments"] if x["count"] == 2
             and x["field"] == "x-campaign-id"
             and "batch7302:sender824:campaignshift" in x["value"]]
    assert found, report["fragments"]
    assert found[0]["ids"] == [10, 11]
    assert all(13 not in f["ids"] for f in report["fragments"])
    assert all(f["field"] != "received" for f in report["fragments"])
    assert report["active_count"] is None and not report["verified"]


def test_no_common_fragment_from_identical_definitions_only():
    rules = [
        row(1, "legacy_raw_header", "X-Campaign-ID: batch1111:campaign2026"),
        row(2, "custom_raw_header", "X-Campaign-ID: batch1111:campaign2026"),
    ]
    result = consolidate_definitions(rules)
    assert len(result["duplicates"]) == 1
    assert result["fragments"] == []


def test_bounded_complete_report_not_partial():
    records = [row(i+1, "sender_domain", f"spam{i}.example.org", field="From")
               for i in range(MAX_RULES+1)]
    with pytest.raises(ConsolidationError, match="incomplete"):
        consolidate_definitions(records)


def test_rules_button_and_readonly_route_with_no_root_policy(client, app):
    with app.state.store.db() as c:
        c.execute(
            "INSERT INTO rules(id,label,kind,field,pattern,created_at)"
            " VALUES(23,?,?,?,?,1)",
            ('<script>alert("x")</script>', "sender_domain", "From", "spam.example.org"))
        c.execute(
            "INSERT INTO rules(id,label,kind,field,pattern,created_at)"
            " VALUES(24,'Duplicate','sender_domain','From','SPAM.EXAMPLE.ORG',1)")
        for rid in (25, 26):
            c.execute(
                "INSERT INTO rules(id,label,kind,field,pattern,created_at)"
                " VALUES(?, 'Synthetic untrusted', 'custom_raw_header',"
                " 'All raw headers', '<script>alert(1)</script>', 1)", (rid,))
    before = None
    with app.state.store.db() as c:
        before = [tuple(row) for row in c.execute("SELECT * FROM rules ORDER BY id")]
    index = client.get("/rules")
    assert index.status_code == 200
    assert 'href="/rules/consolidate"' in index.text
    response = client.get("/rules/consolidate")
    assert response.status_code == 200
    html = response.text
    assert "Consolidate Rules" in html
    assert "Exact duplicate matchers" in html
    assert "Potential overlapping rules" in html
    assert "Shared header-fragment hypotheses" in html
    assert "Protected live rule state could not be independently verified" in html
    assert "#23" in html and "#24" in html
    assert '<script>alert(' not in html
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html
    assert 'action="/rules/consolidate"' not in html
    assert 'href="/static/rule-consolidation.css?v=1"' in html
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert client.post("/rules/consolidate").status_code == 405
    with app.state.store.db() as c:
        after = [tuple(row) for row in c.execute("SELECT * FROM rules ORDER BY id")]
    assert after == before
    assert client.get("/static/rule-consolidation.css").status_code == 200


def test_policy_verification_reads_effective_overrides_and_acct_scopes(app, monkeypatch):
    import filter_vision.rule_consolidation as audit
    with app.state.store.db() as c:
        for rid, pattern in ((1, "X-Campaign-ID: base-key-one"),
                             (2, "X-Campaign-ID: new-key-two")):
            c.execute(
                "INSERT INTO rules(id,label,kind,field,pattern,created_at)"
                " VALUES(?,?,?,?,?,1)",
                (rid, "Legacy", "legacy_raw_header", "raw", pattern))
    import filter_vision.rule_activation as activation
    with app.state.store.db() as c:
        source = dict(c.execute("SELECT * FROM rules WHERE id=1").fetchone())
    overlay = {"id": 1, "sha256": activation.source_digest(source),
               "enabled": True,
               "override": {"kind": "custom_raw_header",
                            "field": "raw", "pattern": "X-Campaign-ID: override-v3",
                            "label": "Updated"}}
    monkeypatch.setattr(audit, "load_policy", lambda: {"accounts": [1, 2]})
    monkeypatch.setattr(audit, "_active_rules",
                        lambda store, aid, policy: ({"id": aid},
                          [{"id": 1}] if aid == 1 else [{"id": 1}, {"id": 2}]))
    monkeypatch.setattr(audit, "read_managed",
                        lambda: {"legacy": [overlay], "custom": []})
    result = read_only_report(app.state.store)
    assert result["verified"] and result["active_count"] == 2
    assert result["original_count"] == 1 or result["original_count"] == 2
    # All effective definitions use the root-controlled override if approved.
    assert not any("base-key-one" in str(item) for item in result["overlaps"])
    assert result["total"] == 2


def test_corrupt_protected_policy_falls_back_to_definition_only(app, monkeypatch):
    import filter_vision.rule_consolidation as audit
    monkeypatch.setattr(audit, "load_policy",
                        lambda: (_ for _ in ()).throw(audit.LiveSafetyError("broken")))
    report = read_only_report(app.state.store)
    assert not report["verified"] and report["active_count"] is None


def test_exact_wheel_and_tarball_contain_readonly_feature():
    root = Path(__file__).resolve().parents[1]
    from filter_vision import __version__
    path = root / "dist" / f"filter-vision-v{__version__}.tar.gz"
    if not path.exists():
        pytest.skip("Archive not yet rebuilt")
    with tarfile.open(path) as tar:
        for file in ("src/filter_vision/rule_consolidation.py",
                     "src/filter_vision/templates/rule_consolidation.html",
                     "src/filter_vision/static/rule-consolidation.css"):
            member = tar.extractfile("filter-vision/" + file)
            assert member is not None
            assert member.read() == (root / file).read_bytes()
