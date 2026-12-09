"""Safe discovery from synthetic Junk headers and opt-in legitimate controls."""
from __future__ import annotations

import importlib
import time

import pytest

from filter_vision.analysis import inspect_eml, validate_rule
from filter_vision.header_discovery import (
    DiscoveryMemory, DiscoveryError, scan_headers, analyze_samples,
    benign_header_bytes, MAX_PER_ACCOUNT, MAX_TOTAL, MAX_SESSIONS,
)
from filter_vision.import_legacy import legacy_matches


def mail(i: int, *, field="Feedback-ID", marker="stable-2026-sender999",
         subj=None, extra="") -> bytes:
    return (
        f"From: Sender <person{i}@origin{i}.example.invalid>\r\n"
        f"Subject: {subj or 'Synthetic '+str(i)}\r\n"
        f"{field}: changing{i}:{marker}\r\n"
        f"Received: from microsoft.office365.com\r\n"
        f"Authentication-Results: spf=pass\r\n"
        + extra + "\r\nSynthetic body"
    ).encode()


def account(aid=1):
    return {"id": aid, "label": f"Synthetic {aid}", "provider": "outlook",
            "username": f"example{aid}@outlook.invalid",
            "host": "outlook.office365.com", "port": 993, "folder": "Junk"}


def parsed(aid, index, *, field="Feedback-ID", marker="stable-2026-sender999",
           extra=""):
    data = mail(index, field=field, marker=marker, extra=extra)
    item = inspect_eml("synthetic.eml", data)
    header = data.split(b"\r\n\r\n", 1)[0]
    return {"header": header,
            "evidence": item["raw_header_evidence"],
            "account_id": aid, "account_label": f"Synthetic {aid}",
            "sender": item["sender"], "subject": item["subject"]}


def test_readonly_junk_collector_samples_latest_60_headers_no_bodies(monkeypatch):
    import filter_vision.header_discovery as discovery
    calls = []
    class IMAP:
        def uid(self, op, *args):
            calls.append((op, args))
            if op == "SEARCH":
                return "OK", [b" ".join(str(i).encode() for i in range(1, 81))]
            assert op == "FETCH"
            assert args[1] == "(BODY.PEEK[HEADER])"
            uid = int(args[0])
            return "OK", [(b"header", mail(uid).split(b"\r\n\r\n")[0])]
    connection = IMAP()
    monkeypatch.setattr(discovery, "_connect",
                        lambda username, token, connector=None: (connection, 123))
    monkeypatch.setattr(discovery, "_close", lambda conn: calls.append(("logout", ())))
    samples, stats = scan_headers(account(), "synthetic-token")
    assert len(samples) == MAX_PER_ACCOUNT
    assert stats["total_uids"] == 80 and stats["truncated"]
    assert stats["examined"] == 60 and stats["skipped"] == 0
    assert [x[0] for x in calls].count("FETCH") == 60
    assert [x[0] for x in calls].count("SEARCH") == 1
    assert calls[-1][0] == "logout"
    assert all(b"Synthetic body" not in item["header"] for item in samples)


def test_bounded_cross_account_discovery_and_named_header_recommendations(app, monkeypatch):
    import filter_vision.header_discovery as discovery
    monkeypatch.setattr(discovery, "_active_policy",
                        lambda *args: (False, {}))
    samples = [
        parsed(1 if i < 60 else 2, i) for i in range(MAX_PER_ACCOUNT * 2)
    ]
    report = analyze_samples(samples, app.state.store, [
        {"account_id": 1, "examined": 60},
        {"account_id": 2, "examined": 60},
    ])
    assert report["total"] == 120 and len(report["samples"]) == 120
    assert len(report["groups"]) <= 24
    assert not report["policy_verified"]
    group = next(
        x for x in report["groups"]
        if x["kind"] == "header_contains"
        and x["field"] == "Feedback-ID"
        and x["value"] == "stable-2026-sender999")
    assert group["count"] == 120
    assert group["accounts"] == [
        {"account_id": 1, "count": 60},
        {"account_id": 2, "count": 60}]
    assert group["sender_count"] == 120
    assert group["already_covered"] is None
    assert all("header" not in item for item in report["samples"])
    assert not any(isinstance(item, bytes) for item in report["samples"])
    assert validate_rule(group["kind"], group["field"], group["value"]) == group["value"]


def test_specific_named_header_preferred_over_broader_raw_and_noise_excluded(
        app, monkeypatch):
    import filter_vision.header_discovery as discovery
    monkeypatch.setattr(discovery, "_active_policy",
                        lambda *args: (False, {}))
    items = [parsed(1, i, field="X-Campaign-ID",
                    marker="common-batch-2026-trace",
                    extra="X-MS-Spam-Report: common-ms-transport-2026\r\n")
             for i in range(8)]
    report = analyze_samples(items, app.state.store, [])
    groups = report["groups"]
    assert any(g["kind"] == "header_contains" and
               g["field"] == "X-Campaign-ID" and
               g["value"] == "common-batch-2026-trace" for g in groups)
    assert not any("common-ms-transport" in g["value"] for g in groups)
    assert not any(g["kind"] == "raw_header_contains" and
                   g["value"] == "common-batch-2026-trace" for g in groups)


def test_cross_header_legacy_fallback_checks_original_literal_matcher(
        app, monkeypatch):
    import filter_vision.header_discovery as discovery
    monkeypatch.setattr(discovery, "_active_policy",
                        lambda *args: (False, {}))
    items = [parsed(1, i,
                    field=("X-Campaign-ID" if i % 2 else "Feedback-ID"),
                    marker="shared-2026-multisource") for i in range(6)]
    report = analyze_samples(items, app.state.store, [])
    raw = next(x for x in report["groups"] if x["kind"] == "raw_header_contains"
               and x["value"] == "shared-2026-multisource")
    assert raw["count"] == 6 and raw["field"] == "All raw headers"
    assert all(legacy_matches(item["header"], raw["value"]) for item in items)


def test_existing_root_rule_overlap_only_measures_sample_matching(app, monkeypatch):
    import filter_vision.header_discovery as discovery
    with app.state.store.db() as con:
        con.execute("INSERT INTO rules(id,label,kind,field,pattern,created_at)"
                    "VALUES(30,'Synthetic','sender_domain','From','origin0.example.invalid',1)")
        con.execute("INSERT INTO rules(id,label,kind,field,pattern,created_at)"
                    "VALUES(31,'Synthetic','header_contains','Feedback-ID',"
                    "'stable-2026-sender999',1)")
    existing = [
        {"id": 30, "kind": "sender_domain", "field": "From",
         "pattern": "origin0.example.invalid"},
        {"id": 31, "kind": "header_contains", "field": "Feedback-ID",
         "pattern": "stable-2026-sender999"},
    ]
    monkeypatch.setattr(discovery, "_active_policy",
                        lambda *args: (True, {1: existing}))
    items = [parsed(1, i) for i in range(4)]
    report = analyze_samples(items, app.state.store, [])
    group = next(g for g in report["groups"]
                 if g["kind"] == "header_contains" and
                 g["value"] == "stable-2026-sender999")
    assert group["already_saved"]
    assert group["already_covered"] == 4
    assert 31 in group["existing_rule_ids"]
    assert report["policy_verified"]


def test_benign_controls_detect_real_header_matches_not_body_only(
        app, monkeypatch):
    import filter_vision.header_discovery as discovery
    monkeypatch.setattr(discovery, "_active_policy",lambda *args: (False, {}))
    report = analyze_samples([parsed(1,i) for i in range(4)],
                             app.state.store, [])
    memory = DiscoveryMemory()
    memory.put("browser-bound", report)
    benign = benign_header_bytes("friend.eml", mail(
        88, marker="stable-2026-sender999"))
    body_only = benign_header_bytes(
        "friend2.eml", (
            b"From: Friend <friend@example.org>\r\n"
            b"Subject: Legitimate sample\r\n\r\n"
            b"the-stable-2026-sender999-body-string"
        ))
    updated = memory.controls("browser-bound", [benign,body_only])
    g = next(x for x in updated["groups"] if x["value"] == "stable-2026-sender999"
             and x["kind"] == "header_contains")
    assert updated["controls_checked"] == 2
    assert g["controls_matched"] == 1
    assert memory.get("browser-bound")["controls_checked"] == 2
    assert "header" not in updated["samples"][0]


def test_memory_expiration_and_session_bounds(app, monkeypatch):
    import filter_vision.header_discovery as discovery
    clock=[1000.0]
    monkeypatch.setattr(discovery.time, "monotonic",lambda: clock[0])
    memory=DiscoveryMemory()
    for i in range(MAX_SESSIONS+2):
        clock[0]+=1
        memory.put(f"browser-{i}",{"groups":[],"samples":[]})
    assert memory.get("browser-0") is None
    assert memory.get("browser-1") is None
    assert memory.get("browser-9") is not None
    clock[0] += discovery.TTL_SECONDS+1
    assert memory.get("browser-9") is None


def test_invalid_control_data_and_collection_cap(app, monkeypatch):
    with pytest.raises(DiscoveryError):
        benign_header_bytes("wrong.txt", b"From: a@example.org")
    with pytest.raises(DiscoveryError):
        benign_header_bytes("wrong.eml", b"not a real email header")
    with pytest.raises(DiscoveryError):
        analyze_samples([parsed(1,i) for i in range(MAX_TOTAL+1)],
                        app.state.store, [])
    with pytest.raises(DiscoveryError):
        DiscoveryMemory().controls("expired", [b"From: a@example.org"])


def test_page_readonly_workflow_csrf_drafts_and_legitimate_block(
        signed_in, app, monkeypatch):
    web = importlib.import_module("filter_vision.app")
    client, csrf = signed_in
    accounts=[account(1),account(2)]
    with app.state.store.db() as con:
        for aid in (1, 2):
            con.execute(
                "INSERT INTO accounts(id,label,provider,host,port,username,folder,"
                "interval_minutes,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (aid, f"Synthetic {aid}", "outlook", "outlook.office365.com",
                 993, f"example{aid}@outlook.invalid", "Junk", 30, 1))
    monkeypatch.setattr(app.state.token_vault, "connected", lambda aid: True)
    monkeypatch.setattr(web, "access_token_for",
                        lambda aid,username,vault: "synthetic-token")
    def fake_scan(account, token):
        assert token == "synthetic-token"
        aid=account["id"]
        return ([parsed(aid,i+aid*100) for i in range(4)],
                {"account_id":aid, "account_label":f"Synthetic {aid}",
                 "examined":4,"skipped":0,"total_uids":4,"truncated":False})
    monkeypatch.setattr(web, "scan_headers", fake_scan)
    import filter_vision.header_discovery as discovery
    monkeypatch.setattr(discovery, "_active_policy",lambda *args:(False,{}))
    first=client.get("/analyze")
    assert "Open Header Signature Analysis" in first.text
    page=client.get("/analyze/headers")
    assert page.status_code==200 and "Discover common headers" in page.text
    assert "Legitimate controls" not in page.text
    wrong=client.post("/analyze/headers/discover",data={"csrf":"invalid"})
    assert wrong.status_code==403
    with app.state.store.db() as con:
        before=con.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
    discovery_response=client.post(
        "/analyze/headers/discover",data={"csrf":csrf},
        follow_redirects=False)
    assert discovery_response.status_code==303
    assert discovery_response.headers["location"]=="/analyze/headers"
    report=app.state.header_discovery.get(csrf)
    assert report["total"]==8 and report["groups"]
    assert report["policy_verified"] is False
    assert len(report["samples"])==8
    view=client.get("/analyze/headers")
    assert view.status_code==200
    assert "Active policy" in view.text and "Unverified" in view.text
    assert "Matched messages" in view.text
    assert "Save disabled draft" in view.text
    group=next(g for g in report["groups"] if g["kind"]=="header_contains"
               and g["value"]=="stable-2026-sender999")
    # Control-match information is shown, but owner-selected drafts are
    # permitted to remain inactive; root approval remains separate.
    result=client.post(
        "/analyze/headers/controls",data={"csrf":csrf},
        files=[("files",("legitimate.eml",mail(99),"message/rfc822"))],
        follow_redirects=False)
    assert result.status_code==303
    preview=client.get("/analyze/headers")
    assert "legitimate control" in preview.text
    saved=client.post("/analyze/headers/draft",data={
        "csrf":csrf,"token":group["token"]},follow_redirects=False)
    assert saved.status_code==303
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM rules").fetchone()[0]==before+1
        saved_rule=con.execute("SELECT enabled,action FROM rules").fetchone()
        assert saved_rule["enabled"]==0 and saved_rule["action"]=="draft"
    # Repeated click is throttled rather than re-fetching Microsoft mail.
    throttled=client.post("/analyze/headers/discover",data={"csrf":csrf})
    assert throttled.status_code==429
    # Simulate the next permitted scan after the 60-second quiet period.
    app.state.header_discovery._last_scan -= 61
    # Scan again; repeated selection is a duplicate, not a new policy rule.
    again=client.post("/analyze/headers/discover",data={"csrf":csrf},
                      follow_redirects=False)
    assert again.status_code==303
    report=app.state.header_discovery.get(csrf)
    group=next(g for g in report["groups"] if g["kind"]=="header_contains"
               and g["value"]=="stable-2026-sender999")
    duplicate=client.post("/analyze/headers/draft",data={
        "csrf":csrf,"token":group["token"]},follow_redirects=False)
    assert duplicate.status_code==409
    with app.state.store.db() as con:
        rows=[dict(r) for r in con.execute("SELECT * FROM rules")]
    assert len(rows)==before+1
    assert rows[0]["enabled"]==0 and rows[0]["action"]=="draft"
    assert rows[0]["field"]=="Feedback-ID"
    assert app.state.store.db is not None
    second=client.post("/analyze/headers/draft",data={
        "csrf":csrf,"token":group["token"]})
    assert second.status_code==409


def test_header_discovery_does_not_treat_microsoft_auth_as_campaign(
        app, monkeypatch):
    import filter_vision.header_discovery as discovery
    monkeypatch.setattr(discovery,"_active_policy",lambda *args:(False,{}))
    samples=[parsed(1,i,marker=f"unique-spam-{i}",
                    extra="X-Spam-Score: microsoft-trace-2026\r\n"
                          "Authentication-Results: dkim=pass\r\n") for i in range(4)]
    report=analyze_samples(samples,app.state.store,[])
    assert all("microsoft-trace" not in g["value"]
               for g in report["groups"])

def test_scan_mutex_cooldown_release_and_failed_attempt():
    memory = DiscoveryMemory()
    assert memory.begin_scan()
    assert not memory.begin_scan(), "in-flight scan must deny concurrent IMAP fetch"
    memory.finish_scan()
    assert not memory.begin_scan(), "scan cooldown prevents immediate repeat"
    memory._last_scan -= 61
    assert memory.begin_scan()
    memory.finish_scan()
