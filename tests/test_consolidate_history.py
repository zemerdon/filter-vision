"""Consolidate Rules historical encrypted evidence + read-only Junk comparisons."""
from __future__ import annotations

import importlib

from filter_vision.storage import Store
from filter_vision.message_archive import stats as archive_stats


def archived_message(i):
    header=(f"From: Synthetic <sender{i}@rotating{i}.example.com>\r\n"
            f"Subject: Spam campaign {i}\r\n"
            f"Feedback-ID: run{i}:campaign-sentinel-2026-stable\r\n").encode()
    return header, header+b"\r\nSynthetic private body not for UI"


def test_consolidate_reports_archive_empty_and_never_fetches_or_mutates(
        signed_in, app, monkeypatch):
    client, csrf = signed_in
    web = importlib.import_module("filter_vision.app")
    def no_imap(*args, **kwargs):
        raise AssertionError("GET consolidation may not contact Microsoft")
    monkeypatch.setattr(web, "scan_headers", no_imap)
    with app.state.store.db() as conn:
        before=[tuple(row) for row in conn.execute(
            "SELECT * FROM rules ORDER BY id")]
    result=client.get("/rules/consolidate")
    assert result.status_code==200
    assert "2 GB rolling archive" in result.text
    assert "No confirmed archived deletions are available yet" in result.text
    assert "Previous previews lack raw headers" in result.text
    assert 'action="/analyze/headers/discover"' in result.text
    assert 'name="return_to" value="consolidate"' in result.text
    assert "No recent Junk scan is cached" in result.text
    assert "Consolidate Rules" in result.text
    with app.state.store.db() as conn:
        assert before==[tuple(row) for row in conn.execute(
            "SELECT * FROM rules ORDER BY id")]
    assert archive_stats(app.state.store)["count"]==0


def test_encrypted_email_history_creates_real_historical_pattern_report(
        signed_in, app, monkeypatch):
    from filter_vision import header_discovery
    client, csrf = signed_in
    store = app.state.store
    with store.db() as conn:
        conn.execute(
            "INSERT INTO accounts(id,label,provider,host,port,username,folder,"
            "interval_minutes,created_at) VALUES(1,'Synthetic','outlook',"
            "'outlook.office365.com',993,'one@example.invalid','Junk',30,1)")
    for i in range(4):
        header, mime = archived_message(i)
        id = store.record_pending_action(
            1, i+1, [20,21], {"subject": f"Fake mail {i}"},
            raw_header=header, source_prefix=mime,
            complete_mime=mime)
        store.mark_action_deleted(id)
    monkeypatch.setattr(header_discovery, "_active_policy", lambda *args:(False,{}))
    result=client.get("/rules/consolidate")
    assert result.status_code==200
    assert "4" in result.text
    assert "campaign-sentinel-2026-stable" in result.text
    assert "4/4" in result.text
    from filter_vision.historical_evidence import historical_report
    report = historical_report(store)["report"]
    assert report["archived_sample_count"] == 4
    assert report["live_sample_count"] == 0
    assert all(x["current_matches"] == 0 for x in report["observations"]["items"])

    assert "Originally matched rule IDs" in result.text
    assert "#20" in result.text and "#21" in result.text
    assert "Synthetic private body not for UI" not in result.text
    assert "Safe text body from mock mailbox" not in result.text
    # The source archive is never rendered as MIME or directly exposed.
    assert 'name="download"' not in result.text


def test_consolidate_scan_bad_csrf_cannot_start_mail_access(
        signed_in, app, monkeypatch):
    client, csrf = signed_in
    web = importlib.import_module("filter_vision.app")
    def no_scan(*args, **kwargs):
        raise AssertionError("CSRF-rejected action must never scan")
    monkeypatch.setattr(web, "scan_headers", no_scan)
    result=client.post("/analyze/headers/discover", data={
        "csrf": "wrong", "return_to": "consolidate"})
    assert result.status_code==403
    assert app.state.header_discovery.get(csrf) is None


def test_consolidate_scan_errors_are_bounded_fixed_redirects(
        signed_in, app, monkeypatch):
    client, csrf = signed_in
    response=client.post("/analyze/headers/discover",
        data={"csrf":csrf, "return_to":"consolidate"},
        follow_redirects=False)
    assert response.status_code==303
    assert response.headers["location"]=="/rules/consolidate?evidence_error=accounts"
    assert "No approved connected Microsoft Junk account is available" in client.get(
        response.headers["location"]).text


def test_existing_header_scan_may_return_to_consolidate_without_new_network_path(
        signed_in, app, monkeypatch):
    web=importlib.import_module("filter_vision.app")
    discovery=importlib.import_module("filter_vision.header_discovery")
    client, csrf=signed_in
    store=app.state.store
    with store.db() as con:
        for aid in (1,2):
            con.execute(
                "INSERT INTO accounts(id,label,provider,host,port,username,folder,"
                "interval_minutes,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (aid, f"Synthetic {aid}", "outlook",
                 "outlook.office365.com", 993,
                 f"synthetic{aid}@outlook.invalid", "Junk", 30, 1))
    monkeypatch.setattr(app.state.token_vault,"connected",lambda x:True)
    monkeypatch.setattr(web,"access_token_for", lambda *args:"synthetic-token")
    def fake_scan(account, token):
        assert token=="synthetic-token"
        from filter_vision.analysis import inspect_eml
        items=[]
        for idx in range(2):
            head, mime=archived_message(idx+account["id"]*10)
            head += b"X-Campaign-ID: campaign-sentinel-2026-stable\r\n"
            mime = head+b"\r\nSynthetic body"
            info=inspect_eml("fake.eml",mime)
            items.append({
                "header":head,"evidence":info["raw_header_evidence"],
                "account_id":account["id"], "account_label":str(account["label"]),
                "sender":info["sender"], "subject":info["subject"]})
        return items,{"account_id":account["id"],
                      "account_label":account["label"],"examined":2,
                      "skipped":0,"total_uids":2,"truncated":False}
    monkeypatch.setattr(web,"scan_headers",fake_scan)
    monkeypatch.setattr(discovery,"_active_policy",lambda *args:(False,{}))
    result=client.post("/analyze/headers/discover",data={
        "csrf":csrf,"return_to":"consolidate"},follow_redirects=False)
    assert result.status_code==303 and result.headers["location"]=="/rules/consolidate"
    page=client.get("/rules/consolidate")
    assert "4 current Junk" in page.text
    assert "0 archived confirmed deletions" in page.text
    assert "Useful qualities shared across current and archived spam" in page.text
    assert "campaign-sentinel-2026-stable" in page.text
    assert "Current rule policy" in page.text or "current root-approved policy" in page.text
    again=client.post("/analyze/headers/discover",data={
        "csrf":csrf,"return_to":"consolidate"},follow_redirects=False)
    assert again.status_code==303
    assert again.headers["location"].endswith("evidence_error=cooldown")
    with store.db() as con:
        assert con.execute("SELECT count(*) FROM rules").fetchone()[0]==0
