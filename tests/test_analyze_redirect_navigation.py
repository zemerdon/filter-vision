"""Post/Redirect/Get preserves bounded private analysis without replaying IMAP POSTs."""
import importlib

from filter_vision import analysis_session
from test_analyze_connected_routes import seed

WEB = importlib.import_module("filter_vision.app")


def test_successful_junk_scan_and_select_redirect_to_get(signed_in, app, monkeypatch):
    client, csrf = signed_in
    seed(app, monkeypatch)
    calls = {"scan": 0, "selected": 0}
    original_scan = WEB.list_junk
    original_selected = WEB.fetch_selected

    def scan(*args, **kwargs):
        calls["scan"] += 1
        return original_scan(*args, **kwargs)

    def selected(*args, **kwargs):
        calls["selected"] += 1
        return original_selected(*args, **kwargs)

    monkeypatch.setattr(WEB, "list_junk", scan)
    monkeypatch.setattr(WEB, "fetch_selected", selected)
    response = client.post("/analyze/junk/scan", data={"csrf": csrf},
                           follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/analyze"
    assert calls["scan"] == 2
    page = client.get("/analyze")
    assert "Messages found" in page.text and page.status_code == 200
    catalog = app.state.analysis_memory.read(csrf)["catalog"]

    response = client.post("/analyze/junk/select",
                           data={"csrf": csrf, "selected": [catalog[0]["ref"]]},
                           follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/analyze"
    assert calls["selected"] == 1

    for old_url in ("/analyze/junk/select", "/analyze/junk/scan"):
        navigated = client.get(old_url, follow_redirects=False)
        assert navigated.status_code == 303
        assert navigated.headers["location"] == "/analyze"
        assert navigated.headers["Cache-Control"] == "no-store"
        assert client.get(old_url).status_code == 200
    assert calls == {"scan": 2, "selected": 1}
    assert "Messages analysed" in client.get("/analyze").text
    assert len(app.state.analysis_memory.read(csrf)["samples"]) == 1
    with app.state.store.db() as db:
        assert db.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM message_actions").fetchone()[0] == 0


def test_upload_redirects_and_keeps_session_evidence(signed_in, app):
    client, csrf = signed_in
    response = client.post("/analyze", data={"csrf": csrf}, files=[
        ("files", ("one.eml", b"From: offer@sample.example.com\r\n"
                   b"Subject: Test sample\r\n\r\nmessage", "message/rfc822"))
    ], follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/analyze"
    page = client.get("/analyze")
    assert page.status_code == 200 and "Test sample" in page.text
    assert len(app.state.analysis_memory.read(csrf)["samples"]) == 1
    # Ordinary GET refresh must not duplicate the upload audit or DB records.
    with app.state.store.db() as db:
        before = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event='analyze_uploaded'"
        ).fetchone()[0]
    assert client.get("/analyze").status_code == 200
    with app.state.store.db() as db:
        after = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event='analyze_uploaded'"
        ).fetchone()[0]
    assert before == after == 1


def test_manual_evaluate_is_refreshable_without_resubmitting(signed_in, app):
    client, csrf = signed_in
    client.post("/analyze", data={"csrf": csrf}, files=[
        ("files", ("one.eml", b"From: seller@sample.example.com\r\n"
                   b"Subject: Ordinary text\r\n\r\nmessage", "message/rfc822"))
    ])
    response = client.post("/analyze/manual", data={
        "csrf": csrf, "field": "from_domain", "operator": "exact",
        "value": "sample.example.com"}, follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/analyze#manual-evaluate"
    for url in ("/analyze", "/analyze#manual-evaluate"):
        page = client.get(url)
        assert page.status_code == 200
        assert "1/1 matched" in page.text
        assert 'id="manual-evaluate"' in page.text
    navigated = client.get("/analyze/manual", follow_redirects=False)
    assert navigated.status_code == 303
    assert navigated.headers["location"] == "/analyze"
    assert "1/1 matched" in client.get("/analyze/manual").text
    with app.state.store.db() as db:
        assert db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event='analyze_manual_evaluated'"
        ).fetchone()[0] == 1


def test_new_analysis_clears_old_manual_results_and_session_ttl(monkeypatch, signed_in, app):
    client, csrf = signed_in
    client.post("/analyze", data={"csrf": csrf}, files=[
        ("files", ("first.eml", b"From: a@sample.example.com\r\n"
                   b"Subject: First subject\r\n\r\nmessage", "message/rfc822"))
    ])
    assert client.post("/analyze/manual", data={
        "csrf": csrf, "field": "subject", "operator": "exact",
        "value": "First subject"}).status_code == 200
    assert "1/1 matched" in client.get("/analyze").text
    client.post("/analyze", data={"csrf": csrf}, files=[
        ("files", ("second.eml", b"From: b@another.example.com\r\n"
                   b"Subject: Second subject\r\n\r\nmessage", "message/rfc822"))
    ])
    assert "First subject" not in client.get("/analyze").text
    assert "Second subject" in client.get("/analyze").text
    assert app.state.analysis_memory.read(csrf)["manual_report"] is None

    import time
    age = app.state.analysis_memory._sessions[csrf]["at"]
    monkeypatch.setattr(analysis_session.time, "monotonic",
                        lambda: age + analysis_session.TTL_SECONDS + 1)
    assert app.state.analysis_memory.read(csrf)["samples"] == []
    assert app.state.analysis_memory.read(csrf)["manual_report"] is None


def test_unauthorized_post_still_blocked_and_old_get_urls_are_safe(signed_in, app, monkeypatch):
    client, csrf = signed_in
    def forbidden(*args, **kwargs):
        raise AssertionError("GET must never connect to Microsoft")
    monkeypatch.setattr(WEB, "list_junk", forbidden)
    monkeypatch.setattr(WEB, "fetch_selected", forbidden)
    for url in ("/analyze/junk/select", "/analyze/junk/scan", "/analyze/manual"):
        assert client.get(url, follow_redirects=False).status_code == 303
    assert client.post("/analyze/junk/select", data={
        "csrf": "bad", "select_all": "yes"}).status_code == 403
    assert client.post("/analyze/junk/scan", data={"csrf": "bad"}).status_code == 403
    assert client.post("/analyze/manual", data={"csrf": "bad"}).status_code == 403
    with app.state.store.db() as db:
        assert db.execute("SELECT COUNT(*) FROM message_actions").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0
