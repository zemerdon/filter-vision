"""Microsoft guided onboarding: no new live-cleaner account or implicit deletion."""
from __future__ import annotations

import importlib
import json
import sqlite3
from urllib.parse import urlsplit, parse_qs

import pytest
from filter_vision import oauth
from filter_vision.storage import Store, DDL, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4

WEB = importlib.import_module("filter_vision.app")


def microsoft_config(tmp_path, monkeypatch, callback="https://localhost",
                     *, secret=None):
    source = tmp_path / "oauth-clients.json"
    # Web redirects require confidential credentials. Public localhost
    # registrations must never be silently converted to confidential apps.
    if secret is None and callback != "https://localhost":
        secret = "sYNTHETICWEBCREDENTIAL-NONPRODUCTION-" + ("Z" * 24)
    source.write_text(json.dumps({
        "imported1@hotmail.com": {
            "client_id": "12345678-1234-1234-1234-123456789000",
            "permission_url":
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "token_url":
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "oauth2_scope":
                "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
            "redirect_uri": callback,
        },
        "imported2@hotmail.com": {
            "client_id": "12345678-1234-1234-1234-123456789000",
            "permission_url":
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "token_url":
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "oauth2_scope":
                "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
            "redirect_uri": callback,
        },
    }))
    if secret:
        records = json.loads(source.read_text())
        for entry in records.values():
            entry["client_secret"] = secret
        source.write_text(json.dumps(records))
        source.chmod(0o600)
    monkeypatch.setenv("FV_OAUTH_CLIENTS_PATH", str(source))
    return source


def test_wizard_stages_and_starts_sign_in_without_changing_live_accounts(
        signed_in, app, tmp_path, monkeypatch):
    microsoft_config(tmp_path, monkeypatch)
    client, csrf = signed_in
    page = client.get("/accounts")
    assert "STEP 1 OF 3" in page.text
    assert "Advanced settings" in page.text
    assert 'name="email"' in page.text
    assert "Gmail (future)" not in page.text and "Generic IMAP (future)" not in page.text
    response = client.post("/accounts", data={
        "csrf": csrf, "email": "New.Person@Outlook.com",
        "label": "Private Mail",
    }, follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/accounts/1000/oauth"
    flow = app.state.oauth_code_flows[1000]
    assert flow["owner_csrf"] == csrf
    q = parse_qs(urlsplit(flow["authorization_url"]).query)
    assert q["redirect_uri"] == ["https://localhost"]
    assert q["login_hint"] == ["new.person@outlook.com"]
    assert q["response_mode"] == ["query"]
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0] == 0
        row = con.execute("SELECT * FROM pending_accounts").fetchone()
        assert row["id"] == 1000 and row["label"] == "Private Mail"
        assert row["host"] == "outlook.office365.com" and row["port"] == 993
        assert row["folder"] == "Junk" and row["interval_minutes"] == 30
    sign_in = client.get("/accounts/1000/oauth")
    assert "Open Microsoft Browser Sign-In" in sign_in.text
    assert "STEP 2 OF 3" in sign_in.text
    assert "Pending connection" in client.get("/accounts").text


def test_pending_drafts_do_not_modify_imported_two_account_baseline(
        signed_in, app, tmp_path, monkeypatch):
    microsoft_config(tmp_path, monkeypatch)
    client,csrf = signed_in
    with app.state.store.db() as con:
        for aid in (1,2):
            con.execute("INSERT INTO accounts(id,label,provider,host,port,username,"
                        "folder,interval_minutes,created_at) VALUES(?,?, 'outlook',"
                        "'outlook.office365.com',993,?,'Junk',30,1)",
                        (aid, f"Original {aid}", f"imported{aid}@hotmail.com"))
        for rid in range(1,23):
            con.execute("INSERT INTO rules(id,label,kind,field,pattern,created_at)"
                        "VALUES(?,'Original','legacy_raw_header','raw',?,1)",
                        (rid,f'X-Approved-Header: {rid}'))
            for aid in (1,2):
                con.execute("INSERT INTO rule_scopes(rule_id,account_id) VALUES(?,?)",
                            (rid,aid))
    with app.state.store.db() as con:
        before = (
            list(con.execute("SELECT * FROM accounts ORDER BY id")),
            list(con.execute("SELECT * FROM rules ORDER BY id")),
            list(con.execute("SELECT * FROM rule_scopes ORDER BY rule_id, account_id")))
    added = client.post("/accounts",data={
        "csrf": csrf,"email":"new@outlook.com"},follow_redirects=False)
    assert added.status_code == 303
    with app.state.store.db() as con:
        after = (
            list(con.execute("SELECT * FROM accounts ORDER BY id")),
            list(con.execute("SELECT * FROM rules ORDER BY id")),
            list(con.execute("SELECT * FROM rule_scopes ORDER BY rule_id, account_id")))
        assert con.execute("SELECT COUNT(*) FROM pending_accounts").fetchone()[0] == 1
    assert tuple([tuple(x) for x in section] for section in before) == tuple(
        [tuple(x) for x in section] for section in after)


@pytest.mark.parametrize(("changes","expected"),[
    ({"email":"invalid"},400),
    ({"email":"missing@domain"},400),
    ({"email":"bad@-domain.com"},400),
    ({"provider":"gmail"},400),
    ({"provider":"custom"},400),
    ({"host":"imap.evil.invalid"},400),
    ({"port":"143"},400),
    ({"folder":" "},400),
    ({"interval":"0"},400),
    ({"label":"bad\nname"},400),
    ({"email":"duplicate@outlook.com","username":"wrong@outlook.com"},400),
])
def test_wizard_validation_fails_closed(signed_in,app,changes,expected):
    client,csrf=signed_in
    base={"csrf":csrf,"email":"duplicate@outlook.com","label":"Personal"}
    assert client.post("/accounts",data={**base,**changes}).status_code==expected
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM pending_accounts").fetchone()[0]==0
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0


def test_duplicate_email_casefold_and_advanced_form(signed_in,app):
    client,csrf=signed_in
    first=client.post("/accounts",data={
        "csrf":csrf,"email":"dup@Hotmail.COM", "folder":"Junk Email", "interval":45},
        follow_redirects=False)
    assert first.status_code==303
    second=client.post("/accounts",data={"csrf":csrf,"email":" DUP@HOTMAIL.COM "})
    assert second.status_code==409
    with app.state.store.db() as con:
        row=con.execute("SELECT username,folder,interval_minutes FROM pending_accounts").fetchone()
        assert tuple(row)==("dup@hotmail.com","Junk Email",45)


def test_existing_live_account_duplicate_is_rejected(signed_in,app):
    client,csrf=signed_in
    with app.state.store.db() as con:
        con.execute("INSERT INTO accounts(label,provider,host,port,username,folder,"
                    "interval_minutes,created_at) VALUES('Existing','outlook',"
                    "'outlook.office365.com',993,'already@hotmail.com','Junk',30,1)")
    assert client.post("/accounts",data={
        "csrf":csrf,"email":"ALREADY@HOTMAIL.COM"}).status_code==409


def test_read_only_junk_test_on_pending_account(signed_in,app,monkeypatch):
    client,csrf=signed_in
    client.post("/accounts",data={"csrf":csrf,"email":"draft@hotmail.com"})
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0
    assert client.post("/accounts/1000/preview",data={"csrf":csrf}).status_code==409
    app.state.token_vault.save(1000,{
        "access_token":"A"*120,"refresh_token":"R"*120,"expires_in":3600})
    monkeypatch.setattr(WEB,"access_token_for",lambda *args:"synthetic")
    observed=[]
    def preview(email,folder,token):
        observed.append((email,folder,token))
        return {"examined":0,"matched":0,"total_junk_uids":4,
                "truncated":False,"folder_verified":True}
    monkeypatch.setattr(WEB,"probe_junk_folder",preview)
    result=client.post("/accounts/1000/preview",data={"csrf":csrf},
                       follow_redirects=False)
    assert result.status_code==303
    assert observed==[("draft@hotmail.com","Junk","synthetic")]
    assert "Read-only test passed" in client.get("/accounts").text
    assert "Not approved" in client.get("/accounts").text
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0
        assert con.execute("SELECT COUNT(*) FROM message_actions").fetchone()[0]==0


def test_common_microsoft_client_is_reusable_without_reusing_tokens(tmp_path,monkeypatch):
    source=microsoft_config(tmp_path,monkeypatch)
    settings=oauth.client_settings("new@hotmail.com")
    assert settings["client_id"]=="12345678-1234-1234-1234-123456789000"
    flow=oauth.start_browser_auth("new@hotmail.com")
    assert flow["redirect_uri"]=="https://localhost"
    assert "access_token" not in flow and "refresh_token" not in flow
    records=json.loads(source.read_text())
    records["imported2@hotmail.com"]["client_id"]="99999999-1234-1234-1234-123456789999"
    source.write_text(json.dumps(records))
    with pytest.raises(oauth.OAuthError, match="shared Microsoft OAuth"):
        oauth.start_browser_auth("new@hotmail.com")
    assert oauth.start_browser_auth("imported1@hotmail.com")


def test_https_callback_disabled_without_explicit_matching_registration(
        tmp_path,monkeypatch):
    microsoft_config(tmp_path,monkeypatch,
                     callback="https://filter-vision/oauth/microsoft/callback")
    with pytest.raises(oauth.OAuthError,match="approved HTTPS callback"):
        oauth.start_browser_auth("imported1@hotmail.com")
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",
                       "https://malicious.invalid/oauth/microsoft/callback")
    with pytest.raises(oauth.OAuthError,match="approved HTTPS callback"):
        oauth.start_browser_auth("imported1@hotmail.com")


def test_https_callback_form_post_is_one_use_and_browser_bound(
        signed_in,app,tmp_path,monkeypatch):
    callback="https://filter-vision/oauth/microsoft/callback"
    microsoft_config(tmp_path,monkeypatch,callback=callback)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",callback)
    client,csrf=signed_in
    start=client.post("/accounts",data={"csrf":csrf,"email":"fresh@hotmail.com"},
                      follow_redirects=False)
    assert start.status_code==303
    assert "fv_oauth_callback=" in start.headers.get("set-cookie","")
    assert "samesite=none" in start.headers["set-cookie"].lower()
    assert "httponly" in start.headers["set-cookie"].lower()
    assert "secure" in start.headers["set-cookie"].lower()
    flow=app.state.oauth_code_flows[1000]
    q=parse_qs(urlsplit(flow["authorization_url"]).query)
    assert q["response_mode"]==["form_post"]
    assert q["redirect_uri"]==[callback]
    assert flow["automatic"] is True
    assert "Paste the complete localhost callback URL" not in client.get(
        "/accounts/1000/oauth").text

    cookie=client.cookies.get("fv_oauth_callback")
    assert cookie and cookie not in str(flow)
    assert client.post("/oauth/microsoft/callback",data={
        "code":"C"*120,"state":"bad"},headers={
        "Origin":"https://login.microsoftonline.com"}).status_code==400
    forged=client.post("/oauth/microsoft/callback",data={
        "code":"C"*120,"state":flow["state"]},headers={
        "Origin":"https://attacker.invalid"})
    assert forged.status_code==400
    assert 1000 in app.state.oauth_code_flows

    seen=[]
    def exchange(session,url):
        seen.append("redeemed")
        assert session["redirect_uri"]==callback
        assert "code=" + "C"*120 in url
        return {"access_token":"A"*120,"refresh_token":"R"*120,"expires_in":3600}
    monkeypatch.setattr(WEB,"redeem_browser_auth",exchange)
    monkeypatch.setattr(WEB,"verify_imap_auth",lambda email,token:
                        seen.append("imap_verified"))
    monkeypatch.setattr(WEB,"probe_junk_folder",lambda email,folder,token:
                        seen.append("junk_verified") or {
                            "folder_verified": True, "examined": 0, "matched": 0,
                            "total_junk_uids": 2, "truncated": False})
    successful=client.post("/oauth/microsoft/callback",data={
        "code":"C"*120,"state":flow["state"]},
        headers={"Origin":"https://login.microsoftonline.com"},
        follow_redirects=False)
    assert successful.status_code==200,successful.text[:500]
    assert "Microsoft sign-in complete" in successful.text
    assert "C"*25 not in successful.text
    assert seen==["redeemed","imap_verified","junk_verified"]
    assert app.state.token_vault.connected(1000)
    assert 1000 not in app.state.oauth_code_flows
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0
        assert con.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0]==0
    replay=client.post("/oauth/microsoft/callback",data={
        "code":"C"*120,"state":flow.get("state","")},
        headers={"Origin":"https://login.microsoftonline.com"})
    assert replay.status_code in (400,403,409)


def test_https_callback_missing_binding_does_not_consume_flow(signed_in,app,tmp_path,monkeypatch):
    callback="https://filter-vision/oauth/microsoft/callback"
    microsoft_config(tmp_path,monkeypatch,callback=callback)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",callback)
    client,csrf=signed_in
    client.post("/accounts",data={"csrf":csrf,"email":"fresh@hotmail.com"})
    state=app.state.oauth_code_flows[1000]["state"]
    client.cookies.delete("fv_oauth_callback",path="/oauth/microsoft/callback")
    reply=client.post("/oauth/microsoft/callback",data={
        "code":"C"*120,"state":state},
        headers={"Origin":"https://login.microsoftonline.com"})
    assert reply.status_code==403
    assert 1000 in app.state.oauth_code_flows
    assert not app.state.token_vault.connected(1000)


def test_existing_v4_database_migrates_without_live_table_changes(tmp_path):
    path=tmp_path/"old";path.mkdir()
    db=sqlite3.connect(path/"filter-vision.sqlite3")
    for sql in (DDL,SCHEMA_V2,SCHEMA_V3,SCHEMA_V4):
        db.executescript(sql)
    db.execute("INSERT INTO accounts(id,label,provider,host,port,username,"
               "folder,interval_minutes,created_at) VALUES(1,'Original','outlook',"
               "'outlook.office365.com',993,'existing@hotmail.com','Junk',30,1)")
    db.commit();db.close()
    store=Store(path)
    with store.db() as con:
        assert con.execute("PRAGMA user_version").fetchone()[0]==5
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==1
        assert con.execute("SELECT COUNT(*) FROM pending_accounts").fetchone()[0]==0


def test_pending_id_never_reused_after_draft_removal(signed_in,app):
    client,csrf=signed_in
    first=client.post("/accounts",data={"csrf":csrf,"email":"old@outlook.com"},
                      follow_redirects=False)
    assert first.headers["location"]=="/accounts/1000/oauth"
    with app.state.store.db() as con:
        con.execute("DELETE FROM pending_accounts WHERE id=1000")
    next_one=client.post("/accounts",data={
        "csrf":csrf,"email":"new@outlook.com"},follow_redirects=False)
    assert next_one.headers["location"]=="/accounts/1001/oauth"


def test_https_form_post_callback_rejects_untrusted_and_wrong_content_type(
        signed_in,app,tmp_path,monkeypatch):
    from fastapi.testclient import TestClient
    callback="https://filter-vision/oauth/microsoft/callback"
    microsoft_config(tmp_path,monkeypatch,callback=callback)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",callback)
    client,csrf=signed_in
    client.post("/accounts",data={"csrf":csrf,"email":"fresh@hotmail.com"})
    state=app.state.oauth_code_flows[1000]["state"]
    wrong=client.post("/oauth/microsoft/callback",content="code=abc&state="+state,
                      headers={"Content-Type":"text/plain",
                               "Origin":"https://login.microsoftonline.com"})
    assert wrong.status_code==400
    assert 1000 in app.state.oauth_code_flows
    with TestClient(app,base_url="https://filter-vision",
                    client=("8.8.8.8",55400)) as external:
        blocked=external.post("/oauth/microsoft/callback",data={
            "code":"C"*120,"state":state})
        assert blocked.status_code==403
    assert 1000 in app.state.oauth_code_flows


def test_https_callback_fails_token_exchange_without_credentials(
        signed_in,app,tmp_path,monkeypatch):
    callback="https://filter-vision/oauth/microsoft/callback"
    microsoft_config(tmp_path,monkeypatch,callback=callback)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",callback)
    client,csrf=signed_in
    client.post("/accounts",data={"csrf":csrf,"email":"fresh@hotmail.com"})
    flow=app.state.oauth_code_flows[1000]
    monkeypatch.setattr(WEB,"redeem_browser_auth",lambda *a:(
        (_ for _ in ()).throw(oauth.OAuthError("Synthetic token failure"))))
    reply=client.post("/oauth/microsoft/callback",data={
        "code":"C"*120,"state":flow["state"]},
        headers={"Origin":"https://login.microsoftonline.com"})
    assert reply.status_code==400
    assert "Microsoft connection not completed" in reply.text
    assert "Synthetic token" not in reply.text
    assert not app.state.token_vault.connected(1000)
    assert 1000 not in app.state.oauth_code_flows
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0
        audit=con.execute("SELECT detail FROM audit_events "
                          "WHERE event='microsoft_browser_auth_failed'").fetchone()
        assert audit["detail"]=="stage=https_callback"


def test_inert_pending_account_migration_preserves_legacy_scopes(tmp_path):
    path=tmp_path/"old";path.mkdir()
    c=sqlite3.connect(path/"filter-vision.sqlite3")
    for sql in (DDL,SCHEMA_V2,SCHEMA_V3,SCHEMA_V4):
        c.executescript(sql)
    for aid in (1,2):
        c.execute("INSERT INTO accounts(id,label,provider,host,port,username,folder,"
                  "interval_minutes,created_at) VALUES(?,?,'outlook',"
                  "'outlook.office365.com',993,?,'Junk',30,1)",
                  (aid,f"Original {aid}",f"original{aid}@hotmail.com"))
    for rid in range(1,23):
        c.execute("INSERT INTO rules(id,label,kind,field,pattern,created_at)"
                  "VALUES(?,'Protected','legacy_raw_header','raw',?,1)",
                  (rid,f'X-Marker: {rid:03}'))
        for aid in (1,2):
            c.execute("INSERT INTO rule_scopes(rule_id,account_id) VALUES(?,?)",
                      (rid,aid))
    c.commit()
    before_scopes=c.execute(
        "SELECT rule_id,account_id FROM rule_scopes ORDER BY rule_id,account_id").fetchall()
    before_rules=c.execute("SELECT * FROM rules ORDER BY id").fetchall()
    c.close()
    store=Store(path)
    with store.db() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0]==5
        assert c.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==2
        assert c.execute("SELECT COUNT(*) FROM rules").fetchone()[0]==22
        assert c.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0]==44
        assert [tuple(x) for x in c.execute("SELECT * FROM rules ORDER BY id")]==before_rules
        assert [tuple(x) for x in c.execute("SELECT rule_id,account_id FROM rule_scopes "
                         "ORDER BY rule_id,account_id")]==before_scopes


def test_pending_junk_probe_only_authenticates_and_selects_read_only():
    from filter_vision.preview import probe_junk_folder, PreviewError
    actions=[]
    class IMAP:
        def authenticate(self, mechanism,callback):
            assert mechanism=="XOAUTH2"
            payload=callback(b"")
            assert b"auth=Bearer TOKEN" in payload
            actions.append("auth")
            return "OK",[b""]
        def select(self,name,readonly=False):
            actions.append(("select",name,readonly))
            return "OK",[b"8"]
        def uid(self,*args):
            raise AssertionError("Junk probe must not fetch or modify any UID")
        def logout(self):
            actions.append("logout")
    result=probe_junk_folder(
        "new@hotmail.com","Junk","TOKEN",connector=IMAP)
    assert actions==["auth",("select","Junk",True),"logout"]
    assert result["folder_verified"] is True
    assert result["total_junk_uids"]==8 and result["examined"]==0
    assert result["matched"]==0
    import pytest
    with pytest.raises(PreviewError):
        probe_junk_folder("a@b.com","Bad\nFolder","TOKEN",connector=IMAP)


def test_pending_junk_probe_rejects_failed_read_only_select():
    from filter_vision.preview import probe_junk_folder, PreviewError
    actions=[]
    class IMAP:
        def authenticate(self,*args):
            actions.append("auth")
            return "OK",[b""]
        def select(self,folder,readonly=False):
            assert readonly is True
            actions.append("readonly-select")
            return "NO",[b"Missing"]
        def logout(self):
            actions.append("logout")
    with pytest.raises(PreviewError):
        probe_junk_folder("a@hotmail.com","Junk","TOKEN",connector=IMAP)
    assert actions==["auth","readonly-select","logout"]



def test_manual_browser_oauth_automatically_checks_pending_junk(
        signed_in, app, tmp_path, monkeypatch):
    import urllib.parse
    microsoft_config(tmp_path,monkeypatch)
    client, csrf=signed_in
    created=client.post("/accounts",data={
        "csrf":csrf,"email":"new@outlook.com"},follow_redirects=False)
    assert created.status_code==303
    assert 1000 in app.state.oauth_code_flows
    flow=app.state.oauth_code_flows[1000]
    callback="https://localhost?"+urllib.parse.urlencode({
        "code":"C"*120,"state":flow["state"]})
    calls=[]
    monkeypatch.setattr(WEB,"redeem_browser_auth",lambda *_: {
        "access_token":"A"*120,"refresh_token":"R"*120,"expires_in":3600})
    monkeypatch.setattr(WEB,"verify_imap_auth",lambda *args:
                        calls.append("imap"))
    monkeypatch.setattr(WEB,"probe_junk_folder",lambda *args:
                        calls.append("readonly-junk") or {
                            "folder_verified":True,"total_junk_uids":4,
                            "examined":0,"matched":0,"truncated":False})
    completed=client.post("/accounts/1000/oauth/browser/finish",data={
        "csrf":csrf,"callback_url":callback},follow_redirects=False)
    assert completed.status_code==303
    assert completed.headers["location"]=="/accounts"
    assert calls==["imap","readonly-junk"]
    page=client.get("/accounts").text
    assert "Read-only test passed" in page
    assert "4 messages" in page
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0
        assert con.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0]==0
        assert con.execute("SELECT COUNT(*) FROM message_actions").fetchone()[0]==0


def test_pending_oauth_retains_credentials_if_junk_folder_test_fails(
        signed_in, app, tmp_path, monkeypatch):
    import urllib.parse
    from filter_vision.preview import PreviewError
    microsoft_config(tmp_path,monkeypatch)
    client, csrf=signed_in
    client.post("/accounts",data={"csrf":csrf,"email":"new@outlook.com"})
    flow=app.state.oauth_code_flows[1000]
    callback="https://localhost?"+urllib.parse.urlencode({
        "code":"C"*120,"state":flow["state"]})
    monkeypatch.setattr(WEB,"redeem_browser_auth",lambda *_: {
        "access_token":"A"*120,"refresh_token":"R"*120,"expires_in":3600})
    monkeypatch.setattr(WEB,"verify_imap_auth",lambda *args:None)
    monkeypatch.setattr(WEB,"probe_junk_folder",lambda *args:(
        (_ for _ in ()).throw(PreviewError("Synthetic missing folder"))))
    completed=client.post("/accounts/1000/oauth/browser/finish",data={
        "csrf":csrf,"callback_url":callback},follow_redirects=False)
    assert completed.status_code==303
    assert app.state.token_vault.connected(1000)
    page=client.get("/accounts").text
    assert "Junk test failed" in page
    assert "Read-only test passed" not in page
    assert "Synthetic missing folder" not in page
    with app.state.store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0
        assert con.execute("SELECT COUNT(*) FROM message_actions").fetchone()[0]==0
        failed=con.execute(
            "SELECT detail FROM audit_events WHERE event='pending_account_junk_test_failed'"
        ).fetchone()
        assert failed and "Synthetic" not in failed["detail"]



def test_dedicated_default_web_registration_leaves_imported_accounts_public(
        tmp_path,monkeypatch):
    config=microsoft_config(tmp_path,monkeypatch)
    records=json.loads(config.read_text())
    address="https://filter-vision/oauth/microsoft/callback"
    web_client="99999999-1234-1234-1234-123456789999"
    secret="SYNTHETIC-WEB-SECRET-"+"Q"*36
    records["__default__"]={
        **records["imported1@hotmail.com"],
        "client_id":web_client,"redirect_uri":address,
        "client_secret":secret,
    }
    config.write_text(json.dumps(records))
    config.chmod(0o600)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",address)
    new=oauth.start_browser_auth("new@outlook.com")
    imported=oauth.start_browser_auth("imported1@hotmail.com")
    assert new["automatic"] is True
    assert new["client_id"] == web_client
    assert imported["automatic"] is False
    assert imported["redirect_uri"] == "https://localhost"
    assert "client_secret" not in new and secret not in str(new)
    assert secret not in new["authorization_url"]
    result=[]
    monkeypatch.setattr(oauth,"_json_post",lambda url,data,timeout=18:
                        result.append(dict(data)) or {
                            "access_token":"A"*120,
                            "refresh_token":"R"*120,
                            "expires_in":3600})
    import urllib.parse
    callback=address+"?"+urllib.parse.urlencode({
        "code":"C"*110,"state":new["state"]})
    exchanged=oauth.redeem_browser_auth(new,callback)
    assert exchanged["refresh_token"]=="R"*120
    assert result[0]["client_secret"]==secret
    assert result[0]["client_id"]==web_client
    assert result[0]["code_verifier"]==new["verifier"]
    assert all(secret not in str(row) for row in (
        new, imported, new["authorization_url"]))


def test_https_web_redirect_refuses_missing_confidential_credentials(
        tmp_path,monkeypatch):
    source=microsoft_config(tmp_path,monkeypatch)
    records=json.loads(source.read_text())
    web="https://filter-vision/oauth/microsoft/callback"
    records["__default__"]={**records["imported1@hotmail.com"],
                           "redirect_uri":web}
    source.write_text(json.dumps(records))
    source.chmod(0o600)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",web)
    with pytest.raises(oauth.OAuthError,match="confidential Microsoft"):
        oauth.start_browser_auth("new@outlook.com")
    assert oauth.start_browser_auth("imported1@hotmail.com")["automatic"] is False


def test_web_refresh_uses_confidential_credentials_and_public_refresh_does_not(
        tmp_path,monkeypatch):
    from filter_vision.oauth import TokenVault
    config=microsoft_config(tmp_path,monkeypatch)
    records=json.loads(config.read_text())
    web="https://filter-vision/oauth/microsoft/callback"
    records["__default__"]={**records["imported1@hotmail.com"],
        "client_id":"99999999-1234-1234-1234-123456789999",
        "redirect_uri":web,
        "client_secret":"SYNTHETIC-WEB-CREDENTIAL-"+"P"*32}
    config.write_text(json.dumps(records))
    config.chmod(0o600)
    (tmp_path/"oauth_state").mkdir()
    vault=TokenVault(tmp_path/"oauth_state")
    vault.save(1000,{"access_token":"A"*120,"refresh_token":"R"*120,
                     "expires_in":30},auth_type="web",
               client_id=records["__default__"]["client_id"])
    vault.save(1,{"access_token":"A"*120,"refresh_token":"R"*120,
                  "expires_in":30},auth_type="public",
               client_id=records["imported1@hotmail.com"]["client_id"])
    seen=[]
    def post(url,form,timeout=18):
        seen.append((url,form.copy()))
        return {"access_token":"X"*120,"refresh_token":"Y"*120,
                "expires_in":3600}
    monkeypatch.setattr(oauth,"_json_post",post)
    assert oauth.access_token_for(1000,"new@outlook.com",vault)=="X"*120
    assert oauth.access_token_for(1,"imported1@hotmail.com",vault)=="X"*120
    assert seen[0][1]["client_secret"]==records["__default__"]["client_secret"]
    assert "client_secret" not in seen[1][1]
    assert vault.load(1000)["auth_type"]=="web"
    assert vault.load(1)["auth_type"]=="public"
    assert vault.load(1000)["client_id"]==records["__default__"]["client_id"]
    assert "client_secret" not in str(vault.load(1000))
    assert "client_secret" not in str(vault.load(1))


def test_refresh_rejects_changed_registered_web_client_and_preserves_tokens(
        tmp_path,monkeypatch):
    from filter_vision.oauth import TokenVault
    config=microsoft_config(tmp_path,monkeypatch)
    records=json.loads(config.read_text())
    records["__default__"]={**records["imported1@hotmail.com"],
        "client_id":"99999999-1234-1234-1234-123456789999",
        "redirect_uri":"https://filter-vision/oauth/microsoft/callback",
        "client_secret":"SYNTHETIC-WEB-CREDENTIAL-"+"P"*32}
    config.write_text(json.dumps(records))
    config.chmod(0o600)
    (tmp_path/"oauth_state").mkdir()
    vault=TokenVault(tmp_path/"oauth_state")
    vault.save(1000,{"access_token":"A"*120,"refresh_token":"R"*120,
                     "expires_in":30},auth_type="web",
               client_id="88888888-1234-1234-1234-123456789888")
    calls=[]
    monkeypatch.setattr(oauth,"_json_post",lambda *args:
                        calls.append(args))
    with pytest.raises(oauth.OAuthError,match="OAuth client changed"):
        oauth.access_token_for(1000,"new@outlook.com",vault)
    assert calls==[]
    assert vault.load(1000)["refresh_token"]=="R"*120



def test_web_client_secret_file_requires_private_permissions(tmp_path,monkeypatch):
    source=microsoft_config(
        tmp_path,monkeypatch,
        callback="https://filter-vision/oauth/microsoft/callback")
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",
                       "https://filter-vision/oauth/microsoft/callback")
    source.chmod(0o644)
    with pytest.raises(oauth.OAuthError,match="unsafe permissions"):
        oauth.start_browser_auth("imported1@hotmail.com")
    source.chmod(0o600)
    assert oauth.start_browser_auth("imported1@hotmail.com")["automatic"] is True
    link=tmp_path/"clients-link.json"
    link.symlink_to(source)
    monkeypatch.setenv("FV_OAUTH_CLIENTS_PATH",str(link))
    with pytest.raises(oauth.OAuthError,match="Unsafe Microsoft"):
        oauth.start_browser_auth("imported1@hotmail.com")



def test_automatic_web_callback_rejects_wrong_entry_host_and_preserves_pending(
        app, tmp_path, monkeypatch):
    import re
    from fastapi.testclient import TestClient
    callback="https://filter-vision/oauth/microsoft/callback"
    microsoft_config(tmp_path,monkeypatch,callback=callback)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",callback)
    with TestClient(app,base_url="https://127.0.0.1",
                    client=("192.168.1.69",50000)) as browser:
        page=browser.get("/accounts")
        csrf=re.search(r'name="csrf" value="([a-f0-9]{64})"',page.text).group(1)
        created=browser.post("/accounts",data={
            "csrf":csrf,"email":"new@outlook.com"},
            follow_redirects=False)
        assert created.status_code==303
        assert created.headers["location"]=="/accounts/1000/oauth"
        assert "fv_oauth_callback=" not in created.headers.get("set-cookie","")
        assert 1000 not in app.state.oauth_code_flows
        sign_in=browser.get("/accounts/1000/oauth")
        assert sign_in.status_code==200
        assert "registered HTTPS hostname" in sign_in.text
        retry=browser.post("/accounts/1000/oauth/browser/start",data={
            "csrf":csrf},follow_redirects=False)
        assert retry.status_code==200
        assert "registered HTTPS hostname" in retry.text
        assert not app.state.token_vault.connected(1000)
    with app.state.store.db() as db:
        assert db.execute("SELECT COUNT(*) FROM pending_accounts").fetchone()[0]==1
        assert db.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]==0
        assert db.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0]==0


def test_automatic_web_callback_correct_hostname_still_prepares_oauth(
        signed_in, app, tmp_path, monkeypatch):
    callback="https://filter-vision/oauth/microsoft/callback"
    microsoft_config(tmp_path,monkeypatch,callback=callback)
    monkeypatch.setenv("FV_OAUTH_HTTPS_CALLBACK_URL",callback)
    client,csrf=signed_in
    created=client.post("/accounts",data={
        "csrf":csrf,"email":"new@outlook.com"},follow_redirects=False)
    assert created.status_code==303
    assert "fv_oauth_callback=" in created.headers.get("set-cookie","")
    assert app.state.oauth_code_flows[1000]["automatic"] is True
