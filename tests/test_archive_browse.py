"""Read-only encrypted email browser: filter/paginate/inspect without mail access."""
from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from filter_vision.message_archive import stats as archive_stats
from filter_vision.archive_browse import ArchiveError, browse, detail, _filters


def add(store, n, *, account=1, complete=True, subject=None):
    title=subject or f"Archived spam {n}"
    head=(f"From: Spam {n} <person{n}@rotating{n}.example.org>\r\n"
          f"Subject: {title}\r\n"
          f"X-Campaign: wave-{n}-runner\r\n"
          "Content-Type: text/plain; charset=utf-8\r\n").encode()
    message=head+b"\r\n"+"Private text body for review".encode()
    aid=store.record_pending_action(
        account, n+100, [24,25] if n%2 else [24],
        {"subject":"preview"}, raw_header=head,
        source_prefix=message[:32768],
        complete_mime=message if complete else None)
    store.mark_action_deleted(aid)
    return aid,head,message


def prepare(app):
    with app.state.store.db() as c:
        for i in (1,2):
            c.execute("INSERT INTO accounts(id,label,provider,host,port,username,"
                      "folder,interval_minutes,created_at)"
                      " VALUES(?,?,?,?,?,?,?,?,?)",
                      (i,f"Fake account {i}","outlook","outlook.office365.com",
                       993,f"account{i}@example.invalid","Junk",30,1))


def test_archive_link_is_on_every_page_without_auto_fetch(client):
    for route in ("/","/analyze","/rules","/activity","/settings"):
        page=client.get(route)
        assert page.status_code==200
        assert 'href="/archive"' in page.text
    empty=client.get("/archive")
    assert empty.status_code==200
    assert "Archived Emails" in empty.text
    assert "2 GiB" in empty.text
    assert "No archived messages matched" in empty.text
    assert archive_stats(client.app.state.store)["count"]==0


def test_archive_listing_filters_exact_encrypted_records(signed_in,app):
    client,csrf=signed_in
    prepare(app)
    saved = [add(app.state.store,i,account=(1 if i%2 else 2),
                 complete=(i%2==1)) for i in range(1,8)]
    view=client.get("/archive")
    assert view.status_code==200
    assert "7" in view.text and "2 GiB" in view.text
    assert "person7@rotating7.example.org" in view.text
    assert "Fake account 1" in view.text
    assert "Full MIME" in view.text and "Partial MIME" in view.text
    assert "<option value=\"1\"" in view.text
    by_sender=client.get("/archive?sender=person3%40rotating3.example.org")
    assert "person3@rotating3.example.org" in by_sender.text
    assert "person4@rotating4.example.org" not in by_sender.text
    by_account=client.get("/archive?account=2")
    assert "person2@rotating2.example.org" in by_account.text
    assert "person3@rotating3.example.org" not in by_account.text
    by_rule=client.get("/archive?rule=25")
    assert "person3@rotating3.example.org" in by_rule.text
    assert "person2@rotating2.example.org" not in by_rule.text
    assert archive_stats(app.state.store)["count"]==7


def test_archive_detail_escapes_active_content_and_no_attachment_served(
        signed_in,app):
    client,csrf=signed_in
    prepare(app)
    aid,header,mime=add(app.state.store,3,
                        subject="<img src=x onerror=alert(123)>")
    entries=browse(app.state.store)["rows"]
    assert len(entries)==1
    record_id=entries[0]["id"]
    record=detail(app.state.store,record_id)
    assert record["header_text"].encode()==header
    assert record["state"]=="deleted"
    assert record["complete"] is True
    page=client.get("/archive/"+record_id)
    assert page.status_code==200
    assert "original email headers" in page.text
    assert "Private text body for review" in page.text
    assert "&lt;img src=x onerror=alert(123)&gt;" in page.text
    assert "<img src=x onerror=alert(123)>" not in page.text
    assert "Escaped plain text only" in page.text
    assert "download=" not in page.text
    assert archive_stats(app.state.store)["count"]==1


def test_archive_pagination_has_no_skipped_ids(signed_in,app):
    client,csrf=signed_in
    prepare(app)
    for i in range(1,58):
        add(app.state.store,i)
    first=browse(app.state.store)
    assert len(first["rows"])==50
    assert first["has_more"] and first["before"]
    seen={r["id"] for r in first["rows"]}
    second=browse(app.state.store,before=first["before"])
    assert len(second["rows"])==7
    assert not second["has_more"] and not second["before"]
    assert not seen.intersection({r["id"] for r in second["rows"]})
    page=client.get("/archive")
    assert "Search older archived emails" in page.text
    assert archive_stats(app.state.store)["count"]==57


def test_bad_archive_filters_and_opaque_id_never_read_arbitrary_files(
        signed_in,app):
    client,csrf=signed_in
    prepare(app)
    add(app.state.store,1)
    for fields in (
        {"account":"3"},{"rule":"1 OR 1=1"},{"date_from":"2026-02-30"},
        {"date_to":"1999-99-99"},{"sender":"x"*200},{"before":"../activity.key"},
    ):
        with pytest.raises(ArchiveError):
            browse(app.state.store,**fields)
    assert client.get("/archive/../../etc/passwd").status_code in (404,400,307)
    missing=client.get("/archive/"+"1"*20+"-"+("a"*16)+".fvh")
    assert missing.status_code==404
    page=client.get("/archive?rule=not-a-number")
    assert page.status_code in (200,400,409)
    assert "could not be read safely" in page.text
    assert archive_stats(app.state.store)["count"]==1


def test_archive_readonly_get_never_mutates_rules_actions_or_fetches_mail(
        signed_in,app,monkeypatch):
    client,csrf=signed_in
    prepare(app)
    add(app.state.store,5)
    web=importlib.import_module("filter_vision.app")
    def deny(*args,**kwargs):
        raise AssertionError("Archive view must not connect to mail services")
    monkeypatch.setattr(web,"scan_headers",deny)
    with app.state.store.db() as c:
        original={table:c.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]
                  for table in ("rules","message_actions","rule_scopes","audit_events")}
    for path in ("/archive","/archive?account=1","/rules/consolidate"):
        assert client.get(path).status_code==200
    with app.state.store.db() as c:
        after={table:c.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]
               for table in original}
    assert original==after


def test_authenticated_archive_tampering_fails_readonly(signed_in,app):
    client,csrf=signed_in
    prepare(app)
    add(app.state.store,2)
    folder=Path(app.state.store.directory)/"message-archive"
    encrypted=next(folder.glob("*.fvh"))
    encrypted.write_bytes(encrypted.read_bytes()[:-6]+b"abcdef")
    with pytest.raises(ArchiveError):
        browse(app.state.store)
    response=client.get("/archive")
    assert response.status_code==200
    assert "could not be read safely" in response.text
