"""Staged consolidation: bulk save is inert; retirement needs active replacement."""
import json
import os
import re
import pytest
from fastapi.testclient import TestClient
from filter_vision import control, live, managed_rules, rule_activation
from filter_vision import consolidation_actions as actions
from filter_vision.campaign_intelligence import report
from filter_vision.rule_management import RuleManagementError
from filter_vision.draft_saving import save_disabled_drafts
from test_rule_activation import approved_fixture
from test_campaign_intelligence import sample


def test_bulk_all_and_forged_or_stale_tokens(signed_in,app,monkeypatch):
    from filter_vision import campaign_intelligence as ci
    client,csrf=signed_in
    result=report([sample("first.com","Campaign subject","promo.example.com"),
                   sample("second.net","Campaign subject","promo.example.com")],
                  {1:[dict(id=1,kind="sender_domain",field="From",pattern="first.com"),
                      dict(id=2,kind="sender_domain",field="From",pattern="second.net")]})
    available=actions.recommended_choices(result)
    assert len(available)==1 and len(actions.choices(result))>1
    revision=actions.unsaved_revision(result)
    monkeypatch.setattr(ci,"archive_report",lambda store:result)
    endpoint="/rules/consolidate/bulk"
    assert client.post(endpoint,data={"csrf":"bad","revision":revision,"select_all":"yes"}).status_code==403
    assert client.post(endpoint,data={"csrf":csrf,"revision":"stale","select_all":"yes"}).status_code==409
    assert client.post(endpoint,data={"csrf":csrf,"revision":revision,"selected":"forged"}).status_code==400
    assert client.post(endpoint,data={"csrf":csrf,"revision":revision,"select_all":"yes"},follow_redirects=False).status_code==303
    with app.state.store.db() as c:
        assert c.execute("SELECT count(*) FROM rules").fetchone()[0]==len(available)
        assert c.execute("SELECT count(*) FROM rules WHERE enabled!=0 OR action!='draft'").fetchone()[0]==0
        assert c.execute("SELECT count(*) FROM rule_scopes").fetchone()[0]==0


def test_bulk_capacity_is_atomic(app):
    with pytest.raises(ValueError):
        save_disabled_drafts(app.state.store,[("sender_domain","From","one.com"),
                              ("sender_domain","From","two.com")],total_limit=1)
    with app.state.store.db() as c:
        assert c.execute("SELECT count(*) FROM rules").fetchone()[0]==0


@pytest.fixture
def protected(approved_fixture,monkeypatch):
    store,policy,ap=approved_fixture
    mp=ap.parent/"managed.json"
    monkeypatch.setattr(live,"load_policy",lambda:policy)
    monkeypatch.setattr(actions,"load_policy",lambda:policy)
    monkeypatch.setattr(rule_activation,"EXTRA_POLICY",ap)
    monkeypatch.setattr(managed_rules,"MANAGED_PATH",mp)
    with store.db() as c:
        c.execute("UPDATE rules SET kind='subject_exact',field='Subject',pattern='Campaign subject' WHERE id=24")
        c.execute("UPDATE rules SET kind='sender_domain',field='From',pattern='first.com' WHERE id=25")
        rows=[dict(c.execute("SELECT * FROM rules WHERE id=?",(rid,)).fetchone()) for rid in (24,25)]
    approvals=[dict(id=r["id"],sha256=rule_activation.source_digest(r),accounts=[1,2]) for r in rows]
    rule_activation._write_root_policy(ap,approvals)
    managed_rules._write(mp,{"legacy":[],"custom":[]})
    return store,policy,ap,mp,approvals


def test_retirement_requires_active_replacement_and_preserves_originals(protected):
    store,policy,ap,mp,approvals=protected
    digest,entries=actions.snapshot(store,24,[1,25],[1,2])
    before=ap.read_bytes(),mp.read_bytes()
    with pytest.raises(RuleManagementError):
        actions.retire(store,24,entries,[1,2],"a"*64)
    assert (ap.read_bytes(),mp.read_bytes())==before
    with pytest.raises(RuleManagementError):
        actions.snapshot(store,24,[24],[1,2])
    # Losing the replacement approval after review must leave old rules enabled.
    rule_activation._write_root_policy(ap,[approvals[1]])
    before=ap.read_bytes(),mp.read_bytes()
    with pytest.raises(RuleManagementError):
        actions.retire(store,24,entries,[1,2],digest)
    assert (ap.read_bytes(),mp.read_bytes())==before
    rule_activation._write_root_policy(ap,approvals)
    assert "replacement remains active" in actions.retire(store,24,entries,[1,2],digest)
    for aid in (1,2):
        ids={r["id"] for r in live._active_rules(store,aid,policy)[1]}
        assert 24 in ids and 1 not in ids and 25 not in ids
    with store.db() as c:
        assert c.execute("SELECT count(*) FROM rules").fetchone()[0]==24
        assert c.execute("SELECT count(*) FROM rule_scopes").fetchone()[0]==44
        assert c.execute("SELECT count(*) FROM rules WHERE enabled!=0").fetchone()[0]==0


def test_schema6_root_queue_and_stale_scope(protected,monkeypatch,tmp_path):
    store,policy,ap,mp,approvals=protected
    digest,entries=actions.snapshot(store,24,[25],[1,2])
    batch="a"*24
    monkeypatch.setattr(control,"service_status",lambda:{"service":{"ActiveState":"inactive"},"scan_running":False})
    assert control.request_rules_bulk(store.directory,entries,[1,2],"rules-replace",batch,
                                     replacement={"id":24,"snapshot":digest})
    pending=json.loads((store.directory/control.REQUEST).read_text())
    assert pending["schema"]==6
    # A changed replacement scope cannot be retired against.
    rule_activation._write_root_policy(ap,[dict(approvals[0],accounts=[1]),approvals[1]])
    with pytest.raises(control.ControlError):
        control.consume_request(store.directory,uid=os.getuid(),status_dir=tmp_path/"status")
    assert any(r["id"]==25 for r in rule_activation.read_approvals(ap))
    assert json.loads((tmp_path/"status/status.json").read_text())["state"]=="failed"
    rule_activation._write_root_policy(ap,approvals)
    assert control.request_rules_bulk(store.directory,entries,[1,2],"rules-replace",batch,
                                     replacement={"id":24,"snapshot":digest})
    control.consume_request(store.directory,uid=os.getuid(),status_dir=tmp_path/"status")
    status=json.loads((tmp_path/"status/status.json").read_text())
    assert status["state"]=="success" and status["batch_id"]==batch
    assert [r["id"] for r in rule_activation.read_approvals(ap)]==[24]


def test_replacement_view_and_selected_old_routes(protected,monkeypatch):
    from filter_vision.app import create_app
    from filter_vision import campaign_intelligence as ci
    store,policy,ap,mp,approvals=protected
    samples=[sample("first.com","Campaign subject","promo.example.com"),
             sample("second.net","Campaign subject","promo.example.com",account=2)]
    def current_report(_):
        active={aid:live._active_rules(store,aid,policy)[1] for aid in (1,2)}
        with store.db() as c:
            known={actions.candidate_signature(r["kind"],r["field"],r["pattern"])
                   for r in c.execute("SELECT kind,field,pattern FROM rules")}
        return dict(report(samples,active,known),archive_count=2,retained_count=0,
                    retention_stats={"count":0},lifetime=[],lifetime_limit=10000)
    monkeypatch.setattr(ci,"archive_report",current_report)
    import filter_vision.app as web
    monkeypatch.setattr(web,"load_policy",lambda:policy)
    monkeypatch.setattr(web,"control_view",lambda _:{"control_installed":True,"request_pending":False,
                                                     "scan_running":False,"last_action":{}})
    app=create_app(store.directory)
    with TestClient(app,base_url="https://filter-vision",client=("192.168.1.69",50000)) as client:
        page=client.get("/rules/consolidate")
        assert page.status_code==200
        csrf=re.search(r'name="csrf" value="([0-9a-f]{64})"',page.text).group(1)
        assert "Recommended non-overlapping consolidation" in page.text
        assert "Replace selected rules" in page.text
        assert "Replace all ready rules (1)" in page.text
        assert "Replace all in group" in page.text
        r=current_report(store)
        actions.replacement_options(store,r)
        row=next(x for x in r["rows"] if x["kind"]=="subject_exact")
        assert row["replacement"]["ids"]==[25]
        data={"csrf":csrf,"token":row["token"],"reviewed":row["replacement"]["snapshot"],"selected_old":"25"}
        assert client.post("/rules/consolidate/replace",data=dict(data,csrf="bad")).status_code==403
        assert client.post("/rules/consolidate/replace",data=dict(data,selected_old="1")).status_code==409
        assert client.post("/rules/consolidate/replace",data=dict(data,reviewed="stale")).status_code==409
        response=client.post("/rules/consolidate/replace",data=data,follow_redirects=False)
        assert response.status_code==303, response.text
        queued=json.loads((store.directory/control.REQUEST).read_text())
        assert queued["action"]=="rules-replace" and queued["replacement"]["id"]==24
        assert [x["id"] for x in queued["entries"]]==[25]
        assert rule_activation.read_approvals(ap)==approvals
        (store.directory/control.REQUEST).unlink()
        groups,revision=actions.ready_plan(store,r)
        assert groups and groups[0]["ids"]==[25]
        assert "Replace all ready rules (1)" in page.text
        endpoint="/rules/consolidate/replace-all"
        assert client.post(endpoint,data={"csrf":"wrong","revision":revision}).status_code==403
        assert client.post(endpoint,data={"csrf":csrf,"revision":"stale"}).status_code==409
        response=client.post(endpoint,data={"csrf":csrf,"revision":revision},follow_redirects=False)
        assert response.status_code==303,response.text
        queued=json.loads((store.directory/control.REQUEST).read_text())
        assert queued["schema"]==7 and queued["action"]=="rules-replace-all"
        assert queued["replacements"][0]["id"]==24
        assert [x["id"] for x in queued["entries"]]==[25]
        assert rule_activation.read_approvals(ap)==approvals

        # Use the isolated test queue, never a live control request.
        (store.directory/control.REQUEST).unlink()
        groups,revision=actions.ready_plan(store,r)
        assert len(groups)==1 and groups[0]["ids"]==[25]
        endpoint="/rules/consolidate/replace-all"
        assert client.post(endpoint,data={"csrf":"bad","revision":revision}).status_code==403
        assert client.post(endpoint,data={"csrf":csrf,"revision":"stale"}).status_code==409
        response=client.post(endpoint,data={"csrf":csrf,"revision":revision},follow_redirects=False)
        assert response.status_code==303,response.text
        queued=json.loads((store.directory/control.REQUEST).read_text())
        assert queued["schema"]==7 and queued["action"]=="rules-replace-all"
        assert queued["replacements"][0]["id"]==24
        assert [x["id"] for x in queued["entries"]]==[25]
        (store.directory/control.REQUEST).unlink()
        response=client.post("/rules/consolidate/replace",data={"csrf":csrf,"token":row["token"],
            "reviewed":row["replacement"]["snapshot"],"select_all_old":"yes"},follow_redirects=False)
        assert response.status_code==303
        assert [x["id"] for x in json.loads((store.directory/control.REQUEST).read_text())["entries"]]==[25]



def test_effective_override_change_rejects_review(protected):
    store,policy,ap,mp,approvals=protected
    digest,entries=actions.snapshot(store,24,[25],[1,2])
    managed_rules._write(mp,{"legacy":[],"custom":[{"id":25,"sha256":approvals[1]["sha256"],
        "override":{"kind":"sender_domain","field":"From","pattern":"changed.com","label":"Changed"}}]})
    before=ap.read_bytes(),mp.read_bytes()
    with pytest.raises(RuleManagementError):
        actions.retire(store,24,entries,[1,2],digest)
    assert (ap.read_bytes(),mp.read_bytes())==before


def test_combined_candidate_can_replace_existing_rule(protected):
    store,policy,ap,mp,approvals=protected
    samples=[sample("first.com","Campaign subject","promo.example.com"),
             sample("second.net","Campaign subject","promo.example.com",account=2)]
    active={aid:live._active_rules(store,aid,policy)[1] for aid in (1,2)}
    initial=report(samples,active)
    combo=next(c["candidate"] for c in initial["combinations"] if c["operator"]=="AND"
               and {r["kind"] for r in c["conditions"]}=={"subject_exact","click_destination"})
    with store.db() as c:
        c.execute("UPDATE rules SET kind=?,field=?,pattern=? WHERE id=24",(combo["kind"],combo["field"],combo["value"]))
        source=dict(c.execute("SELECT * FROM rules WHERE id=24").fetchone())
    rule_activation._write_root_policy(ap,[dict(approvals[0],sha256=rule_activation.source_digest(source)),approvals[1]])
    active={aid:live._active_rules(store,aid,policy)[1] for aid in (1,2)}
    updated=report(samples,active)
    actions.replacement_options(store,updated)
    candidate=next(r for r in actions.choices(updated) if r["token"]==combo["token"])
    assert candidate["replacement"]["id"]==24 and candidate["replacement"]["ids"]==[25]

def test_multi_group_root_queue_checks_all_before_any_retirement(protected,monkeypatch,tmp_path):
    store,policy,ap,mp,approvals=protected
    groups=[];entries=[]
    for keep,old in [(24,[25]),(2,[1])]:
        digest,batch=actions.snapshot(store,keep,old,[1,2])
        groups.append(dict(id=keep,ids=old,snapshot=digest))
        entries.extend(batch)
    monkeypatch.setattr(control,"service_status",lambda:{"service":{"ActiveState":"inactive"},"scan_running":False})
    # Stale second block must not retire any rule in the first block.
    stale=[dict(g) for g in groups];stale[1]["snapshot"]="a"*64
    before=ap.read_bytes(),mp.read_bytes()
    assert control.request_rules_bulk(store.directory,entries,[1,2],"rules-replace-all","b"*24,replacements=stale)
    with pytest.raises(control.ControlError):
        control.consume_request(store.directory,uid=os.getuid(),status_dir=tmp_path/"status")
    assert (ap.read_bytes(),mp.read_bytes())==before
    assert control.request_rules_bulk(store.directory,entries,[1,2],"rules-replace-all","c"*24,replacements=groups)
    control.consume_request(store.directory,uid=os.getuid(),status_dir=tmp_path/"status")
    assert json.loads((tmp_path/"status/status.json").read_text())["state"]=="success"
    for aid in (1,2):
        ids={r["id"] for r in live._active_rules(store,aid,policy)[1]}
        assert {2,24}<=ids and not {1,25}&ids
    with store.db() as c:
        assert c.execute("SELECT count(*) FROM rule_scopes").fetchone()[0]==44
        assert c.execute("SELECT count(*) FROM rules").fetchone()[0]==24


def test_multi_group_reject_cross_retirement_or_duplicate_ids(protected):
    store,policy,ap,mp,approvals=protected
    digest,entries=actions.snapshot(store,24,[25],[1,2])
    group=dict(id=24,ids=[25],snapshot=digest)
    for invalid in [[group,group],[dict(group,id=25)],[dict(group,ids=[1])],[]]:
        with pytest.raises(control.ControlError):
            control.request_rules_bulk(store.directory,entries,[1,2],"rules-replace-all","d"*24,replacements=invalid)
    assert not (store.directory/control.REQUEST).exists()


def test_disabled_only_root_delete_rejects_reactivated_rule(protected):
    from filter_vision.bulk_rule_management import delete_root_approved_rules
    store,policy,ap,mp,approvals=protected
    entry={k:approvals[1][k] for k in ("id","sha256")}
    before=ap.read_bytes(),mp.read_bytes()
    with pytest.raises(RuleManagementError):
        delete_root_approved_rules(store,[entry],[1,2],inactive_only=True)
    assert (ap.read_bytes(),mp.read_bytes())==before
    with store.db() as c:
        assert c.execute("SELECT count(*) FROM rules WHERE id=25").fetchone()[0]==1
