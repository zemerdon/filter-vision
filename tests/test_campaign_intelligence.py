from filter_vision.campaign_intelligence import report, replay, archive_report
from filter_vision.live_matching import matches


def sample(domain, subject, host, account=1, complete=True):
    head = (f"From: offer@{domain}\r\nSubject: {subject}\r\n"
            "Content-Type: text/html; charset=utf-8").encode()
    mime = head + f'\r\n\r\n<a href="https://{host}/offer">Offer</a>'.encode()
    return dict(header=head, mime=mime if complete else None,
                account_id=account, source="archived")


def test_cross_rule_bridge_and_real_coverage():
    samples = [sample("first.com","Special Offer 100","promo.example.com"),
               sample("second.net","special offer 100","promo.example.com")]
    rules = [dict(id=1,kind="sender_domain",field="From",pattern="first.com"),
             dict(id=2,kind="sender_domain",field="From",pattern="second.net")]
    result = report(samples,{1:rules})
    assert result["existing"] == 2
    assert result["header_plan"]["count"] == 2
    assert len(result["header_plan"]["items"]) == 1
    assert any(r["kind"]=="subject_exact" and r["replacement_ids"]==[1,2]
               for r in result["bridges"])
    assert any(r["kind"]=="click_destination" and r["replacement_ids"]==[1,2]
               for r in result["bridges"])
    assert result["clusters"]
    for row in result["rows"]:
        rule = dict(kind=row["kind"],field=row["field"],pattern=row["value"])
        assert row["indices"] == [i for i,s in enumerate(samples)
                                   if matches(rule,s["header"],s["mime"])]


def test_partial_body_unknown_and_scope():
    samples = [sample("first.com","Special Offer 100","promo.example.com"),
               sample("second.net","Special Offer 100","promo.example.com",account=2,complete=False)]
    hit, unknown = replay("click_destination","HTML click destination","promo.example.com",samples)
    assert hit == {0} and unknown == {1}
    rules = [dict(id=1,kind="sender_domain",field="From",pattern="second.net")]
    result = report(samples,{1:rules,2:[]})
    assert result["existing"] == 0
    assert not result["bridges"]
    row = next(x for x in result["rows"] if x["kind"]=="click_destination")
    assert row["unknown"] == 1 and row["count"] == 1
    assert result["mime_plan"]["count"]==2


def test_consolidation_draft_is_inactive_and_requires_csrf(signed_in,app,monkeypatch):
    import filter_vision.campaign_intelligence as ci
    client,csrf = signed_in
    result=report([sample("first.com","Special Offer 100","promo.example.com"),
                   sample("second.net","Special Offer 100","promo.example.com")])
    row=next(r for r in result["rows"] if r["kind"]=="subject_exact")
    monkeypatch.setattr(ci,"archive_report",lambda store:result)
    assert client.post("/rules/consolidate/draft",data={"csrf":"wrong","token":row["token"]}).status_code==403
    assert client.post("/rules/consolidate/draft",data={"csrf":csrf,"token":"forged"}).status_code==409
    assert client.post("/rules/consolidate/draft",data={"csrf":csrf,"token":row["token"]},follow_redirects=False).status_code==303
    with app.state.store.db() as c:
        assert tuple(c.execute("SELECT kind,enabled,action FROM rules").fetchone()) == ("subject_exact",0,"draft")
        assert c.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0] == 0


def test_original_legacy_rules_have_no_field():
    s=sample("first.com","Special Offer 100","promo.example.com")
    r=report([s],{1:[dict(id=22,kind="legacy_raw_header",pattern="offer@first.com")]})
    assert r["covered"]==1 and r["existing"]==1


def test_same_mask_independent_and_conditions():
    samples=[sample("first.com","Campaign subject","promo.example.com"),
             sample("second.net","Campaign subject","promo.example.com")]
    result=report(samples)
    assert any(c["operator"]=="AND" and
               {r["kind"] for r in c["conditions"]}=={"subject_exact","click_destination"}
               and c["count"]==2 for c in result["combinations"])


def test_partial_sample_does_not_discard_known_body_coverage():
    from filter_vision.campaign_intelligence import plan
    rows=[dict(kind="click_destination",token="a",indices=[0,1],unknown=1,unknown_indices=[2]),
          dict(kind="sender_exact",token="b",indices=[2],unknown=0,unknown_indices=[])]
    result=plan(rows,{0,1,2},body=True)
    assert result["count"]==3 and result["unknown"]==0 and len(result["items"])==2
    assert plan(rows[:1],{0,1,2},body=True)["unknown"]==1


def test_unknown_original_rule_is_not_known_uncovered():
    samples=[sample("first.com","Campaign subject","promo.example.com",complete=False)]
    rules=[dict(id=1,kind="click_destination",field="HTML click destination",pattern="promo.example.com")]
    result=report(samples,{1:rules})
    assert result["uncovered_unknown"]==1
    assert result["new_plan"]["total"]==0
    assert all(r["new_hits"]==0 for r in result["rows"])


def test_cached_and_uncached_matching_parity():
    from filter_vision.live_matching import prepare_header
    from filter_vision.analysis import inspect_eml
    samples=[sample("first.com","Campaign subject","promo.example.com"),
             sample("second.net","Campaign subject","promo.example.com")]
    r=report(samples)
    for row in r["rows"]+[c["candidate"] for c in r["combinations"]]:
        rule=dict(kind=row["kind"],field=row["field"],pattern=row["value"])
        for s in samples:
            assert matches(rule,s["header"],s["mime"])==matches(
                rule,s["header"],s["mime"],parsed_header=prepare_header(s["header"]),
                click_hosts=set(inspect_eml("sample.eml",s["mime"])["click_hosts"]))


def test_candidate_identity_uses_actual_raw_lowercase_not_casefold():
    from filter_vision.analysis import candidate_signature
    from filter_vision.campaign_intelligence import identity
    assert identity("legacy_raw_header","raw","marker-Straße") == candidate_signature(
        "custom_raw_header","All raw headers","marker-Straße")
    assert identity("raw_header_contains","All raw headers","marker-Straße") != identity(
        "raw_header_contains","All raw headers","marker-STRASSE")
    assert identity("legacy_raw_header","raw","marker-abc ") != identity(
        "custom_raw_header","All raw headers","marker-abc")


def test_combined_identity_ignores_case_for_casefold_children():
    import json
    from filter_vision.analysis import validate_rule,candidate_signature
    conditions=[dict(kind="subject_exact",field="Subject",pattern="Campaign Subject"),
                dict(kind="sender_domain",field="From",pattern="FIRST.COM")]
    first=validate_rule("combined","AND",json.dumps(conditions))
    for row in conditions: row["pattern"]=row["pattern"].lower()
    second=validate_rule("combined","AND",json.dumps(conditions[::-1]))
    assert candidate_signature("combined","AND",first)==candidate_signature("combined","AND",second)
    assert candidate_signature("combined","OR",first)!=candidate_signature("combined","AND",second)
