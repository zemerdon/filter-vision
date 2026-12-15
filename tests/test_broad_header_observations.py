"""Broad and risky header evidence, including rotated domains and history."""
from __future__ import annotations

import importlib

from filter_vision.analysis import inspect_eml, validate_rule
from filter_vision.header_discovery import analyze_samples, DiscoveryMemory
from filter_vision.header_observations import analyze_observations
from filter_vision.live_matching import matches
from filter_vision.managed_rules import normalize


def item(i, domain, *, account=1, source="current", google=False):
    lines = [
        f"From: Sender {i} <offer{i}@{domain}>",
        f"Subject: Promotion {i}",
        "Authentication-Results: protection.outlook.com; spf=pass; dkim=pass",
        "X-MS-Exchange-Organization-SCL: 9",
    ]
    if google:
        lines.append("Received: from gmailapi.google.com with HTTPREST")
    data = ("\r\n".join(lines) + "\r\n\r\n").encode()
    inspect = inspect_eml("sample.eml", data)
    return {
        "header": data.split(b"\r\n\r\n")[0],
        "evidence": inspect["raw_header_evidence"],
        "account_id": account, "account_label": ("Archived" if source=="archived" else "Current"),
        "sender": inspect["sender"], "subject": inspect["subject"],
        "source": source,
    }


def test_generic_metadata_excluded_but_rotating_sender_pattern_retained(
        app, monkeypatch):
    import filter_vision.header_discovery as hd
    monkeypatch.setattr(hd, "_active_policy", lambda *args:(False,{}))
    samples = [
        item(1, "qaz.gameterion.com",google=True),
        item(2, "qaz.frozenkings25.com",google=True),
        item(3, "thesocialkinetic.com"),
    ]
    report = analyze_samples(samples,app.state.store,[])
    assert report["total"]==3 and report["groups"]==[]
    broad = report["observations"]
    assert broad["total"]>0 and broad["items"]
    qaz = next(x for x in broad["items"]
               if x["category"]=="sender_pattern" and x["value"]=="@qaz.")
    assert qaz["count"]==2 and qaz["current_matches"]==2
    assert qaz["can_save"] and qaz["draft_kind"]=="custom_raw_header"
    assert qaz["draft_value"]=="@qaz."
    assert all(matches({"kind":"custom_raw_header","field":"All raw headers",
                        "pattern":"@qaz."}, x["header"]) for x in samples[:2])
    assert not matches({"kind":"custom_raw_header","field":"All raw headers",
                        "pattern":"@qaz."}, samples[2]["header"])
    assert not any("gmailapi.google.com" in x["value"] or
                   x["field"] in ("received","authentication-results","x-ms-exchange-organization-scl")
                   for x in broad["items"])
    assert broad["suppressed"] > 0
    assert len(broad["items"]) <= 240
    assert not any("header" in sample for sample in report["samples"])


def test_broad_proposal_preserves_explicit_approval_boundary():
    assert validate_rule("custom_raw_header","All raw headers","@qaz.")=="@qaz."
    assert normalize("custom_raw_header","All raw headers","@qaz.","Owner review")["pattern"]=="@qaz."
    import pytest
    with pytest.raises(ValueError):
        validate_rule("custom_raw_header","All raw headers","@x.")
    with pytest.raises(ValueError):
        validate_rule("custom_raw_header","All raw headers","@qaz.*")
    with pytest.raises(ValueError):
        validate_rule("custom_raw_header","All raw headers","not")
    with pytest.raises(ValueError):
        validate_rule("custom_raw_header","All raw headers","x\nHEADER: forged")
    # Original raw signature shape retains its original 8+ character restriction.
    from filter_vision.managed_rules import ManagedError
    with pytest.raises(ManagedError):
        normalize("legacy_raw_header","All raw headers","@qaz.","Legacy unchanged")


def test_historical_cross_domain_observations_and_legit_control_feedback(
        app, monkeypatch):
    from filter_vision import header_discovery
    monkeypatch.setattr(header_discovery, "_active_policy", lambda *args:(False,{}))
    examples = [
        item(1,"qaz.older-domain.example",source="archived",google=True),
        item(2,"qaz.new-domain.example",google=True),
        item(3,"qaz.another-domain.example",google=True),
    ]
    report=analyze_samples(examples,app.state.store,[])
    assert report["live_sample_count"]==2
    assert report["archived_sample_count"]==1
    candidate=next(x for x in report["observations"]["items"]
                   if x["value"]=="@qaz.")
    assert candidate["count"]==3 and candidate["archived_matches"]==1
    assert candidate["current_matches"]==2
    cache=DiscoveryMemory()
    cache.put("synthetic",report)
    control=item(9,"qaz.real-business.example")["header"]
    result=cache.controls("synthetic",[control])
    checked=next(x for x in result["observations"]["items"]
                 if x["value"]=="@qaz.")
    assert checked["controls_matched"]==1
    assert checked["can_save"] is True
    assert result["controls_checked"]==1


def test_archived_history_joins_fresh_junk_in_real_scan_route(
        signed_in, app, monkeypatch):
    client,csrf=signed_in
    from filter_vision import app as web
    hd=importlib.import_module("filter_vision.header_discovery")
    web=importlib.import_module("filter_vision.app")
    store=app.state.store
    with store.db() as c:
        for aid in (1,2):
            c.execute("INSERT INTO accounts(id,label,provider,host,port,username,folder,"
                      "interval_minutes,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                      (aid,f"Fake {aid}","outlook","outlook.office365.com",993,
                       f"example{aid}@outlook.invalid","Junk",30,1))
    old=item(1,"qaz.older-domain.example",source="archived",google=True)
    mime=old["header"]+b"\r\n\r\nStored text-only body"
    action=store.record_pending_action(1,1,[22],{"subject":"Archived test"},
            raw_header=old["header"],source_prefix=mime,complete_mime=mime)
    store.mark_action_deleted(action)
    monkeypatch.setattr(app.state.token_vault,"connected",lambda *args:True)
    monkeypatch.setattr(web,"access_token_for",lambda *args:"fake-token")
    monkeypatch.setattr(hd,"_active_policy",lambda *args:(False,{}))
    def fake_scan(account,token):
        current=item(account["id"]+2,
                     f"qaz.newdomain{account['id']}.example",account=account["id"],google=True)
        return [current], {"account_id":account["id"],"account_label":account["label"],
                           "examined":1,"skipped":0,"total_uids":1,"truncated":False}
    monkeypatch.setattr(web,"scan_headers",fake_scan)
    response=client.post("/analyze/headers/discover",
                         data={"csrf":csrf},follow_redirects=False)
    assert response.status_code==303
    report=app.state.header_discovery.get(csrf)
    assert report["total"]==3 and report["live_sample_count"]==2
    assert report["archived_sample_count"]==1
    found=next(x for x in report["observations"]["items"]
               if x["value"]=="@qaz.")
    assert found["count"]==3 and found["archived_matches"]==1
    page=client.get("/analyze/headers")
    assert page.status_code==200
    assert "Useful shared header qualities" in page.text
    assert "@qaz." in page.text
    assert "2 current Junk" in page.text and "1 archived" in page.text
    # Observe and draft broad match without changing any root approval.
    saved=client.post("/analyze/headers/draft",
                      data={"csrf":csrf,"token":found["token"]},
                      follow_redirects=False)
    assert saved.status_code==303
    with store.db() as c:
        row=c.execute("SELECT kind,field,pattern,enabled,action FROM rules").fetchone()
        assert tuple(row)==("custom_raw_header","All raw headers","@qaz.",0,"draft")
        assert c.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0]==0


def test_header_observation_output_limited_not_silently_claimed_exhaustive():
    examples=[]
    for i in range(4):
        header=(f"From: Test <test{i}@qaz.domain{i}.example>\r\n"+
                "".join(f"X-Shared-{n}: sameword{n:03d}domain.example\r\n"
                        for n in range(350))).encode()
        x=inspect_eml("synthetic.eml",header+b"\r\n\r\n")
        examples.append({
            "header":header,"evidence":x["raw_header_evidence"],
            "account_id":1,"account_label":"Synthetic",
            "sender":x["sender"],"subject":"", "source":"current"})
    result=analyze_observations(examples)
    assert result["field_budget_hit_samples"]==4
    assert len(result["items"]) <= 240
    assert result["total"] >= len(result["items"])
    assert result["truncated"] is (result["total"] > len(result["items"])+result["grouped_away"])


def test_broad_draft_replays_entire_sample_without_mislabeling_observations():
    samples = [item(1, "qaz.old.example", source="archived"),
               item(2, "qaz.new.example"),
               item(3, "unrelated.example")]
    samples[2]["header"] += b"\r\nX-Other: contact@qaz.unrelated.example"
    result = analyze_observations(samples)
    row = next(x for x in result["items"]
               if x["category"] == "sender_pattern" and x["value"] == "@qaz.")
    assert row["count"] == 2
    assert row["matched_indices"] == [0, 1]
    assert row["draft_match_count"] == 3
    assert row["draft_extra_indices"] == [2]
    rule = dict(kind=row["draft_kind"], field=row["draft_field"], pattern=row["draft_value"])
    assert row["draft_match_count"] == sum(matches(rule, s["header"]) for s in samples)


def test_rule_pair_counts_exclusive_coverage_and_respects_account_scope(app, monkeypatch):
    import filter_vision.header_discovery as hd
    a = dict(id=1, kind="custom_raw_header", field="All raw headers", pattern="unique-alpha")
    b = dict(id=2, kind="custom_raw_header", field="All raw headers", pattern="unique-bravo")
    monkeypatch.setattr(hd, "_active_policy", lambda *args: (True, {1: [a,b], 2: [a]}))
    samples = [item(i, "example.com", account=2 if i == 4 else 1)
               for i in range(5)]
    for sample, text in zip(samples, [b"unique-alpha unique-bravo", b"unique-alpha unique-bravo",
                                      b"unique-alpha", b"unique-bravo", b"unique-alpha unique-bravo"]):
        sample["header"] += b"\r\nX-Test: " + text
    report = analyze_samples(samples, app.state.store, [])
    pair = report["co_matched_rules"][0]
    assert pair["rule_ids"] == [1, 2]
    assert (pair["count"], pair["left_total"], pair["right_total"]) == (2, 4, 3)
    assert (pair["left_only"], pair["right_only"], pair["union_count"]) == (2, 1, 5)
    assert report["rule_coverage"] == [
        dict(rule_id=1, eligible=5, matched=4, unique=2, current=4, archived=0),
        dict(rule_id=2, eligible=4, matched=3, unique=1, current=3, archived=0),
    ]
    monkeypatch.setattr(hd, "_active_policy", lambda *args: (False, {}))
    unverified = analyze_samples(samples, app.state.store, [])
    assert not unverified["co_matched_rules"] and not unverified["rule_coverage"]

def test_configured_recipient_and_provider_noise_excluded_everywhere(app, monkeypatch):
    import filter_vision.header_discovery as hd
    from filter_vision.campaign_intelligence import report
    from filter_vision.legacy_fingerprints import noise_value
    monkeypatch.setattr(hd,"_active_policy",lambda *args:(False,{}))
    with app.state.store.db() as c:
        c.execute("INSERT INTO accounts(id,label,provider,host,port,username,folder,interval_minutes,created_at) VALUES(1,'Test','outlook','outlook.office365.com',993,'private.owner@example.net','Junk',30,1)")
    samples=[item(i,f"qaz.rotating{i}.example",google=True) for i in (1,2,3)]
    for sample in samples:
        sample["header"]+=b"\r\nTo: Private <private.owner@example.net>\r\nX-Original-To: alias@sample.test\r\nX-Campaign-ID: private.owner@example.net\r\nX-Feedback-ID: alias@sample.test\r\nX-Relaying-Domain: smtp.sendgrid.net\r\nX-Campaign-Source: unique-campaign-4477"
        sample["evidence"]=inspect_eml("sample.eml",sample["header"]+b"\r\n\r\n")["raw_header_evidence"]
        sample["mime"]=sample["header"]+b"\r\nContent-Type: text/html\r\n\r\n<a href='https://www.google.com'>Google</a><a href='https://promo.campaign-example.com'>offer</a>"
    result=analyze_samples(samples,app.state.store,[])
    for row in result["observations"]["items"]+result["groups"]+result["campaign"]["rows"]:
        assert not noise_value(row["value"],{"private.owner@example.net","alias@sample.test"}),row
        assert row.get("field","").lower() not in ("to","x-original-to","received")
    assert any(row["value"]=="@qaz." for row in result["observations"]["items"])
    assert any("unique-campaign-4477" in row["value"] for row in result["groups"])
    campaign=report(samples,recipients={"private.owner@example.net"})
    assert not any(r["value"]=="www.google.com" for r in campaign["rows"])
    assert any(r["value"]=="promo.campaign-example.com" for r in campaign["rows"])
    assert noise_value("microsoft-not-a-real-provider.example")
    assert not noise_value("unrelated-googleish.example")


def test_plain_standard_headers_alone_do_not_create_observations():
    samples=[]
    for i in (1,2):
        samples.append({"header": (f"From: Person{i} <person{i}@gmail.com>\r\nTo: owner@example.net\r\nSubject: Individual note {i}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nReceived: from smtp.gmail.com\r\nX-MS-Exchange-Organization-SCL: 9").encode()})
    result=analyze_observations(samples)
    assert not result["items"] and result["suppressed"]>0


def test_noise_exclusion_is_discovery_only_not_existing_matcher_validation():
    from filter_vision.legacy_fingerprints import noise_value
    marker="relay.sendgrid.net"
    assert noise_value(marker)
    assert validate_rule("raw_header_contains","All raw headers",marker)==marker
    assert matches(dict(kind="raw_header_contains",field="All raw headers",pattern=marker),
                   b"X-Relaying-Domain: relay.sendgrid.net")
