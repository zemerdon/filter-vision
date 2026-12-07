"""One Analyze sender-domain panel: exact host and whole registered-domain rule."""
from __future__ import annotations

from filter_vision.analysis import (coverage_options, inspect_eml, validate_rule,
                                    candidate_token)
from filter_vision.domain_family import parent_domain, in_domain_family
from filter_vision.live_matching import matches
from filter_vision.rule_consolidation import consolidate_definitions
from filter_vision.draft_saving import saved_signatures
from filter_vision.rule_activation import _draft_rule, SUPPORTED
from test_rule_activation import approved_fixture


def eml(i: int, domain: str):
    return inspect_eml(f"{i}.eml", (
        f"From: Person {i} <user{i}@{domain}>\r\n"
        f"Subject: Synthetic mail {i}\r\n\r\nbody"
    ).encode())


def sender_header(sender: str, *, display="Authentic"):
    return (f'From: "{display}" <{sender}>\r\nSubject: Test\r\n').encode()


def test_exact_and_whole_domain_are_distinct_usable_rules_with_one_panel():
    sample = [eml(0, "sew.gymnicers.com")]
    domain_plans = [p for p in coverage_options(sample)
                    if p["kind"] == "sender_domain"]
    assert len(domain_plans) == 1
    plan = domain_plans[0]
    assert "exact and whole domain" in plan["name"]
    assert plan["count"] == 1 and plan["total"] == 1
    assert len(plan["items"]) == 2
    exact, whole = plan["items"]
    assert (exact["kind"], exact["value"]) == (
        "sender_domain", "sew.gymnicers.com")
    assert (whole["kind"], whole["value"]) == (
        "sender_domain_family", "gymnicers.com")
    assert exact["sample_ids"] == whole["sample_ids"] == [0]
    assert candidate_token(exact) != candidate_token(whole)
    assert validate_rule(whole["kind"], "From", whole["value"]) == "gymnicers.com"


def test_parent_has_true_cross_subdomain_coverage_without_double_counting():
    samples = [eml(0, "sew.gymnicers.com"),
               eml(1, "news.gymnicers.com"),
               eml(2, "gymnicers.com"),
               eml(3, "elsewhere.example.net")]
    plan = next(x for x in coverage_options(samples) if x["kind"] == "sender_domain")
    whole = next(item for item in plan["items"]
                 if item["kind"] == "sender_domain_family"
                 and item["value"] == "gymnicers.com")
    assert whole["count"] == 3 and whole["sample_ids"] == [0, 1, 2]
    assert plan["count"] == 4 and plan["missed"] == 0
    assert len(plan["items"]) == 6  # Four exact hosts + two distinct roots


def test_no_broad_guessed_public_suffix_or_tenant_domain():
    invalid = ("co.uk", "com.au", "github.io", "pages.dev", "com",
               "foo.co.za", "co.nz", "net.au", "example.github.io",
               "blogspot.com", "some.appspot.com", "example.local",
               "example.invalid", "bad..example.com", "x-.example.com")
    for domain in invalid:
        assert parent_domain(domain) is None, domain
        try:
            validate_rule("sender_domain_family", "From", domain)
        except ValueError:
            pass
        else:
            raise AssertionError("Dangerous/ambiguous parent permitted: " + domain)
    for child in ("mail.example.github.io", "mail.foo.co.za", "test.pages.dev"):
        sample = [eml(0, child)]
        plan = next(x for x in coverage_options(sample) if x["kind"] == "sender_domain")
        assert all(x["kind"] != "sender_domain_family" for x in plan["items"])


def test_recognized_compound_suffixes_offer_correct_parent_not_public_suffix():
    assert parent_domain("sew.gymnicers.com") == "gymnicers.com"
    assert parent_domain("mail.shop.example.com.au") == "example.com.au"
    assert parent_domain("mail.shop.example.co.uk") == "example.co.uk"
    assert parent_domain("mail.example.net") == "example.net"
    assert parent_domain("example.com.au") == "example.com.au"
    assert in_domain_family("news.example.com.au", "example.com.au")
    assert not in_domain_family("news.example.com.au", "com.au")
    assert not in_domain_family("example.com.au.attacker.net", "example.com.au")


def test_matcher_matches_apex_and_every_valid_subdomain_not_lookalikes():
    broad = {"kind": "sender_domain_family", "field": "From",
             "pattern": "gymnicers.com"}
    exact = {"kind": "sender_domain", "field": "From",
             "pattern": "sew.gymnicers.com"}
    for host in ("gymnicers.com", "sew.gymnicers.com",
                 "newsletter.sew.gymnicers.com", "SEW.GYMNICERS.COM"):
        headers = sender_header("person@" + host)
        assert matches(broad, headers)
    for host in ("badgymnicers.com", "gymnicers.com.attacker.net",
                 "anothergymnicers.com", "example.com", "x..gymnicers.com",
                 "github.io", "other-example.com"):
        assert not matches(broad, sender_header("person@" + host)), host
    assert matches(exact, sender_header("person@sew.gymnicers.com"))
    assert not matches(exact, sender_header("person@news.gymnicers.com"))
    assert not matches(exact, sender_header("person@gymnicers.com"))
    assert not matches(broad, sender_header(
        "person@innocent.example.net", display="admin@gymnicers.com"))


def test_broad_matcher_is_allowed_only_via_verified_draft_and_root_policy(app):
    assert "sender_domain_family" in SUPPORTED
    with app.state.store.db() as con:
        con.execute(
            "INSERT INTO rules(id,label,kind,field,pattern,created_at) "
            "VALUES(42,'Whole registered domain','sender_domain_family',"
            "'From','gymnicers.com',1)")
        result = _draft_rule(con, 42)
        assert result["kind"] == "sender_domain_family"
        assert result["enabled"] == 0 and result["action"] == "draft"
        assert ("sender_domain_family", "from", "gymnicers.com") in saved_signatures(con)
    # The worker predicate remains read-only here; no root policy, scope,
    # IMAP mailbox or scheduled scan was altered by this test.


def test_coverage_plan_post_saves_selected_exact_and_whole_as_inert_drafts(
        signed_in, app):
    client, csrf = signed_in
    response = client.post("/analyze", data={"csrf": csrf},
                           files=[("files", ("one.eml", (
                               b"From: Test <person@sew.gymnicers.com>\r\n"
                               b"Subject: Spam example\r\n\r\nbody"),
                               "message/rfc822"))])
    assert response.status_code == 200
    html = response.text
    assert html.count("<summary><strong>Sender-domain options (exact and whole domain)</strong>") == 1
    assert "Exact sender domain" in html
    assert "Whole domain + all subdomains" in html
    plan = next(p for p in coverage_options(
        app.state.analysis_memory.read(csrf)["samples"])
        if p["kind"] == "sender_domain")
    assert len(plan["items"]) == 2
    token = next(item["token"] for item in plan["items"]
                 if item["kind"] == "sender_domain_family")
    saved = client.post("/analyze/drafts",data={
        "csrf": csrf, "plan": "sender_domain", "selected": [token]},
        follow_redirects=False)
    assert saved.status_code == 303
    assert saved.headers["location"] == "/analyze?saved=1"
    with app.state.store.db() as con:
        rows=[dict(r) for r in con.execute("SELECT * FROM rules")]
        scopes=con.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0]
    assert len(rows) == 1
    assert rows[0]["kind"] == "sender_domain_family"
    assert rows[0]["pattern"] == "gymnicers.com"
    assert rows[0]["enabled"] == 0 and rows[0]["action"] == "draft"
    assert scopes == 0
    assert client.get("/analyze").status_code == 200


def test_consolidation_explicitly_recognizes_parent_child_without_unrelated_overlap():
    def row(i, kind, pattern):
        return {"id":i, "kind":kind, "field":"From",
                "pattern":pattern, "enabled":0, "action":"draft",
                "label":"Synthetic"}
    rows = [
        row(1, "sender_domain_family", "gymnicers.com"),
        row(2, "sender_domain", "sew.gymnicers.com"),
        row(3, "sender_exact", "sales@sew.gymnicers.com"),
        row(4, "sender_domain", "gymnicers.com.evil.org"),
    ]
    report = consolidate_definitions(rows, {r["id"]:set() for r in rows})
    pairs={(x["broader"]["id"],x["narrower"]["id"]) for x in report["overlaps"]}
    assert (1, 2) in pairs and (1, 3) in pairs
    assert (1, 4) not in pairs

def test_root_approval_safely_enables_parent_family_without_changing_originals(
        approved_fixture):
    from filter_vision import rule_activation
    from filter_vision.live import _active_rules
    store, policy, path = approved_fixture
    with store.db() as con:
        con.execute(
            "INSERT INTO rules(id,label,kind,field,pattern,created_at) "
            "VALUES(42,'Parent synthetic','sender_domain_family','From',"
            "'gymnicers.com',1)")
        saved = dict(con.execute("SELECT * FROM rules WHERE id=42").fetchone())
    digest = rule_activation.source_digest(saved)
    result = rule_activation.apply_approval(
        store, "enable-rule", 42, [1, 2], digest,
        path=path, policy_loader=lambda: policy)
    assert "enabled" in result
    custom = rule_activation.active_rules(store, 1, path=path)
    assert [x["id"] for x in custom] == [42]
    assert custom[0]["kind"] == "sender_domain_family"
    assert matches(custom[0], sender_header("sender@news.gymnicers.com"))
    assert not matches(custom[0], sender_header("sender@sewgymnicers.com"))
    _, combined = _active_rules(store, 1, policy, extra_policy_path=path)
    assert len(combined) == 23
    assert sum(r["kind"] == "legacy_raw_header" for r in combined) == 22
    with store.db() as con:
        assert con.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0] == 44
        assert con.execute("SELECT COUNT(*) FROM rules WHERE enabled != 0").fetchone()[0] == 0
    rule_activation.apply_approval(store, "disable-rule", 42, [1, 2],
                                   digest, path=path, policy_loader=lambda: policy)
    assert rule_activation.active_rules(store, 1, path=path) == []


def test_managed_root_override_requires_valid_parent_and_keeps_old_exact_semantics():
    from filter_vision.managed_rules import normalize, ManagedError
    override = normalize("sender_domain_family", "From",
                         "gymnicers.com", "Entire organization")
    assert override["pattern"] == "gymnicers.com"
    for invalid in ("com", "co.uk", "github.io", "x.github.io", "com.au"):
        try:
            normalize("sender_domain_family", "From",
                      invalid, "Unsafe parent")
        except ManagedError:
            pass
        else:
            raise AssertionError("Root override must reject "+invalid)
