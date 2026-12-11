from filter_vision.junk_evidence import retain, recent
from filter_vision.campaign_intelligence import archive_report
from filter_vision.storage import Store


def sample(domain, aid=1):
    return dict(header=f"From: offer@{domain}\r\nSubject: Synthetic test subject".encode(),
                account_id=aid, source="current")


def test_retained_unmatched_encrypted_dedup_and_scope(tmp_path):
    store=Store(tmp_path/"state")
    rule=dict(id=1,kind="sender_domain",field="From",pattern="matched.com")
    items=[sample("new.com"),sample("matched.com"),sample("new.com",2)]
    result=retain(store,items,{1:[rule]})
    assert result==dict(added=1,skipped=1,existing=0)
    assert retain(store,items,{1:[rule]})["existing"]==1
    samples,stats=recent(store)
    assert stats["count"]==1
    assert samples[0]["source"]=="retained_unmatched"
    assert samples[0]["header"]==items[0]["header"]
    assert samples[0]["mime"] is None
    path=next((store.directory/"unmatched-junk-evidence").glob("*.fve"))
    assert b"new.com" not in path.read_bytes()
    assert path.stat().st_mode & 0o777==0o600
    assert retain(store,items,None)["added"]==0
    body=dict(id=2,kind="click_destination",field="HTML click destination",pattern="example.com")
    assert retain(store,[sample("other.com")],{1:[body]})["skipped"]==1
    assert recent(store)[1]["count"]==1


def test_rolling_cap_and_retained_only_review(tmp_path, monkeypatch):
    import filter_vision.junk_evidence as evidence
    from filter_vision import header_discovery
    store=Store(tmp_path/"state")
    monkeypatch.setattr(evidence,"MAX_ENTRIES",2)
    monkeypatch.setattr(header_discovery,"_active_policy",lambda *a:(False,{}))
    retain(store,[sample("one.com"),sample("two.com"),sample("three.com")],{1:[]})
    samples,stats=recent(store)
    assert stats["count"]==2
    assert all(b"one.com" not in s["header"] for s in samples)
    result=archive_report(store)
    assert result["archive_count"]==0
    assert result["retained_count"]==2 and result["complete"]==0
    assert result["total"]==2 and not result["verified"]


def test_interrupted_retention_cleanup(tmp_path):
    store=Store(tmp_path/"state")
    retain(store,[sample("first.com")],{1:[]})
    root=store.directory/"unmatched-junk-evidence"
    leftover=root/".tmp-interrupted"
    leftover.write_bytes(b"test ciphertext placeholder")
    leftover.chmod(0o600)
    retain(store,[sample("second.net")],{1:[]})
    assert not leftover.exists()
    assert recent(store)[1]["count"]==2
