from filter_vision.consolidation_actions import consolidation_plan, recommended_choices, unsaved_revision


def row(token, hits, ids, *, saved=False, unknown=0, kind="subject_exact"):
    return dict(token=token, indices=hits, replacement_ids=ids, saved=saved,
                unknown=unknown, kind=kind, field="Subject", value=token)


def report(rows, original, **kw):
    return dict(verified=True, rows=rows, combinations=[], original_hits=original,
                common_ids=list(original), active_keys={}, uncertain_indices=[], **kw)


def test_disjoint_weighted_plan_beats_greedy_and_preserves_unseen_rules():
    original={i+1:[i] for i in range(6)}
    rows=[row("wide",[0,1,2,3],[1,2,3,4]),
          row("left",[0,1,4],[1,2,5]),
          row("right",[2,3,5],[3,4,6]),
          row("duplicate",[0,1,4],[1,2,5]),
          row("singleton",[5],[6])]
    r=report(rows,original)
    p=consolidation_plan(r)
    assert p["exact"] and p["gain"]==4 and p["retire"]==6 and p["add"]==2
    assert p["before"]==6 and p["after"]==2 and p["count"]==6
    a,b=p["items"]
    assert not set(a["candidate"]["indices"]) & set(b["candidate"]["indices"])
    assert len(recommended_choices(r))==2


def test_reject_partial_overlap_unknown_scope_and_uncovered_samples():
    original={1:[0,1],2:[2],3:[3]}
    rows=[row("partial",[0,2],[2]),row("uncovered",[2,3,4],[2,3]),
          row("unknown",[2,3],[2,3],unknown=1),row("ok",[2,3],[2,3])]
    r=report(rows,original)
    assert [x["token"] for x in recommended_choices(r)]==["ok"]
    r["common_ids"]=[1,2]
    assert not recommended_choices(r)
    r["common_ids"]=[1,2,3];r["uncertain_indices"]=[3]
    assert not recommended_choices(r)
    r["uncertain_indices"]=[];r["verified"]=False
    assert not recommended_choices(r)


def test_existing_active_equivalent_costs_zero_saved_draft_costs_one():
    r=report([row("existing",[0,1],[1,2],saved=True),row("new",[0,1],[1,2])],
             {1:[0,1],2:[1]})
    r["active_keys"]={"existing":1}
    p=consolidation_plan(r)
    assert p["gain"]==1 and p["add"]==0 and p["items"][0]["retire_ids"]==[2]
    assert not recommended_choices(r)
    r["active_keys"]={}
    p=consolidation_plan(r)
    assert p["gain"]==1 and p["add"]==1 and p["saved"]==1
    assert not recommended_choices(r)


def test_revision_changes_with_plan_even_if_candidate_same():
    r=report([row("a",[0,1],[1,2])],{1:[0],2:[1]})
    first=unsaved_revision(r)
    r["original_hits"]={1:[0],3:[1]}
    r["common_ids"]=[1,3]
    r["rows"][0]["replacement_ids"]=[1,3]
    assert first!=unsaved_revision(r)
