"""Bulk inert drafts and protected, staged consolidation retirement."""
import hashlib
import json
from .analysis import candidate_signature
from .rule_activation import source_digest
from .live import load_policy, _active_rules
from .bulk_rule_management import apply_root_bulk_rule_state, MAX_RULES_BULK
from .rule_management import RuleManagementError
from .rule_consolidation import MAX_RULES


def choices(report):
    if not report:
        return []
    return list({r["token"]:r for r in report.get("rows",[])+
                 [c["candidate"] for c in report.get("combinations",[])]}.values())


MAX_PLAN_STATES = 12000


def consolidation_plan(report):
    """Maximize observed net rule savings with disjoint replacement blocks.

    Every old rule touched by a chosen block must have all its known hits
    inside that block, no unknown evaluations, and verified global scope.
    Unobserved rules are never counted as redundant. No policy is mutated.
    """
    empty=dict(items=[],retire=0,add=0,saved=0,gain=0,before=0,after=0,
               count=0,exact=True,verified=False)
    if not report or not report.get("verified"):
        return empty
    original={int(rid):set(idx) for rid,idx in report.get("original_hits",{}).items()}
    common=set(report.get("common_ids",[]))
    active=report.get("active_keys",{})
    uncertain=set(report.get("uncertain_indices",[]))
    covered=set().union(*original.values()) if original else set()
    options={}
    for row in choices(report):
        hits=set(row["indices"])
        if not hits or row["unknown"] or hits & uncertain or not hits<=covered:
            continue
        touched={rid for rid,idx in original.items() if hits & idx}
        if not touched or not touched<=set(row["replacement_ids"]) or not touched<=common:
            continue
        keep=active.get(row["token"])
        if keep is not None and keep not in touched:
            continue
        retire=touched-{keep}
        cost=int(keep is None)
        gain=len(retire)-cost
        if gain<=0:continue
        mask=sum(1<<i for i in hits)
        # Prefer an already-active equivalent, then a narrower multi-signal
        # AND or a typed exact matcher rather than broad raw/OR alternatives.
        preference={"header_exact":1,"sender_exact":2,"subject_exact":3,
                    "header_contains":4,"click_destination":5,"sender_domain":6,
                    "sender_domain_family":7,"raw_header_contains":8,"custom_raw_header":8}
        rank=0 if keep is not None else (1 if row["kind"]=="combined" and row["field"]=="AND"
                   else 9 if row["kind"]=="combined" else preference.get(row["kind"],10))
        key=(-gain,cost,rank,not row["saved"],row["token"])
        item=dict(candidate=row,retire_ids=sorted(retire),keep_id=keep,cost=cost,gain=gain)
        if mask not in options or key<options[mask][0]:options[mask]=(key,item)
    ordered=sorted(options.items(),key=lambda kv:(kv[1][0],kv[0]))
    # Weighted set packing: masks may not intersect. Cap states and retain
    # best valid solution so far (never imply exactness if truncated).
    states={0:(0,0,())}
    exact=True
    for j,(mask,(_,item)) in enumerate(ordered):
        for prior,(gain,cost,path) in list(states.items()):
            if prior&mask:continue
            new=prior|mask
            value=(gain+item["gain"],cost+item["cost"],path+(j,))
            if new not in states or (-value[0],value[1],value[2])<(-states[new][0],states[new][1],states[new][2]):
                states[new]=value
            if len(states)>MAX_PLAN_STATES:
                exact=False;break
        if not exact:break
    mask,(gain,cost,path)=min(states.items(),key=lambda kv:(-kv[1][0],kv[1][1],kv[1][2]))
    items=[ordered[j][1][1] for j in path]
    retired=sum(len(x["retire_ids"]) for x in items)
    return dict(items=items,retire=retired,add=cost,
                saved=sum(x["cost"] and x["candidate"]["saved"] for x in items),
                gain=gain,before=len(original),after=len(original)-gain,
                count=mask.bit_count(),exact=exact,verified=True)


def recommended_choices(report):
    return [item["candidate"] for item in consolidation_plan(report)["items"]
            if item["cost"] and not item["candidate"]["saved"]]


def unsaved_revision(report):
    plan=consolidation_plan(report)
    payload=[(item["candidate"]["token"],item["candidate"]["saved"],
              item["retire_ids"],item["keep_id"],item["candidate"]["indices"])
             for item in plan["items"]]
    return hashlib.sha256(json.dumps(payload,separators=(",",":")).encode()).hexdigest()


def fingerprint(rule):
    return source_digest(dict(rule,field=rule.get("field","All raw headers")))


def snapshot(store, replacement_id, ids, accounts, *, policy=None, active=None):
    """Bind current effective rules AND immutable source rows to the request."""
    if (type(replacement_id) is not int or replacement_id in ids
            or not 1<=len(ids)<=MAX_RULES_BULK or len(set(ids))!=len(ids)
            or any(type(i) is not int or i<=0 for i in [replacement_id]+ids)):
        raise RuleManagementError("Invalid replacement selection")
    policy = load_policy() if policy is None else policy
    if sorted(accounts)!=sorted(policy["accounts"]):
        raise RuleManagementError("Protected accounts changed")
    all_ids=sorted([replacement_id]+ids)
    if active is None:
        active={aid:{r["id"]:r for r in _active_rules(store,aid,policy)[1]}
                for aid in accounts}
    effective=[]
    for aid in sorted(accounts):
        if not set(all_ids)<=set(active[aid]):
            raise RuleManagementError("Replacement and old rules must be active on every approved account")
        effective.append((aid,[(rid,fingerprint(active[aid][rid])) for rid in all_ids]))
    with store.db() as con:
        sources={rid:con.execute("SELECT * FROM rules WHERE id=?",(rid,)).fetchone()
                 for rid in all_ids}
    if any(row is None for row in sources.values()):
        raise RuleManagementError("Rule removed")
    entries=[dict(id=rid,sha256=source_digest(dict(sources[rid]))) for rid in sorted(ids)]
    digest=hashlib.sha256(json.dumps([replacement_id,source_digest(dict(sources[replacement_id])),
                 entries,effective],separators=(",",":")).encode()).hexdigest()
    return digest,entries


def replacement_options(store, report):
    """Only offer retirement for a candidate already active on all accounts."""
    if not report or not report.get("verified"):
        return
    policy=load_policy()
    accounts=sorted(policy["accounts"])
    active={aid:{r["id"]:r for r in _active_rules(store,aid,policy)[1]}
            for aid in accounts}
    common=set.intersection(*(set(x) for x in active.values()))
    identities={}
    for rid in sorted(common):
        keys={candidate_signature(r["kind"],r.get("field","All raw headers"),r["pattern"])
              for r in (active[aid][rid] for aid in accounts)}
        if len(keys)==1: identities.setdefault(keys.pop(),rid)
    for row in choices(report):
        row.pop("replacement",None)
        rid=identities.get(candidate_signature(row["kind"],row["field"],row["value"]))
        old=sorted((set(row["replacement_ids"]) & common)-{rid})
        if rid is None or not old or row["unknown"]:
            continue
        # The evaluated report must still describe these effective sources.
        expected=report.get("active_fingerprints",{})
        if any(expected.get(str(i))!=fingerprint(active[aid][i])
               for aid in accounts for i in old+[rid]):
            continue
        digest,_=snapshot(store,rid,old,accounts,policy=policy,active=active)
        row["replacement"]=dict(id=rid,ids=old,snapshot=digest)


def ready_plan(store, report):
    """Only mutually disjoint, fully active recommended replacement blocks."""
    groups=[]
    if not report or not report.get("verified"):return groups,""
    plan=consolidation_plan(report)
    accounts=sorted(load_policy()["accounts"])
    for item in plan["items"]:
        candidate=item["candidate"].get("replacement")
        if not candidate or candidate["id"]!=item["keep_id"]:
            continue
        ids=item["retire_ids"]
        if not set(ids)<=set(candidate["ids"]):continue
        digest,entries=snapshot(store,candidate["id"],ids,accounts)
        groups.append(dict(id=candidate["id"],snapshot=digest,ids=ids,entries=entries))
    if sum(len(g["ids"]) for g in groups)>MAX_RULES_BULK:
        return [],""
    revision=hashlib.sha256(json.dumps(groups,separators=(",",":")).encode()).hexdigest()
    return groups,revision


def retire_all(store, groups, entries, accounts):
    """Validate every replacement before one protected bulk-disable action."""
    from .control import _validate_replacement_groups
    _validate_replacement_groups({"replacements":groups,"entries":entries})
    by_id={e["id"]:e for e in entries}
    for group in groups:
        actual,verified=snapshot(store,group["id"],group["ids"],accounts)
        if actual!=group["snapshot"] or verified!=[by_id[i] for i in sorted(group["ids"])]:
            raise RuleManagementError("Replacement or existing rule changed")
    result=apply_root_bulk_rule_state(store,entries,accounts,False)
    policy=load_policy()
    keep={g["id"] for g in groups}
    for aid in accounts:
        active={r["id"] for r in _active_rules(store,aid,policy)[1]}
        if not keep<=active or active.intersection(by_id):
            raise RuleManagementError("Replacement state not confirmed; review Rules")
    return result+"; all replacement rules remain active"


def retire(store, replacement_id, entries, accounts, expected):
    """Root rechecks current protection before disabling; never erases rules."""
    ids=[e["id"] for e in entries]
    actual,verified=snapshot(store,replacement_id,ids,accounts)
    if actual!=expected or verified!=entries:
        raise RuleManagementError("Replacement or existing rule changed")
    result=apply_root_bulk_rule_state(store,entries,accounts,False)
    policy=load_policy()
    for aid in accounts:
        active={r["id"] for r in _active_rules(store,aid,policy)[1]}
        if replacement_id not in active or active.intersection(ids):
            raise RuleManagementError("Replacement state not confirmed; review Rules")
    return result+"; replacement remains active"
