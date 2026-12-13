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


def unsaved_revision(report):
    tokens=sorted(r["token"] for r in choices(report) if not r["saved"])
    return hashlib.sha256(json.dumps(tokens,separators=(",",":")).encode()).hexdigest()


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
        rid=identities.get(candidate_signature(row["kind"],row["field"],row["value"]))
        old=sorted((set(row["replacement_ids"]) & common)-{rid})
        if rid is None or not old or row["unknown"]:
            continue
        # The evaluated report must still describe these effective sources.
        expected=report.get("active_fingerprints",{})
        if any(expected.get(str(i))!=fingerprint(active[aid][i])
               for aid in accounts for i in old):
            continue
        digest,_=snapshot(store,rid,old,accounts,policy=policy,active=active)
        row["replacement"]=dict(id=rid,ids=old,snapshot=digest)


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
