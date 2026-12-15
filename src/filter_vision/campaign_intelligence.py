"""Bounded campaign evidence and sample-only replacement plans.

No rule activation, remote URL retrieval, or mailbox writes. Body-only
conditions are unknown on header-only/partial samples.
"""
from collections import defaultdict
from hashlib import sha256
import re

from .analysis import validate_rule, suggestions, inspect_eml, candidate_signature
from .domain_family import parent_domain
from .live_matching import matches, MatchError, needs_body, prepare_header
from .legacy_fingerprints import _field_is_eligible, _tokens, noise_value, recipient_identities, mailbox_identities
from .header_observations import _unfold_fields

MAX_SAMPLES = 180
MAX_CANDIDATES = 480
MAX_MASKS = 12000
PREFERENCE = {"header_exact": 0, "header_contains": 1, "sender_exact": 2,
              "sender_domain": 3, "sender_domain_family": 4,
              "raw_header_contains": 5, "custom_raw_header": 6,
              "subject_exact": 7, "click_destination": 8}


def identity(kind, field, value):
    return candidate_signature(kind,field,value)


def replay(kind, field, value, samples):
    rule = dict(kind=kind, field=field, pattern=value)
    hit, unknown = set(), set()
    for i, sample in enumerate(samples):
        mime = sample.get("mime")
        try:
            if needs_body(rule) and mime is None:
                unknown.add(i)
                continue
            # Cached output from the same bounded MIME parser as the live matcher.
            if kind == "click_destination" and "_hosts" in sample:
                matched = value.casefold() in sample["_hosts"]
            elif kind in {"legacy_raw_header", "raw_header_contains", "custom_raw_header"} and "_raw_lower" in sample:
                matched = value.lower() in sample["_raw_lower"]
            else:
                matched = matches(rule, sample["header"], mime, parsed_header=sample.get("_parsed_header"), click_hosts=sample.get("_hosts"))
            if matched:
                hit.add(i)
        except (MatchError, ValueError, TypeError, RecursionError):
            unknown.add(i)
    return hit, unknown


def plan(rows, target, *, body=False):
    """Exact minimum over bounded candidate masks, otherwise explicit greedy."""
    masks = {}
    for row in rows:
        if not body and row["kind"] == "click_destination":
            continue
        mask = sum(1 << i for i in row["indices"] if i in target)
        if not mask:
            continue
        key = (PREFERENCE[row["kind"]], row["token"])
        if mask not in masks or key < masks[mask][0]:
            masks[mask] = (key, row)
    ordered = sorted(masks.items(), key=lambda x: (-x[0].bit_count(), x[1][0]))
    goal = 0
    for mask, _ in ordered:
        goal |= mask
    states = {0: ()}
    exact = True
    for j, (mask, _) in enumerate(ordered):
        for old, path in list(states.items()):
            new = old | mask
            if new not in states or len(path)+1 < len(states[new]):
                states[new] = path+(j,)
                if len(states) > MAX_MASKS:
                    exact = False
                    break
        if not exact:
            break
    if exact:
        selected = states[goal]
    else:
        remaining, selected = goal, []
        while remaining:
            j = max(range(len(ordered)), key=lambda i: ((ordered[i][0] & remaining).bit_count(), -i))
            selected.append(j)
            remaining &= ~ordered[j][0]
    items=[ordered[j][1][1] for j in selected]
    uncertain=set().union(*(set(r.get("unknown_indices",[])) for r in items)) if items else set()
    return dict(exact=exact, count=goal.bit_count(), total=len(target),
                unknown=sum(bool(not goal & (1<<i)) for i in uncertain & target),
                items=items)


def report(samples, active=None, known=(), *, extra=(), extract_fragments=True, recipients=()):
    if not 1 <= len(samples) <= MAX_SAMPLES:
        raise ValueError("Campaign sample limit")
    recipients=recipient_identities(samples, recipients)
    # Only report locally-derived bounded values, not raw bytes.
    parsed = [inspect_eml("sample.eml", s.get("mime") or s["header"]+b"\r\n\r\n") for s in samples]
    samples = [dict(s, _hosts=set(x["click_hosts"]), _raw_lower=s["header"].decode("utf-8","replace").lower(),
                    _parsed_header=prepare_header(s["header"]))
               for s,x in zip(samples,parsed)]
    candidates = {}
    support_count = defaultdict(set)
    def add(kind, field, val, indices=()):
        if noise_value(val,recipients):return
        try:
            val = validate_rule(kind, field, val)
        except (ValueError, TypeError):
            return
        key = identity(kind, field, val)
        candidates.setdefault(key, (kind, field, val))
        support_count[key].update(indices)
    # Direct independent extraction; the older selected-message generator
    # supplies additional narrow literals, not the final coverage counts.
    for i,x in enumerate(parsed):
        sender = x["sender"]
        if "@" in sender:
            domain = sender.rsplit("@", 1)[-1]
            add("sender_exact", "From", sender, [i])
            add("sender_domain", "From", domain, [i])
            root = parent_domain(domain)
            if root:
                add("sender_domain_family", "From", root, [i])
        add("subject_exact", "Subject", x["subject"], [i])
        for host in x["click_hosts"]:
            add("click_destination", "HTML click destination", host, [i])
    if extract_fragments:
        for start in range(0, len(parsed), 20):
            for x in suggestions(parsed[start:start+20]):
                if x.get("can_save"):
                    add(x["kind"], x["field"], x["value"], [start+i for i in x["sample_ids"]])
    for kind,field,value,indices in extra:
        add(kind,field,value,indices)
    # Across batch boundaries: repeated uncommon literal fragments.
    support = defaultdict(set)
    for i,s in enumerate(samples if extract_fragments else []):
        for field, val in _unfold_fields(s["header"]):
            if _field_is_eligible(field):
                for token in sorted(_tokens(val),key=lambda t:(-len(t),t))[:40]:
                    support[token].add(i)
    for token, idx in sorted(support.items(), key=lambda x: (-len(x[1]), -len(x[0]), x[0]))[:160]:
        if len(idx)>1:
            add("raw_header_contains", "All raw headers", token, idx)
    original = defaultdict(set)
    unknown_original = defaultdict(set)
    if active is not None:
        for i,s in enumerate(samples):
            for r in active.get(s["account_id"], []):
                # Immutable imported legacy entries do not carry a field column.
                field = r.get("field", "All raw headers" if r["kind"]=="legacy_raw_header" else "")
                hit, unknown = replay(r["kind"], field, r["pattern"], [s])
                if hit: original[r["id"]].add(i)
                if unknown: unknown_original[r["id"]].add(i)
    # Scope is evaluated for original rules. New conditions are deliberately
    # unscoped hypotheses; a replacement must subsequently review account scope.
    covered = set().union(*original.values()) if original else set()
    uncertain_original=set().union(*unknown_original.values()) if unknown_original else set()
    rows = []
    ranked = sorted(candidates.items(), key=lambda kv:(-len(support_count[kv[0]]), PREFERENCE[kv[1][0]], kv[0]))
    for key,(kind, field, val) in ranked[:MAX_CANDIDATES]:
        hit, unknown = replay(kind,field,val,samples)
        if not hit: continue
        ids = sorted(rid for rid, indices in original.items() if hit & indices)
        replace = [rid for rid in ids if original[rid] <= hit and not unknown_original[rid]]
        baseline = set().union(*(original[rid] for rid in replace)) if replace else set()
        domains = {parsed[i]["sender"].rsplit("@",1)[-1] for i in hit if parsed[i]["sender"]}
        rows.append(dict(kind=kind,field=field,value=val,indices=sorted(hit),
                         current=sum(samples[i].get("source","current")=="current" for i in hit),
                         archived=sum(samples[i].get("source")=="archived" for i in hit),
                         retained=sum(samples[i].get("source")=="retained_unmatched" for i in hit),
                         missed_by_rule=[dict(id=rid,count=len(original[rid]-hit),unknown=len(unknown_original[rid])) for rid in ids],
                         unknown=len(unknown),unknown_indices=sorted(unknown),count=len(hit),rules=ids,
                         replacement_ids=replace,additional=len(hit-baseline) if replace else None,
                         domains=len(domains),new_hits=len(hit-covered-uncertain_original) if active is not None else None,
                         saved=key in known,
                         token=sha256(repr(key).encode()).hexdigest()))
    rows.sort(key=lambda r: (-len(r["replacement_ids"]),-len(r["rules"]),-r["domains"],
                             -r["count"],PREFERENCE[r["kind"]],r["token"]))
    groups = defaultdict(list)
    for row in rows:
        groups[(tuple(row["indices"]),tuple(row["unknown_indices"]))].append(row)
    # Descriptive, non-executable templates. No generic provider-only clustering.
    patterns = defaultdict(set)
    for i,x in enumerate(parsed):
        subject = re.sub(r"\b(?:[a-f0-9]{12,}|\d+)\b","<id>",x["subject"].casefold())
        subject = re.sub(r"\s+"," ",subject).strip()
        if len(subject)>=10 and not noise_value(subject,recipients): patterns[("Subject template",subject)].add(i)
        local = x["sender"].split("@")[0]
        if len(local)>=4 and not noise_value(x["sender"],recipients):
            patterns[("Sender local pattern",re.sub(r"\d+","<id>",local))].add(i)
        for host in x["click_hosts"]:
            if not noise_value(host,recipients):patterns[("HTML link host",host)].add(i)
    for token, idx in support.items():
        if len(idx)>=2 and not noise_value(token,recipients): patterns[("Uncommon header fragment",token)].update(idx)
    clusters = []
    # Two independent signal families required; avoid chaining weak edges.
    repeated = sorted(((k,v) for k,v in patterns.items() if len(v)>=2),
                      key=lambda kv:(-len(kv[1]),kv[0]))[:160]
    for (a,ai) in repeated:
        for (b,bi) in repeated:
            if a[0]>=b[0]:continue
            both=ai&bi
            if len(both)<2:continue
            clusters.append(dict(signals=[a,b],count=len(both),indices=sorted(both)))
    clusters.sort(key=lambda x:(-x["count"],x["signals"]))
    combinations = []
    # Preserve different fields within identical masks. AND can reduce
    # future false positives even when sampled coverage is identical.
    shared=[]
    for group in groups.values():
        fields=set()
        for row in group:
            if row["field"] in fields or row["unknown"]:continue
            fields.add(row["field"]);shared.append(row)
    shared=sorted(shared,key=lambda r:(r["count"]<2,-len(r["rules"]),-r["count"],PREFERENCE[r["kind"]],r["token"]))[:48]
    for i,a in enumerate(shared):
        for b in shared[i+1:]:
            aa, bb = set(a["indices"]), set(b["indices"])
            intersection = aa & bb
            if a["field"] != b["field"] and len(intersection)>=2:
                combinations.append(dict(operator="AND", conditions=[a,b], count=len(intersection)))
            if aa-bb and bb-aa:
                combinations.append(dict(operator="OR", conditions=[a,b], count=len(aa|bb)))
    combinations.sort(key=lambda x:(-x["count"],x["operator"]))
    import json
    valid_combinations=[]
    operator_counts=defaultdict(int)
    for combo in combinations:
        if operator_counts[combo["operator"]]>=12:continue
        val=json.dumps([dict(kind=r["kind"],field=r["field"],pattern=r["value"])
                        for r in combo["conditions"]],separators=(",",":"))
        try:
            val=validate_rule("combined",combo["operator"],val)
        except ValueError:continue
        key=identity("combined",combo["operator"],val)
        hit,unknown=replay("combined",combo["operator"],val,samples)
        if unknown or len(hit)!=combo["count"]:continue
        replacement_ids=sorted(rid for rid,idx in original.items()
                               if idx and idx<=hit and not unknown_original[rid])
        combo["candidate"]=dict(kind="combined",field=combo["operator"],value=val,
                                token=sha256(repr(key).encode()).hexdigest(),saved=key in known,
                                replacement_ids=replacement_ids,unknown=len(unknown),
                                indices=sorted(hit),count=len(hit))
        valid_combinations.append(combo)
        operator_counts[combo["operator"]]+=1
        if len(valid_combinations)>=24:break
    combinations=valid_combinations
    target=set(range(len(samples)))
    new_target=target-covered-uncertain_original if active is not None else target
    new_rows=[row for row in rows if not row["saved"]]
    from .consolidation_actions import fingerprint
    active_fingerprints={str(r["id"]):fingerprint(r) for rules in (active or {}).values() for r in rules}
    common_ids=set.intersection(*(set(r["id"] for r in rules) for rules in active.values())) if active else set()
    active_keys={}
    for rid in sorted(common_ids):
        keys={identity(r["kind"],r.get("field","All raw headers"),r["pattern"])
              for rules in active.values() for r in rules if r["id"]==rid}
        if len(keys)==1:
            active_keys.setdefault(sha256(repr(keys.pop()).encode()).hexdigest(),rid)
    return dict(active_fingerprints=active_fingerprints,active_keys=active_keys,
                common_ids=sorted(common_ids),original_hits={rid:sorted(idx) for rid,idx in original.items()},
                uncertain_indices=sorted(uncertain_original),total=len(samples),complete=sum(s.get("mime") is not None for s in samples),
                verified=active is not None,existing=len(original),covered=len(covered),
                original_unknown=len(uncertain_original),
                uncovered_unknown=len(uncertain_original-covered),
                rows=rows,groups=list(groups.values()),truncated=len(candidates)>MAX_CANDIDATES,
                bridges=[r for r in rows if len(r["rules"])>=2],
                header_plan=plan(rows,target),mime_plan=plan(rows,target,body=True),
                new_plan=plan(new_rows,new_target,body=True),
                clusters=clusters[:40],cluster_total=len(clusters),
                combinations=combinations[:24],
                cluster_limited=sum(len(v)>=2 for v in patterns.values())>len(repeated),
                samples=[dict(sender=x["sender"][:150],subject=x["subject"][:160],source=s.get("source","current")) for x,s in zip(parsed,samples)])


def archive_report(store):
    """Recent complete MIME and partial headers, only confirmed deletions."""
    from .message_archive import _folder, _lock, _listing, _unlock, MAX_REPORT_BYTES
    from .archive_browse import _decode
    from .header_discovery import _active_policy
    root = _folder(store, create=False)
    with store.db() as c:
        known = {identity(x["kind"],x["field"],x["pattern"])
                 for x in c.execute("SELECT kind,field,pattern FROM rules")}
    samples, spent = [], 0
    fd = _lock(root, exclusive=False) if root is not None else None
    try:
        entries = _listing(root) if root is not None else []
        for _,path,size in reversed(entries):
            if len(samples)>=20 or spent+size>MAX_REPORT_BYTES: break
            spent += size
            x = _decode(store,path,size)
            with store.db() as c:
                status = c.execute("SELECT state FROM message_actions WHERE id=?",(x["action_id"],)).fetchone()
            if status is None or status[0] != "deleted": continue
            samples.append(dict(header=x["header_bytes"],
                                mime=x["message_bytes"] if x["complete"] else None,
                                account_id=x["account_id"],source="archived"))
    finally:
        if fd is not None: _unlock(fd)
    from .junk_evidence import recent
    retained, retention_stats = recent(store,limit=20)
    # Do not count a retained header a second time after it was archived
    # by a subsequent confirmed deletion.
    seen = {(s["account_id"],sha256(s["header"]).digest()) for s in samples}
    for s in retained:
        key = (s["account_id"],sha256(s["header"]).digest())
        if key not in seen:
            samples.append(s);seen.add(key)
    if not samples: return None
    # A replacement must be eligible across every approved account, even
    # when the bounded archive happens to contain only one account's mail.
    with store.db() as c:
        account_ids={r[0] for r in c.execute("SELECT id FROM accounts")}
    verified, active = _active_policy(store,sorted(account_ids | {s["account_id"] for s in samples}))
    result = report(samples, active if verified else None, known, recipients=mailbox_identities(store))
    result["archive_count"] = len(entries)
    result["retained_count"] = sum(s.get("source")=="retained_unmatched" for s in samples)
    result["retention_stats"] = retention_stats
    from collections import Counter
    import json
    lifetime = Counter()
    with store.db() as c:
        for row in c.execute("SELECT rule_ids FROM message_actions WHERE state='deleted' ORDER BY id DESC LIMIT 10000"):
            try:
                ids=json.loads(row[0])
                if not isinstance(ids,list):continue
                lifetime.update(set(i for i in ids if type(i) is int and i>0))
            except (TypeError,ValueError,RecursionError):
                continue
    result["lifetime"] = [{"id":rid,"count":count} for rid,count in lifetime.most_common(100)]
    result["lifetime_limit"] = 10000
    return result
