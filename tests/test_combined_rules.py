import json
import pytest
from filter_vision.analysis import validate_rule
from filter_vision.live_matching import matches, needs_body, MatchError
from filter_vision.live import _scan_live, LiveSafetyError
from filter_vision.rule_activation import apply_approval, active_rules, source_digest, ActivationError
from test_rule_activation import approved_fixture
from test_live import LiveIMAP


def combined(operator, *conditions):
    value=json.dumps([dict(kind=k,field=f,pattern=v) for k,f,v in conditions])
    return dict(id=24,kind="combined",field=operator,pattern=validate_rule("combined",operator,value))


SUB=("subject_exact","Subject","Campaign special")
LINK=("click_destination","HTML click destination","promo.example.com")
RAW=("custom_raw_header","All raw headers","X-Campaign: Unique-77")


def test_typed_logic_body_fail_closed_and_canonicalization():
    header=b"Subject: Campaign special\r\nContent-Type: text/html"
    good=header+b'\r\n\r\n<a href="https://promo.example.com/">Offer</a>'
    other=header+b'\r\n\r\n<a href="https://other.example.com/">Offer</a>'
    a=combined("AND",SUB,LINK)
    o=combined("OR",SUB,LINK)
    assert needs_body(a) and needs_body(o)
    assert matches(a,header,good) and not matches(a,header,other)
    assert matches(o,header,other)
    assert not matches(a,header) and not matches(o,header)
    assert combined("AND",LINK,SUB)["pattern"]==a["pattern"]
    assert not matches(combined("AND",SUB,RAW),header)
    with pytest.raises(ValueError):combined("OR",SUB,SUB)
    with pytest.raises(ValueError):combined("AND",SUB,("combined","AND","[]"))
    with pytest.raises(ValueError):combined("XOR",SUB,LINK)
    with pytest.raises(MatchError):matches(dict(a,pattern="[]"),header,good)


def test_root_approval_digest_and_scope_for_combined(approved_fixture):
    store,policy,path=approved_fixture
    rule=combined("AND",SUB,RAW)
    with store.db() as c:
        c.execute("UPDATE rules SET kind=?,field=?,pattern=? WHERE id=24",
                  (rule["kind"],rule["field"],rule["pattern"]))
    digest=source_digest(rule)
    apply_approval(store,"enable-rule",24,[1],digest,path=path,policy_loader=lambda:policy)
    assert active_rules(store,1,path=path)[0]["pattern"]==rule["pattern"]
    assert not active_rules(store,2,path=path)
    with store.db() as c:
        c.execute("UPDATE rules SET field=? WHERE id=24",("OR",))
        assert c.execute("SELECT COUNT(*) FROM rule_scopes").fetchone()[0]==44
    with pytest.raises(ActivationError):active_rules(store,1,path=path)


class CompositeIMAP(LiveIMAP):
    def __init__(self, change=False):
        super().__init__()
        self.change=change
        self.body_reads=0

    @staticmethod
    def _archived_mime():
        return (b"From: offer@example.invalid\r\nSubject: Campaign special\r\n"
                b"Content-Type: text/html\r\n\r\n"
                b'<a href="https://promo.example.com/">Offer</a>')

    def uid(self, command, *args):
        if command=="FETCH" and args[1]=="(BODY.PEEK[HEADER])":
            self.commands.append(command)
            if args[0]==b"3":
                return "OK",[(b"HEADER",b"Subject: Other subject\r\n")]
            return "OK",[(b"HEADER",b"Subject: Campaign special\r\n")]
        if command=="FETCH" and args[1].startswith("(BODY.PEEK[]<0.") and args[1]!="(BODY.PEEK[]<0.32768>)":
            self.commands.append(command)
            self.body_reads+=1
            body=self._archived_mime()
            if self.change and self.body_reads>=3:
                body=body.replace(b"Offer",b"Other")
            return "OK",[(b"complete",body)]
        return super().uid(command,*args)


def test_composite_worker_complete_mime_revalidation():
    rule=combined("AND",SUB,LINK)
    conn=CompositeIMAP()
    result=_scan_live(conn,1,[rule])
    assert result["deleted"]==1
    assert conn.body_reads==3
    assert conn.commands.count("STORE")==1 and conn.commands.count("EXPUNGE")==1
    changed=CompositeIMAP(change=True)
    with pytest.raises(LiveSafetyError,match="body changed"):
        _scan_live(changed,1,[rule])
    assert "STORE" not in changed.commands and "EXPUNGE" not in changed.commands
