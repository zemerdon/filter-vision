"""Encrypted retained unmatched-header evidence, separate from deleted archive.

Only called by an explicitly requested read-only Junk analysis. Does not
write mailbox flags, approve rules, or classify retained Junk as confirmed spam.
"""
from pathlib import Path
import base64
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
import time

from .message_archive import _lock, _unlock, ArchiveError, MIN_FREE_BYTES, MAX_HEADER_BYTES
from .analysis import inspect_eml

MAX_BYTES = 128 * 1024**2
MAX_ENTRIES = 2000
MAX_ENTRY = 512 * 1024
READ_LIMIT = 8 * 1024**2
NAME = re.compile(r"[0-9a-f]{64}\.fve")


def _root(store, create=False):
    root = Path(store.directory) / "unmatched-junk-evidence"
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    if not root.exists() and not root.is_symlink():
        return None
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ArchiveError("Unsafe unmatched evidence directory")
    return root


def _entries(root):
    result=[]
    for p in root.iterdir():
        if p.name==".archive.lock":continue
        st=p.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                or st.st_nlink!=1 or st.st_mode&0o077 or st.st_size>MAX_ENTRY):
            raise ArchiveError("Unsafe unmatched evidence entry")
        if re.fullmatch(r"\.tmp-[a-zA-Z0-9_]+",p.name):
            continue
        if not NAME.fullmatch(p.name) or not st.st_size:
            raise ArchiveError("Unknown unmatched evidence entry")
        result.append((st.st_mtime_ns,p,st.st_size))
        if len(result)>MAX_ENTRIES:
            raise ArchiveError("Unmatched evidence count exceeds cap")
    return sorted(result)


def retain(store, samples, active):
    """Persist only headers verified unmatched by all current scoped rules.

    Body rules cannot be decided from headers, so accounts with any active
    body matcher are skipped. Store failure never changes mailbox filtering.
    """
    from .live_matching import matches, MatchError, needs_body
    if active is None:
        return dict(added=0,skipped=len(samples),existing=0)
    if len(samples)>120:
        raise ArchiveError("Unmatched scan exceeds limit")
    candidates=[]
    skipped=0
    for s in samples:
        aid=s.get("account_id")
        header=s.get("header")
        if aid not in active or not isinstance(header,bytes) or not 0<len(header)<=MAX_HEADER_BYTES:
            skipped+=1;continue
        rules=active[aid]
        try:
            if any(needs_body(r) for r in rules):
                skipped+=1;continue
            if any(matches(r,header) for r in rules):continue
        except (MatchError,ValueError,TypeError,RecursionError):
            skipped+=1;continue
        candidates.append((aid,header))
    if not candidates:
        return dict(added=0,skipped=skipped,existing=0)
    root=_root(store,True)
    fd=_lock(root)
    added=existing=0
    try:
        entries=_entries(root)
        # Interrupted atomic writes are private ciphertext, but must not
        # accumulate outside the rolling limit. _entries validates them.
        for leftover in root.glob(".tmp-*"):
            leftover.unlink()
        used=sum(x[2] for x in entries)
        key=store.activity_key_path.read_bytes()
        for aid,header in candidates:
            name=hmac.new(key,str(aid).encode()+b"\0"+header,hashlib.sha256).hexdigest()+".fve"
            path=root/name
            if path.exists():
                existing+=1;continue
            data=store.activity_cipher.encrypt(json.dumps(dict(schema=1,account_id=aid,
                captured=int(time.time()),header=base64.b64encode(header).decode())).encode())
            if len(data)>MAX_ENTRY:
                skipped+=1;continue
            space=os.statvfs(root)
            if space.f_bavail*space.f_frsize<len(data)+MIN_FREE_BYTES:
                raise ArchiveError("Insufficient disk reserve for unmatched evidence")
            out,tmp=tempfile.mkstemp(prefix=".tmp-",dir=root)
            try:
                with os.fdopen(out,"wb") as f:
                    f.write(data);f.flush();os.fsync(f.fileno())
                while entries and (used+len(data)>MAX_BYTES or len(entries)>=MAX_ENTRIES):
                    _,old,size=entries.pop(0);old.unlink();used-=size
                if used+len(data)>MAX_BYTES:raise ArchiveError("Unmatched evidence cap")
                os.replace(tmp,path)
                used+=len(data);entries.append((path.stat().st_mtime_ns,path,len(data)))
                added+=1
            finally:
                if os.path.exists(tmp):os.unlink(tmp)
        directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:_unlock(fd)
    return dict(added=added,skipped=skipped,existing=existing)


def recent(store, limit=20):
    if not 1<=limit<=60:raise ArchiveError("Unmatched sample limit")
    root=_root(store)
    if root is None:return [],dict(count=0,bytes=0,cap=MAX_BYTES)
    fd=_lock(root,exclusive=False)
    try:
        entries=_entries(root)
        samples=[];spent=0
        for _,p,size in reversed(entries):
            if len(samples)>=limit or spent+size>READ_LIMIT:break
            spent+=size
            try:
                obj=json.loads(store.activity_cipher.decrypt(p.read_bytes()))
                header=base64.b64decode(obj["header"],validate=True)
                aid=obj["account_id"]
                if obj["schema"]!=1 or type(aid) is not int or aid not in (1,2) or not 0<len(header)<=MAX_HEADER_BYTES:
                    raise ValueError()
            except Exception:
                raise ArchiveError("Unreadable unmatched evidence") from None
            samples.append(dict(header=header,mime=None,account_id=aid,
                                source="retained_unmatched",captured=obj["captured"]))
        return samples,dict(count=len(entries),bytes=sum(x[2] for x in entries),cap=MAX_BYTES)
    finally:_unlock(fd)
