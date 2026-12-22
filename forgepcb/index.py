"""从双网表构建可丢弃的本地网络索引；任何命中都须匹配原文件散列。"""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3

from . import nets, project


def guard(evidence, root):
    if root is None:
        return {"binding": "OFFLINE" if evidence else "UNBOUND"}
    if not evidence:
        raise ValueError("网表不含输入指纹，不能验证现场；请重新导出")
    actual = project.digest(project.snapshot(root))
    if actual != evidence["fingerprint"]:
        return {"status": "STALE", "binding": "STALE", "observed": actual,
                "expected": evidence["fingerprint"]}
    return {"binding": "CURRENT", "fingerprint": actual, "editor": evidence["editor"]}


def populate(db, content, key):
    sch, pcb, evidence = nets.decode(content)
    db.execute("CREATE TABLE meta (digest TEXT PRIMARY KEY, fingerprint TEXT, editor TEXT, audit TEXT)")
    db.execute("CREATE TABLE pins (net TEXT, ref TEXT, pin TEXT, PRIMARY KEY(net, ref, pin)) WITHOUT ROWID")
    db.executemany("INSERT INTO pins VALUES(?,?,?)",
                   ((net, part.ref, pin) for part in sch.values()
                    for pin, net in part.pins.items() if net))
    info = evidence or {}
    audit = nets.check(sch, pcb, 0)["connectivity"]
    db.execute("INSERT INTO meta VALUES(?,?,?,?)",
               (key, info.get("fingerprint"), info.get("editor"), audit))
    db.execute("PRAGMA application_id=1179666776")
    db.execute("PRAGMA user_version=1")


def connect(cache: Path, content, key):
    if cache.suffix != ".forgeidx" or cache.is_symlink():
        raise ValueError("请使用独立的 .forgeidx 索引文件")
    if cache.exists():
        return sqlite3.connect(cache.resolve().as_uri() + "?mode=ro", uri=True), "HIT"
    cache.parent.mkdir(parents=True, exist_ok=True)
    with project.new_database(cache) as db:
        with db:
            populate(db, content, key)
    return sqlite3.connect(cache.resolve().as_uri() + "?mode=ro", uri=True), "BUILT"


def inspect(content, net, offset, limit, root=None, cache=None):
    if cache is None:
        sch, pcb, evidence = nets.decode(content)
        binding = guard(evidence, root)
        if binding.get("status") == "STALE":
            return binding
        items = sorted((part.ref, pin) for part in sch.values()
                       for pin, name in part.pins.items() if name != "" and name == net)
        total = len(items)
        sample = items[offset:offset+limit]
        audit = nets.check(sch, pcb, 0)["connectivity"]
        state = "OFF"
    else:
        if root and cache.resolve().is_relative_to(root.resolve()):
            raise ValueError("不能向输入工程写入索引")
        key = sha256(content).hexdigest()
        connection, state = connect(cache, content, key)
        with closing(connection) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            if (db.execute("PRAGMA application_id").fetchone()[0] != 1179666776 or
                    db.execute("PRAGMA user_version").fetchone()[0] != 1):
                raise ValueError("未识别的索引文件")
            meta = db.execute("SELECT fingerprint,editor,audit FROM meta WHERE digest=?", (key,)).fetchone()
            if not meta:
                raise ValueError("索引与当前网表不符，请指定新的索引文件")
            fingerprint, editor, audit = meta
            binding = guard(dict(fingerprint=fingerprint, editor=editor) if fingerprint else None, root)
            if binding.get("status") == "STALE":
                return binding
            total = db.execute("SELECT count(*) FROM pins WHERE net=?", (net,)).fetchone()[0]
            sample = db.execute("SELECT ref,pin FROM pins WHERE net=? ORDER BY ref,pin LIMIT ? OFFSET ?",
                                (net, limit, offset)).fetchall()
    if not total:
        raise ValueError("未找到指定网络")
    return dict(net=net, count=total, offset=offset, endpoints=sample,
                connectivity=audit, index=state, **binding)
