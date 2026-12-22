"""本地检查点：保存工程原始字节和任务，不用目录时间推测基线。"""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import sqlite3
import stat
import tempfile

from .nets import unique_object


EXTENSIONS = {".eprj3", ".esch2", ".epcb2", ".ecfg", ".evar"}
SCHEMA = """
CREATE TABLE objects (digest TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE revisions (id INTEGER PRIMARY KEY, token TEXT UNIQUE NOT NULL, record TEXT NOT NULL);
PRAGMA application_id=1179664962;
PRAGMA user_version=1;
"""


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(value):
    return sha256(canonical(value).encode()).hexdigest()


def native_files(folder):
    for path in sorted(folder.iterdir()):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("工程副本不接受符号链接或目录联接")
        if stat.S_ISDIR(info.st_mode):
            yield from native_files(path)
        elif path.suffix.lower() in EXTENSIONS:
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("原生工程包含非常规文件")
            yield path


def snapshot(root, dest=None, db=None):
    files = {}
    for path in native_files(root):
        key = path.relative_to(root).as_posix()
        data = path.read_bytes()
        h = sha256(data).hexdigest()
        files[key] = h
        if dest is not None:
            copy = dest / key
            copy.parent.mkdir(parents=True, exist_ok=True)
            with copy.open("xb") as f:
                f.write(data)
        if db is not None:
            db.execute("INSERT OR IGNORE INTO objects VALUES (?, ?)", (h, data))
    return files


def validate(root, files):
    entries = [f for f in files if f.lower().endswith(".eprj3")]
    if len(entries) != 1 or "/" in entries[0]:
        raise ValueError("要求工程根目录恰有一个 .eprj3 入口")
    data = (root / entries[0]).read_bytes()
    if sha256(data).hexdigest() != files[entries[0]]:
        raise ValueError("工程入口已发生变化")
    doc = json.loads(data, object_pairs_hook=unique_object)
    if doc.get("format") != "folder":
        raise ValueError("只支持 folder 格式")
    profile = doc["profile"]
    if len(profile["pcbs"]) != 1 or not profile["sheets"] or profile.get("panels"):
        raise ValueError("仅支持含原理图、单 PCB 且无拼板的工程")
    for section, ext in (("pcbs", ".epcb2"), ("sheets", ".esch2")):
        if len(profile[section]) != sum(f.lower().endswith(ext) for f in files):
            raise ValueError(f"入口与 {ext} 文件数不一致")
    return doc["name"]


def open_state(path, write=False):
    uri = path.resolve(strict=True).as_uri() + ("?mode=rw" if write else "?mode=ro")
    db = sqlite3.connect(uri, uri=True, timeout=3)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        if (db.execute("PRAGMA application_id").fetchone()[0] != 1179664962 or
                db.execute("PRAGMA user_version").fetchone()[0] != 1):
            raise ValueError("不是支持的 ForgePCB 检查点")
        return db
    except Exception:
        db.close()
        raise


def revision(db, token=None):
    if token is not None:
        row = db.execute("SELECT token, record FROM revisions WHERE token=?", (token,)).fetchone()
    else:
        row = db.execute("SELECT token, record FROM revisions ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        raise ValueError("未找到指定检查点")
    doc = json.loads(row[1], object_pairs_hook=unique_object)
    if digest(doc) != row[0] or digest(doc["files"]) != doc["fingerprint"]:
        raise ValueError("检查点清单已损坏")
    return {"revision": row[0], **doc}


def card(record):
    return {k: v for k, v in record.items() if k != "files"} | {"file_count": len(record["files"])}


def _object_data(db, h, key=None):
    row = db.execute("SELECT data FROM objects WHERE digest=?", (h,)).fetchone()
    if not row or type(row[0]) is not bytes or sha256(row[0]).hexdigest() != h:
        raise ValueError("工程内容损坏" if key is None else f"工程内容损坏：{key}")
    return row[0]


def _verify_objects(db, files, checked):
    for h in files.values():
        if h not in checked:
            _object_data(db, h)
            checked.add(h)


def save(db, root, task, parent=None, expected=None):
    if not task.strip() or len(task) > 500:
        raise ValueError("任务描述应为 1–500 字符")
    with db:
        db.execute("BEGIN IMMEDIATE")
        checked = set()
        if parent is not None:
            previous = revision(db)
            if previous["revision"] != parent:
                raise ValueError("已有新检查点，重新运行 resume")
            # 必须先验回退点，防止快照重新插入丢失的父版对象。
            _verify_objects(db, previous["files"], checked)
        files = snapshot(root, db=db)
        fingerprint = digest(files)
        if expected is not None and fingerprint != expected:
            raise ValueError("工程与已检查的指纹不一致，拒绝更新基线")
        # 去重也可能复用父版以外的历史对象，不能只检查当前磁盘。
        _verify_objects(db, files, checked)
        name = validate(root, files)
        if files != snapshot(root):
            raise ValueError("读取过程中工程发生变化")
        entry = dict(name=name, task=task, parent=parent, fingerprint=fingerprint, files=files,
                     created=datetime.now(timezone.utc).isoformat())
        db.execute("INSERT INTO revisions(token, record) VALUES (?, ?)", (digest(entry), canonical(entry)))
        return card(revision(db))


@contextmanager
def new_database(state):
    if state.exists() or state.is_symlink():
        raise FileExistsError("目标数据库已存在")
    state.parent.mkdir(parents=True, exist_ok=True)
    # 同卷发布，目标存在时硬链接失败，不覆盖任何同名文件。
    with tempfile.TemporaryDirectory(dir=state.parent) as tmp:
        draft = Path(tmp) / "state.db"
        with closing(sqlite3.connect(draft)) as db:
            yield db
        os.link(draft, state)


def init(root, state, task):
    if state.resolve().is_relative_to(root.resolve()):
        raise ValueError("检查点必须位于原工程外")
    with new_database(state) as db:
        db.executescript(SCHEMA)
        result = save(db, root, task)
    return result


def resume(root, state, limit=5):
    with closing(open_state(state)) as db:
        db.execute("BEGIN")
        saved = revision(db)
        _verify_objects(db, saved["files"], set())
    old, current = saved["files"], snapshot(root)
    delta = sorted(k for k in old.keys() | current.keys() if old.get(k) != current.get(k))
    return card(saved) | {"status": "STALE" if delta else "CURRENT",
                           "observed": digest(current), "changed_count": len(delta),
                           "changed": delta[:limit]}


def restore(state, out, token=None):
    if out.exists() or out.is_symlink():
        raise ValueError("恢复目录已存在")
    with closing(open_state(state)) as db:
        saved = revision(db, token)
        out.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
            staging = Path(tmp) / "project"
            for key, h in saved["files"].items():
                parts = key.split("/")
                if (PureWindowsPath(key).suffix.lower() not in EXTENSIONS or "\\" in key or ":" in key
                        or any(p in ("", ".", "..") or p.rstrip(" .") != p or
                               PureWindowsPath(p).is_reserved() for p in parts)):
                    raise ValueError("检查点包含非法相对路径")
                data = _object_data(db, h, key)
                target = staging.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as f:
                    f.write(data)
            validate(staging, saved["files"])
            if snapshot(staging) != saved["files"]:
                raise ValueError("恢复校验失败")
            staging.rename(out)
    return card(saved)
