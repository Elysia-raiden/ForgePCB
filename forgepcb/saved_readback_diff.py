"""Read-only page declaration changes within a live adjacent saved pair."""

from hashlib import sha256
import json

from . import client_netlists, native_files as nf, nets, project_host, saved_readback_alignment as alignment
from .value_change import _number


def _line(declaration, cut):
    """Read the exact authorized declaration bytes at its validated locator."""
    source = declaration["source"]
    f = source["file"]
    if f != cut.files.pages[0].relative_to(cut.files.entry.parent).as_posix():
        raise ValueError("page source mismatch")
    raw = project_host._bytes(cut.files.entry.parent, f, cut.stamps[f])
    if sha256(raw).hexdigest() != source["sha256"]:
        raise ValueError("page source drift")
    line, rid = source["line"], source["record_id"]
    form = declaration.get("representation", "EXTERNAL")
    if declaration["state"] == "NO_ROW":
        if form != "EXTERNAL" or line is not None or rid is not None or declaration["literal"] is not None:
            raise ValueError("invalid absence")
        return None, None
    if type(line) is not int or line < 1:
        raise ValueError("missing declaration location")
    original = raw.splitlines(keepends=True)[line-1]
    header, body = original.rstrip(b"\r\n").split(b"||", 1)
    if not body.endswith(b"|"):
        raise ValueError("invalid row frame")
    options = dict(object_pairs_hook=nets.unique_object, parse_int=_number, parse_float=_number,
                   parse_constant=client_netlists._invalid)
    h, b = json.loads(header, **options), json.loads(body[:-1], **options)
    if h["id"] != rid:
        raise ValueError("declared record changed")
    if form == "INLINE" and h["type"] == "COMPONENT" and rid == declaration["local_id"]:
        fields, key = b.get("attrs", {}), "Value"
    elif form == "EXTERNAL" and h["type"] == "ATTR" and (b["parentId"],b["key"]) == (declaration["local_id"],"Value"):
        fields, key = b, "value"
    else:
        raise ValueError("declared source owner changed")
    if type(fields) is not dict:
        raise ValueError("invalid declaration fields")
    value = fields.get(key)
    if value is not None and (type(value) is not str or value != "" and not nf._label(value)):
        raise ValueError("invalid saved literal")
    typed = client_netlists._value({"Value": value} if key in fields else {})
    if (typed["state"], typed.get("text")) != (declaration["state"], declaration["literal"]):
        raise ValueError("declaration no longer matches source")
    # Typed metadata (including exact numeric spellings) is compared in
    # memory. Only the exact record digest is returned with its locator.
    fields.pop(key, None)
    return sha256(original).hexdigest(), (h, b)


def _side(view, cut):
    declaration = view["page_value"]
    if declaration is None:
        return None, None
    digest, metadata = _line(declaration, cut)
    original = dict(declaration, source=dict(declaration["source"], record_sha256=digest))
    return original, metadata


def _changes(before, after, before_meta, after_meta):
    if before is None or after is None:
        return {"kind": "UNVERIFIED", "reason": "page_evidence_missing"}
    identity = ("project", "persistent_id", "uid", "document", "local_id")
    if any(before[k] != after[k] for k in identity):
        return {"kind": "IDENTITY_CHANGED"}
    x, y = before["source"], after["source"]
    value = (before["state"], before["literal"]) != (after["state"], after["literal"])
    metadata = (before.get("representation", "EXTERNAL"), x["record_id"], before_meta) != (
                after.get("representation", "EXTERNAL"), y["record_id"], after_meta)
    moved = (x["file"], x["line"]) != (y["file"], y["line"])
    record = metadata or (not value and x["record_sha256"] != y["record_sha256"])
    return dict(kind=("RECORD_CHANGED" if record else "VALUE_CHANGED" if value else
                      "LOCATION_ONLY" if moved else "UNCHANGED"),
                value_changed=value, record_changed=record, location_changed=moved)


def _review(answer, declared_roles, cuts):
    rows = []
    for member in answer["members"]:
        key = member["persistent_id"]
        left, left_meta = _side(member["evidence"]["before"], cuts[0])
        right, right_meta = _side(member["evidence"]["after"], cuts[1])
        rows.append(dict(persistent_id=key, declared_role=declared_roles.get(key),
                         before=left, after=right, change=_changes(left,right,left_meta,right_meta)))
    target = [r for r in rows if r["declared_role"] == "target"]
    guards = [r["change"] for r in rows if r["declared_role"] == "protected"]
    roster = len(target) == 1 and bool(guards) and len(rows) == len(guards) + 1
    covered = [r for r in guards if r["kind"] not in ("UNVERIFIED", "IDENTITY_CHANGED")]
    complete = roster and len(guards) == len(covered)
    return dict(status="REFERENCE_ONLY", scope="adjacent_saved_page_value_review", objects=rows,
                protected=dict(coverage="COMPLETE" if complete else "UNVERIFIED",
                               declared_members=len(guards) if roster else None, reviewed_members=len(covered),
                               value_changed=any(c["value_changed"] for c in covered) if complete else None,
                               record_changed=any(c["record_changed"] for c in covered) if complete else None,
                               location_changed=any(c["location_changed"] for c in covered) if complete else None),
                plan=answer["plan"], page_issue=answer["page_issue"], pose_issues=answer["pose_issues"],
                effective_value="UNVERIFIED", engineering_approval=False,
                authorizes_write=False, authorizes_dispatch=False)


def bind(previous, host, *, current, operation=None):
    """Use the live alignment holder, never a caller-supplied comparison report."""
    return alignment._bind(previous, host, current=current, operation=operation, review=_review)
