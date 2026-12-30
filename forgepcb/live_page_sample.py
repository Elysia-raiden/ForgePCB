"""Observed changes veto reuse. Equality never certifies continuity."""
from dataclasses import dataclass
from hashlib import sha256
import json
from .nets import unique_object


@dataclass(frozen=True, slots=True)
class PageSample:
    page: str
    target: str
    body_digest: str
    capture_digest: str


def _object(raw):
    obj = json.loads(raw, object_pairs_hook=unique_object)
    if type(obj) is not dict:
        raise ValueError("missing page object")
    return obj


def sample(source, *, page, target, text):
    if (type(source) is not bytes or not 0 < len(source) <= 12_000_000
            or any(type(x) is not str or not x.strip() for x in (page, target))
            or type(text) is not str):
        raise ValueError("invalid page sample")
    digest = sha256()
    seen = False
    rows = source.decode("utf-8").split("\n")
    for i, row in enumerate(rows):
        if i == len(rows) - 1 and not row:
            break
        header, sep, data = row.removesuffix("\r").partition("||")
        if not sep or not (data.endswith("|") or (i == len(rows)-1 and data.endswith("}"))):
            raise ValueError("incomplete page record")
        h = _object(header)
        payload = data.removesuffix("|")
        if not data.endswith("|"):
            _object(payload)
        kind = h.get("type")
        if not isinstance(kind, str) or "pend" in h or "revoke" in h:
            raise ValueError("unexpected page header")
        if i == 0:
            meta = _object(payload)
            if kind != "DOCHEAD" or meta.get("docType") != "SCH_PAGE" or meta.get("uuid") != page:
                raise ValueError("page mismatch")
            # Live serialization regenerates client as well as both times.
            meta.pop("client", None)
            meta.pop("version", None)
            meta.pop("updateTime", None)
            digest.update(json.dumps([h, meta], sort_keys=True, allow_nan=False).encode())
            continue
        if kind in ("DOCHEAD", "DELETE_DOC"):
            raise ValueError("ambiguous page")
        if h.get("id") == target:
            if seen or kind != "TEXT" or _object(payload).get("value") != text:
                raise ValueError("text mismatch")
            seen = True
        digest.update(b"\n")
        digest.update(row.encode())
    if not seen:
        raise ValueError("missing observed text")
    return PageSample(page, target, digest.hexdigest(), sha256(source).hexdigest())


def observed_change(baseline, subsequent):
    """True on any gap or difference. False means only no observed change."""
    if type(baseline) is not PageSample or type(subsequent) is not tuple or not subsequent:
        return True
    return any(type(s) is not PageSample or (s.page, s.target, s.body_digest) !=
               (baseline.page, baseline.target, baseline.body_digest) for s in subsequent)


@dataclass(frozen=True, slots=True)
class ReadScope:
    """Provided by the process owner, not derived from the CLI response."""
    session: str
    project: str
    schematic: str
    page: str
    tab: str
    target: str


def from_capture(raw, *, expected, session, capture_id):
    """Cross-check a pipe observation. Not proof of current focus or authorization."""
    if (type(expected) is not ReadScope or type(raw) is not bytes or not 0 < len(raw) <= 32_000_000
            or type(session) is not str or session != expected.session
            or any(type(x) is not str or not x.strip() for x in (
                capture_id, session, expected.project, expected.schematic,
                expected.page, expected.tab, expected.target))):
        raise ValueError("invalid capture scope")
    try:
        reply = _object(raw)
        v = reply["value"]
        item, doc = v["object"], v["documentSource"]
        page = v["page"]["fields"]
        if (reply["ok"] is not True or v["captureId"] != capture_id
                or v["project"]["fields"]["uuid"] != expected.project
                or page["uuid"] != expected.page or page["parentSchematicUuid"] != expected.schematic
                or item["id"] != expected.target or item["type"] != "Text"):
            raise ValueError("capture identity mismatch")
        for side in ("activeBefore", "activeAfter"):
            f = v[side]["fields"]
            if (type(f["documentType"]) is not int or f["documentType"] != 1
                    or (f["uuid"], f["parentProjectUuid"], f["tabId"]) !=
                    (expected.page, expected.project, expected.tab)):
                raise ValueError("focus mismatch")
        if (doc["api"] != "SYS_FileManager.getDocumentSource" or doc["status"] != "complete"
                or type(doc["source"]) is not str or type(doc["utf8Bytes"]) is not int):
            raise ValueError("incomplete source")
        source = doc["source"].encode("utf-8")
        if len(source) != doc["utf8Bytes"]:
            raise ValueError("source size mismatch")
        return sample(source, page=expected.page, target=expected.target, text=item["content"])
    except (KeyError, TypeError, RecursionError) as exc:
        raise ValueError("invalid capture shape") from exc
