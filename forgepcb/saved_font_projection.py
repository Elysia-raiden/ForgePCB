"""Bounded diagnostic for the observed EasyEDA FONT/PCB STRING save profile.

No path, editor, rendering, authoritative board parsing, or approval interface.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal, localcontext, InvalidOperation
from hashlib import sha256
from io import BytesIO
import json
import re

from .board import _partition_record, normalized

_MAX_BYTES = 32 * 1024 * 1024
_MAX_LINE = 1024 * 1024
_MAX_LINES = 200_000
_MAX_TARGET_ROWS = 8_192  # per target kind, independent of the reporting cap
MAX_REPORT_ROWS = 32  # shared by faults and observations
_MAX_LOCATORS = 4  # per observation
_TOLERANCE = Decimal("1e-9")
_DOMAINS = frozenset(("DEVICE", "FOOTPRINT", "SYMBOL", "FONT", "PCB"))
_PIN = re.compile("[0-9a-f]{64}")


class _Invalid(ValueError):
    pass


def _pairs(items):
    body = {}
    for key, value in items:
        if key in body:
            raise _Invalid("duplicate_json_member")
        body[key] = value
    return body


def _constant(_):
    raise _Invalid("invalid_number")


def _json(encoded):
    return json.loads(encoded, parse_float=Decimal, parse_constant=_constant,
                      object_pairs_hook=_pairs)


def _object(encoded):
    body = _json(encoded)
    if type(body) is not dict:
        raise _Invalid("expected_object")
    return body


def _text(value, limit=4096):
    return (type(value) is str and 0 < len(value) <= limit
            and not any(0xD800 <= ord(c) <= 0xDFFF for c in value))


def _number(value):
    if type(value) not in (int, Decimal):
        return False
    parts = Decimal(value).as_tuple()
    return len(parts.digits) <= 24 and -24 <= parts.exponent <= 24


def _font_key(head):
    if (set(head) != {"id", "ticket", "type"} or type(head["ticket"]) is not int
            or head["ticket"] != 1 or not _text(head["id"], 65536)):
        raise _Invalid("unsupported_font_header")
    key = _json(head["id"])
    if (type(key) is not list or len(key) != 8 or not all(map(_text, key[:2]))
            or not _number(key[2]) or key[2] <= 0
            or any(type(x) is not int for x in key[3:])):
        raise _Invalid("unsupported_font_key")
    # TMFont's seventh slot is reverse, independent of the transform.
    # Only the same zero-expansion, non-bold/non-italic thickness-10 profile
    # is observed here, with reverse off or on as separate identities.
    thickness, bold, italic, reverse, expansion = key[3:]
    if (thickness, bold, italic, expansion) != (10, 0, 0, 0) or reverse not in (0, 1):
        raise _Invalid("unsupported_font_key_profile")
    return tuple(key)


def _font_shape(body):
    return (set(body) == {"width", "height", "path"}
            and all(_number(body[k]) and body[k] > 0 for k in ("width", "height"))
            and type(body["path"]) is list and 0 < len(body["path"]) <= 64
            and all(type(seg) is list and 5 <= len(seg) <= 4097 and len(seg) % 2 == 1
                    and seg[2] == "L" and all(map(_number, seg[:2] + seg[3:]))
                    for seg in body["path"]))


def _string(body):
    text, family, size, reverse = (body.get(k) for k in ("text", "fontFamily", "fontSize", "reverse"))
    if (not _text(text) or not _text(family) or not _number(size) or size <= 0
            or any(body.get(k) is not False for k in ("bold", "italic", "mirror"))
            or type(reverse) is not bool
            or not _number(body.get("expansion")) or body["expansion"] != 0):
        return None
    return text, family, size, int(reverse)


class _Scan:
    def __init__(self, raw, report_limit):
        self.sha256 = None
        self.docs = Counter()
        self.font = defaultdict(list)
        self.strings = []
        self.font_rows = 0
        self.fault_counts, self.fault_rows = Counter(), []
        self.limit = report_limit
        if len(raw) > _MAX_BYTES:
            self.fail("byte_limit")
        else:
            self.sha256 = sha256(raw).hexdigest()

    def fail(self, code, line=None):
        self.fault_counts[code] += 1
        if len(self.fault_rows) < self.limit:
            self.fault_rows.append({"line": line, "reason": code})


def _scan(raw, limit):
    out = _Scan(raw, limit)
    if out.sha256 is None:
        return out
    domain, ids, pcb_key_kind, seen_string = None, set(), {}, set()
    for n, physical in enumerate(BytesIO(raw), 1):
        if n > _MAX_LINES or len(physical) > _MAX_LINE:
            out.fail("line_count_limit" if n > _MAX_LINES else "line_size_limit", n)
            break
        try:
            newline = physical.endswith(b"\n")
            line = physical.decode("utf-8-sig" if n == 1 else "utf-8")
            line = line.removesuffix("\n").removesuffix("\r")
            if not line.strip():
                continue
            header, sep, payload = _partition_record(line)
            head = _object(header) if sep else {}
            kind = head.get("type")
            # This saved profile permits a final object without the trailing pipe.
            if (not sep or not _text(kind, 64)
                    or not (payload.endswith("|") or (not newline and payload.endswith("}")))):
                raise _Invalid("invalid_record_envelope")
            if {"pend", "revoke"} & head.keys() or kind == "DELETE_DOC":
                raise _Invalid("unsupported_edit_state")
            payload = payload.removesuffix("|")
            if kind == "DOCHEAD":
                domain = None
                info = _object(payload)
                tag, uid = info.get("docType"), info.get("uuid")
                if type(tag) is not str or tag not in _DOMAINS or not _text(uid):
                    raise _Invalid("unsupported_document")
                out.docs[tag] += 1
                if tag in ("FONT", "PCB") and out.docs[tag] != 1:
                    raise _Invalid("multiple_font_documents" if tag == "FONT" else "multiple_pcb_documents")
                if uid in ids:
                    raise _Invalid("duplicate_document_identity")
                ids.add(uid)
                if tag == "FONT" and (uid != "FONT" or info.get("editVersion") != "4.1.128"):
                    raise _Invalid("unsupported_font_document_profile")
                domain = tag
                continue
            if domain is None:
                raise _Invalid("unscoped_record")
            if domain == "FONT":
                if kind != "FONT":
                    raise _Invalid("unexpected_record_in_font")
                if not payload:
                    raise _Invalid("unsupported_font_tombstone")
                if out.font_rows == _MAX_TARGET_ROWS:
                    out.fail("font_record_limit", n)
                    break
                key = _font_key(head)
                if not _font_shape(_object(payload)):
                    raise _Invalid("unsupported_font_payload_shape")
                out.font_rows += 1
                out.font[key].append((n, sha256(payload.encode("utf-8")).digest()))
            elif kind == "FONT":
                raise _Invalid("font_record_out_of_scope")
            elif domain == "PCB":
                uid, ticket = head.get("id"), head.get("ticket")
                if not _text(uid) or type(ticket) is not int or ticket < 0:
                    raise _Invalid("invalid_pcb_record_header")
                uid = normalized(uid)
                prior = pcb_key_kind.setdefault(uid, kind)
                if kind != prior and "STRING" in (kind, prior):
                    raise _Invalid("string_key_cross_kind")
                if kind == "STRING":
                    if not payload:
                        raise _Invalid("unsupported_string_tombstone")
                    if uid in seen_string:
                        raise _Invalid("multiple_string_rows_for_identity")
                    seen_string.add(uid)
                    if len(out.strings) == _MAX_TARGET_ROWS:
                        out.fail("string_record_limit", n)
                        break
                    out.strings.append((n, _string(_object(payload))))
                elif payload:
                    _object(payload)
            elif payload:
                # Non-target records do not contribute facts, but their envelope
                # cannot make incomplete or malformed JSON a verified save.
                _object(payload)
        except _Invalid as exc:
            out.fail(str(exc), n)
        except (UnicodeError, ValueError, RecursionError, InvalidOperation):
            # Neither parser errors nor data values may be echoed.
            out.fail("invalid_utf8_or_json", n)
    if not out.docs["PCB"]:
        out.fail("missing_pcb_document")
    if not out.docs["FONT"]:
        out.fail("missing_font_document")
    return out


def _indexed(fonts):
    result = defaultdict(list)
    for key, rows in fonts.items():
        result[(key[0], key[1], key[6])].append((Decimal(key[2]) * 10, key, rows))
    return {name: (tuple(point[0] for point in points), points)
            for name, entries in result.items() if (points := sorted(entries))}


def _size_window(sizes, requested):
    return bisect_right(sizes, requested - _TOLERANCE), bisect_left(sizes, requested + _TOLERANCE)


def diagnose_saved_font(raw, *, reference=None, reference_sha256=None, max_rows=MAX_REPORT_ROWS):
    """Report observations for explicit native bytes, never a board/geometry result.

    Optional reference bytes require a caller-supplied independent SHA-256 pin.
    A matching pin is a byte-integrity check, not a statement of provenance.
    """
    if type(raw) is not bytes or (reference is not None and type(reference) is not bytes):
        raise TypeError("only explicit bytes are accepted")
    if type(max_rows) is not int or not 0 <= max_rows <= MAX_REPORT_ROWS:
        raise ValueError("invalid report row budget")
    source = _scan(raw, max_rows)
    fault_rows = [{"source": "candidate", **row} for row in source.fault_rows]
    other = None
    ref_state = "absent"
    ref_faults = Counter()
    if reference is not None or reference_sha256 is not None:
        ref_state = "unverified"
        if reference is None:
            ref_faults["missing_reference_bytes"] += 1
        elif type(reference_sha256) is not str or not _PIN.fullmatch(reference_sha256):
            ref_faults["missing_or_invalid_reference_pin"] += 1
        elif len(reference) > _MAX_BYTES:
            ref_faults["byte_limit"] += 1
        elif sha256(reference).hexdigest() != reference_sha256:
            ref_faults["reference_pin_mismatch"] += 1
        else:
            compare = _scan(reference, max_rows - len(fault_rows))
            ref_faults.update(compare.fault_counts)
            fault_rows.extend({"source": "reference", **row} for row in compare.fault_rows)
            if not compare.fault_counts:
                other = compare
                ref_state = "same_input_bytes" if raw == reference else "different_pinned_bytes"
        for code in ("missing_reference_bytes", "missing_or_invalid_reference_pin", "byte_limit",
                     "reference_pin_mismatch"):
            if code in ref_faults and len(fault_rows) < max_rows and not any(
                    row["reason"] == code and row["source"] == "reference" for row in fault_rows):
                fault_rows.append({"source": "reference", "line": None, "reason": code})
    counts, used, observations = Counter(), set(), []
    with localcontext() as ctx:
        ctx.prec = 110  # sufficient for exact strict-window arithmetic in admitted numeric bounds
        index = _indexed(source.font)
        for line, query in source.strings:
            row = {"string_line": line}
            if source.fault_counts:
                state = "scope_unverified"
            elif query is None:
                state = "outside_observed_string_profile"
            else:
                text, family, size, reverse = query
                encoded, entries = index.get((text, family, reverse), ((), ()))
                lo, hi = _size_window(encoded, size)
                if lo == hi:
                    other_sizes, _ = index.get((text, family, 1 - reverse), ((), ()))
                    other_lo, other_hi = _size_window(other_sizes, size)
                    state = ("different_cached_reverse" if other_lo < other_hi else
                             "different_cached_size" if entries else "key_missing")
                elif hi - lo > 1 or len(entries[lo][2]) != 1:
                    state = "ambiguous_size_window" if hi - lo > 1 else "duplicate_full_key"
                    row["candidate_lines"] = []
                    for i in range(lo, min(hi, lo + _MAX_LOCATORS)):
                        left = _MAX_LOCATORS - len(row["candidate_lines"])
                        row["candidate_lines"].extend(n for n, _ in entries[i][2][:left])
                    row["matching_key_count"] = hi - lo
                else:
                    _, key, ((font_line, digest),) = entries[lo]
                    row["font_line"] = font_line
                    used.add(font_line)
                    if other is None:
                        state = "candidate_only" if ref_state == "absent" else "reference_unverified"
                    elif ref_state == "same_input_bytes":
                        state = "same_input_bytes_not_independent"
                    else:
                        got = other.font.get(key, ())
                        if not got:
                            state = "key_missing_from_reference"
                        elif len(got) != 1:
                            state = "duplicate_reference_key"
                        else:
                            row["reference_font_line"] = got[0][0]
                            state = ("payload_equal_source_unverified" if digest == got[0][1]
                                     else "same_key_payload_conflict")
            counts[state] += 1
            if len(fault_rows) + len(observations) < max_rows:
                observations.append({"status": state, **row})
    return {
        "kind": "saved_font_key_diagnostic",
        "scope": "unverified" if source.fault_counts else "observed_profile_only",
        "source_sha256": source.sha256,
        "reference_scope": ref_state,
        "candidate_fault_counts": dict(source.fault_counts),
        "reference_fault_counts": dict(ref_faults),
        "font_rows_parsed": source.font_rows,
        "unique_font_keys_parsed": len(source.font),
        "duplicate_font_key_count": sum(len(rows) > 1 for rows in source.font.values()),
        "string_rows_parsed": len(source.strings),
        "used_unique_candidate_lines": len(used),
        "association_counts": dict(counts),
        "faults": fault_rows,
        "fault_rows_omitted": sum(source.fault_counts.values()) + sum(ref_faults.values()) - len(fault_rows),
        "observations": observations,
        "observation_rows_omitted": len(source.strings) - len(observations),
    }
