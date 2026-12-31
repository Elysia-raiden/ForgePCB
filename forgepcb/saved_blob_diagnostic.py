"""Bounded saved-resource observations; no authority, file reads or renderer."""
from base64 import b64decode
from binascii import Error as Base64Error
from collections import Counter, defaultdict
from hashlib import sha256
import json
import re

from .board import _partition_record, normalized

_KEY = re.compile("[0-9a-f]{64}")
_URI = re.compile(r"data:(image/[a-z0-9.+-]{1,40});base64,([A-Za-z0-9+/=]+)")
_OWNERS = {"PCB", "SCH_PAGE", "SYMBOL"}
_MAX_CARRIER, _MAX_TOTAL = 8 * 1024**2, 32 * 1024**2
_MAX_LINE, _MAX_LINES = 512 * 1024, 150_000
_MAX_RECORDS, _MAX_CARRIERS, _MAX_SHOWN = 256, 16, 24
_ORDER = {"ambiguous": 0, "missing": 1, "extra": 2, "present": 3, "same_payload": 4}


class _Invalid(ValueError):
    pass


def _pairs(pairs):
    data = {}
    for k, v in pairs:
        if k in data:
            raise _Invalid
        data[k] = v
    return data


def _constant(_):
    raise _Invalid


def _object(raw):
    obj = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    if type(obj) is not dict:
        raise _Invalid
    return obj


def _key(value):
    return type(value) is str and _KEY.fullmatch(value)


def _signature(data):
    if set(data) != {"filename", "content"} or type(data["filename"]) is not str or type(data["content"]) is not str:
        raise _Invalid
    inline = _URI.fullmatch(data["content"])
    if inline is None:
        raise _Invalid
    media, encoded = inline.groups()
    payload = b64decode(encoded, validate=True)
    if not payload:
        raise _Invalid
    return media, len(payload), sha256(payload).digest()


def _scan(artifact, reached, blob_line):
    if artifact.encoding not in ("utf-8", "utf-8-sig"):
        return {}, {}, ("unsupported_carrier_encoding",), set()
    resources, refs = defaultdict(list), defaultdict(list)
    faults = set()
    history, blob_owners = Counter(), defaultdict(set)
    tracked, domain, document_id = 0, None, None
    if blob_line not in reached:
        return {}, {}, ("blob_head_not_reached",), set()
    for number, line in enumerate(artifact.text().replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        if number > _MAX_LINES or len(line) > _MAX_LINE:
            faults.add("carrier_scan_limit")
            break
        if not line.strip():
            continue
        # Opaque kinds outside target domains and carrier boundaries are not loaded.
        if number not in reached and domain != "BLOB" and domain not in _OWNERS:
            continue
        try:
            h, sep, body = _partition_record(line)
            if not sep:
                raise _Invalid
            head = _object(h)
            kind = head.get("type")
            payload = body.removesuffix("|")
            if number in reached:
                doc = _object(payload)
                if kind != "DOCHEAD":
                    raise _Invalid
                next_domain, next_id = doc.get("docType"), doc.get("uuid")
                if type(next_domain) is not str or type(next_id) is not str:
                    raise _Invalid
                domain, document_id = next_domain, next_id
                if number == blob_line and (domain, doc.get("uuid")) != ("BLOB", "BLOB"):
                    raise _Invalid
                if domain == "BLOB" and number != blob_line:
                    faults.add("non_unique_blob_container")
                continue
            if domain == "BLOB":
                tracked += 1
                key, ticket = head.get("id"), head.get("ticket")
                if (kind != "BLOB" or set(head) != {"type", "ticket", "id"} or not _key(key)
                        or type(ticket) is not int or ticket < 0):
                    raise _Invalid
                resources[key].append((number, _signature(_object(payload))))
            else:
                uid = head.get("id")
                oid = None
                if type(uid) is str and uid:
                    # Include competing records of every kind/ticket, including tombstones.
                    # A retained OBJ is usable only if its normalized row identity has
                    # no competing physical record in the same native document.
                    oid = domain, document_id, normalized(uid)
                    history[oid] += 1
                if kind == "OBJ":
                    ticket = head.get("ticket")
                    if oid is None or type(ticket) is not int or ticket < 0 or {"pend", "revoke"} & head.keys():
                        raise _Invalid
                    if payload:
                        ref = _object(payload).get("content")
                        if type(ref) is str and ref.startswith("blob:"):
                            tracked += 1
                            if not _key(ref[5:]):
                                raise _Invalid
                            blob_owners[oid].add(ref[5:])
                            refs[ref[5:]].append(number)
            if tracked > _MAX_RECORDS:
                faults.add("carrier_record_limit")
                break
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, Base64Error):
            faults.add("unrecognized_blob_or_reference")
    historical_keys = {key for oid, keys in blob_owners.items() if history[oid] != 1 for key in keys}
    if historical_keys:
        faults.add("blob_reference_history_unverified")
    return resources, refs, tuple(sorted(faults)), historical_keys


def diagnose(origins, complete_files):
    """Inspect only the observed participating carrier cuts of duplicate BLOB/BLOB."""
    names = sorted({file for file, _, _ in origins})
    scope = "duplicate_blob_carriers_saved_bytes"
    # Keep admitted input coverage honest; do not interpret a partial prefix as absence.
    if len(names) > _MAX_CARRIERS:
        return {"scope": scope, "coverage": "unverified", "carrier_count": len(names),
                "fault_counts": {"carrier_limit": 1}, "key_counts": {}, "rows": (), "rows_omitted": 0}
    relevant = defaultdict(list)
    for file, line, domain in origins:
        relevant[file].append((line, domain))
    sources, faults = {}, Counter()
    historical_keys = set()
    diag_bytes = 0
    for file in names:
        retained = complete_files.get(file)
        items = relevant[file]
        if len(items) != 1 or items[0][1] != "BLOB":
            faults["non_unique_blob_container"] += 1
            continue
        if retained is None:
            faults["carrier_parse_incomplete"] += 1
            continue
        artifact, reached = retained
        if len(artifact.raw) > _MAX_CARRIER or diag_bytes + len(artifact.raw) > _MAX_TOTAL:
            faults["carrier_byte_limit"] += 1
            continue
        diag_bytes += len(artifact.raw)
        assets, refs, bad, affected_keys = _scan(artifact, reached, items[0][0])
        sources[file] = assets, refs
        faults.update(bad)
        historical_keys.update(affected_keys)
    keys = {key for a, r in sources.values() for key in (a.keys() | r.keys())}
    key_counts, result = Counter(), []
    for key in sorted(keys):
        known = [(file, a.get(key, ()), r.get(key, ())) for file, (a, r) in sources.items()]
        signatures = {sig for _, assets, _ in known for _, sig in assets}
        present = sum(bool(assets) for _, assets, _ in known)
        missing = any(refs and not assets for _, assets, refs in known)
        reason = ("carrier_scope_unverified" if faults else
                  "duplicate_local_key" if any(len(assets) > 1 for _, assets, _ in known) else
                  "payload_disagreement" if len(signatures) > 1 else None)
        state = ("ambiguous" if reason else "missing" if missing else
                 "extra" if present != len(names) else "same_payload")
        key_counts[state] += 1
        # A separate, strictly row-local observation does not resolve the carrier fault.
        local_observed = (set(faults) == {"blob_reference_history_unverified"}
                          and len(names) == len(sources) == 2
                          and key not in historical_keys
                          and all(len(assets) == 1 for _, assets, _ in known))
        payloads_differ = (local_observed and
                           len({sig[1:] for _, assets, _ in known for _, sig in assets}) == 2)
        for file, assets, refs in known:
            if not assets and not refs:
                continue
            status = ("ambiguous" if reason else "missing" if not assets else
                      "extra" if state == "extra" else "same_payload" if present > 1 else "present")
            item = {"file": file, "key": key, "status": status}
            if reason:
                item["reason"] = reason
            if assets:
                item["resource_lines"] = tuple(line for line, _ in assets[:2])
            if refs:
                item["reference_lines"] = tuple(refs[:2])
            if local_observed:
                item["observed_resource_row"] = assets[0][0]
                if payloads_differ:
                    item["observed_payload_bytes_differ"] = True
            result.append(item)
    result.sort(key=lambda row: (_ORDER[row["status"]], row["key"], row["file"]))
    return {"scope": scope, "coverage": "unverified" if faults else "observed", "carrier_count": len(names),
            "fault_counts": dict(faults), "key_counts": dict(key_counts), "rows": tuple(result[:_MAX_SHOWN]),
            "rows_omitted": max(0, len(result) - _MAX_SHOWN)}
