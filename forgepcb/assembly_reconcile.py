"""R05b 装配交付只读对账：消费已有制造检查输出，不生成或发布资料。

可信本地调用方独立提供当前候选指纹、装配意向和已采信 verification.json
的字节摘要。摘要不是签发者认证；无版本的 TSV 不能自行证明版本。只消费
内存字节，不打开文件、不执行 EDA/CAM、不判断可制造性或放行。
"""
from collections import Counter
import csv
from fractions import Fraction
from hashlib import sha256
import io
import json
import re

from . import assembly_plan, fabrication, nets, placement, project
from .constraints import scaled_integer


_TABLES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _report(status, fingerprint, *, variant=None, issues=(), tables=(), exclusions=()):
    return dict(status=status, fingerprint=fingerprint, variant=variant, issues=tuple(issues),
                tables=tuple(tables), exclusions=tuple(exclusions), authorizes_manufacturing=False)


def _read_table(raw, *, bom):
    text = raw.decode("utf-16")
    if "\0" in text:
        raise ValueError("无效装配表")
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter="\t", strict=True)
    fields = reader.fieldnames
    required = {"Designator", "Value", "Footprint"}
    required.update(("Quantity",) if bom else ("Mid X", "Mid Y", "Layer", "Rotation", "Pins"))
    if not fields or len(set(fields)) != len(fields) or not required.issubset(fields):
        raise ValueError("无效装配表头")
    rows = []
    for row in reader:
        ref = row.get("Designator")
        if None in row or None in row.values() or not ref or ref != ref.strip() or not ref.isprintable():
            raise ValueError("无效装配表行")
        rows.append((reader.line_num, row))
    return rows


def _pose_issues(row, expected):
    try:
        fabrication._check_pose(row, expected)
        return ()
    except ValueError:
        # 判定沿用制造出口；这里只在失败时分解字段，保留同一精度与顶视约定。
        try:
            x, y = (placement.length(row[k]) for k in ("Mid X", "Mid Y"))
            angle = scaled_integer(row["Rotation"], "deg") % 360_000
        except ValueError:
            return ("invalid_pose",)
        issues = []
        if row["Layer"] != expected["layer"]:
            issues.append("layer_mismatch")
        if angle != expected["rotation_mdeg"]:
            issues.append("rotation_mismatch")
        if (abs(x - expected["x_nm"]) > fabrication._POSITION_TOLERANCE_NM
                or abs(y - expected["y_nm"]) > fabrication._POSITION_TOLERANCE_NM):
            issues.append("position_mismatch")
        return tuple(issues) or ("invalid_pose",)


def _catalogue_reviews(rows):
    """Flag divergent BOM declarations, not a proven supplier or design error."""
    by_number = {}
    for ref, row in rows.items():
        number = row.get("Supplier Part")
        if not number or number != number.strip() or not number.isprintable():
            continue
        value = row["Value"]
        match = re.fullmatch(r"([0-9]{1,9}(?:\.[0-9]{1,6})?) ?(k?Ω)", value)
        if match:
            value = Fraction(match[1]) * (1000 if match[2] == "kΩ" else 1)
        by_number.setdefault((row.get("Supplier", ""), number), {})[ref] = value
    return tuple(dict(reason="shared_supplier_part_different_values",
                      table="bom.tsv", designators=tuple(sorted(group)))
                 for _, group in sorted(by_number.items()) if len(set(group.values())) > 1)


def _material_presence(rows):
    """Bounded reference-only observations of the already parsed full BOM."""
    kinds = ("explicit_empty", "field_absent", "saved_nonempty_unconfirmed")
    groups = {kind: dict(kind=kind, total=0, locations=[]) for kind in kinds}
    first_missing = None
    for line, row in rows:
        ref = row["Designator"]
        if "Supplier Part" not in row:
            kind = "field_absent"
        elif row["Supplier Part"] == "":
            kind = "explicit_empty"
        else:
            kind = "saved_nonempty_unconfirmed"
        group = groups[kind]
        group["total"] += 1
        if len(ref) <= 180 and len(group["locations"]) < 4:
            group["locations"].append(dict(designator=ref, line=line))
        if kind != "saved_nonempty_unconfirmed" and first_missing is None:
            first_missing = dict(kind=kind, line=1 if kind == "field_absent" else line,
                                 row_line=line, designator=ref if len(ref) <= 180 else None)
    if first_missing is None:
        return None  # Keep the existing complete-field response unchanged.
    # Empty is a literal cell, not a change event; a nonempty cell is not an
    # independently accepted current part number. Never return its value.
    summaries = tuple(dict(kind=kind, total=group["total"], locations=tuple(group["locations"]),
                           omitted=group["total"] - len(group["locations"]))
                      for kind, group in groups.items())
    return dict(state="REFERENCE_ONLY", current_procurement="UNKNOWN", table="bom.tsv",
                field="Supplier Part", total_rows=len(rows), first_missing=first_missing,
                groups=summaries)


def reconcile(design, tables, *, expected_fingerprint, report, expected_report_sha256,
              review_material_fields=False, review_plan_locations=False):
    """核对原始全件表和机器副表；MATCH 只表示该候选的软件资料对得上。

    可重排发行时的行/列，报告须对应实际交付字节。正确候选报告下字节
    不同的表仅供失败诊断，不能视为同版；另一候选的报告不会开启表读取。
    """
    if (not _sha(expected_fingerprint) or type(tables) is not dict or type(design) is not dict):
        raise ValueError("需要固定候选指纹、装配意向和内存交付表")
    if report is None or expected_report_sha256 is None:
        return _report("UNKNOWN", expected_fingerprint, issues=(dict(reason="missing_report_binding"),))
    if type(report) is not bytes or not _sha(expected_report_sha256):
        raise ValueError("需要报告原件及独立固定的 SHA-256")
    if sha256(report).hexdigest() != expected_report_sha256:
        return _report("MISMATCH", expected_fingerprint, issues=(dict(reason="report_digest_mismatch"),))
    try:
        published = json.loads(report.decode("utf-8-sig"), object_pairs_hook=nets.unique_object)
    except (ValueError, RecursionError):
        published = None
    if (type(published) is not dict or published.get("scope") != "timer_export_checks"
            or published.get("status") != "PASS" or published.get("release") != "REVIEW"
            or not _sha(published.get("fingerprint")) or type(published.get("files")) is not dict):
        return _report("UNKNOWN", expected_fingerprint, issues=(dict(reason="unverified_fabrication_report"),))
    if published["fingerprint"] != expected_fingerprint or design.get("revision") != expected_fingerprint:
        return _report("MISMATCH", expected_fingerprint, issues=(dict(reason="candidate_version_mismatch"),))

    try:
        plan = assembly_plan.resolve(design, fingerprint=expected_fingerprint)
        if any(type(part.get("value")) is not str or type(part.get("pins")) is not dict
               for part in design["parts"]):
            raise ValueError("缺少装配器件值或脚表")
        same_plan = project.digest(published.get("assembly")) == project.digest(plan)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return _report("UNKNOWN", expected_fingerprint, issues=(dict(reason="invalid_assembly_intent"),))
    refs = {r["designator"]: r for r in plan["items"]}
    parts = {p["id"]: p for p in design["parts"]}
    machine_refs = {ref for ref, item in refs.items() if item["included"]}
    variant = plan["variant"]
    if (not same_plan or type(published.get("assembly_parts")) is not int
            or published["assembly_parts"] != len(machine_refs)):
        return _report("MISMATCH", expected_fingerprint, variant=variant,
                       issues=(dict(reason="manifest_assembly_intent_mismatch"),))

    issues, coverage, parsed = [], [], {}
    observed_bom = ()
    plan_rows_unambiguous = True
    for filename in _TABLES:
        is_machine = filename.startswith("assembly-")
        bom = filename.endswith("bom.tsv")
        expected_refs = machine_refs if is_machine else refs.keys()
        raw = tables.get(filename)
        wanted_hash = published["files"].get(filename)

        def add(reason, *, ref=None, line=None):
            item = dict(table=filename, reason=reason)
            if ref in refs:
                item.update(designator=ref, object_id=refs[ref]["object_id"])
            if line is not None:
                item["line"] = line
            issues.append(item)

        bound = "UNVERIFIED"
        count = None
        if not _sha(wanted_hash):
            add("missing_table_binding")
        elif type(raw) is not bytes:
            add("missing_table" if raw is None else "invalid_table_input")
        else:
            bound = "MATCH" if sha256(raw).hexdigest() == wanted_hash else "MISMATCH"
            if bound != "MATCH":
                add("table_digest_mismatch")
            try:
                rows = _read_table(raw, bom=bom)
            except (ValueError, csv.Error):
                add("invalid_table")
            else:
                count = len(rows)
                if review_material_fields is True and filename == "bom.tsv" and bound == "MATCH":
                    observed_bom = rows
                seen, seen_uids = Counter(), Counter()
                for line, row in rows:
                    ref = row["Designator"]
                    seen[ref] += 1
                    if seen[ref] > 1:
                        add("duplicate_designator", ref=ref, line=line)
                    uid = row.get("Unique ID")
                    if uid:
                        seen_uids[uid] += 1
                        if seen_uids[uid] > 1:
                            add("duplicate_identity", ref=ref, line=line)
                    if ref not in refs:
                        add("unknown_designator", line=line)
                        continue
                    item, part = refs[ref], parts[ref]
                    if is_machine and ref not in machine_refs:
                        role = "hand" if item["installation"] == "hand" else item["state"].lower()
                        add("unexpected_" + role, ref=ref, line=line)
                    if uid is not None and uid != item["object_id"]:
                        add("identity_mismatch", ref=ref, line=line)
                    if row["Value"] != part["value"] or row["Footprint"] != part["footprint"]["name"]:
                        add("part_mismatch", ref=ref, line=line)
                    if bom and row["Quantity"] != "1":
                        add("quantity_mismatch", ref=ref, line=line)
                    if not bom:
                        if row["Pins"] != str(len(part["pins"])):
                            add("pin_count_mismatch", ref=ref, line=line)
                        for why in _pose_issues(row, item["pose"]):
                            add(why, ref=ref, line=line)
                for ref in sorted(expected_refs - seen.keys()):
                    add("missing_part", ref=ref)
                if review_plan_locations is True:
                    # An issue's ref alone is not a retained UID witness. Require
                    # explicit exact identities and no ambiguity in the selected tables.
                    if (any(n != 1 for n in seen.values()) or any(n != 1 for n in seen_uids.values())
                            or any(row["Designator"] not in refs or row.get("Unique ID") !=
                                   refs[row["Designator"]]["object_id"] for _, row in rows)):
                        plan_rows_unambiguous = False
                parsed[filename] = {row["Designator"]: row for _, row in rows if seen[row["Designator"]] == 1}
        coverage.append(dict(table=filename, binding=bound, rows=count, expected=len(expected_refs)))

    # _tables 过滤行，但不改行字段。独立比对两份实际表，允许字节绑定正确的行/列重排。
    for filename in _TABLES[:2]:
        machine_file = "assembly-" + filename
        native_rows, machine_rows = parsed.get(filename, {}), parsed.get(machine_file, {})
        for ref in sorted(machine_refs & native_rows.keys() & machine_rows.keys()):
            if machine_rows[ref] != native_rows[ref]:
                issues.append(dict(table=machine_file, reason="native_row_mismatch", designator=ref,
                                   object_id=refs[ref]["object_id"]))

    exclusions = (dict(designator=ref, object_id=refs[ref]["object_id"], state=refs[ref]["state"],
                       installation=refs[ref]["installation"]) for ref in sorted(refs.keys() - machine_refs))
    unverified = {"missing_table_binding", "missing_table", "invalid_table_input"}
    status = ("MATCH" if not issues else "UNKNOWN" if all(i["reason"] in unverified for i in issues)
              else "MISMATCH")
    result = _report(status, expected_fingerprint, variant=variant, issues=issues, tables=coverage,
                     exclusions=exclusions)
    if (review_plan_locations is True and plan_rows_unambiguous
            and all(row["binding"] == "MATCH" and row["rows"] is not None for row in coverage)):
        # resolve() already proved exact unique declaration UIDs and full coverage.
        # Keep original array positions, never the sorted resolved-plan ordering.
        raw_index = {row["object_id"]: i for i, row in enumerate(design["assembly"]["items"])}

        def plan_reference(item):
            uid = item["object_id"]
            return dict(object_id=uid, state=item["state"], installation=item["installation"],
                        pointer=f"/assembly/items/{raw_index[uid]}")

        for row in issues:
            if row["reason"] in {"missing_part", "unexpected_dnp", "unexpected_hand"}:
                item = refs.get(row.get("designator"))
                if item is not None and len(item["object_id"]) <= 180 and len(item["designator"]) <= 180:
                    row["plan_reference"] = plan_reference(item)
        if status == "MATCH":
            excluded = [refs[ref] for ref in sorted(refs.keys() - machine_refs)
                        if refs[ref]["state"] == "DNP" or refs[ref]["installation"] == "hand"]
            if excluded:
                visible = [dict(designator=item["designator"], **plan_reference(item))
                           for item in excluded if len(item["object_id"]) <= 180
                           and len(item["designator"]) <= 180][:4]
                result["plan_exclusions"] = dict(total=len(excluded), omitted=len(excluded)-len(visible),
                                                 items=tuple(visible))
    if status == "MATCH":
        reviews = _catalogue_reviews(parsed["bom.tsv"])
        if reviews:
            result["procurement_reviews"] = reviews
        if review_material_fields is True:
            material = _material_presence(observed_bom)
            if material is not None:
                result["material_presence"] = material
    return result
