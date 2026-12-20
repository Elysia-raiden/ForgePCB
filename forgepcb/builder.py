"""新建双层工程的统一构建、重开验收和候选交付。"""
from argparse import Namespace
from collections import Counter
from copy import deepcopy
from dataclasses import asdict, dataclass, field
import errno
import json
import math
import os
import stat
import sys
from subprocess import TimeoutExpired
from pathlib import Path
import tempfile
from threading import Lock
from typing import Callable

from . import board, build_binding, build_routing, clearance, emit, export_coverage, grid, ground_role, mechanical, native_pour, nets, pour_evidence, project, routing, sch_scope, symbol_source
from . import pcb_preflight
from .probe import run


def save(path, data):
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, allow_nan=False, indent=2)
        file.write("\n")


def verify_board(path, design, widths):
    spec = dict(version=1, layers=2, rules=[
        dict(id=n, source="双层板约束", nets=[n], min=f"{w}mil", max=f"{w}mil")
        for n, w in widths.items()])
    result = routing.audit(board.load(path), spec)
    if result["status"] != "PASS":
        raise ValueError("原生文件铜层或线宽核验失败")
    traces, vias, frames = [], [], []
    for kind, _, row, _ in board.records(path):
        if kind == "LINE" and row["layerId"] in result["copper_ids"]:
            traces.append((row["netName"], row["layerId"], row["width"], row["startX"],
                           row["startY"], row["endX"], row["endY"]))
        elif kind == "VIA":
            vias.append((row["netName"], row["centerX"], row["centerY"], row["viaDiameter"],
                         row["holeDiameter"], row["viaType"]))
        elif kind == "POLY" and row.get("polyType") == "BOARD_OUTLINE":
            frames.append([float(x) if not isinstance(x, str) else x for x in row["path"]])
    w, h = design["board"]["width"], design["board"]["height"]
    if frames != [["R", 0, h, w, h, 0, 0]]:
        raise ValueError("板框与需求不符")
    if Counter(traces) != Counter((t["net"], t["layer"], t["width"], *t["points"][0], *t["points"][1])
                                  for t in design["pcb"]["tracks"]):
        raise ValueError("读回线路与设计不符")
    if Counter(vias) != Counter((v["net"], *v["at"], v["diameter"], v["drill"], "NORMAL")
                                for v in design["pcb"]["vias"]):
        raise ValueError("读回过孔与设计不符")
    return {"lines": len(traces), "vias": len(vias), "outline_mil": [w,h]}


_GROUND_CONTROLS = frozenset(("ground_target", "require_bottom_gnd", "groundMarginMil"))


def _check_ground_input(design):
    for field, values in (("design", design), ("design.board", design.get("board", {}))):
        reserved = sorted(_GROUND_CONTROLS.intersection(values))
        if reserved:
            raise ValueError(f"覆铜构建保留选项：{field}.{reserved[0]}；不能由设计声明")


def _generator_number(token, convert):
    number = convert(token)
    if not math.isfinite(number):
        raise ValueError("nonfinite generator number")
    return number


def _generator_json(raw, stage):
    # The runner decodes stdout as UTF-8 with an optional BOM. Use the same
    # decoding for report bytes rather than accepting JSON's UTF-16 inference.
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8-sig")
        value = json.loads(raw, object_pairs_hook=nets.unique_object,
                           parse_int=lambda token: _generator_number(token, int),
                           parse_float=lambda token: _generator_number(token, float),
                           parse_constant=lambda token: _generator_number(token, float))
    except (ValueError, TypeError, OverflowError, RecursionError):
        # Duplicate names, decoder details, and input fragments are untrusted.
        raise ValueError(f"生成器 {stage} 证据 UNKNOWN：需要键唯一且数值有限的合法 UTF-8 JSON") from None
    if type(value) is not dict:
        raise ValueError(f"生成器 {stage} 证据 UNKNOWN：顶层必须是对象")
    return value


def _generator_run(command, stage):
    try:
        return run(command)
    except (OSError, UnicodeError, RuntimeError, TimeoutExpired):
        # The generic runner can quote raw stdout/stderr on failure.
        raise ValueError(f"生成器 {stage} 证据 UNKNOWN：未取得可读取的生成结果") from None


def _generator_unknown(stage, path, reason):
    raise ValueError(f"生成器 {stage} 证据 UNKNOWN：{path} {reason}")


def _sheet_id(value):
    return (type(value) is int and value > 0) or (type(value) is str and bool(value.strip()))


def _same_sheet(left, right):
    return type(left) is type(right) and left == right


def _check_wire_scope_input(design):
    # Only the explicit build argument can request the wire projection.
    for values in (design, design.get("board"), design.get("sch")):
        if type(values) is dict and "require_wire_sheets" in values:
            raise ValueError("布线页投影范围只能通过独立构建参数声明")


def _wire_sheet_refs(design, circuit, indexed, required):
    """Freeze which of the independently bound schematic rows must name a page."""
    if required or "sheets" in design or "blocks" in design:
        refs = frozenset(indexed)
    else:
        refs = frozenset(ref for ref in indexed if "sheet" in circuit["parts"][ref])
    if refs:
        sch = design.get("sch")
        place = sch.get("place") if type(sch) is dict else None
        if type(place) is not dict or not refs <= place.keys():
            _generator_unknown("geometry", "design.sch.place", "缺少逐页布线要求的完整独立放置")
    return refs


def _js_round(value):
    """Math.round for finite binary64, with half ties toward +infinity."""
    below = math.floor(value)
    return below + (value - below >= 0.5)


def _schematic_tip(pose, at):
    """Exact cardinal rotation and the producer's per-axis millistep projection."""
    ox, oy, angle = map(float, pose)
    x, y = map(float, at)
    cardinal = angle % 360
    if cardinal == 90:
        x, y = -y, x
    elif cardinal == 180:
        x, y = -x, -y
    elif cardinal == 270:
        x, y = y, -x
    elif cardinal != 0:
        radians = angle * math.pi / 180
        if not math.isfinite(radians):
            return None
        c, sin = math.cos(radians), math.sin(radians)
        x, y = x*c - y*sin, x*sin + y*c
    scaled = (x + ox)*1000, (y + oy)*1000
    if not all(map(math.isfinite, scaled)):
        return None
    return [_js_round(value) / 1000 for value in scaled]


def _generator_geometry(raw, *, two_sided_smd, design, circuit, emit_plan, symbol_plan=None,
                        wire_sheet_refs=frozenset()):
    geometry = _generator_json(raw, "geometry")

    def require(condition, path, reason):
        if not condition:
            _generator_unknown("geometry", path, reason)

    sch = design.get("sch")
    placed = sch.get("place", {}) if type(sch) is dict else {}
    require(type(placed) is dict, "design.sch.place", "必须是独立的原理图放置映射")
    # Without declared schematic placement the older compact projection does
    # not claim wire-ready coordinates. Route/clearance remain independent.
    if not placed and not two_sided_smd and not any(k in geometry for k in ("units", "parts", "footprints")):
        return geometry

    units = geometry.get("units")
    require(type(units) is dict, "units", "必须是对象")
    require(units.get("pcb") == "mil", "units.pcb", "必须是 mil")
    if "schematic" in units:
        require(units["schematic"] == "sheet units", "units.schematic", "必须是 sheet units")

    def rows(parent, key, path):
        values = parent.get(key)
        require(type(values) is list, path, "必须是数组")
        for i, row in enumerate(values):
            place = f"{path}[{i}]"
            require(type(row) is dict, place, "必须是对象")
            yield place, row

    def coordinate(value, path):
        require(type(value) is list and len(value) == 2 and all(clearance.finite(x) for x in value),
                path, "必须是有限数值坐标对")

    # Wire endpoints are identified by the independent design and Plan, not
    # by existing rows in the observation or by callback/sample identity.
    expected = {}
    if placed:
        page_of = {b.ref: (page.sheet, b.uid) for page in emit_plan.pages for b in page.bindings}
        inputs = circuit["parts"]
        parts = design.get("parts")
        require(type(parts) is list, "design.parts", "缺少独立原理图器件清单")
        pin_maps = {}
        for part in parts:
            require(type(part) is dict and type(part.get("id")) is str and part["id"] not in pin_maps,
                    "design.parts", "独立原理图位号无效或重复")
            pin_maps[part["id"]] = part.get("pins")
        for ref in placed:
            require(ref in page_of and ref in pin_maps and ref in inputs,
                    "design.sch.place", "定位器件缺少独立清单、页或引脚")
            pins = pin_maps[ref]
            require(type(pins) is dict and pins == inputs[ref].get("pins") and all(
                    type(num) is str and bool(num.strip()) and (net is None or type(net) is str)
                    for num, net in pins.items()),
                    "design.parts.pins", "定位器件缺少一致的独立字符串脚号或网络")
            page, uid = page_of[ref]
            if "sheet" in inputs[ref]:
                require(_same_sheet(inputs[ref]["sheet"], page), "design.parts.sheet",
                        "独立电路与计划页不一致")
            pose = placed[ref]
            require(type(pose) in (list, tuple) and len(pose) == 3 and all(map(clearance.finite, pose)),
                    "design.sch.place", "原理图原点及角度必须是独立的有限数值")
            expected[ref] = (page, uid, pins, tuple(pose))

    observed = {ref: set() for ref in expected}
    seen_refs = set()
    pending_tips = []
    if expected or "parts" in geometry:
        for loc, row in rows(geometry, "parts", "parts"):
            ref = row.get("ref")
            if expected or "ref" in row:
                require(type(ref) is str and bool(ref.strip()), f"{loc}.ref", "必须是非空位号")
            if "sheet" in row:
                require(_sheet_id(row["sheet"]), f"{loc}.sheet", "必须是明确页标识")
            if expected:
                require(ref in expected, f"{loc}.ref", "不是独立定位清单中的器件")
                page, uid, pins, pose = expected[ref]
                if ref in wire_sheet_refs:
                    require("sheet" in row, f"{loc}.sheet", "缺少逐页布线所需的原生页标识")
                    # Ref locates the independently bound UID. With symbol
                    # review its pre-wire verifier already checks these claims
                    # and preserves its explicit source-mismatch diagnosis.
                    if symbol_plan is None:
                        for key in ("native_id", "object_id"):
                            if key in row:
                                require(type(row[key]) is str and row[key] == uid, f"{loc}.{key}",
                                        "与独立计划的稳定身份不符")
                if "sheet" in row:
                    require(_same_sheet(row["sheet"], page), f"{loc}.sheet", "与独立计划页不符")
                require(type(row.get("pins")) is list and
                        (bool(row["pins"]) if pins else ref not in seen_refs),
                        f"{loc}.pins", "定位器件需要实际引脚记录")
                seen_refs.add(ref)
            for path, pin in rows(row, "pins", f"{loc}.pins"):
                coordinate(pin.get("at"), f"{path}.at")
                if expected or ("sheetAt" in pin and pin["sheetAt"] is not None):
                    coordinate(pin.get("sheetAt"), f"{path}.sheetAt")
                if "net" in pin:
                    require(pin["net"] is None or type(pin["net"]) is str, f"{path}.net", "必须是网络名或 null")
                if expected:
                    num = pin.get("num")
                    require(type(num) is str and num in pins and num not in observed[ref],
                            f"{path}.num", "原字符串脚号缺失、未知或重复")
                    observed[ref].add(num)
                    pending_tips.append((path, pin, pins[num], pose))
    # Distinct units of one ref may partition pins on its planned page. The
    # complete endpoint inventory is exact irrespective of row/part order.
    require(seen_refs == expected.keys() and all(observed[ref] == pins.keys() for ref, (_, _, pins, _) in expected.items()),
            "parts.pins", "未齐套覆盖独立定位器件和逐脚清单")
    if symbol_plan is not None:
        symbol_source.verify(symbol_plan, raw)
    for path, pin, net, pose in pending_tips:
        observed_net = pin.get("net")
        if net not in (None, ""):
            require(observed_net == net, f"{path}.net", "已连网引脚缺少或不符独立网络声明")
        else:
            require(observed_net in (None, ""), f"{path}.net", "未连引脚与独立网络声明不符")
        # Derive from the independent pose, not the observation's place.
        # This checks coordinate consistency, not the authority of local
        # library geometry when the same producer can rewrite both views.
        require(pin["sheetAt"] == _schematic_tip(pose, pin["at"]), f"{path}.sheetAt",
                "与独立原点、角度及局部引脚变换不符")

    for loc, row in rows(geometry, "footprints", "footprints"):
        for path, pad in rows(row, "pads", f"{loc}.pads"):
            # A compact observation can have just world coordinates; an
            # unplaced footprint can report just local coordinates.
            if "at" in pad:
                coordinate(pad["at"], f"{path}.at")
            if two_sided_smd or pad.get("boardAt") is not None or "at" not in pad:
                coordinate(pad.get("boardAt"), f"{path}.boardAt")
            for key in ("width", "height"):
                value = pad.get(key)
                require(clearance.finite(value) and value > 0, f"{path}.{key}", "必须是有限正数")
            layer = pad.get("layer")
            require(type(layer) is int and layer in (1, 2), f"{path}.layer", "必须是受支持的焊盘整数铜层")
            if pad.get("hole") is not None:
                hole = pad["hole"]
                require(clearance.finite(hole) and hole >= 0, f"{path}.hole", "必须是有限非负数或 null")
            if "net" in pad:
                require(pad["net"] is None or type(pad["net"]) is str, f"{path}.net", "必须是网络名或 null")
    return geometry


def _generator_report(path):
    try:
        raw = path.read_bytes()
    except OSError:
        raise ValueError("生成器 report 证据 UNKNOWN：未取得可读取的报告文件") from None
    report = _generator_json(raw, "report")
    failed = []

    def bad(path, reason):
        _generator_unknown("report", path, reason)

    def field(parent, key, kind, path):
        value = parent.get(key)
        if type(value) is not kind or (kind is int and value < 0):
            label = {dict: "对象", list: "数组", bool: "布尔值", int: "非负整数"}[kind]
            bad(path, f"必须是{label}")
        return value

    def diagnostics(parent, key, path, *, text=False):
        values = field(parent, key, list, path)
        for i, row in enumerate(values):
            if not ((type(row) is dict and row) or (text and type(row) is str and row.strip())):
                bad(f"{path}[{i}]", "不是有效诊断")
        return values

    def conflict(path):
        bad(path, "声明与同一报告的事实矛盾")

    def mark(path, failed_check):
        if failed_check:
            failed.append(path)

    sections = {name: field(report, name, dict, name)
                for name in ("audit", "netcheck", "validate", "drc", "lint", "erc", "pcb")}
    audit, netcheck = sections["audit"], sections["netcheck"]

    def matched(record, path, *, required):
        match = field(record, "match", bool, f"{path}.match") if required or "match" in record else None
        if "issues" in record:
            clean = not diagnostics(record, "issues", f"{path}.issues", text=True)
            if match is not None and match != clean:
                conflict(f"{path}.match / issues")
            return clean
        return match

    match = matched(netcheck, "netcheck", required=True)
    audit_ok = field(audit, "ok", bool, "audit.ok")
    audit_failed = []
    if "netcheck" in audit:
        inner = matched(field(audit, "netcheck", dict, "audit.netcheck"), "audit.netcheck", required=False)
        if inner is not None:
            if inner != match:
                conflict("audit.netcheck / netcheck")
            if not inner:
                audit_failed.append("audit.netcheck")
    if "diff" in audit and not field(field(audit, "diff", dict, "audit.diff"), "ok", bool, "audit.diff.ok"):
        audit_failed.append("audit.diff.ok")
    for key in ("missingPins", "ncViolations"):
        if key in audit and field(audit, key, list, f"audit.{key}"):
            audit_failed.append(f"audit.{key}")
    if "pinTwice" in audit:
        twins = field(audit, "pinTwice", dict, "audit.pinTwice")
        for key in ("spec", "built"):
            if key in twins and field(twins, key, list, f"audit.pinTwice.{key}"):
                audit_failed.append(f"audit.pinTwice.{key}")
    if audit_ok and audit_failed:
        conflict("audit.ok / " + ", ".join(audit_failed))
    mark("audit.ok", not audit_ok)
    mark("netcheck.match", not match)
    mark("pcb.rats", field(sections["pcb"], "rats", int, "pcb.rats") != 0)

    # Validate the complete format, not an independent union at every field.
    # Array errors denote the record-emitter report; counters are the explicit
    # legacy profile whose DRC/LINT warnings are arrays rather than counters.
    profiles = (("validate", "errors"), ("erc", "errors"), ("drc", "warnings"), ("lint", "warnings"))
    types = tuple(type(sections[area].get(key)) for area, key in profiles)
    for (area, key), kind in zip(profiles, types, strict=True):
        if kind not in (int, list):
            bad(f"{area}.{key}", "必须是该格式的整数计数或诊断数组")
    if types == (list, list, int, int):
        native = True
    elif types == (int, int, list, list):
        native = False
    else:
        names = ", ".join(f"{area}.{key}" for area, key in profiles)
        bad(names, "需要完整的 record-emitter 或旧计数格式，不能混用")

    for area in ("validate", "erc"):
        section = sections[area]
        where = f"{area}.errors"
        errors = (diagnostics(section, "errors", where, text=area == "validate") if native
                  else field(section, "errors", int, where))
        diagnostics(section, "warnings", f"{area}.warnings", text=area == "validate")
        mark(where, bool(errors))

    for area in ("drc", "lint"):
        section = sections[area]
        where = f"{area}.errors"
        errors = field(section, "errors", int, where)
        def levels(findings, path, *, complete):
            counted = Counter()
            for i, row in enumerate(findings):
                if complete or "level" in row:
                    level = row.get("level")
                    if level not in ("error", "warn"):
                        bad(f"{path}[{i}].level", "必须是 error 或 warn")
                    counted[level] += 1
            return counted

        location = f"{area}.findings"
        findings = diagnostics(section, "findings", location)
        has_sheets = area == "lint" and "sheets" in section
        finding_levels = levels(findings, location, complete=native or has_sheets)
        if native:
            warnings = field(section, "warnings", int, f"{area}.warnings")
        else:
            old_warnings = diagnostics(section, "warnings", f"{area}.warnings")
            if any("level" in row and row["level"] != "warn" for row in old_warnings):
                conflict(f"{area}.warnings / level")
            warnings = len(old_warnings)
        if has_sheets:
            flattened = []
            seen = set()
            for i, sheet in enumerate(field(section, "sheets", list, "lint.sheets")):
                loc = f"lint.sheets[{i}]"
                if type(sheet) is not dict:
                    bad(loc, "必须是对象")
                if "sheet" in sheet:
                    label = sheet["sheet"]
                    if not _sheet_id(label) or label in seen:
                        bad(f"{loc}.sheet", "页标识无效或重复")
                    seen.add(label)
                entries = diagnostics(sheet, "findings", f"{loc}.findings")
                child = levels(entries, f"{loc}.findings", complete=True)
                for j, row in enumerate(entries):
                    if "sheet" in row and (not _sheet_id(row["sheet"]) or
                                           ("sheet" in sheet and not _same_sheet(row["sheet"], sheet["sheet"]))):
                        conflict(f"{loc}.findings[{j}].sheet")
                for key, level in (("errors", "error"), ("warnings", "warn")):
                    if key in sheet and field(sheet, key, int, f"{loc}.{key}") != child[level]:
                        conflict(f"{loc}.{key} / findings")
                flattened.extend(entries)
            if project.canonical(flattened) != project.canonical(findings):
                conflict("lint.findings / sheets.findings")
        if native or has_sheets:
            if finding_levels["error"] != errors or finding_levels["warn"] != warnings:
                conflict(f"{area}.errors / warnings / findings")
        elif finding_levels["error"] > errors:
            conflict(f"{area}.errors / findings")
        mark(where, errors != 0)

    if "schDrc" in report:
        sch = field(report, "schDrc", dict, "schDrc")
        passed = field(sch, "passed", bool, "schDrc.passed") if "passed" in sch else None
        total = field(sch, "total", int, "schDrc.total") if "total" in sch else None
        counts = None
        if "counts" in sch:
            counts = field(sch, "counts", dict, "schDrc.counts")
            for key, value in counts.items():
                if not key.strip() or type(value) is not int or value < 0:
                    loc = f"schDrc.counts.{key}" if key in ("fatalError", "error", "warn") else "schDrc.counts"
                    bad(loc, "各类别必须有真实的非负整数计数")
            if total is not None and sum(counts.values()) != total:
                conflict("schDrc.total / counts")
        severe = {key: counts[key] for key in ("fatalError", "error") if counts is not None and key in counts}
        if passed is True and any(severe.values()):
            conflict("schDrc.passed / counts")
        if passed is False and len(severe) == 2 and not any(severe.values()):
            conflict("schDrc.passed / counts")
        if "violations" in sch:
            items = diagnostics(sch, "violations", "schDrc.violations")
            # The producer retains precisely the first 80 rows. Omission
            # of the whole legacy field is distinct from a shorter claim.
            if len(items) > 80 or (total is not None and len(items) != min(total, 80)):
                conflict("schDrc.violations / total")
            sample = Counter()
            for i, item in enumerate(items):
                kind = item.get("type")
                if type(kind) is not str or not kind.strip():
                    bad(f"schDrc.violations[{i}].type", "缺少有效类别")
                if passed is True and kind in ("fatalError", "error"):
                    conflict("schDrc.passed / violations")
                if counts is None or kind not in counts:
                    bad(f"schDrc.violations[{i}].type", "缺少与可见类别相符的完整计数")
                sample[kind] += 1
            if counts is not None and (any(n > counts[key] for key, n in sample.items())
                                       or (total is not None and len(items) == total
                                           and any(sample[key] != n for key, n in counts.items()))):
                conflict("schDrc.violations / counts")
        if passed is None and not severe:
            bad("schDrc", "缺少 passed 或已声明的 fatalError/error 计数")
        mark("schDrc.passed", passed is False)
        for key, value in severe.items():
            mark(f"schDrc.counts.{key}", value != 0)
    if "intent" in report:
        intent = field(report, "intent", dict, "intent")
        mark("intent.errors", bool(diagnostics(intent, "errors", "intent.errors", text=True)))
    if failed:
        # Preserve the old primary path for explicitly reported failures while
        # keeping malformed/contradictory reports distinct from a valid FAIL.
        raise ValueError(f"生成器审查、连接或静态规则检查失败：{', '.join(failed)}")
    return report


def _preflight_snapshot(path, phase):
    try:
        if path.is_symlink() or not path.is_dir():
            raise ValueError
        return project.snapshot(path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"板面预检 UNKNOWN [{phase}] STAGE_DRIFT：原生阶段文件无法绑定") from exc


def _assert_preflight_snapshot(path, phase, frozen):
    if _preflight_snapshot(path, phase) != frozen:
        raise ValueError(f"板面预检 UNKNOWN [{phase}] STAGE_DRIFT：原生阶段文件发生变化")


def _inspect_pcb_stage(path, outline, phase):
    frozen = _preflight_snapshot(path, phase)
    check = pcb_preflight.preflight(path, outline=outline)
    if check["status"] != "SUPPORTED":
        issue = check["issue"]
        location = issue["location"]
        where = location["path"] or "stage"
        if location["line"] is not None:
            where += f":{location['line']}"
        raise ValueError(f"板面预检 UNKNOWN [{phase}] {issue['code']} ({where})：{issue['reason']}")
    sources = check["sources"]
    covered = {key for key in frozen if Path(key).suffix.lower() in (".eprj3", ".epcb2")}
    if sources != {key: frozen[key] for key in covered}:
        raise ValueError(f"板面预检 UNKNOWN [{phase}] STAGE_DRIFT：预检原件不是待物化版本")
    _assert_preflight_snapshot(path, phase, frozen)
    return frozen, check


def _linux_renameat2():
    # Load only for explicit preflight on Linux. No plain rename fallback:
    # Linux rename(2) permits replacing an existing empty directory.
    from ctypes import CDLL, c_char_p, c_int, c_uint

    rename = CDLL(None, use_errno=True).renameat2
    rename.argtypes = (c_int, c_char_p, c_int, c_char_p, c_uint)
    rename.restype = c_int
    return rename


def _promote_preflight(source, dest):
    """Move the verified sibling directory without ever replacing dest."""
    try:
        if os.name == "nt":
            # Python os.rename on Windows refuses ANY existing destination.
            os.rename(source, dest)
        elif sys.platform == "linux":
            from ctypes import get_errno

            rename = _linux_renameat2()
            if source.parent != dest.parent:
                raise ValueError("板面预检 UNKNOWN [晋级]：只允许同一私有工作目录内晋级")
            parent_fd = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                rename_noreplace = 1  # Linux RENAME_NOREPLACE, renameat2(2).
                if rename(parent_fd, os.fsencode(source.name),
                          parent_fd, os.fsencode(dest.name), rename_noreplace) != 0:
                    raise OSError(get_errno(), "renameat2")
            finally:
                os.close(parent_fd)
        else:
            raise NotImplementedError
    except (ImportError, AttributeError, NotImplementedError):
        raise ValueError("板面预检 UNKNOWN [晋级] PROMOTION_UNSUPPORTED：平台不支持不可覆盖晋级") from None
    except FileExistsError:
        raise FileExistsError("拒绝覆盖目标工程") from None
    except OSError as exc:
        if sys.platform == "linux" and exc.errno in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
            raise ValueError("板面预检 UNKNOWN [晋级] PROMOTION_UNSUPPORTED：文件系统或系统调用"
                             "不支持不可覆盖晋级") from None
        raise ValueError("板面预检 UNKNOWN [晋级] PROMOTION_FAILED：未确认私有工程不可覆盖晋级") from None


def _preflight_materialize(stage, dest, circuit, emit_plan, outline):
    original, generated = _inspect_pcb_stage(stage, outline, "生成原件")
    scoped_plan = sch_scope.admitted_plan(stage, circuit, emit_plan)
    _assert_preflight_snapshot(stage, "生成原件", original)
    # The existing emitter may render the in-memory board and invoke caller
    # callbacks before copying. Inspect the actual rewritten native bytes in
    # private quarantine; only then promote that directory, without recopying.
    quarantine = dest.with_name("preflight-render")
    files, landings = emit.materialize_with_pages(stage, quarantine, circuit, plan=scoped_plan)
    _assert_preflight_snapshot(stage, "生成原件", original)
    rendered, checked = _inspect_pcb_stage(quarantine, outline, "物化副本")
    _assert_preflight_snapshot(stage, "生成原件", original)
    _assert_preflight_snapshot(quarantine, "晋级前", rendered)
    _promote_preflight(quarantine, dest)
    _assert_preflight_snapshot(dest, "晋级后", rendered)
    return [dest / path.relative_to(quarantine) for path in files], landings, dict(
        generated=generated, materialized=checked)


def generate(args, tmp, circuit, design, widths, rules, wire, validate_files, route_options,
             *, emit_plan, constraints=None, two_sided_smd=False, ground_target=None, _page_landings=None,
             _symbol_plan=None, _wire_pages=None, verify_pcb_preflight=False, validate_saved_pages=None):
    if type(verify_pcb_preflight) is not bool:
        raise ValueError("板面预检选项必须为布尔值")
    dimensions = ("width", "height")
    preflight_outline = None
    if verify_pcb_preflight:
        outline = design["board"]
        preflight_outline = deepcopy({name: outline[name] for name in dimensions if name in outline})
    expected_pads = build_routing.expected_geometry(design) if two_sided_smd else None
    if two_sided_smd:
        ground_role.check_design(design, ground_target)
    stage, dest = tmp / "raw", tmp / "project"
    build = [args.node, str(args.scripts/"build.js"), "--dir", str(stage), "--design"]
    save(tmp/"shape.json", design)
    if _wire_pages is None:
        _wire_pages = _wire_sheet_refs(design, circuit, emit_plan.index(circuit), False)
    geometry = _generator_geometry(_generator_run([*build, str(tmp/"shape.json"), "--geometry"], "geometry"),
                                   two_sided_smd=two_sided_smd, design=design, circuit=circuit, emit_plan=emit_plan,
                                   symbol_plan=_symbol_plan, wire_sheet_refs=_wire_pages)
    capability = {}
    if two_sided_smd:
        # Reconcile actual world pads against independently frozen design
        # before exposing them to callbacks. The callback only sees a copy;
        # check_inputs still protects the independent design after it returns.
        try:
            routed_pads = build_routing.check_geometry(expected_pads, geometry, route_options.get("escape"))
        except ValueError as exc:
            raise ValueError(f"生成器 geometry 证据 UNKNOWN：footprints：{exc}") from None
        capability["two_sided_smd"] = True
    isolated_geometry = two_sided_smd or _symbol_plan is not None or bool(_wire_pages)
    design["sch"] = wire(design, deepcopy(geometry) if isolated_geometry else geometry)
    _check_wire_scope_input(design)
    symbol_source.check_input(design)
    if _symbol_plan is not None:
        symbol_source.guard_design(_symbol_plan, design, stripped=constraints is not None)
    _check_ground_input(design)
    build_binding.check_inputs(design, constraints)
    tracks, vias, expanded = grid.route(design["board"], geometry, widths, list(widths), rules,
                                        **capability, **route_options)
    physical = clearance.verify(design["board"], geometry, tracks, vias, rules, **capability)
    design["pcb"].update(tracks=tracks, vias=vias)
    build_binding.check_inputs(design, constraints)
    _check_ground_input(design)
    # Only outline dimensions cross into the script; design metadata is not an option channel.
    outline = design["board"]
    pour_args = {name: outline[name] for name in dimensions if name in outline}
    if verify_pcb_preflight and project.canonical(pour_args) != project.canonical(preflight_outline):
        raise ValueError("板面预检 UNKNOWN [板框] STAGE_DRIFT：独立板框声明在生成中变化")
    pour_args["groundMarginMil"] = native_pour.MARGIN_MIL
    if ground_target is not None:
        pour_args["ground_target"] = ground_target.wire()
    elif two_sided_smd:
        pour_args["require_bottom_gnd"] = True
    save(tmp/"design.json", design)
    build.append(str(tmp/"design.json"))
    run([*build, "--plan"])
    review_path = tmp/"report.json"
    _generator_run([*build, "--report", str(review_path), "--quiet"], "report")
    review = _generator_report(review_path)
    if verify_pcb_preflight:
        files, landings, pcb_admission = _preflight_materialize(stage, dest, circuit, emit_plan, preflight_outline)
    else:
        scoped_plan = sch_scope.admitted_plan(stage, circuit, emit_plan)
        files, landings = emit.materialize_with_pages(stage, dest, circuit, plan=scoped_plan)
    if _page_landings is not None:
        _page_landings.extend(landings)
    script = Path(__file__).with_name("ground-pour.js")
    result = json.loads(run([args.node, str(args.scripts/"eda.js"), "run", "--dir", str(dest),
                             "--file", str(script), "--args", json.dumps(pour_args),
                             "--timeout", "150000"]), object_pairs_hook=nets.unique_object)
    if type(result) is not dict or result.get("ok") is not True or type(result.get("value")) is not dict:
        raise ValueError("底面覆铜生成未成功或缺少原始回包")
    try:
        generated_ground_fills = export_coverage.ground_count({"groundFills": result["value"].get("fills")})
    except ValueError:
        raise ValueError("底面覆铜生成 UNKNOWN：value.fills 必须是正整数") from None
    fmt = args.format_dir.resolve(strict=True)
    script = Path(__file__).with_name("validate-elements.cjs")
    elements = json.loads(run([args.node, str(script), str(fmt/"validate.js"), *map(str, files)]))
    summaries = {}
    for file in files:
        result = json.loads(run([args.node, str(fmt/"validate-source.js"), str(file), "--json"]))
        summaries[file.relative_to(dest).as_posix()] = result["summary"]
        if result["summary"]["error"] or result["summary"]["warning"]:
            raise ValueError(f"{file.suffix} 严格格式校验失败")
    saved = verify_board(files[-1], design, widths)
    if validate_files:
        saved.update(validate_files(files, circuit, geometry))
    saved_page_snapshot = None
    if validate_saved_pages is not None:
        saved_page_snapshot = project.snapshot(dest)
        saved.update(validate_saved_pages(dest, tuple(landings), circuit, geometry,
                                          native_sha256=dict(saved_page_snapshot)))
    report = {"geometry": physical, "rules_mil": asdict(rules), "expanded": expanded,
            "elements": elements, "documents": summaries, "saved": saved,
            "generated_ground_fills": generated_ground_fills,
            "before_pour": review["drc"]["findings"] + review["lint"]["findings"],
            "erc_warnings": review["erc"]["warnings"], "validation_warnings": review["validate"]["warnings"]}
    if two_sided_smd:
        report["_routed_pads"] = routed_pads
    if _symbol_plan is not None:
        report["symbol_source"] = _symbol_plan.report()
    if verify_pcb_preflight:
        report["pcb_preflight"] = pcb_admission
    if saved_page_snapshot is not None:
        report["_saved_page_snapshot"] = saved_page_snapshot
    return report


@dataclass(frozen=True)
class PendingGroundBuild:
    """In-process, unpublished candidate; the accepting party must pin metrology separately."""

    fingerprint: str
    _diagnostic: bytes = field(repr=False)
    _finish: Callable = field(repr=False, compare=False)

    @property
    def report(self):
        return json.loads(self._diagnostic)

    def complete(self, *, metrology, ground_evidence):
        """Review only the original candidate, with a pre-pinned original and a non-callable receipt."""
        return self._finish(metrology, ground_evidence)


def _checked_ground(target, source, raw, report, design, widths, rules, netlists, footprint_plan,
                    proof, metrology, ground_target):
    report["saved_pads"], report["saved_geometry"], report["ground_audit"] = build_routing.verify_saved(
        target, source, design, report.pop("_routed_pads"), netlists, footprint_plan,
        observations=raw, rules=rules, ground_evidence=proof, ground_metrology=metrology,
        ground_target=ground_target)
    report["ground_geometry"] = report["ground_audit"]["physical"]
    if ground_target is not None:
        report["ground_target"] = ground_target.wire()
    _verify_delivered_board(target, design, widths)


def _verify_delivered_board(target, design, widths):
    delivered, = (p for p in project.native_files(target) if p.suffix.lower() == ".epcb2")
    verify_board(delivered, design, widths)


def _final_design(target, design, report, intent, indexed, expected, footprint_plan):
    if intent is None:
        return design
    build_binding.verify_delivery(target, indexed, footprint_plan)
    report["footprint_binding"] = dict(footprint_plan.provenance, parts=len(expected),
                                       fingerprint=report["fingerprint"])
    return build_binding.finalize(design, intent, expected, report["fingerprint"])


def _publish(out, design, raw, fingerprint, metrology, *, page_landings, verify_candidate=None):
    # 完整写读后以同卷硬链接排他发布，避免半写或覆盖。
    with tempfile.TemporaryDirectory(dir=out, ignore_cleanup_errors=True) as delivery:
        draft = Path(delivery)/"delivery.json"
        save(draft, design)
        if metrology is not None:
            pour_evidence.keep_metrology(metrology)
        emit.verify_pages(out/"project", page_landings)
        if (project.canonical(json.loads(draft.read_bytes(), object_pairs_hook=nets.unique_object))
                != project.canonical(design) or (out/"nets.json").read_bytes() != raw
                or project.digest(project.snapshot(out/"project")) != fingerprint):
            raise ValueError("发布前交付设计、网表或工程副本发生变化")
        if verify_candidate is not None:
            verify_candidate()
        os.link(draft, out/"design.json")


def _candidate_entries(out):
    result = []
    for path, check in ((out, stat.S_ISDIR), (out/"project", stat.S_ISDIR), (out/"nets.json", stat.S_ISREG)):
        info = path.lstat()
        if not check(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("待核候选工程或网表不是保留的原生输出")
        result.append((info.st_dev, info.st_ino))
    return tuple(result)


def _pending_ground(out, entries, frozen, raw, report, design, widths, rules, netlists, footprint_plan,
                    intent, indexed, expected, locks, declared_sides, ground_target, page_landings):
    """Keep prepared facts private; never reconstruct expected facts from files at resume time."""
    target, output = out/"project", out/"design.json"
    source = project.digest(frozen)

    def verify_candidate():
        try:
            stable = (_candidate_entries(out) == entries and project.snapshot(target) == frozen
                      and (out/"nets.json").read_bytes() == raw)
        except OSError as exc:
            raise ValueError("待核候选的原始工程或网表已不可用") from exc
        if not stable:
            raise ValueError("待核候选的原始工程或网表发生变化")

    verify_candidate()
    emit.verify_pages(target, page_landings)
    # Preflight saved pads, board and footprint identity. Lack of ground
    # authority is expected here, and never marks a contract as passed.
    try:
        _checked_ground(target, source, raw, deepcopy(report), design, widths, rules,
                        netlists, footprint_plan, None, None, ground_target)
    except pour_evidence.UnprovenGround as exc:
        diagnostic = dict(status="UNKNOWN", scope="pending_ground", fingerprint=source, editor=report["editor"],
                          ground_audit=exc.report, ground_geometry=exc.report["physical"])
    else:
        raise RuntimeError("待核候选没有计量依据，不得提前通过")
    for name in ("symbol_source", "pcb_preflight"):
        if name in report:
            diagnostic[name] = report[name]
    _verify_delivered_board(target, design, widths)
    build_binding.verify_delivery(target, indexed, footprint_plan)
    verify_candidate()

    # In-process only: no paths, callbacks, new design/intent, rules or routed
    # pads may be supplied to complete(). A failed review may be retried.
    (report, design, widths, rules, netlists, footprint_plan, intent, indexed, expected, locks,
     declared_sides) = deepcopy((report, design, widths, rules, netlists, footprint_plan,
                                intent, indexed, expected, locks, declared_sides))
    lock = Lock()
    published = False

    def complete(metrology, ground_evidence):
        nonlocal published
        with lock:
            if published or output.exists() or output.is_symlink():
                raise FileExistsError("待核候选已发布或设计输出已占用")
            verify_candidate()
            pour_evidence.keep_metrology(metrology, candidate_dir=out)
            verify_candidate()
            result = deepcopy(report)
            result["poses"] = build_binding.verify_poses(
                target, fingerprint=source, observations=raw, pcb=netlists[1],
                expected=design["pcb"]["place"], locks=locks, sides=declared_sides, pose_reader=None)
            _checked_ground(target, source, raw, result, design, widths, rules,
                            netlists, footprint_plan, ground_evidence, metrology, ground_target)
            final = _final_design(target, design, result, intent, indexed, expected, footprint_plan)
            _publish(out, final, raw, source, metrology,
                     page_landings=page_landings, verify_candidate=verify_candidate)
            published = True
            return result

    return PendingGroundBuild(source, project.canonical(diagnostic).encode(), complete)


def build(args, export, circuit, design, widths, rules, wire, verify_parts,
          validate_files=None, *, emit_plan, assembly_intent=None, footprint_map=None,
          footprint_review=None, two_sided_smd=False, pose_reader=None,
          ground_evidence_reader=None, ground_trust=None, defer_ground=False, ground_target=None,
          verify_symbol_source=False, symbol_review=None, require_wire_sheets=False,
          verify_pcb_preflight=False, validate_saved_pages=None, **route_options):
    """显式双面模式需装配意向、带原生身份/铜层的几何和保存位姿/焊盘证据。

    双面封装的 footprint.pads 使用独立的 [字符串脚号, dx, dy, 宽, 高]；
    dx/dy 是 native_top 同面局部 mil。需与实际保存 PCB 内嵌封装及 PAD_NET 齐套一致。

    pose_reader(root, *, fingerprint, observations) 可补充读回，不能代替独立保存核验。
    双面 ground_trust 是验收方独立持有的 GroundTrust(计量原件路径, 已固定摘要)，
    在生成前核实和冻结。ground_evidence_reader() 只在保存并独立重开后交原始观察
    摘要及同版绑定，不接收设计或待验回包，也不能指定计量或计量期望。
    不预知未来工程摘要，不为本次构建补封证据；物理非 PASS 不发布装配合同。
    显式双面 defer_ground=True 改为保全本次候选并返回 PendingGroundBuild。
    该模式不接受覆铜回调或早期依据；由验收方另行 pin_metrology 后以 complete 只读核对。
    显式 ground_target={net, object_id, pin} 仅用于双面，按独立设计中的原名、稳定身份、
    字符串脚号和底层提前冻结；省略只使用精确 GND 默认，不猜近似名称。
    覆铜控制参数不得放入设计或板框；板框只提供脚本所需的宽和高。
    交付前重读生成落点的实际原理图，按已冻结的逻辑页、路径、原生身份及成员核对。
    verify_symbol_source 与独立预固定的 symbol_review 同时选择，仅核布线前单元符号局部接点。
    require_wire_sheets=True 要求整个独立清单具有放置及真实几何页；False 不撤销已有独立页声明。
    validate_saved_pages 仅对显式选择的检查器提供实际保存目录和冻结页落点；旧 validate_files 不变。
    verify_pcb_preflight=True 显式核对原生板面 stage 和实际物化版本，默认关闭；
    SUPPORTED 仅指受支持的静态表示，不授权写入或取代保存/重开和装配验收。
    旧入口继续仅支持顶面，不因存在底面数据或路由能力而推断装配权限。
    """
    if type(verify_pcb_preflight) is not bool:
        raise ValueError("板面预检选项必须为布尔值")
    if type(require_wire_sheets) is not bool:
        raise ValueError("逐页布线投影要求必须为布尔值")
    if validate_saved_pages is not None and not callable(validate_saved_pages):
        raise ValueError("保存原理图页检查器必须显式可调用")
    if type(two_sided_smd) is not bool or (pose_reader is not None and (
            not two_sided_smd or not callable(pose_reader))):
        raise ValueError("双面能力和可选位姿读回必须显式且受支持")
    if ground_evidence_reader is not None and (not two_sided_smd or not callable(ground_evidence_reader)):
        raise ValueError("独立覆铜凭证提供者仅用于显式双面构建")
    if ground_trust is not None and not two_sided_smd:
        raise ValueError("独立覆铜计量仅用于显式双面构建")
    if type(defer_ground) is not bool or (defer_ground and (
            not two_sided_smd or ground_trust is not None or ground_evidence_reader is not None)):
        raise ValueError("延后覆铜复验仅用于显式双面且不接受构建期覆铜依据或回调")
    if ground_target is not None:
        if not two_sided_smd:
            raise ValueError("明确覆铜目标仅用于显式双面构建")
        ground_target = ground_role.parse(ground_target)
    symbol_source.validate_option(verify_symbol_source, symbol_review)
    design = deepcopy(design)
    _check_ground_input(design)
    _check_wire_scope_input(design)
    symbol_source.check_input(design)
    emit_plan = emit.freeze_plan(emit_plan)
    ground_metrology = (pour_evidence.pin_metrology(ground_trust, candidate_dir=args.out)
                        if ground_trust is not None else None)
    out = args.out.resolve(strict=True) if defer_ground else args.out
    if defer_ground:
        widths, rules, route_options = deepcopy((widths, rules, route_options))
    target, path, output = out/"project", out/"nets.json", out/"design.json"
    for entry in (target, path, output):
        if entry.exists() or entry.is_symlink():
            raise FileExistsError(f"拒绝覆盖输出：{entry.name}")
    circuit, intent = deepcopy(circuit), deepcopy(assembly_intent)
    indexed = emit_plan.index(circuit)
    wire_pages = _wire_sheet_refs(design, circuit, indexed, require_wire_sheets)
    expected = {ref: item.uid for ref, item in indexed.items()}
    locks = deepcopy(emit_plan.locked_mm)
    checked_symbol = (symbol_source.admit(symbol_review, design, circuit, emit_plan, indexed, out=out)
                      if verify_symbol_source else None)
    constraints, footprint_plan, declared_sides = build_binding.prepare(
        design, circuit, indexed, intent, deepcopy(footprint_map), footprint_review,
        two_sided_smd=two_sided_smd, locks=locks)
    with tempfile.TemporaryDirectory(dir=out) as work:
        tmp = Path(work)
        captured_pages = []
        report = generate(args, tmp, circuit, design, widths, rules, wire, validate_files, route_options,
                          emit_plan=emit_plan, constraints=constraints, two_sided_smd=two_sided_smd,
                          ground_target=ground_target, _page_landings=captured_pages, _symbol_plan=checked_symbol,
                          _wire_pages=wire_pages, verify_pcb_preflight=verify_pcb_preflight,
                          validate_saved_pages=validate_saved_pages)
        page_landings = tuple(captured_pages)
        # 从实际生成输入读回，后续不与回调共享可变对象。
        generated = json.loads((tmp/"design.json").read_bytes(), object_pairs_hook=nets.unique_object)
        if project.canonical(generated) != project.canonical(design):
            raise ValueError("生成中设计文件发生变化")
        _check_ground_input(generated)
        build_binding.check_inputs(generated, constraints)
        design = generated
        native_project = tmp/"project"
        frozen = project.snapshot(native_project)
        if validate_saved_pages is not None and report.pop("_saved_page_snapshot") != frozen:
            raise ValueError("保存原理图页核对后工程版本发生变化")
        project.validate(native_project, frozen)
        source = project.digest(frozen)
        export_options = {"ground_target": ground_target.wire()} if ground_target is not None else {}
        native = export(Namespace(project=native_project, out=path, scripts=args.scripts,
                                  node=args.node, limit=3, drc=True, ground=True,
                                  ground_geometry=two_sided_smd, **export_options))
        raw = path.read_bytes()
        try:
            sch, pcb, evidence = nets.decode(raw)
            value = json.loads(raw, object_pairs_hook=nets.unique_object)["value"]
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("构建证据 UNKNOWN：原始重开封套不完整") from exc
        check, report["native"], report["ground_fills"] = build_binding.verify_receipt(
            value, evidence, native, (sch, pcb), source)
        for name, side in (("sch", sch), ("pcb", pcb)):
            if {part.ref: uid for uid, part in side.items()} != expected:
                raise ValueError(f"{name} 原生网表稳定身份与生成清单不一致")
        ground_role.check_netlists((sch, pcb), ground_target)
        if intent is not None:
            build_binding.verify_export(value, evidence, indexed, (sch, pcb), design["parts"],
                                        footprint_plan, check=check, two_sided_smd=two_sided_smd)
        verified_parts = (sch, pcb, circuit["parts"])
        report["netlist"] = verify_parts(*(deepcopy(verified_parts) if defer_ground else verified_parts))
        if not two_sided_smd:
            report["poses"] = mechanical.readback(value["poses"], design["pcb"]["place"], locks)
        report["fingerprint"] = evidence["fingerprint"]
        report["editor"] = evidence["editor"]
        # Windows 客户端可能暂持目录句柄。只复制已验证的原生文件，再核对目标指纹。
        if project.snapshot(native_project) != frozen:
            raise ValueError("重开验收后原工程版本发生变化")
        target.mkdir()
        if (project.snapshot(native_project, target) != frozen or project.snapshot(native_project) != frozen
                or project.snapshot(target) != frozen):
            raise ValueError("交付副本或原工程版本与客户端读回不一致")
    # 先退出生成工作区；即使其清理失败，也未发布装配合同。
    if two_sided_smd:
        entries = _candidate_entries(out) if defer_ground else None
        report["poses"] = build_binding.verify_poses(
            target, fingerprint=source, observations=raw, pcb=pcb,
            expected=design["pcb"]["place"], locks=locks, sides=declared_sides, pose_reader=pose_reader)
        if defer_ground:
            return _pending_ground(out, entries, frozen, raw, report, design, widths, rules, (sch, pcb), footprint_plan,
                                   intent, indexed, expected, locks, declared_sides, ground_target, page_landings)
        proof = ground_evidence_reader() if ground_evidence_reader is not None else None
        _checked_ground(target, source, raw, report, design, widths, rules,
                        (sch, pcb), footprint_plan, proof, ground_metrology, ground_target)
    else:
        report["ground_geometry"] = dict(status="UNKNOWN", reason="legacy_top_count_only")
    design = _final_design(target, design, report, intent, indexed, expected, footprint_plan)
    _publish(out, design, raw, report["fingerprint"], ground_metrology, page_landings=page_landings)
    return report
