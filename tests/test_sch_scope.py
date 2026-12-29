"""SCH_PAGE scope at actual native materialization and builder side-effect boundaries."""

from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import builder, control, emit, fabrication, labels, project, sch_scope, terminals, timer_board

if __package__:
    from . import test_build_join as edge
    from . import test_generator_gate as gate
    from .test_emit_plan import fragment
    from . import test_wire_scope as wire_scope
else:
    import test_build_join as edge
    import test_generator_gate as gate
    from test_emit_plan import fragment
    import test_wire_scope as wire_scope


PATHS = {1: "s-z.esch2", 2: "s-a.esch2"}


def page(docs):
    return next(doc for doc in docs if doc[0][1]["docType"] == "SCH_PAGE")


def change(path, edit):
    docs = emit.sections(path, "SCH_PAGE")
    edit(page(docs), docs)
    with path.open("wb") as stream:
        for doc in docs:
            for h, b in doc:
                # A real producer can escape record-framing Unicode and bars.
                outer = json.dumps(h, ensure_ascii=True).replace("|", r"\u007c")
                body = json.dumps(b, ensure_ascii=True) if b is not None else ""
                stream.write((outer + "||" + body + "|\n").encode("ascii"))


def native(kind, uid, body, ticket=1000):
    return dict(type=kind, id=uid, ticket=ticket), body


def wire_records(where, name="N", points=((120, 200), (180, 200))):
    (x1, y1), (x2, y2) = points
    return [
        native("WIRE", where, {"zIndex": 10}),
        native("LINE", where+"-line", dict(lineGroup=where, startX=x1, startY=y1, endX=x2, endY=y2)),
        native("ATTR", where+"-name", dict(parentId=where, key="NET", value=name)),
    ]


def graphics():
    return [
        native("TEXT", "note", dict(x=11, y=22, value="annotated 中文\r\n|| okay")),
        native("RECT", "box", dict(dotX1=10, dotY1=15, dotX2=130, dotY2=240)),
        native("CIRCLE", "circle", dict(centerX=40, centerY=80, radius=5)),
        native("ELLIPSE", "ellipse", dict(centerX=60, centerY=80, radiusX=5, radiusY=3)),
        native("ARC", "arc", dict(startX=10, startY=100, referX=20, referY=112, endX=30, endY=100)),
        native("POLY", "poly", dict(points=[25, 5, 26, 12, 35, 10], closed=True)),
        native("BEZIER", "curve", dict(controls=[25, 44, 26, 48, 30, 48, 32, 46])),
        native("ATTR", "box-name", dict(parentId="box", key="annotation", value="boxed")),
    ]


class SchematicScopeTests(unittest.TestCase):
    def setUp(self):
        self.case = edge.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def rejected(self, edit, reason, *, deferred, render=None):
        case = self.case
        case.set_case(rename=deferred)
        if render is not None:
            case.plan = replace(case.plan, render_page=render)
        existing = case.out/"notes.txt"
        existing.write_bytes(b"keep")
        producer = case.generator
        admit = sch_scope.admitted_plan
        paths, native_calls, proof = [], [], []

        def generator(cmd):
            result = producer(cmd)
            if "--report" in cmd:
                raw = Path(cmd[cmd.index("--report")+1]).parent/"raw"
                edit(raw)
                paths.append(raw)
            if "--file" in cmd:
                native_calls.append(cmd[cmd.index("--file")+1])
            return result

        def observe(stage, circuit, plan):
            before = project.snapshot(stage)
            try:
                return admit(stage, circuit, plan)
            finally:
                proof.append((before, project.snapshot(stage)))

        with (patch.object(case, "generator", side_effect=generator),
              patch.object(case, "client", wraps=case.client) as client,
              patch.object(sch_scope, "admitted_plan", side_effect=observe),
              patch.object(emit, "materialize_with_pages", wraps=emit.materialize_with_pages) as materialize,
              patch.object(emit.shutil, "copytree", wraps=emit.shutil.copytree) as copy,
              self.assertRaisesRegex(ValueError, reason) as blocked):
            case.run_join(escape=None, defer_ground=deferred)
        self.assertNotIn("PRIVATE_BODY_MARKER", str(blocked.exception))
        self.assertEqual(native_calls, [])
        self.assertEqual(len(paths), 1)
        self.assertEqual(len(proof), 1)
        self.assertEqual(*proof[0])
        client.assert_not_called()
        copy.assert_not_called()
        self.assertEqual(materialize.call_count, int(render is not None))
        self.assertEqual(list(case.out.iterdir()), [existing])
        self.assertEqual(existing.read_bytes(), b"keep")

    def test_unknown_or_cross_domain_page_rows_stop_both_modes_before_materialization(self):
        for deferred in (False, True):
            for kind in ("EXTENDED_DRAWING_RECORD", "PAD_NET", "ELE_PLACEHOLDER", "PIN", "DELETE_DOC"):
                with self.subTest(deferred=deferred, kind=kind):
                    def edit(root):
                        change(root/PATHS[2], lambda doc, ds: doc.append(
                            native(kind, "unreviewed", {"payload": "PRIVATE_BODY_MARKER"})))
                    self.rejected(edit, rf"SCH_PAGE 改写范围 UNKNOWN.*s-a\.esch2.*第 \d+ 行.*页图元 {kind}",
                                  deferred=deferred)

    def test_known_kinds_still_require_local_roles_and_distinct_active_rows(self):
        def edit(kind):
            def mutate(doc, docs):
                if kind == "foreign-line":
                    doc.extend(wire_records("elsewhere"))
                    doc[-2][1]["lineGroup"] = "another-page-wire"
                elif kind == "wrong-owner-type":
                    doc.extend(wire_records("elsewhere"))
                    doc[-2][1]["lineGroup"] = "local:uid-b"  # exists but is COMPONENT
                elif kind == "wrong-attr-owner":
                    doc.extend(graphics())
                    doc.append(native("ATTR", "spoofed-net", dict(parentId="box", key="NET", value="N")))
                elif kind == "missing-segment":
                    doc.append(native("WIRE", "wire-without-line", {}))
                elif kind == "dangling-attr":
                    doc.append(native("ATTR", "unowned", dict(parentId="local:uid-d", key="Mark", value="N")))
                elif kind == "nonfinite":
                    doc.append(native("TEXT", "infinite", dict(x="FILL-NONFINITE", y=0, value="bad")))
                elif kind == "bad-vector":
                    doc.append(native("CIRCLE", "bad-circle", dict(centerX=True, centerY=0, radius=3)))
                elif kind == "duplicate":
                    doc.extend(wire_records("dupe"))
                    doc.append(native("TEXT", "dupe-line", dict(x=0, y=0, value="duplicate ID"), 2099))
                elif kind == "tombstone":
                    doc.append(native("TEXT", "old-text", None))
                elif kind == "moving-group":
                    doc.append(native("TEXT", "owned-text", dict(x=1, y=2, value="part", groupId="missing")))
                elif kind == "disguised-owner":
                    doc.append(native("RECT", "foreign-host", dict(dotX1=0, dotY1=0, dotX2=10, dotY2=10,
                                                                    parentId="another-page-shape")))
                elif kind == "collaborative":
                    header, value = native("TEXT", "pending", dict(x=1, y=2, value="work"))
                    doc.append((header | {"pend": False}, value))
                else:
                    raise AssertionError(kind)

            def transform(root):
                path = root/PATHS[2]
                change(path, mutate)
                if kind == "nonfinite":
                    path.write_bytes(path.read_bytes().replace(b'"FILL-NONFINITE"', b"1e500"))
            return transform

        for i, (kind, reason) in enumerate((
            ("foreign-line", "LINE 未归属本页 WIRE"),
            ("wrong-owner-type", "LINE 未归属本页 WIRE"),
            ("wrong-attr-owner", "网络 ATTR 未绑定本页"),
            ("missing-segment", "WIRE 在本页没有 LINE"),
            ("dangling-attr", "ATTR 宿主未在本页"),
            ("nonfinite", "有限 JSON 对象"),
            ("bad-vector", "有限绘图坐标"),
            ("duplicate", "原生行身份无效或重复"),
            ("tombstone", "删除记录"),
            ("moving-group", "GROUP 归属"),
            ("disguised-owner", "未获支持的父图元"),
            ("collaborative", "记录框架"),
        )):
            with self.subTest(kind=kind):
                self.rejected(edit(kind), reason, deferred=bool(i % 2))

    def test_unwritable_framing_in_original_and_render_are_stopped_before_copy(self):
        rows = (
            ("note", "line\u2028separator", "单行分隔"),
            ("note", "line\u2029separator", "单行分隔"),
            ("note", "line\u0085separator", "单行分隔"),
            ("head||separator", "ordinary", "单行分隔"),
            ("note", "surrogate " + chr(0xd800), "UTF-8 无损"),
        )
        for i, (uid, value, reason) in enumerate(rows):
            with self.subTest(i=i):
                def add(doc, *_):
                    doc.append(native("TEXT", uid, dict(x=1, y=2, value=value)))
                def edit(root):
                    path = root/PATHS[2]
                    change(path, add)
                    # The original native frame is unambiguous; only the
                    # emitter's real reserialization would break the record.
                    self.assertEqual(page(emit.sections(path, "SCH_PAGE"))[-1][1]["value"], value)
                self.rejected(edit, f"生成原件.*{reason}", deferred=bool(i % 2))
                self.rejected(lambda root: None, f"标注后.*{reason}", deferred=not bool(i % 2), render=add)

    def test_opaque_companion_checks_only_actual_rewrite_framing(self):
        for deferred in (False, True):
            for code in ("separator", "header", "surrogate"):
                with self.subTest(deferred=deferred, code=code):
                    def insert(root):
                        def append(doc, docs):
                            uid = "companion||mark" if code == "header" else "library-only"
                            value = {"separator": "a\u0085b", "surrogate": chr(0xd800)}.get(code, "ordinary")
                            companion = [(dict(type="DOCHEAD", ticket=1), dict(docType="SYMBOL", uuid="outside")),
                                         native("ELE_PLACEHOLDER", uid, dict(label=value))]
                            docs.insert(0, companion)
                        change(root/PATHS[2], append)
                    reason = "UTF-8 无损" if code == "surrogate" else "单行分隔"
                    self.rejected(insert, f"伴随段第 2 行.*{reason}", deferred=deferred)

    def test_specialized_existing_document_writer_is_used_without_a_dependency(self):
        doc = [(dict(type="DOCHEAD", ticket=1), dict(docType="DEVICE", uuid="device-sample")),
               native("META", "meta", dict(description="a\u0085b", extra="content no semantic claim"))]
        def existing_writer(rows):
            return "".join(f"{json.dumps(h)}||{json.dumps(b)}|\n" for h,b in rows)
        with patch.object(emit, "_encode_document", side_effect=existing_writer, create=True) as writer:
            sch_scope._companion_framing(doc, "one.esch2", 12)
        writer.assert_called_once_with(doc)

    def test_page_component_needs_coords_and_document_local_device_reference(self):
        for deferred in (False, True):
            for case, reason in (("x-y-missing", "COMPONENT 缺少有限"),
                                 ("x-y-bool", "COMPONENT 缺少有限"),
                                 ("out-of-native-range", "COMPONENT 缺少有限"),
                                 ("missing-device", "没有唯一的同文件 DEVICE"),
                                 ("other-page", "没有唯一的同文件 DEVICE"),
                                 ("symbol-not-device", "没有唯一的同文件 DEVICE"),
                                 ("inline-missing", "没有唯一的同文件 DEVICE")):
                with self.subTest(deferred=deferred, case=case):
                    def add(doc, docs):
                        if case == "x-y-missing":
                            doc.append(native("COMPONENT", "free-instance", dict(attrs={})))
                            return
                        x = {"x-y-bool": False, "out-of-native-range": 10**400}.get(case, 1)
                        doc.append(native("COMPONENT", "free-instance", dict(attrs={}, x=x, y=2)))
                        if case in ("x-y-bool", "out-of-native-range"):
                            return
                        identifier = "device:uid-01" if case == "other-page" else "undefined-native-device"
                        if case == "symbol-not-device":
                            docs.append([(dict(type="DOCHEAD", ticket=1),
                                          dict(docType="SYMBOL", uuid=identifier))])
                        if case == "inline-missing":
                            doc[-1][1]["attrs"]["Device"] = identifier
                        else:
                            doc.append(native("ATTR", "foreign-device", dict(
                                parentId="free-instance", key="Device", value=identifier)))
                    self.rejected(lambda r: change(r/PATHS[2], add), reason, deferred=deferred)

        def render(doc, _, sheet):
            doc.extend([native("COMPONENT", "free-instance", dict(x=1, y=2, attrs={})),
                        native("ATTR", "foreign-device", dict(parentId="free-instance", key="Device",
                                                              value="undefined-native-device"))])
        self.rejected(lambda r: None, "标注后.*没有唯一的同文件 DEVICE", render=render, deferred=True)

    def test_page_and_section_ambiguities_preserve_existing_plan_authority(self):
        def second_page(root):
            path = root/PATHS[2]
            path.write_bytes(path.read_bytes() + edge.text_doc("SCH_PAGE", "second-page", []).encode())

        def foreign_domain(root):
            path = root/PATHS[2]
            path.write_bytes(path.read_bytes() + edge.text_doc("PCB", "sneaky-board", []).encode())

        def wrong_members(root):
            path = root/PATHS[2]
            def edit(doc, _):
                attr = next(b for h, b in doc if h["type"] == "ATTR" and b["key"] == "Designator")
                attr["value"] = "another-page-member"
            change(path, edit)

        def duplicate_uuid(root):
            a, b = root/PATHS[1], root/PATHS[2]
            uuid = page(emit.sections(a, "SCH_PAGE"))[0][1]["uuid"]
            change(b, lambda p, ds: p[0][1].update(uuid=uuid))

        for i, (edit, reason) in enumerate(((second_page, "仅支持一份 SCH_PAGE"),
                                            (foreign_domain, "不是已知的原理图内嵌库域"),
                                            (wrong_members, "页路径或器件清单不匹配"),
                                            (duplicate_uuid, "原理图页原生 UUID 重复"))):
            with self.subTest(edit=edit.__name__):
                self.rejected(edit, reason, deferred=bool(i % 2))

    def test_render_cannot_add_unknown_page_rows_or_orphan_a_wire_before_copy(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                def render(doc, props, sheet):
                    if deferred:
                        doc.append(native("EXTENDED_DRAWING_RECORD", "after-admission", {}))
                    else:
                        doc.extend(wire_records("new-wire"))
                        doc[-2][1]["lineGroup"] = "absent-wire"
                reason = "未证实可改写的页图元" if deferred else "未归属本页 WIRE"
                self.rejected(lambda root: None, f"标注后.*{reason}", deferred=deferred, render=render)


class KnownSchematicPaths(unittest.TestCase):
    @unittest.skipUnless(gate.NODE, "需要 Node 验证实际原生脚本的创建/保存")
    def test_real_control_wire_ports_flags_and_graphics_survive_both_modes(self):
        self.check_real_control_scope(borrow_managed=False)

    @unittest.skipUnless(gate.NODE, "需要 Node 验证实际原生脚本的创建/保存")
    def test_real_control_scope_rejects_borrowed_managed_device_before_copy_in_both_modes(self):
        self.check_real_control_scope(borrow_managed=True)

    @unittest.skipUnless(gate.NODE, "需要 Node 验证实际原生脚本的创建/保存")
    def test_real_control_scope_with_equivalent_reopened_polygon_refuses_seal(self):
        self.check_real_control_scope(borrow_managed=False, reopened_polygon=True)

    def check_real_control_scope(self, *, borrow_managed, reopened_polygon=False):
        h35 = wire_scope.WireScopeTests()
        h35.setUp()
        self.addCleanup(h35.doCleanups)
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case = h35.prepare(rename=deferred, numbered=True)
                if not borrow_managed and not reopened_polygon:
                    h35.use_exact_reopen()
                written, export = h35.capture_native_export()
                props = {b.ref: (p.sheet, b.uid) for p in case.plan.pages for b in p.bindings}
                input_plan = replace(case.plan, pages=tuple(replace(p, path=PATHS[p.sheet] if deferred else None)
                                                           for p in case.plan.pages))
                def render(doc, _props, sheet):
                    labels.control_page(doc, _props, sheet)
                    labels.add(doc, "TEXT", dict(x=180, y=400, value=f"Reviewed page {sheet}"))
                case.plan = replace(input_plan, render_page=render)
                producer = case.generator
                stage_proof = []

                def emit_edges(cmd):
                    result = producer(cmd)
                    if "--report" not in cmd:
                        return result
                    project_dir = Path(cmd[cmd.index("--report")+1]).parent/"raw"
                    source = json.loads(Path(cmd[cmd.index("--design")+1]).read_bytes())["sch"]
                    self.assertEqual((len(source["wires"]), len(source["ports"]), len(source["flags"])),
                                     (8, 5, 3))
                    for n, name in PATHS.items():
                        def augment(doc, docs):
                            for i,w in enumerate(w for w in source["wires"] if w["sheet"] == n):
                                doc.extend(wire_records(f"wire-{i}", w["net"], w["points"]))
                            for i,marker in enumerate(m for key in ("ports", "flags") for m in source[key]
                                                      if m["sheet"] == n):
                                uid = f"mark-{i}"
                                x,y = marker["at"]
                                doc.append(native("COMPONENT", uid, dict(x=x, y=y, attrs={})))
                                doc.append(native("ATTR", uid+"-net", dict(
                                    parentId=uid, key="Global Net Name", value=marker["net"], x=x, y=y)))
                            component = next(h["id"] for h,b in doc if h["type"] == "COMPONENT")
                            doc.append(native("ATTR", "pin-label", dict(parentId=component+"-pin-native",
                                                                          key="Pin Name", value="P1")))
                            doc.extend(graphics())
                            local_device = f"control-independent-device-{n}"
                            if borrow_managed:
                                # Reproduce the old fixture's extra claim on a real planned instance.
                                current_ref = next(b for h,b in doc if h["type"] == "ATTR" and b["key"] == "Device")
                                local_device = current_ref["value"]
                            else:
                                docs.append([
                                    (dict(type="DOCHEAD", ticket=1), dict(docType="DEVICE", uuid=local_device)),
                                    native("META", "META", dict(attributes=dict(Name="Independent drawing device"))),
                                ])
                            doc.append(native("COMPONENT", "explicit-local", dict(x=300, y=380, attrs={})))
                            doc.append(native("ATTR", "device-local", dict(
                                parentId="explicit-local", key="Device", value=local_device)))
                            lib = [(dict(type="DOCHEAD", ticket=1), dict(docType="SYMBOL", uuid="symbol-lib")),
                                   native("ELE_PLACEHOLDER", "symbol-placeholder", dict(key="within library"))]
                            if deferred:
                                docs.insert(0,lib)
                                doc[1:] = reversed(doc[1:])
                            else:
                                docs.append(lib)
                        change(project_dir/name, augment)
                    return result

                def prove(raw, dest, *args, **kwargs):
                    before = project.snapshot(raw)
                    try:
                        return actual_materialize(raw, dest, *args, **kwargs)
                    finally:
                        stage_proof.append((before, project.snapshot(raw)))

                actual_materialize = emit.materialize_with_pages
                # Product wire conversion and real Node pour/save with an independent
                # synthetic native API, not a real editor or a netlist-only result.
                with patch.object(case, "generator", side_effect=emit_edges):
                    with h35.producer(geometry=h35.geometry, report=gate.record_report, node=True,
                                      wire_fn=control.wire) as proof:
                        with patch.object(emit, "materialize_with_pages", side_effect=prove):
                            if borrow_managed:
                                with (patch.object(emit.shutil, "copytree", wraps=emit.shutil.copytree) as copy,
                                      patch.object(case, "client", wraps=case.client) as client,
                                      self.assertRaisesRegex(ValueError,
                                          r"DEVICE 保全 UNKNOWN.*受管 UUID device:uid-1 应属页 s-a\.esch2"
                                          r".*实际冲突宿主 s-a\.esch2.*实例 explicit-local")):
                                    h35.build(proof[0], deferred=deferred, required=True, export=export)
                                copy.assert_not_called()
                                client.assert_not_called()
                            elif reopened_polygon:
                                h35.assert_polygon_refused(
                                    lambda: h35.build(proof[0], deferred=deferred, required=True, export=export),
                                    written)
                            else:
                                report = h35.finish(
                                    h35.build(proof[0], deferred=deferred, required=True, export=export), deferred)
                if borrow_managed:
                    self.assertEqual(written, [])
                    self.assertEqual(proof[1], ["geometry", "wire", "plan", "report"])
                    self.assertEqual(proof[2], [])
                    self.assertEqual(len(stage_proof), 1)
                    self.assertEqual(*stage_proof[0])
                    self.assertFalse(case.final.exists())
                    self.assertEqual(list(case.out.iterdir()), [])
                    continue
                self.assertEqual(proof[2], ["create", "save"])
                self.assertEqual(len(stage_proof), 1)
                self.assertEqual(*stage_proof[0])
                if reopened_polygon:
                    continue
                h35.assert_delivered_export(written)
                self.assertEqual(report["ground_geometry"]["status"], "PASS")
                output = case.out/"project"
                endpoints = {(props[case.ref[uid]][0], 180+100*i, 200+10*j): (net, f"{case.ref[uid]}.{pin}")
                             for i, (uid,pins) in enumerate(zip(edge.UIDS, edge.PINS, strict=True))
                             for j,(pin,net) in enumerate(pins.items())}
                self.assertEqual(terminals.saved([output/PATHS[n] for n in (1,2)], endpoints),
                                 dict(status="PASS", ends=8, nets=3, sheets=2))
                for n, name in PATHS.items():
                    docs = emit.sections(output/name, "SCH_PAGE", saved=True)
                    actual = {h["type"] for h,b in page(docs)}
                    self.assertTrue({"TEXT","RECT","LINE","WIRE","ARC","POLY","CIRCLE","ELLIPSE","BEZIER"} <= actual)
                    self.assertTrue(any(b.get("value") == f"Reviewed page {n}" for h,b in page(docs)
                                        if h["type"] == "TEXT"))
                    self.assertTrue(any(b.get("value") == "annotated 中文\r\n|| okay" for h,b in page(docs)
                                        if h["type"] == "TEXT"))
                    self.assertTrue(any(d[0][1]["docType"] == "SYMBOL" and d[1][0]["type"] == "ELE_PLACEHOLDER"
                                        for d in docs))
                    local_device = f"control-independent-device-{n}"
                    local, = [b for h,b in page(docs) if h["type"] == "COMPONENT" and h["id"] == "explicit-local"]
                    reference, = [b for h,b in page(docs) if h["type"] == "ATTR" and h["id"] == "device-local"]
                    self.assertEqual((local["x"], local["y"], local["attrs"]), (300, 380, {}))
                    self.assertEqual((reference["parentId"], reference["key"], reference["value"]),
                                     ("explicit-local", "Device", local_device))
                    library, = [d for d in docs if d[0][1]["uuid"] == local_device]
                    self.assertEqual(library[0][1]["docType"], "DEVICE")
                    self.assertEqual(library[1][1]["attributes"]["Name"], "Independent drawing device")
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

    def test_legacy_timer_scope_and_real_renderer_keep_compact_native_wires(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, dest = root/"raw", root/"project"
            circuit = {"parts": {"U1": {"value": "TIMER"}}, "requirements": {"frequency_hz": 7}}
            plan = timer_board.emission(circuit)
            plan = replace(plan, pages=(replace(plan.pages[0], bindings=plan.pages[0].bindings[:1]),))
            fragment(stage/"timer.esch2", ["U1"], wires=True)  # established old page has no native UUID
            fragment(stage/"board.epcb2", ["U1"])
            before = project.snapshot(stage)
            checked = sch_scope.admitted_plan(stage, circuit, plan)
            sch, board = emit.materialize(stage, dest, circuit, plan=checked)
            self.assertEqual(project.snapshot(stage), before)
            docs = emit.sections(sch, "SCH_PAGE", saved=True)
            self.assertNotIn("uuid", page(docs)[0][1])
            self.assertIn("7 Hz", sch.read_text(encoding="utf8"))
            self.assertTrue(board.is_file())


if __name__ == "__main__":
    unittest.main()
