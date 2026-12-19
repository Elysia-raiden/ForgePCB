"""合成片段经过实际构建、emit、导出封存与装配副表入口；不运行客户端或布线。"""
from argparse import Namespace
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli
from forgepcb import assembly_plan, build_binding, builder, emit, fabrication, grid, nets, project
if __package__:
    from .test_assembly_export import MIXED, fragment, refs
    from .test_emit_plan import fragment as document, read
    from .test_ground_pour import NODE, observe_ground_command
else:
    from test_assembly_export import MIXED, fragment, refs
    from test_emit_plan import fragment as document, read
    from test_ground_pour import NODE, observe_ground_command


_MISSING = object()


def rewrite_document(path, edit):
    domain = "PCB" if path.suffix == ".epcb2" else "SCH_PAGE"
    docs = emit.sections(path, domain)
    edit(docs)
    path.write_bytes("".join(f"{emit.encode(h)}||{emit.encode(b)}|\n"
                             for doc in docs for h, b in doc).encode())


def write_footprints(path, names):
    def modify(docs):
        props = emit.properties(docs[0])
        devices = {d[0][1]["uuid"]: d[1][1]["attributes"] for d in docs[1:]}
        for attrs in props.values():
            if "Designator" in attrs:
                name = names[attrs["Designator"]["value"]]
                attrs["Footprint"]["value"] = name
                devices[attrs["Device"]["value"]]["Footprint"] = name

    rewrite_document(path, modify)


class BuildBindingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inputs(MIXED)

    def inputs(self, rows):
        self.design, self.tables = fragment(rows)
        self.intent = self.design.pop("assembly")
        del self.intent["revision"], self.design["revision"]
        self.design["board"] = dict(layers=2)
        self.parts = self.design["parts"]
        self.circuit = dict(parts={p["id"]: dict(value=p["value"], pins=p["pins"]) for p in self.parts})
        bindings = tuple(emit.Binding(p["id"], p["object_id"], "$"+p["object_id"]) for p in self.parts)
        self.plan = emit.Plan((emit.Page(3, bindings[::-1]),), {}, None, None)
        self.poses = deepcopy(self.design["pcb"]["place"])
        self.document_names = dict.fromkeys(self.poses, "P")
        self.export_names = {}
        self.mapping = self.review = None
        self.editor = "synthetic"
        self.generation_reply = dict(ok=True, value=dict(fills=1))
        self.out = self.root/str(len(list(self.root.iterdir())))
        self.out.mkdir()
        self.final = self.out/"design.json"

    def generator(self, cmd):
        if "--file" in cmd and Path(cmd[cmd.index("--file")+1]).name == "ground-pour.js":
            return emit.encode(self.generation_reply)
        if "--design" in cmd:
            path = Path(cmd[cmd.index("--design")+1])
            self.assertNotEqual(path, self.final)
            spec = json.loads(path.read_bytes())
            self.assertNotIn("assembly", spec)
            self.assertNotIn("revision", spec)
            self.assertFalse(any("object_id" in p for p in spec["parts"]))
        if "--report" in cmd:
            path = Path(cmd[cmd.index("--report")+1])
            clean = dict(errors=0, findings=[], warnings=[])
            builder.save(path, dict(audit=dict(ok=True), netcheck=dict(match=True),
                                    validate=clean, drc=clean, lint=clean, erc=clean, pcb=dict(rats=0)))
            raw = path.parent/"raw"
            document(raw/"p.esch2", list(self.poses))
            document(raw/"b.epcb2", list(reversed(self.poses)))
            for name in ("p.esch2", "b.epcb2"):
                write_footprints(raw/name, self.document_names)
            builder.save(raw/"stub.eprj3", dict(name="stub", format="folder",
                                               profile=dict(pcbs=["b"], sheets=["p"])))
        return emit.encode(dict(ok=True, value=dict(fills=1), summary=dict(error=0, warning=0)))

    def client(self, cmd):
        self.assertFalse(self.final.exists())
        if cmd[-1] == "doctor":
            return emit.encode(dict(ok=True, value=dict(ok=True, version=self.editor)))
        root = Path(cmd[cmd.index("--dir")+1])

        def side(name):
            facts, doc = read(root/name)
            packages = {attrs["Designator"]["value"]: attrs["Footprint"]["value"]
                        for attrs in emit.properties(doc).values() if "Designator" in attrs}
            return dict(projectId="demo", version="2.0.0", components={
                r: dict(props={"Designator": r, "Unique ID": uid, "Channel ID": channel, "Value": value,
                               "Footprint": self.export_names.get(packages[r], packages[r])},
                        pinInfoMap={"1": dict(number="1", net="a")})
                for r, (uid, channel, value, _) in facts.items()})

        poses = [dict(ref=r, x=x, y=y, angle=a, layer=1, locked=False)
                 for r, (x, y, a) in self.poses.items()]
        clean = {"pass": True, "issues": []}
        value = dict(sch=side("p.esch2"), pcb=side("b.epcb2"), poses=poses, groundFills=1,
                     drc=dict(schematic=clean, layout=clean, ratlines=dict(items=[], hasMore=False)))
        self.mutate(value)
        return emit.encode(dict(ok=True, value=value))

    def mutate(self, value):
        pass

    def build(self, export=cli.export, *, legacy=False, wire=lambda d, g: {"wires": ["stub"]}):
        args = Namespace(out=self.out, node="", scripts=self.root, format_dir=self.root)
        inputs = self.design, self.intent, self.circuit, self.mapping
        before = deepcopy(inputs)
        options = ({} if legacy else dict(assembly_intent=self.intent, footprint_map=self.mapping,
                                          footprint_review=self.review))
        try:
            with (patch.object(builder, "run", self.generator), patch.object(cli, "run", self.client),
                  patch.object(builder, "verify_board", return_value={}),
                  patch.object(builder.clearance, "verify", return_value={}),
                  patch.object(grid, "route", return_value=(["track"], [], 0))):
                return builder.build(args, export, self.circuit, self.design, {}, grid.Rules(),
                                     wire, lambda a, b, p: nets.check(a, b), emit_plan=self.plan, **options)
        finally:
            self.assertEqual(before, inputs)

    def test_final_contract_is_consumed_after_renumber_and_reorder(self):
        for rows in (MIXED, [("R9", "FIT", "machine"), ("J1", "FIT", "hand"), *MIXED[2:]]):
            self.inputs(rows)
            self.parts.reverse()
            report = self.build()
            result = json.loads(self.final.read_bytes())
            fingerprint = project.digest(project.snapshot(self.out/"project"))
            sch, pcb, evidence = nets.decode((self.out/"nets.json").read_bytes())
            self.assertEqual(evidence["fingerprint"], fingerprint)
            self.assertEqual(report["fingerprint"], fingerprint)
            self.assertEqual(result["assembly"], dict(self.intent, revision=fingerprint))
            self.assertEqual(result["pcb"]["tracks"], ["track"])
            self.assertEqual(result["sch"]["wires"], ["stub"])
            for side in (sch, pcb):
                plan = assembly_plan.resolve(result, native={p.ref: k for k, p in side.items()},
                                             fingerprint=fingerprint)
                self.assertEqual(plan["variant"], "demo")
                self.assertEqual([(p["designator"], p["state"], p["installation"]) for p in plan["items"]], rows)
            for name, data in self.tables.items():
                (self.out/name).write_bytes(data)
            for data in fabrication.assembly(self.out, result).values():
                self.assertCountEqual(refs(data), [rows[0][0], "L4"])
            self.assertEqual({name: (self.out/name).read_bytes() for name in self.tables}, self.tables)

    def test_explicit_role_change_without_renumber(self):
        by_id = {item["object_id"]: item for item in self.intent["items"]}
        by_id["native:1"]["installation"] = "hand"
        by_id["native:2"]["installation"] = "machine"
        self.build()
        for name, data in self.tables.items():
            (self.out/name).write_bytes(data)
        for data in fabrication.assembly(self.out, json.loads(self.final.read_bytes())).values():
            self.assertCountEqual(refs(data), ["R9", "L4"])

    def two_footprints(self):
        self.parts[1]["footprint"]["name"] = "Q"
        self.document_names[self.parts[1]["id"]] = "Q"
        for name, raw in self.tables.items():
            self.tables[name] = raw.decode("utf-16").replace("\tP\tnative:2", "\tQ\tnative:2").encode("utf-16")

    def mapped(self):
        self.two_footprints()
        self.document_names = {ref: "id:"+key for ref, key in self.document_names.items()}
        self.export_names = {"id:P": "code-7", "id:Q": "code-9"}
        # 复核的期望从独立设计和预先已知的合成库建立，不读取生成结果。
        self.mapping = dict(schema=1, source=dict(reference="fixture-library:review",
                                                  revision="release-1", sha256="a"*64),
                            scope=build_binding.footprint_scope(self.design, self.intent["variant"]),
                            editor="synthetic", items=[
                                dict(object_id=p["object_id"], design=p["footprint"]["name"],
                                     netlist="code-9" if p["footprint"]["name"] == "Q" else "code-7",
                                     document="id:"+p["footprint"]["name"]) for p in self.parts[::-1]])
        self.review = project.digest(self.mapping)

    def test_reviewed_footprint_mapping_can_use_both_native_namespaces(self):
        self.mapped()
        report = self.build()
        result = json.loads(self.final.read_bytes())
        self.assertEqual(report["footprint_binding"], dict(
            mode="reviewed", schema=1, sha256=self.review, editor=self.editor,
            scope=self.mapping["scope"], source=self.mapping["source"],
            parts=5, fingerprint=result["revision"]))
        for name, raw in self.tables.items():
            (self.out/name).write_bytes(raw)
        self.assertCountEqual(refs(fabrication.assembly(self.out, result)["assembly-positions.tsv"]), ["J1", "L4"])

    def test_reviewed_mapping_follows_uid_after_renumber_and_reorder(self):
        self.mapped()
        mapping, review = self.mapping, self.review
        rows = [("R9", "FIT", "machine"), ("J1", "FIT", "hand"), *MIXED[2:]]
        self.inputs(rows)
        self.mapped()
        self.mapping, self.review = mapping, review
        self.parts.reverse()
        self.build()
        design = json.loads(self.final.read_bytes())
        ids = {row["designator"]: row["object_id"] for row in assembly_plan.resolve(design)["items"]}
        self.assertEqual(ids["R9"], "native:1")
        self.assertEqual(ids["J1"], "native:2")
        for name, raw in self.tables.items():
            (self.out/name).write_bytes(raw)
        self.assertCountEqual(refs(fabrication.assembly(self.out, design)["assembly-bom.tsv"]), ["R9", "L4"])

    def test_missing_ambiguous_or_wrong_mapping_or_outdated_evidence(self):
        for mode in ("none", "no-review", "changed-source", "old-editor", "old-design", "old-variant",
                     "unsupported-schema", "wrong-uid", "duplicate", "missing", "wrong-design", "ambiguous",
                     "only-netlist-mapping", "missing-source"):
            self.inputs(MIXED)
            self.mapped()
            if mode == "none":
                self.mapping = self.review = None
            elif mode == "no-review":
                self.review = None
            elif mode == "changed-source":
                # 未经独立复核，不得仅改版本标签就重包。
                self.mapping["source"]["revision"] = "release-2"
            elif mode == "old-editor":
                self.editor = "synthetic-new-version"
            elif mode == "old-design":
                self.parts[1]["footprint"]["pads"] = [[1, 0, 0, 100, 100]]
            elif mode == "old-variant":
                self.design["variant"] = self.intent["variant"] = "other"
            else:
                items = {r["object_id"]: r for r in self.mapping["items"]}
                if mode == "unsupported-schema":
                    self.mapping["schema"] = 2
                elif mode == "wrong-uid":
                    items["native:2"]["object_id"] = "not-a-part"
                elif mode == "duplicate":
                    self.mapping["items"].append(items["native:2"])
                elif mode == "missing":
                    self.mapping["items"].remove(items["native:2"])
                elif mode == "wrong-design":
                    items["native:2"]["design"] = "P"
                elif mode == "ambiguous":
                    items["native:2"]["document"] = "id:P"
                elif mode == "only-netlist-mapping":
                    items["native:2"]["document"] = "Q"
                elif mode == "missing-source":
                    del self.mapping["source"]["revision"]
                self.review = project.digest(self.mapping)
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "封装"):
                self.build()
            self.assertFalse(self.final.exists())

    def test_swap_two_real_document_footprints_and_reseal_never_delivers_contract(self):
        self.two_footprints()
        reference = self.build()
        old = json.loads(self.final.read_bytes())
        before = json.loads((self.out/"nets.json").read_bytes())["value"]
        self.inputs(MIXED)
        self.two_footprints()
        self.document_names.update(J1="Q", R9="P")
        sealed = {}

        def export(args):
            result = cli.export(args)
            self.assertEqual(result["status"], "PASS")
            sealed.update(result)
            self.assertEqual(result["fingerprint"], project.digest(project.snapshot(args.project)))
            return result

        with self.assertRaisesRegex(ValueError, r"J1|R9"):
            self.build(export)
        self.assertFalse(self.final.exists())
        changed = json.loads((self.out/"nets.json").read_bytes())
        self.assertNotEqual(reference["fingerprint"], sealed["fingerprint"])
        for side in ("sch", "pcb"):
            for ref in ("J1", "R9"):
                self.assertNotEqual(before[side]["components"][ref]["props"]["Footprint"],
                                    changed["value"][side]["components"][ref]["props"]["Footprint"])
                changed["value"][side]["components"][ref]["props"]["Footprint"] = (
                    before[side]["components"][ref]["props"]["Footprint"])
        self.assertEqual(before, changed["value"])
        for name, data in self.tables.items():
            (self.out/name).write_bytes(data)
        for data in fabrication.assembly(self.out, old).values():
            self.assertCountEqual(refs(data), ["J1", "L4"])
        with self.assertRaises(ValueError):
            assembly_plan.resolve(old, fingerprint=sealed["fingerprint"])

    def test_old_matching_netlist_properties_resealed_to_new_bytes_fail_delivery_readback(self):
        for mode in ("attribute", "device", "device-reference"):
            self.inputs(MIXED)
            self.two_footprints()
            fingerprints = set()

            generator = self.generator

            def generate(command):
                result = generator(command)
                if "eda.js" in command[1] and mode != "attribute":
                    path = Path(command[command.index("--dir")+1])/"p.esch2"

                    def corrupt(docs):
                        attrs = next(a for a in emit.properties(docs[0]).values()
                                     if a.get("Designator", {}).get("value") == "J1")
                        device = attrs["Device"]["value"]
                        if mode == "device":
                            meta = next(d[1][1]["attributes"] for d in docs[1:] if d[0][1]["uuid"] == device)
                            meta["Footprint"] = "Q"
                        else:
                            attrs["Device"]["value"] = "other-device"

                    rewrite_document(path, corrupt)
                return result

            if mode == "attribute":
                self.document_names.update(J1="Q", R9="P")

            def lost_current_footprints(value):
                for side in ("sch", "pcb"):
                    parts = value[side]["components"]
                    parts["J1"]["props"]["Footprint"] = "P"
                    parts["R9"]["props"]["Footprint"] = "Q"

            def export(args):
                report = cli.export(args)
                self.assertEqual(report["status"], "PASS")
                fingerprints.add(report["fingerprint"])
                return report

            self.mutate = lost_current_footprints
            with (self.subTest(mode=mode), patch.object(self, "generator", generate),
                  self.assertRaisesRegex(ValueError, "交付原生封装|缺少封装")):
                self.build(export)
            self.assertFalse(self.final.exists())
            self.assertEqual(fingerprints, {project.digest(project.snapshot(self.out/"project"))})

    def test_unbound_legacy_build_and_old_contract_reuse(self):
        for p in self.parts:
            del p["object_id"]
        self.build(legacy=True)
        with self.assertRaisesRegex(ValueError, "缺少显式装配声明"):
            fabrication.assembly(self.out, json.loads(self.final.read_bytes()))
        self.inputs(MIXED)
        self.build()
        old = json.loads(self.final.read_bytes())
        for legacy in (True, False):
            self.inputs(MIXED)
            self.design = old
            with self.assertRaises(ValueError):
                self.build(legacy=legacy)
            self.assertFalse(self.final.exists())

    def test_top_build_cannot_silently_forward_unowned_pcb_sides(self):
        for legacy in (True, False):
            with self.subTest(legacy=legacy):
                self.inputs(MIXED)
                part = self.parts[0]
                self.design["pcb"]["sides"] = {part["id"]: dict(object_id=part["object_id"], layer=2)}
                if legacy:
                    for row in self.parts:
                        del row["object_id"]
                with (patch.object(self, "generator", wraps=self.generator) as generate,
                      self.assertRaisesRegex(ValueError, r"pcb\.sides.*装配")):
                    self.build(legacy=legacy)
                generate.assert_not_called()
                self.assertFalse(self.final.exists())

        def inject(design, geometry):
            design["pcb"]["sides"] = {"J1": {"layer": 2}}
            return {}

        self.inputs(MIXED)
        for row in self.parts:
            del row["object_id"]
        original = self.generator
        with patch.object(self, "generator", side_effect=original) as generator:
            with self.assertRaisesRegex(ValueError, r"pcb\.sides.*装配"):
                self.build(legacy=True, wire=inject)
            self.assertEqual(generator.call_count, 1)
            self.assertIn("--geometry", generator.call_args.args[0])
        self.assertFalse(self.final.exists())

    def test_reject_invalid_intent_identity_or_pose(self):
        for change in (
            lambda: self.intent.update(revision="stale"),
            lambda: self.intent.update(variant="other"),
            lambda: self.intent["coordinates"].update(length_unit="mm"),
            lambda: self.intent["items"].pop(),
            lambda: self.intent["items"].append(self.intent["items"][0]),
            lambda: self.intent["items"][0].update(layer="B"),
            lambda: self.intent["items"][0].update(state="HOLD", installation=None),
            lambda: self.intent["items"][0].update(installation=None),
            lambda: self.intent["items"][0].update(object_id="J1"),
            lambda: self.design.update(revision="old"),
            lambda: self.design["board"].update(layers=4),
            lambda: self.parts[0].pop("object_id"),
            lambda: self.parts[0].update(pins={"1": "wrong"}),
            lambda: self.parts[1].update(id="J1"),
            lambda: self.design["pcb"]["place"].pop("J1"),
            lambda: self.design["pcb"]["place"].update(J1=[1, 0, 45]),
        ):
            self.inputs(MIXED)
            change()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.build()
            self.assertFalse(self.final.exists())

    def test_swapped_emit_bindings_even_if_both_exports_would_agree(self):
        page, = self.plan.pages
        a, b, *rest = page.bindings
        page = replace(page, bindings=(replace(a, uid=b.uid), replace(b, uid=a.uid), *rest))
        self.plan = replace(self.plan, pages=(page,))
        with self.assertRaisesRegex(ValueError, "设计稳定身份"):
            self.build()
        self.assertFalse(self.final.exists())

    def test_reject_swaps_on_either_native_side_and_observed_pose_drift(self):
        def swap(value, sides):
            for name in sides:
                parts = value[name]["components"]
                parts["J1"]["props"]["Unique ID"] = "native:2"
                parts["R9"]["props"]["Unique ID"] = "native:1"

        for change in (lambda v: swap(v, ["sch"]), lambda v: swap(v, ["pcb"]),
                       lambda v: swap(v, ["sch", "pcb"]),
                       lambda v: v["pcb"]["components"]["J1"]["props"].update({"Channel ID": "other"}),
                       lambda v: v["poses"][0].update(x=55), lambda v: v["poses"][0].update(layer=2)):
            self.inputs(MIXED)
            self.mutate = change
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.build()
            self.assertFalse(self.final.exists())

    def test_native_sides_agree_but_pins_do_not_match_input(self):
        def change(value):
            for name in ("sch", "pcb"):
                value[name]["components"]["J1"]["pinInfoMap"]["1"]["net"] = "changed"

        self.mutate = change
        with self.assertRaisesRegex(ValueError, "J1 原生引脚"):
            self.build()
        self.assertFalse(self.final.exists())

    def test_generator_cannot_replace_independent_pose_or_insert_contract(self):
        for field in ("pose", "contract", "scope"):
            self.inputs(MIXED)

            def change(design, geometry):
                if field == "pose":
                    design["pcb"]["place"]["J1"][0] = 12
                    self.poses["J1"][0] = 12
                elif field == "contract":
                    design["assembly"] = self.intent
                else:
                    design["name"] = "another-design"
                return {}

            with self.subTest(field=field), self.assertRaises(ValueError):
                self.build(wire=change)
            self.assertFalse(self.final.exists())

    def test_export_cannot_substitute_a_different_project_and_reseal(self):
        def export(args):
            (args.project/"extra.ecfg").write_bytes(b"changed")
            return cli.export(args)

        with self.assertRaisesRegex(ValueError, "版本"):
            self.build(export)
        self.assertFalse(self.final.exists())

    def test_reject_unsealed_or_stale_evidence_even_with_pass(self):
        for mode in ("unsealed", "stale", "both"):
            self.inputs(MIXED)

            def export(args):
                report = cli.export(args)
                raw = json.loads(args.out.read_bytes())
                del raw["forgepcb"]
                if mode != "unsealed":
                    raw["forgepcb"] = nets.seal(raw, "0"*64, report["editor"])
                    if mode == "both":
                        report.update(raw["forgepcb"])
                args.out.write_text(emit.encode(raw), encoding="utf8")
                return report

            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.build(export)
            self.assertFalse(self.final.exists())

    def old_count_export(self, observed, reported):
        """合成旧导出器：实际使用保存的生成副本与同版封存，但不替消费者检查计数。"""
        def export(args):
            self.assertTrue(args.drc and args.ground)
            self.assertFalse(getattr(args, "ground_geometry", False))
            raw = json.loads(self.client(["synthetic", "eda.js", "run", "--dir", str(args.project)]))
            value = raw["value"]
            if observed is _MISSING:
                del value["groundFills"]
            else:
                value["groundFills"] = observed
            fingerprint = project.digest(project.snapshot(args.project))
            raw["forgepcb"] = nets.seal(raw, fingerprint, self.editor)
            content = project.canonical(raw).encode("utf-8")
            with args.out.open("xb") as file:
                file.write(content)
            sch, pcb, evidence = nets.decode(content)
            check = nets.check(sch, pcb)
            native = nets.review(value["drc"])
            self.assertEqual((check["connectivity"], check["properties"], native["status"]),
                             ("PASS", "MATCH", "PASS"))
            report = dict(status="PASS", native=native) | evidence
            if reported is not _MISSING:
                report["ground_fills"] = reported
            return report
        return export

    def legacy_case(self, legacy):
        self.inputs(MIXED)
        if legacy:
            for part in self.parts:
                del part["object_id"]

    def assert_unpublished(self, *, diagnostic):
        self.assertFalse(self.final.exists())
        self.assertFalse((self.out/"project").exists())
        self.assertFalse(list(self.out.rglob("delivery.json")))
        self.assertEqual((self.out/"nets.json").is_file(), diagnostic)

    def test_both_builds_reject_invalid_independently_sealed_count_sources(self):
        cases = (
            (True, 1, r"value\.groundFills"), (1, True, "报告 ground_fills"),
            (1.0, 1, r"value\.groundFills"), (1, 1.0, "报告 ground_fills"),
            (-1, -1, r"value\.groundFills"), (1, -1, "报告 ground_fills"),
            ("nonempty", "nonempty", r"value\.groundFills"), (1, "1", "报告 ground_fills"),
            (0, 0, r"value\.groundFills"), (1, 0, "报告 ground_fills"),
            (2, 1, "计数不一致"), (_MISSING, 1, r"value\.groundFills"),
            (1, _MISSING, "报告 ground_fills"),
        )
        for legacy in (True, False):
            for sent, reported, reason in cases:
                with self.subTest(legacy=legacy, sent=sent, reported=reported):
                    self.legacy_case(legacy)
                    with self.assertRaisesRegex(ValueError, reason):
                        self.build(self.old_count_export(sent, reported), legacy=legacy)
                    self.assert_unpublished(diagnostic=True)
                    diagnostic = (self.out/"nets.json").read_bytes()
                    _, _, evidence = nets.decode(diagnostic)
                    self.assertEqual(evidence["editor"], self.editor)
                    value = json.loads(diagnostic)["value"]
                    if sent is _MISSING:
                        self.assertNotIn("groundFills", value)
                    else:
                        self.assertIs(type(value["groundFills"]), type(sent))
                        self.assertEqual(value["groundFills"], sent)

    def test_both_builds_verify_original_receipt_not_pass_or_shared_count(self):
        faults = {
            "raw-drc": "原始 DRC 或飞线",
            "missing-drc": "缺少原始 DRC、飞线证据",
            "raw-ratline": "原始 DRC 或飞线",
            "raw-netlist": "原始双网表连接",
            "foreign-raw-seal": "原生网表版本",
            "foreign-shared-seal": "原生网表版本",
            "unsealed": "原生网表版本",
            "wrong-report-checksum": "原生网表版本",
            "wrong-report-editor": "原生网表版本",
            "wrong-report-drc": "构建报告与原始 DRC",
        }
        for legacy in (True, False):
            for fault, reason in faults.items():
                with self.subTest(legacy=legacy, fault=fault):
                    self.legacy_case(legacy)
                    record = {}

                    def export(args):
                        saved = project.snapshot(args.project)
                        report = self.old_count_export(2, 2)(args)
                        raw = json.loads(args.out.read_bytes())
                        value = raw["value"]
                        if fault == "raw-drc":
                            value["drc"]["layout"] = {"pass": False, "issues": [{"rule": "synthetic"}]}
                        elif fault == "missing-drc":
                            del value["drc"]
                        elif fault == "raw-ratline":
                            value["drc"]["ratlines"].update(items=[{"net": "a"}], total=1)
                        elif fault == "raw-netlist":
                            part = next(iter(value["pcb"]["components"].values()))
                            part["pinInfoMap"]["1"]["net"] = "other-net"

                        if fault == "unsealed":
                            del raw["forgepcb"]
                        elif fault in ("raw-drc", "missing-drc", "raw-ratline", "raw-netlist",
                                       "foreign-raw-seal", "foreign-shared-seal"):
                            revision = "a"*64 if fault.startswith("foreign-") else report["fingerprint"]
                            raw["forgepcb"] = nets.seal(raw, revision, self.editor)
                            if fault != "foreign-raw-seal":
                                report.update(raw["forgepcb"])
                        elif fault == "wrong-report-checksum":
                            report.update(sha256="a"*64)
                        elif fault == "wrong-report-editor":
                            report.update(editor="other")
                        elif fault == "wrong-report-drc":
                            report["native"]["layout"] = False
                        diagnostic = project.canonical(raw).encode("utf-8")
                        args.out.write_bytes(diagnostic)
                        self.assertEqual(project.snapshot(args.project), saved)
                        self.assertEqual(report["status"], "PASS")
                        self.assertEqual((value["groundFills"], report["ground_fills"]), (2, 2))
                        record.update(diagnostic=diagnostic, source=project.digest(saved))
                        return report

                    with self.assertRaisesRegex(ValueError, reason):
                        self.build(export, legacy=legacy)
                    self.assert_unpublished(diagnostic=True)
                    self.assertEqual((self.out/"nets.json").read_bytes(), record["diagnostic"])
                    _, _, evidence = nets.decode(record["diagnostic"])
                    if fault.startswith("foreign-"):
                        self.assertNotEqual(evidence["fingerprint"], record["source"])

    def test_generation_fills_reject_before_reopen_in_both_consumers(self):
        cases = (_MISSING, None, 0, -1, True, False, 1.0, 1.5, "2", [1], {"count": 1})
        for legacy in (True, False):
            for count in cases:
                with self.subTest(legacy=legacy, count=count):
                    self.legacy_case(legacy)
                    if count is _MISSING:
                        self.generation_reply["value"].pop("fills")
                    else:
                        self.generation_reply["value"]["fills"] = count
                    with patch.object(self, "client", wraps=self.client) as reopen:
                        with self.assertRaisesRegex(ValueError, r"底面覆铜生成 UNKNOWN：value\.fills"):
                            self.build(legacy=legacy)
                        reopen.assert_not_called()
                    self.assert_unpublished(diagnostic=False)

    def test_source_drift_after_reopen_cannot_publish_in_either_consumer(self):
        for legacy in (True, False):
            self.legacy_case(legacy)
            record = {}

            def export(args):
                report = cli.export(args)
                # The seal still applies to the real original before a later save.
                (args.project/"after-reopen.ecfg").write_bytes(b"new native save")
                record["receipt"] = args.out.read_bytes()
                return report

            with self.subTest(legacy=legacy), self.assertRaisesRegex(ValueError, "原工程版本发生变化"):
                self.build(export, legacy=legacy)
            self.assert_unpublished(diagnostic=True)
            self.assertEqual((self.out/"nets.json").read_bytes(), record["receipt"])

    @unittest.skipUnless(NODE, "需要 Node.js 验证实际覆铜下发")
    def test_ground_script_only_gets_outline_and_builder_controls_for_both_top_paths(self):
        for legacy in (True, False):
            with self.subTest(legacy=legacy):
                self.legacy_case(legacy)
                annotation = {"job": "extra board metadata"}
                self.design["board"].update(width=250, height=200, outline_notes=annotation)
                observed = []
                original = self.generator

                def dispatch(cmd):
                    if "--args" in cmd:
                        got = observe_ground_command(cmd, fills="one")
                        observed.append((json.loads(cmd[cmd.index("--args")+1]), got))
                        return emit.encode({"ok": "error" not in got, "value": got.get("value")})
                    return original(cmd)

                with patch.object(self, "generator", side_effect=dispatch):
                    result = self.build(legacy=legacy)
                self.assertEqual(len(observed), 1)
                args, got = observed[0]
                self.assertEqual(args, {"width": 250, "height": 200, "groundMarginMil": 22})
                self.assertEqual(got["value"], {"fills": 1})
                self.assertEqual([op for op, _ in got["calls"]].count("save"), 1)
                self.assertEqual([values for op, values in got["calls"] if op == "create"],
                                 [["GND", 2, "synthetic-polygon", "solid", False, "GND", 1, 10, False]])
                self.assertEqual(dict(got["calls"])["polygon"], [["R", 22, 178, 206, 156, 0, 0]])
                self.assertEqual(result["ground_fills"], 1)
                delivered = json.loads(self.final.read_bytes())
                self.assertEqual(delivered["board"]["outline_notes"], annotation)
                self.assertEqual("assembly" in delivered, not legacy)

    def test_design_cannot_declare_ground_script_controls_before_either_top_path(self):
        for legacy in (True, False):
            for field, value in (
                    ("ground_target", {"net": "RTN_A", "object_id": "native-b", "pin": "01"}),
                    ("require_bottom_gnd", True), ("groundMarginMil", 22)):
                for at_board in (True, False):
                    with self.subTest(legacy=legacy, field=field, at_board=at_board):
                        self.legacy_case(legacy)
                        self.design["board"].update(width=250, height=200)
                        (self.design["board"] if at_board else self.design)[field] = deepcopy(value)
                        sentinel = self.out/"keep.txt"
                        sentinel.write_bytes(b"unchanged")
                        with patch.object(self, "generator") as edge, patch.object(self, "client") as client:
                            with self.assertRaisesRegex(ValueError, rf"覆铜构建保留选项.*{field}"):
                                self.build(legacy=legacy)
                        edge.assert_not_called()
                        client.assert_not_called()
                        self.assert_unpublished(diagnostic=False)
                        self.assertEqual(list(self.out.iterdir()), [sentinel])
                        self.assertEqual(sentinel.read_bytes(), b"unchanged")

    def test_wire_cannot_add_ground_control_to_legacy_board(self):
        for field, value in (
                ("ground_target", {"net": "RTN_A", "object_id": "native-b", "pin": "01"}),
                ("require_bottom_gnd", True), ("groundMarginMil", None)):
            with self.subTest(field=field):
                self.legacy_case(True)
                self.design["board"].update(width=250, height=200)

                def inject(design, shape):
                    design["board"][field] = value
                    return {"wires": ["stub"]}

                with patch.object(self, "generator", wraps=self.generator) as edge, patch.object(
                        self, "client") as client:
                    with self.assertRaisesRegex(ValueError, rf"覆铜构建保留选项.*board\.{field}"):
                        self.build(legacy=True, wire=inject)
                self.assertEqual(edge.call_count, 1)
                self.assertIn("--geometry", edge.call_args.args[0])
                client.assert_not_called()
                self.assert_unpublished(diagnostic=False)

    @unittest.skipUnless(NODE, "需要 Node.js 验证实际覆铜下发")
    def test_late_legacy_wire_alias_cannot_change_dispatched_target_or_delivery(self):
        self.legacy_case(True)
        self.design["board"].update(width=250, height=200)
        original = self.generator
        seen_board, native = [], []

        def retain_wire_input(design, shape):
            seen_board.append(design["board"])
            return {"wires": ["stub"]}

        def dispatch(cmd):
            if "--report" in cmd:
                # A retained reference is altered after script parameters and design bytes were prepared.
                seen_board[0]["ground_target"] = {"net": "RTN_A", "object_id": "native-b", "pin": "01"}
            if "--args" in cmd:
                got = observe_ground_command(cmd, fills="one")
                native.append(got)
                return emit.encode({"ok": "error" not in got, "value": got.get("value")})
            return original(cmd)

        with patch.object(self, "generator", side_effect=dispatch), patch.object(self, "client") as client:
            with self.assertRaisesRegex(ValueError, "生成中设计文件发生变化"):
                self.build(legacy=True, wire=retain_wire_input)
        self.assertEqual(len(native), 1)
        self.assertEqual([args[0] for name, args in native[0]["calls"] if name == "create"], ["GND"])
        self.assertEqual([name for name, _ in native[0]["calls"]].count("save"), 1)
        client.assert_not_called()
        self.assert_unpublished(diagnostic=False)
        self.assertNotIn("ground_target", self.design["board"])

    def test_matching_positive_counts_preserve_bound_top_and_legacy_delivery(self):
        for legacy, count in ((False, 2), (True, 1)):
            with self.subTest(legacy=legacy):
                self.legacy_case(legacy)
                self.generation_reply["value"]["fills"] = 3
                report = self.build(self.old_count_export(count, count), legacy=legacy)
                self.assertEqual(report["generated_ground_fills"], 3)
                payload = json.loads((self.out/"nets.json").read_bytes())["value"]
                self.assertEqual((report["ground_fills"], payload["groundFills"]), (count, count))
                self.assertEqual(report.get("ground_geometry", {"status": "UNKNOWN"})["status"], "UNKNOWN")
                design = json.loads(self.final.read_bytes())
                self.assertEqual("assembly" in design, not legacy)
                if legacy:
                    self.assertFalse(any("object_id" in p for p in design["parts"]))
                self.assertTrue(all("object_id" not in row for row in payload["poses"]))

    def test_export_without_requested_ground_does_not_require_a_count(self):
        def export(args):
            outside = args.out.with_name("no-ground.json")
            request = Namespace(**(vars(args) | dict(out=outside, ground=False)))
            with patch.object(self, "mutate", lambda value: value.pop("groundFills")):
                report = cli.export(request)
            data = outside.read_bytes()
            _, _, evidence = nets.decode(data)
            self.assertEqual(report["status"], "PASS")
            self.assertNotIn("ground_fills", report)
            self.assertNotIn("groundFills", json.loads(data)["value"])
            self.assertEqual(report["fingerprint"], evidence["fingerprint"])
            return self.old_count_export(1, 1)(args)

        self.build(export)
        self.assertTrue(self.final.is_file())

    def test_no_delivery_after_copy_drift_or_interrupted_write(self):
        save = builder.save
        for mode in ("project", "nets", "write"):
            self.inputs(MIXED)

            def fail(path, data):
                if path.name == "delivery.json":
                    self.assertFalse(self.final.exists())
                    if mode == "write":
                        path.write_bytes(b"{")
                        raise OSError("interrupted")
                    target = self.out/("project/b.epcb2" if mode == "project" else "nets.json")
                    target.write_bytes(b"changed")
                save(path, data)

            with self.subTest(mode=mode), patch.object(builder, "save", fail), self.assertRaises((ValueError, OSError)):
                self.build()
            self.assertFalse(self.final.exists())
            self.assertFalse(list(self.out.rglob("delivery.json")))

    def test_never_replace_original_even_when_created_during_build(self):
        for legacy in (True, False):
            self.legacy_case(legacy)

            def export(args):
                result = cli.export(args)
                self.final.write_bytes(b"original")
                return result

            with self.subTest(legacy=legacy):
                with self.assertRaises(FileExistsError):
                    self.build(export, legacy=legacy)
                receipt = (self.out/"nets.json").read_bytes()
                with self.assertRaises(FileExistsError):
                    self.build(legacy=legacy)
                self.assertEqual(self.final.read_bytes(), b"original")
                self.assertEqual((self.out/"nets.json").read_bytes(), receipt)
