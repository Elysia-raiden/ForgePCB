"""仅合成 DOCHEAD/器件/标注片段；不调用生成器、路由器或客户端。"""
from argparse import Namespace
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import builder, control, emit, grid, nets, project, timer_board
from forgepcb.emit import Binding, Page, Plan


def fragment(path, refs, *, wires=False):
    board = path.suffix == ".epcb2"
    rows = []

    def add(kind, body, key=None):
        ticket = len(rows) + 1
        rows.append((dict(type=kind, id=key or str(ticket), ticket=ticket), body))

    add("DOCHEAD", dict(docType="PCB" if board else "SCH_PAGE"))
    devices = []
    for i, ref in enumerate(refs):
        parent = f"obj{i}"
        device = f"{path.stem}-{ref}-{i}"
        devices.append(device)
        add("COMPONENT", dict(attrs={}, x=100, y=200, locked=False), parent)
        fields = {"Designator": ref, "Device": device, "Footprint": "fp", "Name": "raw"}
        if not board:
            fields.update({"Unique ID": "gge2", "Channel ID": "raw"})
        for key, value in fields.items():
            add("ATTR", dict(parentId=parent, key=key, value=value))
    if wires:
        for net in ("DIS", "TIME", "CTRL", "OUT"):
            add("WIRE", {}, net)
            add("ATTR", dict(parentId=net, key="NET", value=net))
            add("LINE", dict(lineGroup=net, startX=1, endX=9, startY=4, endY=4))
    for device in devices:
        add("DOCHEAD", dict(docType="DEVICE", uuid=device))
        add("META", dict(attributes=dict(Symbol="symbol", Footprint="fp")))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes("".join(f"{emit.encode(h)}||{emit.encode(b)}|\n" for h, b in rows).encode())


def read(path):
    domain = "PCB" if path.suffix == ".epcb2" else "SCH_PAGE"
    doc = emit.sections(path, domain)[0]
    instances = {h["id"]: b for h, b in doc if h["type"] == "COMPONENT"}
    facts = {}
    for obj, attrs in emit.properties(doc).items():
        if "Designator" in attrs:
            fields = {k: v["value"] for k, v in attrs.items()} | instances[obj]["attrs"]
            facts[fields["Designator"]] = (fields["Unique ID"], fields["Channel ID"],
                                           fields["Value"], instances[obj]["locked"])
    return facts, doc


class EmitTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.stage, self.dest = self.root/"raw", self.root/"project"
        self.circuit = dict(parts={"X30": dict(value="a"), "J5": dict(value="b"),
                                   "Y20": dict(value="c"), "L2": dict(value="d")})
        self.plan = Plan((
            Page("base", (Binding("X30", "fixed", "$3I2"), Binding("J5", "free", "$3I4"))),
            Page("io", (Binding("Y20", "port", "$1I7"),), "a/page.esch2"),
            Page("sense", (Binding("L2", "coil", "$8I5"),)),
        ), {"X30": [2.54, 5.08, 0]}, None, None)
        fragment(self.stage/"z/page.esch2", ["J5", "X30"])
        fragment(self.stage/"a/page.esch2", ["Y20"])
        fragment(self.stage/"m.esch2", ["L2"])
        fragment(self.stage/"b.epcb2", ["L2", "X30", "Y20", "J5"])

    def test_three_pages_reorder_and_renumber(self):
        before = project.snapshot(self.stage)
        paths = emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)
        self.assertEqual(project.snapshot(self.stage), before)
        self.assertEqual([p.relative_to(self.dest).as_posix() for p in paths],
                         ["z/page.esch2", "a/page.esch2", "m.esch2", "b.epcb2"])
        expected = {"X30": ("fixed", "$3I2", "a", True), "J5": ("free", "$3I4", "b", False),
                    "Y20": ("port", "$1I7", "c", False), "L2": ("coil", "$8I5", "d", False)}
        self.assertEqual(read(paths[-1])[0], expected)
        rename = {"X30": "TP_9", "J5": "X30", "Y20": "J5", "L2": "Z99"}
        parts = {rename[r]: p for r, p in reversed(self.circuit["parts"].items())}
        pages = tuple(replace(p, bindings=tuple(replace(b, ref=rename[b.ref])
                                                for b in reversed(p.bindings)))
                      for p in reversed(self.plan.pages))
        plan = replace(self.plan, pages=pages, locked_mm={"TP_9": [2.54, 5.08, 0]})
        fragment(self.stage/"z/page.esch2", ["TP_9", "X30"])
        fragment(self.stage/"a/page.esch2", ["J5"])
        fragment(self.stage/"m.esch2", ["Z99"])
        fragment(self.stage/"b.epcb2", list(parts))
        circuit = dict(parts=parts, requirements={"frequency_hz": 123})
        after = emit.materialize(self.stage, self.root/"again", circuit, plan=plan)
        self.assertEqual(read(after[-1])[0], {rename[r]: v for r, v in expected.items()})
        for old, new in zip(paths[:-1], reversed(after[:-1]), strict=True):
            self.assertEqual({rename[r]: v for r, v in read(old)[0].items()}, read(new)[0])
            for r, facts in read(old)[0].items():
                self.assertEqual(facts[:3], expected[r][:3])

    def test_invalid_manifest_rejected_before_publication(self):
        page, *rest = self.plan.pages
        a, b = page.bindings

        def first(*items, **kwargs):
            return replace(self.plan, pages=(replace(page, bindings=items, **kwargs), *rest))

        for bad in (None, first(a), first(a, a), first(a, replace(b, uid=a.uid)),
                    first(a, replace(b, channel=a.channel)), first(a, replace(b, uid=" ")),
                    first(a, b, sheet="io"), first(a, b, path="m.esch2"),
                    replace(self.plan, locked_mm={"X30": [0, 0, float("inf")]}),
                    replace(self.plan, locked_mm={"unknown": [0, 0, 0]})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                emit.materialize(self.stage, self.dest, self.circuit, plan=bad)
            self.assertFalse(self.dest.exists())

    def test_render_cannot_override_stable_bindings(self):
        def wrong_page(doc, props, sheet):
            props["obj0"]["Unique ID"]["value"] = "changed"

        def wrong_lock(doc, instances, props):
            instances["obj1"]["locked"] = False

        for plan in (replace(self.plan, render_page=wrong_page), replace(self.plan, render_silk=wrong_lock)):
            with self.assertRaisesRegex(ValueError, "标注后"):
                emit.materialize(self.stage, self.dest, self.circuit, plan=plan)
            self.assertFalse(self.dest.exists())

    def test_source_coverage_both_sides(self):
        for path, valid in (("b.epcb2", list(self.circuit["parts"])), ("z/page.esch2", ["X30", "J5"])):
            for refs in (valid[:-1], valid + valid[:1], valid + ["extra"]):
                fragment(self.stage/path, refs)
                with self.subTest(path=path, refs=refs), self.assertRaises(ValueError):
                    emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)
                self.assertFalse(self.dest.exists())
            fragment(self.stage/path, valid)
        fragment(self.stage/"extra.esch2", [])
        with self.assertRaisesRegex(ValueError, "页数"):
            emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)

    def test_existing_target_and_nested_target(self):
        self.dest.mkdir()
        (self.dest/"keep").write_bytes(b"before")
        with self.assertRaises(FileExistsError):
            emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)
        with self.assertRaises(ValueError):
            emit.materialize(self.stage, self.stage/"nested", self.circuit, plan=self.plan)
        self.assertEqual((self.dest/"keep").read_bytes(), b"before")
        self.assertEqual(list(self.dest.iterdir()), [self.dest/"keep"])

    def test_legacy_page_and_silk_strategies(self):
        # 两种样例各截取极小片段，走原有四个标注函数。频率也可存在于双页工程。
        circuit = dict(parts={"U1": dict(value="A", sheet=1), "J1": dict(value="B", sheet=2)},
                       layout=dict(locked_mm={"J1": [0, 0, 0]}), requirements=dict(frequency_hz=2))
        raw = self.root/"two"
        fragment(raw/"core.esch2", ["U1"])
        fragment(raw/"ports.esch2", ["J1"])
        fragment(raw/"board.epcb2", ["U1", "J1"])
        plan = control.emission(circuit)
        plan = replace(plan, pages=tuple(replace(p, bindings=p.bindings[:1]) for p in plan.pages))
        first, second, board = emit.materialize(raw, self.dest, circuit, plan=plan)
        self.assertIn("MCU 与电源", first.read_text(encoding="utf8"))
        self.assertIn("调试与扩展接口", second.read_text(encoding="utf8"))
        facts, doc = read(board)
        self.assertEqual(facts, {"U1": ("gge1", "$1I2", "A", False), "J1": ("gge2", "$2I2", "B", True)})
        self.assertEqual(emit.properties(doc)["obj1"]["Designator"]["y"], 121)

        raw = self.root/"one"
        fragment(raw/"timer.esch2", ["U1"], wires=True)
        fragment(raw/"board.epcb2", ["U1"])
        circuit = dict(parts={"U1": dict(value="T")}, requirements=dict(frequency_hz=2))
        plan = timer_board.emission(circuit)
        page, = plan.pages
        plan = replace(plan, pages=(replace(page, bindings=page.bindings[:1]),))
        first, board = emit.materialize(raw, self.root/"timer", circuit, plan=plan)
        self.assertIn("2 Hz", first.read_text(encoding="utf8"))
        self.assertEqual(read(board)[0], {"U1": ("gge2", "$1I2", "T", False)})
        self.assertEqual(emit.properties(read(board)[1])["obj0"]["Designator"]["y"], 57)

    def test_builder_entry_reaches_render_and_readback(self):
        calls = []

        def page(doc, props, sheet):
            calls.append(sheet)

        def silk(doc, instances, props):
            calls.append("silk")
            props["obj1"]["Designator"]["fontSize"] = 42

        def run(command):
            if "--report" in command:
                path = Path(command[command.index("--report") + 1])
                clean = dict(errors=0, findings=[], warnings=[])
                builder.save(path, dict(audit=dict(ok=True), netcheck=dict(match=True),
                                        validate=clean, drc=clean, lint=clean, erc=clean, pcb=dict(rats=0)))
                raw = path.parent/"raw"
                project.snapshot(self.stage, raw)
                builder.save(raw/"synthetic.eprj3", dict(name="synthetic", format="folder",
                                                       profile=dict(pcbs=["b"], sheets=["base","io","sense"])))
            return emit.encode(dict(ok=True, value=dict(fills=1), summary=dict(error=0, warning=0)))

        def export(args):
            facts, doc = read(args.project/"b.epcb2")
            self.assertEqual(emit.properties(doc)["obj1"]["Designator"]["fontSize"], 42)
            poses = [dict(ref=r, locked=facts[r][3], x=100, y=200, angle=0, layer=1) for r in facts]
            side = dict(projectId="demo", version="2.0.0", components={
                r: dict(props={"Designator": r, "Unique ID": f[0]},
                        pinInfoMap={"1": dict(number="1", net="N")}) for r, f in facts.items()})
            clean = {"pass": True, "issues": []}
            drc = dict(schematic=clean, layout=clean, ratlines=dict(items=[], hasMore=False, total=0))
            raw = dict(ok=True, value=dict(sch=side, pcb=side, poses=poses, groundFills=1, drc=drc))
            raw["forgepcb"] = nets.seal(raw, project.digest(project.snapshot(args.project)), "synthetic")
            builder.save(args.out, raw)
            return dict(status="PASS", native=nets.review(drc), ground_fills=1) | raw["forgepcb"]

        args = Namespace(out=self.root, node="unused", scripts=self.root, format_dir=self.root)
        design = dict(board={}, pcb=dict(place={r: [100, 200, 0] for r in self.circuit["parts"]}))
        plan = replace(self.plan, render_page=page, render_silk=silk)
        with patch.object(builder, "run", run), patch.object(builder, "verify_board", return_value={}), \
                patch.object(builder.clearance, "verify", return_value={}), \
                patch.object(grid, "route", return_value=([], [], 0)) as route:
            report = builder.build(args, export, self.circuit, design, {}, grid.Rules(),
                                   lambda d, g: {}, lambda *a: {}, emit_plan=plan, via_cost=4)
        self.assertEqual(route.call_args.kwargs, {"via_cost": 4})
        self.assertEqual(calls, ["base", "io", "sense", "silk"])
        self.assertEqual(report["poses"]["locked"], 1)
        self.assertEqual(len(report["documents"]), 4)
        self.assertTrue((self.dest/"b.epcb2").is_file())
