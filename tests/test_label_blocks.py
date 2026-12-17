"""仅合成局部原生记录，用实际渲染器验证声明和独立证据。"""
from copy import deepcopy
from dataclasses import replace
import unittest

from forgepcb import emit, labels
from forgepcb.label_blocks import (
    Block, Evidence, InstanceFact, Pin, Port, PortFact, SegmentFact, Silk, Symbol, Terminal, Text, Trunk,
    Wire, WireFact,
)


def record(doc, kind, uid, **fields):
    doc.append((dict(type=kind, id=uid, ticket=len(doc) + 1), fields))
    return fields


def attrs(doc, parent, **fields):
    for key, value in fields.items():
        record(doc, "ATTR", parent + ":" + key, parentId=parent, key=key, value=value)


def page(domain="SCH_PAGE"):
    doc = []
    record(doc, "DOCHEAD", "native-page", docType=domain)
    return doc


def chip(doc, native, stable, ref, x=100, y=200):
    body = record(doc, "COMPONENT", native, x=x, y=y, attrs={"Unique ID": stable})
    attrs(doc, native, Designator=ref, Name="chip", **{"Unique ID": stable})
    return body


def wire(doc, uid, name, a, b):
    record(doc, "WIRE", uid)
    attrs(doc, uid, NET=name)
    return record(doc, "LINE", "line:" + uid, lineGroup=uid,
                  startX=a[0], startY=a[1], endX=b[0], endY=b[1])


def added(doc, kind, field):
    return [b[field] for h, b in doc if h["type"] == kind]


def readback(head, sheet, *, instances=None, ports=None, wires=None):
    return Evidence(sheet, head[0][0]["id"], instances or {}, ports or {}, wires or {})


class LabelBlocks(unittest.TestCase):
    def test_rebind_renamed_parts_same_role_with_marks(self):
        block = Block("pair", (("a", "filter"), ("b", "filter")),
                      {"filter": Silk(-6, 9, 22, (Text(2, 3, 16, "${a}/${b}"),))})
        for left, right, ref_a, ref_b in (("p", "q", "U1", "C6"), ("x", "y", "X14", "J1")):
            doc = page("PCB")
            chip(doc, right, "b", ref_b, 50, 12)
            chip(doc, left, "a", ref_a, 10, 12)
            evidence = readback(doc, None, instances={"a": InstanceFact(None, left),
                                                       "b": InstanceFact(None, right)})
            props = emit.properties(doc)
            labels.render(block, {"a": left, "b": right}, doc, props, evidence=evidence)
            self.assertEqual([(props[uid]["Designator"]["x"], props[uid]["Designator"]["y"])
                              for uid in (left, right)], [(4, 21), (44, 21)])
            self.assertEqual(added(doc, "STRING", "text"), [ref_a + "/" + ref_b] * 2)
            self.assertEqual(added(doc, "STRING", "x"), [12, 52])

    def test_port_direction_by_role_not_coordinate_name_or_page(self):
        block = Block("mux", (("addr", "left"), ("data", "right"), ("chip", "device")),
                      {"left": Port(10, "Name", "RIGHT_MIDDLE", 180, dx=-45),
                       "right": Port(10, "Name", "LEFT_MIDDLE", 0, dx=45),
                       "device": Symbol(13)}, (Text(4, 5, 16, "${chip} : ${addr}"),))
        addr, data = Pin("chip", "01"), Pin("chip", "1")
        bindings = {"addr": Terminal("a", "net-a", addr), "data": Terminal("b", "net-b", data),
                    "chip": "c"}
        for sheet, x, name in ((1, 470, "GND"), ("moved", 510, "renamed")):
            doc = page()
            a = record(doc, "COMPONENT", "a", x=x, y=125)
            b = record(doc, "COMPONENT", "b", x=x, y=200)
            for uid in ("a", "b"):
                attrs(doc, uid, Name=name, **{"Global Net Name": "VCC"})
            chip(doc, "c", "chip", "D12")
            evidence = readback(doc, sheet, instances={"chip": InstanceFact(
                sheet, "c", (("01", "net-a"), ("1", "net-b")))}, ports={
                    "a": PortFact(sheet, "net-a", addr, (x, 125)),
                    "b": PortFact(sheet, "net-b", data, (x, 200))})
            props = emit.properties(doc)
            labels.render(block, bindings, doc, props, page=sheet, evidence=evidence)
            self.assertEqual((a["rotation"], b["rotation"]), (180, 0))
            self.assertEqual((props["a"]["Name"]["x"], props["b"]["Name"]["x"]), (x-45, x+45))
            self.assertEqual(added(doc, "TEXT", "value"), ["D12 : " + name])
            self.assertEqual(props["c"]["Name"]["fontSize"], 13)
            self.assertNotIn("fontSize", props["a"]["Global Net Name"])

    def test_wrong_string_pin_native_port_anchor_or_page_does_not_render(self):
        doc = page()
        chip(doc, "c", "chip", "U1")
        record(doc, "COMPONENT", "p", x=10, y=20, rotation=90)
        attrs(doc, "p", Name="OUT", **{"Global Net Name": "OUT"})
        exact = Pin("chip", "01")
        evidence = readback(doc, "logic", instances={
            "chip": InstanceFact("logic", "c", (("01", "net-a"), ("1", "net-a")))},
            ports={"p": PortFact("logic", "net-a", exact, (10, 20))})
        block = Block("b", (("chip", "device"), ("port", "left")),
                      {"device": Symbol(13), "left": Port(10, "Name", rotation=180)})
        terminal = Terminal("p", "net-a", exact)
        before = deepcopy(doc)
        for bad, facts, sheet in (
            (replace(terminal, pin=Pin("chip", "1")), evidence, "logic"),
            (replace(terminal, pin=Pin("chip", 1)), evidence, "logic"),
            (terminal, replace(evidence, ports={"p": PortFact("logic", "net-a", exact, (11, 20))}), "logic"),
            (terminal, replace(evidence, native_page="another-doc"), "logic"),
            (terminal, evidence, "other-page"),
            (terminal, None, "logic"),
        ):
            with self.subTest(bad=bad, facts=facts), self.assertRaises(ValueError):
                labels.render(block, {"chip": "c", "port": bad}, doc, emit.properties(doc),
                              page=sheet, evidence=facts)
            self.assertEqual(doc, before)

    def trunk_fixture(self, *, different_net=False, name="DIS"):
        doc = page()
        chip(doc, "obj-a", "dev-a", "J12")
        chip(doc, "obj-b", "dev-b", "X19")
        a, b = Pin("dev-a", "7"), Pin("dev-b", "01")
        sheet = "timing"
        wire(doc, "main", name, (10, 20), (30, 20))
        wire(doc, "stub", name, (20, 20), (20, 35))  # T 接不是单看两个坐标端点相等
        wire(doc, "other", name, (30, 60), (300, 60))
        net_b = "different" if different_net else "stable-dis"
        evidence = readback(doc, sheet, instances={
            "dev-a": InstanceFact(sheet, "obj-a", (("7", "stable-dis"),)),
            "dev-b": InstanceFact(sheet, "obj-b", (("01", net_b),))}, wires={
                "main": WireFact(sheet, "stable-dis", (SegmentFact("line:main", (10, 20), (30, 20)),),
                                 "line:main", (a,)),
                "stub": WireFact(sheet, net_b, (SegmentFact("line:stub", (20, 20), (20, 35)),),
                                 endpoints=(b,)),
                "other": WireFact(sheet, "other-net", (SegmentFact("line:other", (30, 60), (300, 60)),))})
        block = Block("test", (("dev-a", "device"), ("signal", "net")),
                      {"device": Symbol(13), "net": Wire(14, 0, 5, "CENTER_BOTTOM")})
        target = Trunk("main", "line:main", ("stub",), "stable-dis", (a, b))
        return doc, evidence, block, target

    def test_equal_display_name_different_stable_net_rejected_atomically(self):
        doc, evidence, block, target = self.trunk_fixture(different_net=True)
        before = deepcopy(doc)
        with self.assertRaisesRegex(ValueError, "稳定网"):
            labels.render(block, {"dev-a": "obj-a", "signal": target}, doc, emit.properties(doc),
                          page="timing", evidence=evidence)
        self.assertEqual(doc, before)
        self.assertEqual(added(doc, "LINE", "lineGroup"), ["main", "stub", "other"])
        self.assertTrue(any(h["type"] == "WIRE" and h["id"] == "stub" for h, _ in doc))

    def test_same_net_t_junction_preserves_geometry_and_unrelated_wires(self):
        for name in ("DIS", "renamed"):
            doc, evidence, block, target = self.trunk_fixture(name=name)
            coords = [(b["startX"], b["startY"], b["endX"], b["endY"])
                      for h, b in doc if h["type"] == "LINE"]
            labels.render(block, {"dev-a": "obj-a", "signal": target}, doc, emit.properties(doc),
                          page="timing", evidence=evidence)
            self.assertEqual([(b["startX"], b["startY"], b["endX"], b["endY"])
                              for h, b in doc if h["type"] == "LINE"], coords)
            self.assertEqual([h["id"] for h, _ in doc if h["type"] == "WIRE"], ["main", "other"])
            self.assertEqual(added(doc, "LINE", "lineGroup"), ["main", "main", "other"])
            props = emit.properties(doc)
            self.assertEqual((props["main"]["NET"]["x"], props["main"]["NET"]["y"]), (20, 25))
            self.assertEqual(props["main"]["NET"]["value"], name)
            self.assertNotIn("x", props["other"]["NET"])

    def test_bad_wire_pin_anchor_or_scope_no_partial_edits(self):
        doc, facts, block, target = self.trunk_fixture()
        for bad, evidence in (
            (replace(target, endpoints=(Pin("dev-a", "7"), Pin("dev-b", "1"))), facts),
            (replace(target, line="line:stub"), facts),
            (target, replace(facts, wires=facts.wires | {"stub": replace(facts.wires["stub"], page="wrong")})),
            (target, replace(facts, wires=facts.wires | {"stub": replace(facts.wires["stub"],
                lines=facts.wires["main"].lines)})),
            (target, replace(facts, wires=facts.wires | {"stub": replace(facts.wires["stub"],
                lines=(SegmentFact("line:stub", (21, 20), (21, 35)),))})),
            (target, replace(facts, instances=facts.instances | {"dev-a": InstanceFact("timing", "obj-b")})),
        ):
            original = deepcopy(doc)
            with self.subTest(bad=bad, evidence=evidence), self.assertRaises(ValueError):
                labels.render(block, {"dev-a": "obj-a", "signal": bad}, doc, emit.properties(doc),
                              page="timing", evidence=evidence)
            self.assertEqual(doc, original)

    def test_ambiguity_and_missing_native_wire_no_partial_edits(self):
        for mode in ("duplicate instance", "duplicate role binding", "missing wire", "missing evidence"):
            doc, evidence, block, target = self.trunk_fixture()
            bindings = {"dev-a": "obj-a", "signal": target}
            if mode == "duplicate instance":
                chip(doc, "duplicate", "dev-a", "C3")
            elif mode == "duplicate role binding":
                block = replace(block, targets=block.targets + (("signal", "net"),))
            elif mode == "missing wire":
                doc[:] = [(h, b) for h, b in doc if not (h["type"] == "WIRE" and h["id"] == "stub")]
            else:
                evidence = None
            original = deepcopy(doc)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                labels.render(block, bindings, doc, emit.properties(doc), page="timing", evidence=evidence)
            self.assertEqual(doc, original)

    def test_legacy_dis_renders_real_wire_and_never_guesses_same_named_branch(self):
        doc = page()
        plug = chip(doc, "u", "gge2", "renamed")
        for i, net in enumerate(("DIS", "CTRL", "OUT", "TIME")):
            wire(doc, net, net, (10, i * 10), (30, i * 10))
        side = wire(doc, "side", "TIME", (20, 30), (20, 40))
        labels.schematic(doc, emit.properties(doc), frequency=2)
        props = emit.properties(doc)
        self.assertEqual((props["DIS"]["NET"]["valueVisible"], props["DIS"]["NET"]["x"]), (True, 20))
        self.assertIn("2 Hz", added(doc, "TEXT", "value")[1])
        self.assertEqual(side["lineGroup"], "side")
        self.assertEqual([h["id"] for h, _ in doc if h["type"] == "WIRE"],
                         ["DIS", "CTRL", "OUT", "TIME", "side"])
        self.assertNotIn("x", props["side"]["NET"])
        self.assertNotIn("x", props["TIME"]["NET"])
        labels.silk(doc, {"u": plug}, props)
        self.assertEqual(props["u"]["Designator"]["y"], 57)

    def test_legacy_same_wire_anchor_tie_is_rejected_without_edits(self):
        doc = page()
        wire(doc, "DIS", "DIS", (1, 2), (10, 2))
        record(doc, "LINE", "second", lineGroup="DIS", startX=1, startY=5, endX=10, endY=5)
        original = deepcopy(doc)
        with self.assertRaisesRegex(ValueError, "主干"):
            labels.schematic(doc, emit.properties(doc), frequency=1)
        self.assertEqual(doc, original)

    def test_legacy_power_offsets_and_missing_page_declaration(self):
        doc = page()
        for uid, net in (("up", "VCC"), ("down", "GND"), ("other", "unknown")):
            record(doc, "COMPONENT", uid, x=470, y=10)
            attrs(doc, uid, **{"Global Net Name": net})
        props = emit.properties(doc)
        for fields in props.values():
            fields["Global Net Name"]["y"] = 100
        labels.control_page(doc, props, page=1)
        self.assertEqual([props[u]["Global Net Name"]["y"] for u in ("up", "down", "other")],
                         [105, 95, 100])
        self.assertEqual(added(doc, "TEXT", "value"), [])

    def test_legacy_page_keyword_renders_by_instance_and_preserves_unknown_port(self):
        doc = page()
        core = chip(doc, "chip", "gge1", "J1", y=20)
        port = record(doc, "COMPONENT", "port", x=470, y=101, rotation=90)
        attrs(doc, "port", Name="TX", **{"Global Net Name": "CON_TX"})
        unknown = chip(doc, "unknown", "unknown", "J2", x=470, y=121)
        props = emit.properties(doc)
        labels.control_page(doc, props, page=2)
        self.assertIn("MCU", added(doc, "TEXT", "value")[0])
        self.assertEqual(port["rotation"], 90)
        self.assertEqual(props["port"]["Name"]["fontSize"], 11)
        self.assertNotIn("fontSize", props["unknown"]["Name"])
        labels.control_silk({"chip": core, "unknown": unknown}, props)
        self.assertEqual(props["chip"]["Designator"]["y"], -148)
        self.assertNotIn("x", props["unknown"]["Designator"])

    def test_new_emit_plan_bind_reaches_strict_renderer(self):
        doc, evidence, block, target = self.trunk_fixture()
        devices = []
        for idx, ref in enumerate(("J12", "X19")):
            parent = "obj-" + ("a" if idx == 0 else "b")
            device_id = "device-" + ref
            attrs(doc, parent, Device=device_id, Footprint="fp", **{"Channel ID": ""})
            dev = []
            record(dev, "DOCHEAD", device_id, docType="DEVICE", uuid=device_id)
            record(dev, "META", "meta", attributes={"Footprint": "fp"})
            devices.append(dev)

        def annotate(native, props, sheet):
            labels.render(block, {"dev-a": "obj-a", "signal": target}, native, props,
                          page=sheet, evidence=evidence)

        sheet = emit.Page("timing", (emit.Binding("J12", "dev-a", "$1I2"),
                                     emit.Binding("X19", "dev-b", "$1I3")))
        plan = emit.Plan((sheet,), {}, annotate, None)
        parts = {item.ref: {"value": "synthetic"} for item in sheet.bindings}
        emit.bind([doc, *devices], "SCH_PAGE", parts, {}, plan,
                  plan.index({"parts": parts}), sheet=sheet.sheet)
        fields = emit.properties(doc)
        self.assertEqual(fields["obj-a"]["Unique ID"]["value"], "dev-a")
        self.assertEqual(fields["obj-a"]["Designator"]["fontSize"], 13)
        self.assertTrue(fields["main"]["NET"]["valueVisible"])
        self.assertNotIn("stub", fields)


if __name__ == "__main__":
    unittest.main()
