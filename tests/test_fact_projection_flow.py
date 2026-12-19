"""Z06 input only: independently encoded rows and relations over one authorized fixture.

The two local decoders are test oracles, not model outputs or a product
serializer. XY is a verified component anchor, not an inferred pad centre.
Neither a common net nor agreement between text views proves conduction.
"""
from dataclasses import asdict, replace
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock

from forgepcb import (adapters, context_budget as budget, context_calls as calls, context_ledger as ledger,
                      copper_paths, events, frame_audit, mechanical, rule_inputs)
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PhysicalReadback, PhysicalStack, Placed
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Finding, assess_evidence
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask
import test_jlc_adapter as jlc


A, B = "独立锚点甲", jlc.UID
REV, NET = "r1", canonical(["p", jlc.WIRE])
TOP, INNER, BOTTOM = 29, 5, 17
TITLE = "同一已授权事实：端点属主、方向与未验接触"
GAP = "裸板跨面接触未验证"
FORMAT_ID, GAP_ID, FAIL_ID = "authorized-input", "authorized-gap", "authorized-counterevidence"
MODE, BOARD_REGION = "nominal", "local-coupon"
TARGET = budget.Target("design", "external_model", "software-local-stub", "test-json-receiver", "1")


def source(name, raw):
    return Source(name, REV, sha256(raw).hexdigest())


def actual_originals():
    # Only a static records fragment, not a board used in EDA. A occupies the
    # physical top and B bottom; native keys are unrelated to physical order.
    entry, board, page = jlc.files(layers=(TOP, INNER, BOTTOM), encoding="utf-8", ref="底背")
    pcb_key, sheet_key = "public-pcb-a", "public-sch-a"
    pcb = (jlc.row("COMPONENT", pcb_key, dict(x=-100, y=40, angle=90, layerId=TOP, attrs={"Unique ID": A}), 31)
           + jlc.attr(pcb_key, "Footprint", "独立单脚", 32)
           + jlc.attr(pcb_key, "Designator", "上侧", 33)
           + jlc.row("PAD_NET", ["PAD_NET", pcb_key, "1", "pad-a"], {"padNet": "$3"}, 34))
    sch = (jlc.row("COMPONENT", sheet_key, dict(x=21, y=7, rotation=90), 41)
           + jlc.attr(sheet_key, "Unique ID", A, 42)
           + jlc.attr(sheet_key, "Designator", "上侧", 43)
           + jlc.attr(sheet_key, "Footprint", "独立单脚", 44))
    return entry, replace(board, raw=board.raw + pcb.encode()), replace(page, raw=page.raw + sch.encode())


def meter(target, payload):
    assert target == TARGET
    # A deterministic local test count including a synthetic framing charge.
    # It is neither a vendor tokenizer nor a cost/model comparison.
    return len(payload.encode("utf-8")) + 23


class Fixture:
    def __init__(self):
        self.originals = actual_originals()
        self.before = tuple((x.raw, x.sha256) for x in self.originals)
        pins = jlc.expected_pins(components=[jlc.PIN_RECORD, dict(native_id=A, package="独立单脚", pins=["1"])])
        declared = adapters.Frame((3_000_000, 4_000_000), (1, 0), (0, -1), "back")
        pinning = jlc.bind(self.originals, frame=declared, pins=pins)
        self.geo = jlc.observe(self.originals, jlc.GEOMETRY, binding=pinning, pins=pins)
        self.logic = jlc.observe(self.originals, jlc.LOGICAL, binding=pinning, pins=pins)
        assert (self.geo.status, self.logic.status) == ("READ", "READ"), (self.geo.gaps, self.logic.gaps)

        # Independent normalized capture and identity ledger. Nothing below
        # derives canonical poses, pins, or physical z order from self.geo or
        # self.logic. The two captures share only the approved known identities.
        independently_read = Snapshot(jlc.PROJECT, {"p": "原 名"}, {NET: "$3"}, (
            Component((), A, "p", "上侧", "独立单脚", {"1": Pin(NET)}),
            Component((), B, "p", "底背", "PKG-8", {"01": Pin(NET), "1": Pin(NET)}),
        ))
        self.history = History.bootstrap(Revision(REV, 1, None, independently_read))
        self.ids = {r["native_id"]: r["persistent_id"] for r in self.history.bindings(self.history.head)}
        capture_label = "已验独立绝对坐标读数"
        self.canonical_origin = source(capture_label, (
            "top 0.460,2.984 mm; 270 deg; copper physical 29/5/17; "
            "back 3.3175,4.254 mm; 344.375 deg; observation from back."
        ).encode())
        cu = Layer("29", "copper", Interval(34_900, 35_100), source("已核铜材", b"copper"))
        core = Layer("介质甲", "dielectric", Interval(90_000, 100_000),
                     source("已核板材", b"laminate"), Interval(4000, 4200))
        scan = PhysicalReadback(self.history.head, self.canonical_origin, None,
            PhysicalStack((cu, core, replace(cu, layer_id="5"), replace(core, layer_id="介质乙"),
                           replace(cu, layer_id="17")), Mask(source("已核阻焊", b"mask"), False)),
            (Placed(self.ids[A], Pose(460_000, 2_984_000, 270_000, "front")),
             Placed(self.ids[B], Pose(3_317_500, 4_254_000, 344_375, "back"))), ())
        self.readback = NativeReadback(self.history, self.history.head, scan, scan.fingerprint())
        self.view = rule_inputs.project(self.readback, mode=MODE)
        self.log = events.EventLog(self.view.facts)
        # Separate independent, typed contact evidence. Lack of an observed
        # cross-face connection is not a declaratively empty conductor set.
        self.contact_source = source("独立接触核验", b"Front and back observed; no verified cross-face coverage")
        contact = copper_paths.CopperModel(("29", "5", "17"), (
            copper_paths.Node("port-front", "29", "pad", True, "front presence"),
            copper_paths.Node("port-rear", "17", "pad", True, "rear presence"),
        ), (), (), False, self.contact_source.reference)
        self.copper = copper_paths.analyze(contact, "port-front", "port-rear", mode=MODE,
                      logical_nets=(("port-front", NET), ("port-rear", NET)))
        self.checkpoint = self.log.checkpoint

        # Hardware-independent local 2D arithmetic on the eligible front
        # placement only. The bottom placement is not fed to the top-only
        # clearance routine. The independent edge threshold is .25 mm.
        front = next(p.pose for p in self.geo.placements if p.source.native_id == A)
        self.edge_requirement = dict(board_mm=(7, 7), locked_mm={}, edge_mm=.25, gap_mm=.15, keepouts_mm=[])
        self.mechanical_poses = {self.ids[A]: (front.x_nm/1_000_000, front.y_nm/1_000_000, front.angle_mdeg//1000)}
        self.mechanical_sizes = {self.ids[A]: (.4, .6)}
        self.mechanical = mechanical.check(self.edge_requirement, self.mechanical_poses, self.mechanical_sizes)
        issue, = self.mechanical["issues"]
        reason, owner, observed, threshold = issue
        assert (reason, owner) == ("edge", self.ids[A])
        self.margin_nm = round((observed - threshold) * 1_000_000)
        self.fail_source = source("独立顶面边距回执", canonical(self.mechanical).encode())
        self.objects = ("placement/" + self.ids[A], "placement/" + self.ids[B], "net/" + NET,
                        "stackup", "physical-readback")
        self.binding = events.Binding(self.view.facts, "front-edge-synthetic", BOARD_REGION, "1", self.objects, 1)
        self.scope = budget.Scope.for_binding(self.binding)
        finding = Finding("EDGE.LOCAL", (self.objects[0],), MODE, "edge", "blocking", self.margin_nm, "nm")
        result = CheckResult(REV, self.binding.check_id, self.binding.scope, "COMPLETED",
                             self.mechanical["status"], (self.fail_source.reference,), (finding,),
                             input_hash=self.binding.dependency_digest, output_hash=self.fail_source.sha256)
        self.decision = self.log.receive(self.binding, self.binding, result, applicable=True, cancelled=False)
        self.effective = assess_evidence(self.decision.result, revision=REV,
                                        key=(self.binding.check_id, self.binding.scope),
                                        input_hash=self.binding.dependency_digest)

    def rows(self):
        frame = self.geo.frame
        header = dict(title=TITLE, nominal_origin_nm=frame.origin_nm, x_axis=frame.x_basis, y_axis=frame.y_basis,
                      view=frame.observed_face, layers=[k for k, _ in self.geo.layers])
        raw = [canonical(header)]
        by_uid = {p.source.native_id: p.source for p in self.geo.placements}
        for part in self.logic.logical.components:
            entry = by_uid[part.native_id]
            for number, pin in sorted(part.pins.items()):
                # Repeat coordinates per endpoint row, explicitly for the
                # stable component owner. No inferred physical pad location.
                raw.append(canonical(dict(owner=self.ids[part.native_id], pin=number, net=pin.net_id,
                    x=[entry.position[0].value, entry.position[0].unit],
                    y=[entry.position[1].value, entry.position[1].unit],
                    angle=[entry.orientation.value, entry.orientation.unit],
                    mount=entry.board_face, copper=entry.layer)))
        raw_board = self.originals[1]
        board_origin = source(raw_board.location, raw_board.raw)
        return self._packet("\n".join(raw), board_origin, self.geo.outline.source.locator)

    def graph(self):
        capture = self.readback.physical
        net, = [
            node for node in self.view.subjects if node.role == "net" and node.net == NET]
        # Encode actual rule-input endpoint relations, not the previous
        # coordinate rows. Stack topology is directed physical adjacency.
        copper = [layer.layer_id for layer in capture.stack.layers if layer.kind == "copper"]
        body = dict(title=TITLE, anchor_frame="canonical_top", observed_from="back",
                    position_unit="nm", angle_unit="mdeg", starts_at=copper[0],
                    descends=dict(zip(copper, copper[1:])),
                    hosts={p.component_id: [p.pose.x_nm, p.pose.y_nm, p.pose.angle_mdeg, p.pose.face,
                           copper[0] if p.pose.face == "front" else copper[-1]] for p in capture.placements},
                    port_edges=[[NET, *json.loads(endpoint)] for endpoint in net.endpoints])
        return self._packet(canonical(body), capture.source, "规范读回:端点与主件锚点")

    def _packet(self, text, origin, locator):
        measured = self.decision.result.findings[0]
        return (
            budget.Fragment(FORMAT_ID, self.scope, self.objects, "task", "public", origin, locator,
                            text, True, "complete"),
            budget.Fragment(GAP_ID, self.scope, (self.objects[2],), "check", "public", self.contact_source,
                            "接触核验:1", canonical(dict(gap=GAP, bare=self.copper["bare"]["status"])),
                            True, "partial"),
            budget.Fragment(FAIL_ID, self.scope, (self.objects[0],), "check", "public", self.fail_source,
                            "边距核验:1", "已签收：顶面器件到板边的局部负余量。",
                            True, "complete", self.effective.effective_verdict, measured.severity,
                            measured.margin, measured.unit),
        )

    def request(self, *, maximum=16_000, target=TARGET):
        # The controller's scope is fixed independently of incoming rows.
        ids = (FORMAT_ID, GAP_ID, FAIL_ID)
        req = budget.Request(self.scope, target, self.objects, ids, ids, True, 3)
        grant = budget.Grant(self.scope, target, self.objects, ids, ("public",), maximum, 3, 16_100)
        return req, grant


def _length(quantity):
    if type(quantity) is not list or len(quantity) != 2 or quantity[1] not in ("mil", "mm"):
        raise ValueError("explicit native length unit required")
    value = Fraction(quantity[0]) * {"mil": 25_400, "mm": 1_000_000}[quantity[1]]
    if value.denominator != 1:
        raise ValueError("not exact nm")
    return int(value)


def _rows(text):
    frame, *records = map(json.loads, text.splitlines())
    ox, oy = frame["nominal_origin_nm"]
    x_axis, y_axis = frame["x_axis"], frame["y_axis"]
    if x_axis != [1, 0] or y_axis not in ([0, 1], [0, -1]):
        raise ValueError("unexpected axes in fixture")
    ends = []
    for row in records:
        x, y = _length(row["x"]), _length(row["y"])
        rot, unit = row["angle"]
        if unit != "deg":
            raise ValueError("explicit native angular unit required")
        angle = Fraction(rot) * 1000
        if angle.denominator != 1:
            raise ValueError("not exact mdeg")
        ends.append((row["owner"], row["pin"], row["net"], ox + x, oy + y_axis[1]*y,
                     int(angle * y_axis[1]) % 360_000, row["mount"], row["copper"]))
    return (frame["view"], tuple(frame["layers"]), ("nm", "mdeg"), tuple(sorted(ends)))


def _graph(text):
    view = json.loads(text)
    if (view.get("position_unit"), view.get("angle_unit"), view.get("anchor_frame")) != ("nm", "mdeg", "canonical_top"):
        raise ValueError("explicit canonical frame and units required")
    z = [view["starts_at"]]
    while z[-1] in view["descends"]:
        after = view["descends"][z[-1]]
        if after in z:
            raise ValueError("cycle instead of adjacent physical layers")
        z.append(after)
    ends = tuple(sorted((owner, pin, net, *view["hosts"][owner]) for net, owner, pin in view["port_edges"]))
    return (view["observed_from"], tuple(z), (view["position_unit"], view["angle_unit"]), ends)


def _packet(page, decoder):
    envelope = json.loads(page.payload)
    blocks = {row["id"]: row for row in envelope["fragments"]}
    shape = decoder(blocks[FORMAT_ID]["text"])
    gap = blocks.get(GAP_ID)
    return shape, json.loads(gap["text"]) if gap else None, envelope


def _expected(ids):
    # Literal expected physical measurements are specified independently of
    # either encoder/consumer. The actual stable ID strings are ledger keys.
    return ("back", ("29", "5", "17"), ("nm", "mdeg"), tuple(sorted((
        (ids[A], "1", NET, 460_000, 2_984_000, 270_000, "front", "29"),
        (ids[B], "01", NET, 3_317_500, 4_254_000, 344_375, "back", "17"),
        (ids[B], "1", NET, 3_317_500, 4_254_000, 344_375, "back", "17"),
    ))))


class FactProjectionFlowTests(TestCase):
    @staticmethod
    def assess(fixture, fragments, *, limit=5, cap=16_000, cursor=None):
        request, grant = fixture.request(maximum=cap)
        return budget.assess(request, grant, fragments, token_count=meter, limit=limit, cursor=cursor)

    def assert_unchanged(self, f):
        self.assertEqual(tuple((a.raw, a.sha256) for a in f.originals), f.before)
        self.assertEqual(f.log.checkpoint, f.checkpoint)
        self.assertEqual(f.log.events, ())

    def test_independent_row_and_topology_views_reconstruct_the_same_literal_authorized_slice(self):
        f = Fixture()
        self.assertEqual(frame_audit.audit(f.geo)["status"], "MATCH")
        self.assertEqual((f.copper["bare"]["status"], f.copper["bare"]["paths_complete"]), ("UNKNOWN", False))
        self.assertEqual(f.copper["logical_nets"], (NET, NET))
        self.assertEqual((f.mechanical["status"], f.mechanical["clearance_3d"]), ("FAIL", "UNKNOWN"))
        nearby = mechanical.check(f.edge_requirement | {"edge_mm": .15}, f.mechanical_poses, f.mechanical_sizes)
        self.assertEqual((nearby["status"], nearby["clearance_3d"]), ("PASS", "UNKNOWN"))
        self.assertEqual((f.decision.state, f.effective.effective_verdict, f.margin_nm), ("CURRENT", "FAIL", -90_000))

        expected = _expected(f.ids)
        readings = []
        for make, decoder, counts in ((f.rows, _rows, (2912, 2762)), (f.graph, _graph, (2821, 2633))):
            items = make()
            page = self.assess(f, items)
            self.assertTrue(page.admitted, page.reason)
            self.assertIsNone(page.next_cursor)
            facts, gap, packet = _packet(page, decoder)
            self.assertEqual((facts, gap), (expected, dict(gap=GAP, bare="UNKNOWN")))
            self.assertEqual(packet["coverage"]["verdict"], "FAIL")
            self.assertEqual(packet["coverage"]["worst_margin_by_unit"], {"nm": -90_000})
            self.assertEqual(packet["coverage"]["incomplete"], 1)
            self.assertNotIn("scope", packet)
            self.assertNotIn(f.scope.selector, page.payload)
            self.assertNotIn(f.scope.fingerprint, page.payload)
            wire = page.payload.encode("utf-8")
            self.assertEqual((len(wire), len(page.payload)), counts)
            self.assertGreater(len(wire), len(page.payload))
            self.assertIn(TITLE.encode(), wire)
            self.assertEqual(page.input_tokens, len(wire)+23)  # synthetic meter only
            readings.append((page.payload, page.input_hash, items[0].source.sha256))
        self.assertNotEqual(readings[0][0], readings[1][0])
        self.assertNotEqual(readings[0][1], readings[1][1])
        self.assertNotEqual(readings[0][2], readings[1][2])
        self.assert_unchanged(f)

    def test_y_direction_signed_operand_order_and_units_cannot_be_defaulted_from_the_other_view(self):
        f = Fixture()
        expected = _expected(f.ids)
        row_items, graph_items = f.rows(), f.graph()

        def altered_rows(edit):
            header, *records = map(json.loads, row_items[0].text.splitlines())
            edit(header, next(row for row in records if row["owner"] == f.ids[A]))
            return (replace(row_items[0], text="\n".join(map(canonical, (header, *records)))), *row_items[1:])

        def altered_graph(edit):
            body = json.loads(graph_items[0].text)
            edit(body)
            return (replace(graph_items[0], text=canonical(body)), *graph_items[1:])

        def reorder_graph(graph):
            graph["starts_at"] = "17"
            graph["descends"] = {"17": "5", "5": "29"}

        def integer_like_pin(graph):
            endpoint = next(edge for edge in graph["port_edges"] if edge[2] == "01")
            endpoint[2] = "1"

        changes = (
            ("y up for down", altered_rows(lambda h, _: h.update(y_axis=[0, 1])), _rows, False),
            ("negated X", altered_rows(lambda _, e: e["x"].__setitem__(0, "100")), _rows, False),
            ("missing raw unit", altered_rows(lambda _, e: e["x"].pop()), _rows, True),
            ("physical z order", altered_graph(reorder_graph), _graph, False),
            ("string pin 01 versus 1", altered_graph(integer_like_pin), _graph, False),
            ("mount not viewing face", altered_graph(lambda g: g["hosts"][f.ids[A]].__setitem__(3, "back")), _graph, False),
            ("missing canonical unit", altered_graph(lambda g: g.pop("position_unit")), _graph, True),
        )
        for why, altered, decoder, missing in changes:
            with self.subTest(why=why):
                # An authorized text mutation is addressable input, not a
                # semantic validation by the budget transport. Check the
                # independent test oracle rather than invent a shared gate.
                shown = self.assess(f, altered)
                self.assertTrue(shown.admitted)
                self.assertEqual(json.loads(shown.payload)["coverage"]["verdict"], "FAIL")
                if missing:
                    with self.assertRaisesRegex(ValueError, "unit"):
                        _packet(shown, decoder)
                else:
                    wrong, gap, _ = _packet(shown, decoder)
                    self.assertNotEqual(wrong, expected)
                    self.assertEqual(gap, dict(gap=GAP, bare="UNKNOWN"))
        for fragments, decoder in ((row_items, _rows), (graph_items, _graph)):
            self.assertEqual(_packet(self.assess(f, fragments), decoder)[0], expected)
        self.assert_unchanged(f)

    def test_first_page_keeps_actual_mechanical_counterevidence_even_when_the_row_is_cut(self):
        f = Fixture()
        with TemporaryDirectory() as folder:
            book = ledger.Ledger.create(Path(folder) / "local.db", ledger.Budget(jlc.PROJECT, "local", 6, 30_000, 30_000, 30))
            before = book.audit()
            for items, decoder in ((f.rows(), _rows), (f.graph(), _graph)):
                with self.subTest(format=decoder.__name__):
                    first = self.assess(f, items, limit=1)
                    facts, absent_gap, content = _packet(first, decoder)
                    self.assertEqual(facts, _expected(f.ids))
                    self.assertIsNone(absent_gap)  # not a finding of no gap
                    self.assertIsNotNone(first.next_cursor)
                    self.assertEqual([row["id"] for row in content["fragments"]], [FORMAT_ID])
                    self.assertEqual(content["coverage"]["verdict"], "FAIL")
                    self.assertEqual(content["coverage"]["incomplete"], 1)
                    self.assertEqual(content["coverage"]["omitted"], 2)
                    self.assertEqual(content["coverage"]["worst_margin_by_unit"], {"nm": -90_000})
                    self.assertEqual(content["coverage"]["critical_ref"],
                        dict(id=FAIL_ID, locator=items[-1].locator, sha256=f.fail_source.sha256))
                    self.assertEqual(content["page"]["next_severe"],
                        dict(id=FAIL_ID, page=2, locator=items[-1].locator, sha256=f.fail_source.sha256, severity="blocking"))
                    second = self.assess(f, items, limit=1, cursor=first.next_cursor)
                    check, = json.loads(second.payload)["fragments"]
                    self.assertEqual((check["id"], check["verdict"], check["margin"], check["unit"]),
                                     (FAIL_ID, "FAIL", -90_000, "nm"))
                    third = self.assess(f, items, limit=1, cursor=second.next_cursor)
                    gap, = json.loads(third.payload)["fragments"]
                    self.assertEqual((gap["id"], gap["coverage"], json.loads(gap["text"])["bare"]),
                                     (GAP_ID, "partial", "UNKNOWN"))

            # The actual blind call boundary keeps its signed same-domain
            # mechanical veto even with no review input or reservation.
            report = calls.blind_review(f.log, f.binding, book, proposer=TARGET, document=None, native=None,
                                        mechanical=f.decision)
            self.assertEqual((report["verdict"], report["mechanical"], report["review_inputs"]), ("FAIL", "FAIL", ()))
            forged = calls.blind_review(f.log, f.binding, book, proposer=TARGET, document=None, native=None,
                                        mechanical=replace(f.decision))
            self.assertEqual((forged["verdict"], forged["mechanical"]), ("UNKNOWN", "UNKNOWN"))
            self.assertEqual(book.audit(), before)
        self.assert_unchanged(f)

    def test_actual_send_boundary_for_exact_utf8_budget_rejected_rights_and_hidden_inputs(self):
        f = Fixture()
        with TemporaryDirectory() as folder:
            book = ledger.Ledger.create(Path(folder) / "local.db", ledger.Budget(jlc.PROJECT, "local", 6, 30_000, 30_000, 30))
            for i, items in enumerate((f.rows(), f.graph())):
                with self.subTest(format=i):
                    measured = self.assess(f, items)
                    raw_bytes = len(measured.payload.encode("utf-8"))
                    req, grant = f.request(maximum=raw_bytes)
                    actual = budget.assess(req, grant, items, token_count=meter)
                    self.assertTrue(actual.admitted)
                    self.assertEqual(actual.payload, measured.payload)
                    # A different budget can give the same wire but must
                    # not reuse the pagination policy fingerprint.
                    self.assertNotEqual(actual.page_hash, measured.page_hash)
                    known = book.audit()
                    recorded = []
                    local_meter = Mock(wraps=meter)

                    def local(payload):
                        # No actual external service. Deliberately synthetic
                        # local response with zero price and real wire binding.
                        recorded.append(payload)
                        return calls.Reply(digest([asdict(f.scope), asdict(TARGET), payload]),
                                           "test-only-local-reply", digest("test-only-reply"), 0)

                    port = calls.Port(TARGET, local, local_meter)
                    authentic = calls.Call(f"known-{i}", req, calls.Permit(grant, calls.manifest(items)),
                                           items, port)
                    # Cap at visible characters would undercount the exact
                    # UTF-8 payload. A budget smaller by one byte also denies.
                    wrong_artifact = replace(items[0], text=items[0].text + "替换未批准")
                    withheld = replace(items[0], classification="private")
                    denials = (
                        replace(authentic, permit=replace(authentic.permit, grant=replace(grant, max_bytes=raw_bytes-1))),
                        replace(authentic, permit=replace(authentic.permit, grant=replace(grant, max_bytes=len(actual.payload)))),
                        replace(authentic, permit=replace(authentic.permit, grant=replace(grant, facts=(FAIL_ID, GAP_ID)))),
                        replace(authentic, fragments=(wrong_artifact, *items[1:])),
                        replace(authentic, request=replace(req, scope=replace(req.scope, revision="different"))),
                        replace(authentic, fragments=(withheld, *items[1:]), permit=calls.Permit(
                                replace(grant, classifications=("private", "public")),
                                calls.manifest((withheld, *items[1:])))),
                    )
                    for attempt in denials:
                        out = calls.dispatch(f.log, f.binding, book, attempt)
                        self.assertEqual(out.state, "DENIED")
                        self.assertIsNone(out.page)
                        self.assertIsNone(out.reply)
                        self.assertEqual(recorded, [])
                        self.assertEqual(book.audit(), known)
                    local_meter.assert_not_called()

                    hidden = tuple(replace(items[0], fact_id=f"not-released-key-{n}", text="不许外发"*n,
                                   objects=("not-released-object",), locator="不许外发:1",
                                   source=source("不许外发的原件", b"hidden"),
                                   classification="private") for n in (1, 120, 250))
                    for unseen in ((), hidden[:1], hidden):
                        projected = budget.assess(req, grant, (*unseen, *items), token_count=meter)
                        self.assertEqual(projected, actual)  # no count, omission, token or digest side effect
                    success = calls.dispatch(f.log, f.binding, book,
                                             replace(authentic, fragments=(*hidden, *items)))
                    self.assertEqual(success.state, "RETURNED")
                    self.assertEqual(success.page, actual)
                    self.assertEqual(recorded, [actual.payload])
                    local_meter.assert_called_once_with(TARGET, actual.payload)
                    sheet = book.audit()
                    self.assertEqual(sheet["bytes"] - known["bytes"], raw_bytes)
                    self.assertEqual(sheet["calls"] - known["calls"], 1)
                    self.assertEqual(sheet["rows"][-1]["actual"], 0)
                    for denied_text in ("不许外发", "not-released", f.scope.selector, f.scope.fingerprint):
                        self.assertNotIn(denied_text, actual.payload)
                        self.assertNotIn(denied_text, canonical(sheet))
        self.assert_unchanged(f)
