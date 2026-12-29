"""Independently fixed synthetic symbol contacts, actual builder/wire and both delivery paths."""
from argparse import Namespace
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli
from forgepcb import builder, control, emit, fabrication, nets, project, symbol_source

if __package__:
    from . import test_build_join as mixed
    from . import test_build_binding as single
    from . import test_generator_gate as gates
else:
    import test_build_join as mixed
    import test_build_binding as single
    import test_generator_gate as gates


IDS = mixed.UIDS
PROJECT = "public-synthetic-controller"
REV = "approved-project-revision-3"
MODEL = dict(zip(IDS, ("One", "Shared", "Three", "Shared"), strict=True))
VERSION = {"One": "s1", "Shared": "s7", "Three": "s2"}
# Reviewed source facts, independent of both geometry producers and R4 formula.
CONTACTS = (
    (("01", (-20, 0)),),
    (("1", (-20, 0)), ("007", (-20, 10))),
    (("01", (-20, 0)), ("1", (-20, 10)), ("2", (-20, 20))),
    (("1", (-20, 0)), ("007", (-20, 10))),
)
# Separate synthetic producer's local data. Do not derive it from the review.
OBSERVED = (
    {"01": [-20, 0]},
    {"1": [-20, 0], "007": [-20, 10]},
    {"01": [-20, 0], "1": [-20, 10], "2": [-20, 20]},
    {"1": [-20, 0], "007": [-20, 10]},
)
SHEETS = ("left", "edge", "edge", "left")
SOURCE = symbol_source.Origin("synthetic-library-review", "library-r8",
                              sha256(b"synthetic library fragment").hexdigest(),
                              "synthetic repo symbols/SOURCE_MARKER_PRIVATE", "active", "2099-01-01T00:00:00Z")


@contextmanager
def same_symbol_footprints():
    # Two devices share the exact symbol model but use different PCB packages
    # and different networks. Schematic contact coordinates are not pad geometry.
    renumber = lambda pin: "007" if pin == "02" else pin
    pins, shape, saved, pads, world = deepcopy(
        (mixed.PINS, mixed.PAD_ROWS, mixed.SAVED_PADS, mixed.DESIGN_PADS, mixed.WORLD_PADS))
    with patch.multiple(mixed,
            PINS=(*pins[:3], {renumber(k): v for k, v in pins[3].items()}),
            PAD_ROWS=(*shape[:3], tuple((renumber(k), *p) for k, *p in shape[3])),
            SAVED_PADS=(*saved[:3], {raw: (renumber(k), *p) for raw, (k, *p) in saved[3].items()}),
            DESIGN_PADS=(*pads[:3], [[renumber(k), *p] for k, *p in pads[3]]),
            WORLD_PADS=tuple((uid, renumber(k) if uid == IDS[3] else k, *p) for uid, k, *p in world)):
        yield


class SymbolSourceTests(gates.GeneratorGateFixture):
    def prepare(self, *, rename=False, rotate=False):
        case = self.case
        case.set_case(rename=rename)
        gates.GeneratorGateR3Tests.declare(case)
        for part in case.geodata["footprints"]:
            if part["native_id"] == IDS[3]:
                # Separate synthetic PCB producer: the same narrow pad kept its dimensions.
                next(p for p in part["pads"] if p["num"] == "007")["height"] = 22
        for part in case.design["parts"]:
            part["symbol"] = {"name": MODEL[part["object_id"]], "primitive": "synthetic"}
        if rotate:
            case.design["sch"]["place"][case.ref[IDS[2]]] = [400, 200, 90]
        return case

    def review(self, *, origin=SOURCE, amend=lambda claim: None):
        case = self.case
        versions = tuple(symbol_source.SymbolVersion(uid, MODEL[uid], VERSION[MODEL[uid]]) for uid in IDS)
        definitions = {p["object_id"]: project.digest(p["symbol"]) for p in case.design["parts"]}
        # Independently write the versioned scope by known UID/sheet/pin facts.
        expected_scope = project.digest({
            "schema": 1, "project": PROJECT, "revision": REV, "frame": "symbol_local_single_unit",
            "unit": "sheet units",
            "items": sorted((uid, sheet, MODEL[uid], VERSION[MODEL[uid]], definitions[uid], sorted(pins.items()))
                            for uid, sheet, pins in zip(IDS, SHEETS, mixed.PINS, strict=True)),
        })
        self.assertEqual(expected_scope, symbol_source.scope(case.design, case.circuit, case.plan,
                         project_id=PROJECT, project_revision=REV, symbols=versions))
        claim = {
            "schema": 1, "scope_sha256": expected_scope, "source": asdict(origin),
            "frame": "symbol_local_single_unit", "unit": "sheet units", "items": [
                {"object_id": uid, "symbol_id": MODEL[uid], "revision": VERSION[MODEL[uid]],
                 "definition_sha256": definitions[uid], "contacts": [
                     {"pin": pin, "at": list(at)} for pin, at in reversed(rows)]}
                for uid, rows in reversed(tuple(zip(IDS, CONTACTS, strict=True)))],
        }
        amend(claim)
        raw = json.dumps(claim, ensure_ascii=False, indent=1).encode()
        path = case.root/f"review-{case.out.name}.json"
        path.write_bytes(raw)
        return symbol_source.SymbolReview(path, sha256(raw).hexdigest(), PROJECT, REV, versions, origin)

    def geometry(self, raw, *, rotate=False, reorder=False, amend=lambda rows: None):
        case = self.case

        def change(g):
            out = []
            for i, (uid, pins, sheet) in enumerate(zip(IDS, mixed.PINS, SHEETS, strict=True)):
                ref = case.ref[uid]
                rows = []
                for num, net in pins.items():
                    x, y = OBSERVED[i][num]
                    at = [400-y, 200+x] if rotate and i == 2 else [200 + 100*i + x, 200+y]
                    rows.append({"num": num, "net": net, "at": [x, y], "sheetAt": at})
                row = {"ref": ref, "sheet": sheet, "pins": rows}
                if reorder:
                    row["native_id"] = uid
                    rows.reverse()
                out.append(row)
            amend(out)
            g["parts"] = out[::-1] if reorder else out
            g["units"]["schematic"] = "sheet units"

        g = json.loads(raw)
        change(g)
        return emit.encode(g)

    def capture_export(self, *, exact_reopen=False):
        case = self.case
        if exact_reopen:
            case.reopened_ground = mixed.reopened_ground(exact_path=True)
        written = []

        def observe(args):
            board, = args.project.rglob("*.epcb2")
            pages = tuple(args.project.rglob("*.esch2"))
            self.assertEqual(len(pages), 2)
            native = {path.relative_to(args.project).as_posix(): path.read_bytes() for path in (*pages, board)}
            poured = []
            for line in native[board.relative_to(args.project).as_posix()].splitlines():
                head, body = line.split(b"||", 1)
                if json.loads(head)["type"] == "POURED":
                    poured.append(json.loads(body.removesuffix(b"|")))
            record, = poured
            fill, = record["pourFill"]
            self.assertEqual(fill["path"], [["R", 72, 268, 27, 16, 0, 0]], "written saved R path drifted")
            written.append(native)
            return case.export(args)

        return written, observe

    def assert_exact_delivered(self, written):
        case = self.case
        actual, = written
        delivered = case.out / "project"
        self.assertEqual({name: (delivered / name).read_bytes() for name in actual}, actual)
        raw = (case.out / "nets.json").read_bytes()
        self.assertEqual(raw, case.original_receipt)
        self.assertEqual(json.loads(raw)["value"]["groundGeometry"]["fills"][0]["path"],
                         ["R", 72, 268, 27, 16, 0, 0])
        sch, pcb, seal = nets.decode(raw)
        self.assertEqual(nets.check(sch, pcb)["connectivity"], "PASS")
        self.assertEqual(seal["fingerprint"], project.digest(project.snapshot(delivered)))

    def build(self, wire, deferred, *, enabled=False, review=None, export=None):
        case = self.case
        args = Namespace(out=case.out, scripts=case.root, format_dir=case.root, node="unused")
        before = deepcopy((case.design, case.circuit, case.intent, case.geodata))
        meter = case.admit_metrology() if not deferred else None
        with patch.object(builder, "run", case.generator), patch.object(cli, "run", case.client):
            try:
                return builder.build(
                    args, export or case.export, case.circuit, case.design, mixed.WIDTHS, mixed.RULES, wire,
                    lambda a,b,p: nets.check(a,b), emit_plan=case.plan, assembly_intent=case.intent,
                    escape=None, two_sided_smd=True, ground_trust=meter,
                    ground_evidence_reader=None if deferred else case.independent_ground, defer_ground=deferred,
                    verify_symbol_source=enabled, symbol_review=review)
            finally:
                self.assertEqual(before, (case.design, case.circuit, case.intent, case.geodata))

    def reject(self, *, geometry=None, review=None, enabled=True, stage=(), deferred=False, pattern="符号来源"):
        geometry = self.geometry if geometry is None else geometry
        with self.producer(geometry=geometry, report=gates.record_report, wire_fn=control.wire,
                           node=bool(gates.NODE)) as (wire, calls, effects, route, materialize):
            with self.assertRaisesRegex(ValueError, pattern) as caught:
                self.build(wire, deferred, enabled=enabled, review=review)
        self.assertNotIn("SOURCE_MARKER_PRIVATE", str(caught.exception))
        self.assertEqual(tuple(calls), stage)
        self.assertEqual(effects, [])
        route.assert_not_called()
        materialize.assert_not_called()
        self.assertEqual(list(self.case.out.iterdir()), [])

    @staticmethod
    def swap(rows):
        a, b, *_ = rows[2]["pins"]
        a["at"], b["at"] = b["at"], a["at"]
        a["sheetAt"], b["sheetAt"] = b["sheetAt"], a["sheetAt"]

    @unittest.skipUnless(gates.NODE, "需要实际 Node 执行合成铺铜边缘")
    def test_old_coherent_contact_exchange_delivers_but_symbol_scope_stops_before_wire(self):
        with same_symbol_footprints():
            for deferred in (False, True):
                with self.subTest(deferred=deferred):
                    case = self.prepare(rename=deferred)
                    written, export = self.capture_export(exact_reopen=True)
                    with self.producer(geometry=lambda raw: self.geometry(raw, amend=self.swap),
                                       report=gates.record_report, wire_fn=control.wire, node=True) as proof:
                        old = self.build(proof[0], deferred, export=export)
                        if deferred:
                            self.assertNotIn("symbol_source", old.report)
                            m, p = case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
                            old = old.complete(metrology=m, ground_evidence=p)
                    self.assert_exact_delivered(written)
                    self.assertNotIn("symbol_source", old)
                    self.assertEqual(proof[1], ["geometry", "wire", "plan", "report", "pour"])
                    self.assertEqual(proof[2], ["create", "save"])
                    set_wires = {(r["sheet"], *r["points"][0]): r["net"] for r in case.result()["sch"]["wires"]}
                    self.assertEqual([set_wires["edge", 380, y] for y in (200, 210, 220)], ["A", "B", "GND"])
                    self.prepare(rename=deferred)
                    self.reject(review=self.review(), deferred=deferred, stage=("geometry",), pattern="符号来源 FAIL",
                                geometry=lambda raw: self.geometry(raw, amend=self.swap))

    @unittest.skipUnless(gates.NODE, "需要实际 Node 执行合成铺铜边缘")
    def test_renumber_rotation_and_same_model_stay_bound_to_one_frozen_original(self):
        with same_symbol_footprints():
            digest = None
            for deferred in (False, True):
                with self.subTest(deferred=deferred):
                    case = self.prepare(rename=deferred, rotate=deferred)
                    written, export = self.capture_export(exact_reopen=True)
                    review = self.review()
                    if digest is None:
                        digest = review.sha256
                    self.assertEqual(review.sha256, digest)

                    def real_wire(design, observed):
                        review.path.write_bytes(b"caller replaced its copy after the pre-wire proof")
                        return control.wire(design, observed)

                    with self.producer(geometry=lambda raw: self.geometry(raw, rotate=deferred, reorder=deferred),
                                       report=gates.record_report, wire_fn=real_wire, node=True) as proof:
                        result = self.build(proof[0], deferred, enabled=True, review=review, export=export)
                        if deferred:
                            self.assertEqual(result.report["status"], "UNKNOWN")
                            pending_proof = result.report["symbol_source"]
                            result.report["symbol_source"]["contacts"] = -1
                            self.assertFalse(case.final.exists())
                            m, p = case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
                            with self.assertRaises(TypeError):
                                result.complete(metrology=m, ground_evidence=p, symbol_review=review)
                            result = result.complete(metrology=m, ground_evidence=p)
                            self.assertEqual(result["symbol_source"], pending_proof)
                    self.assert_exact_delivered(written)
                    self.assertEqual(proof[1], ["geometry", "wire", "plan", "report", "pour"])
                    self.assertEqual(proof[2], ["create", "save"])
                    proof[3].assert_called_once()
                    proof[4].assert_called_once()
                    self.assertFalse({"symbol_review", "verify_symbol_source", "symbol_source"} &
                                     proof[3].call_args.kwargs.keys())
                    got = result["symbol_source"]
                    self.assertEqual(set(got), {"status", "scope", "scope_sha256", "assertion_sha256",
                                                 "source_version_sha256", "instances", "contacts"})
                    self.assertEqual((got["status"], got["scope"], got["assertion_sha256"], got["instances"],
                                      got["contacts"]), ("PASS", "pre_wire_schematic_symbol_contacts", digest, 4, 8))
                    self.assertEqual(got["source_version_sha256"], project.digest(asdict(SOURCE)))
                    self.assertNotIn("SOURCE_MARKER_PRIVATE", json.dumps(got))
                    for path in [case.final, case.out/"nets.json", *project.native_files(case.out/"project")]:
                        self.assertNotIn(digest.encode(), path.read_bytes())
                        self.assertNotIn(b"SOURCE_MARKER_PRIVATE", path.read_bytes())
                    actual = {(r["sheet"], *r["points"][0]): r["net"] for r in case.result()["sch"]["wires"]}
                    pos = [(400, 180), (390, 180), (380, 180)] if deferred else [(380, y) for y in (200, 210, 220)]
                    self.assertEqual([actual["edge", *xy] for xy in pos], ["B", "A", "GND"])
                    case.tables()
                    self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                     {"assembly-bom.tsv", "assembly-positions.tsv"})

    @unittest.skipUnless(gates.NODE, "需要实际 Node 执行合成铺铜边缘")
    def test_verified_contacts_with_equivalent_reopened_polygon_still_refuse_ground_seal(self):
        with same_symbol_footprints():
            for deferred in (False, True):
                with self.subTest(deferred=deferred):
                    case = self.prepare(rename=deferred)
                    review = self.review()
                    original = review.path.read_bytes()
                    written, export = self.capture_export()
                    with (patch.object(symbol_source, "verify", wraps=symbol_source.verify) as contacts,
                          patch.object(case, "client", wraps=case.client) as client,
                          patch.object(case, "independent_ground") as physical,
                          patch.object(nets, "seal", wraps=nets.seal) as seal):
                        with self.producer(geometry=self.geometry, report=gates.record_report,
                                           wire_fn=control.wire, node=True) as proof:
                            with self.assertRaises(ValueError) as stopped:
                                self.build(proof[0], deferred, enabled=True, review=review, export=export)
                    self.assertEqual(
                        str(stopped.exception),
                        "导出覆盖 UNKNOWN：value.groundGeometry：raw.fills[0].path：saved/reopened values differ")
                    contacts.assert_called_once()
                    self.assertEqual(proof[1], ["geometry", "wire", "plan", "report", "pour"])
                    self.assertEqual(proof[2], ["create", "save"])
                    self.assertEqual(client.call_count, 2)  # readiness and actual synthetic reopen
                    self.assertEqual(len(written), 1)
                    observed = json.loads(case.producer_payload)["value"]["groundGeometry"]["fills"][0]["path"]
                    self.assertEqual(observed, [99, 268, "L", 72, 268, 72, 252, 99, 252, 99, 268])
                    self.assertEqual(review.path.read_bytes(), original)
                    seal.assert_not_called()
                    physical.assert_not_called()
                    self.assertIsNone(case.original_receipt)
                    self.assertFalse(case.final.exists())
                    self.assertEqual(list(case.out.iterdir()), [])

    def test_opt_in_is_strict_and_legacy_does_not_open_an_assertion(self):
        with same_symbol_footprints():
            for mode in ("no-review", "not-enabled", "int-enabled", "design-metadata", "missing", "inside"):
                with self.subTest(mode=mode):
                    case = self.prepare()
                    review = None if mode in ("no-review", "design-metadata") else self.review()
                    enabled = {"not-enabled": False, "int-enabled": 1, "design-metadata": False}.get(mode, True)
                    if mode == "design-metadata":
                        case.design["verify_symbol_source"] = True
                    if mode == "missing":
                        review.path.unlink()
                    if mode == "inside":
                        path = case.out/"review.json"
                        path.write_bytes(review.path.read_bytes())
                        review = replace(review, path=path)
                        with self.producer(geometry=self.geometry, wire_fn=control.wire) as proof:
                            with self.assertRaisesRegex(ValueError, "符号来源证据 UNKNOWN"):
                                self.build(proof[0], False, enabled=True, review=review)
                        self.assertEqual(proof[1], [])
                        self.assertEqual(list(case.out.iterdir()), [path])
                        continue
                    self.reject(enabled=enabled, review=review, pattern="符号来源证据 UNKNOWN")
            self.prepare()
            written, export = self.capture_export(exact_reopen=True)
            with patch.object(symbol_source, "admit", side_effect=AssertionError("legacy read an assertion")), \
                    self.producer(geometry=self.geometry, wire_fn=control.wire) as proof:
                self.assertNotIn("symbol_source", self.build(proof[0], False, export=export))
            self.assert_exact_delivered(written)

    def test_current_independent_scope_and_status_cannot_be_chosen_by_the_old_artifact(self):
        with same_symbol_footprints():
            for mode in ("wrong-digest", "old-project", "old-revision", "old-symbol", "withdrawn", "expired",
                         "changed-definition", "wrong-uid", "wrong-page", "old-source", "pin-map"):
                with self.subTest(mode=mode):
                    case = self.prepare(rename=True)
                    review = self.review(origin=replace(SOURCE, valid_until="2000-01-01T00:00:00Z")
                                         if mode == "expired" else SOURCE)
                    if mode == "wrong-digest":
                        review.path.write_bytes(review.path.read_bytes() + b" ")
                    elif mode == "old-project":
                        review = replace(review, project_id="another project")
                    elif mode == "old-revision":
                        review = replace(review, project_revision="new approved revision")
                    elif mode == "old-symbol":
                        review = replace(review, symbols=(replace(review.symbols[0], revision="new symbol"),
                                                           *review.symbols[1:]))
                    elif mode == "withdrawn":
                        review = replace(review, origin=replace(SOURCE, status="withdrawn"))
                    elif mode == "old-source":
                        review = replace(review, origin=replace(SOURCE, revision="new library snapshot"))
                    elif mode == "changed-definition":
                        case.design["parts"][0]["symbol"]["primitive"] = "different reviewed vector"
                    elif mode == "wrong-uid":
                        case.design["parts"][0]["object_id"] = "other"
                    elif mode == "wrong-page":
                        page, *others = case.plan.pages
                        for binding in page.bindings:
                            case.circuit["parts"][binding.ref]["sheet"] = "different"
                        case.plan = replace(case.plan, pages=(replace(page, sheet="different"), *others))
                    elif mode == "pin-map":
                        part = case.design["parts"][0]
                        part["pins"]["1"] = case.circuit["parts"][part["id"]]["pins"]["1"] = "new-net"
                    self.reject(review=review, deferred=True, pattern="符号来源证据 UNKNOWN")

    def test_valid_external_digests_do_not_cover_malformed_or_incomplete_assertions(self):
        with same_symbol_footprints():
            for mutate in (
                    lambda r: r.update(unit="mil"),
                    lambda r: r.update(frame="pad_mil"),
                    lambda r: r["items"].pop(),
                    lambda r: r["items"].append(deepcopy(r["items"][0])),
                    lambda r: r["items"][0].update(object_id="wrong"),
                    lambda r: r["items"][0].update(revision="wrong"),
                    lambda r: r["items"][0].update(definition_sha256="0"*64),
                    lambda r: r["items"][0]["contacts"].pop(),
                    lambda r: r["items"][0]["contacts"].append({"pin": "999", "at": [0, 0]}),
                    lambda r: r["items"][0]["contacts"].append(deepcopy(r["items"][0]["contacts"][0])),
                    lambda r: r["items"][0]["contacts"][0].update(at=[True, 0]),
                    lambda r: r["items"][0]["contacts"][0].update(at=[float("inf"), 0]),
                    lambda r: r["items"][0]["contacts"][0].update(at=[-21, 10]),  # Shared version contradiction.
                    lambda r: r["items"][0]["contacts"][0].update(pin=7),
                    lambda r: r["source"].update(locator="wrong"),
            ):
                self.prepare()
                self.reject(review=self.review(amend=mutate), pattern="符号来源证据 UNKNOWN")

    def test_observation_cannot_change_bound_uid_split_unknown_units_or_hide_sub_float_difference(self):
        with same_symbol_footprints():
            self.prepare()
            self.reject(review=self.review(), stage=("geometry",), pattern="符号来源 FAIL",
                        geometry=lambda raw: self.geometry(raw, amend=lambda rows: rows[2].update(native_id=IDS[1])))
            self.prepare()

            def split(rows):
                row = rows[2]
                pin = row["pins"].pop()
                rows.append(row | {"pins": [pin]})

            self.reject(review=self.review(), stage=("geometry",), pattern="唯一单元",
                        geometry=lambda raw: self.geometry(raw, amend=split))
            self.prepare()
            self.reject(review=self.review(), stage=("geometry",), pattern="符号来源 FAIL",
                        geometry=lambda raw: self.geometry(raw).replace('"at":[-20,0]', '"at":[-20.00000000000000001,0]', 1))

    def test_late_callback_cannot_replace_the_pre_wire_design_scope(self):
        with same_symbol_footprints():
            case = self.prepare()
            review = self.review()

            def change(design, geometry):
                result = control.wire(design, geometry)
                result["place"][case.ref[IDS[2]]][0] += 20
                return result
            with self.producer(geometry=self.geometry, report=gates.record_report, wire_fn=change) as proof:
                with self.assertRaisesRegex(ValueError, "布线后独立身份、脚号、符号或位姿发生变化"):
                    self.build(proof[0], False, enabled=True, review=review)
            self.assertEqual(proof[1], ["geometry", "wire"])
            proof[3].assert_not_called()
            proof[4].assert_not_called()
            self.assertEqual(list(case.out.iterdir()), [])

    def test_disconnected_pin_is_still_covered_by_an_independent_contact(self):
        case = single.BuildBindingTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        args = Namespace(out=case.out, node="unused", scripts=case.root, format_dir=case.root)
        case.design["sch"] = {"place": {}, "wires": [], "flags": [], "ports": []}
        geometry = {"units": {"pcb": "mil", "schematic": "sheet units"}, "parts": [], "footprints": []}
        versions, items = [], []
        for i, part in enumerate(case.parts):
            ref, uid = part["id"], part["object_id"]
            symbol = f"reviewed-symbol-{i}"
            part["symbol"] = symbol
            versions.append(symbol_source.SymbolVersion(uid, symbol, "r1"))
            case.circuit["parts"][ref]["sheet"] = 3
            part["pins"]["1"] = case.circuit["parts"][ref]["pins"]["1"] = None if i == 0 else "a"
            case.design["sch"]["place"][ref] = [80, 20*i, 0]
            pin = {"num": "1", "at": [5, 10], "sheetAt": [85, 20*i+10]}
            if i != 0:
                pin["net"] = "a"
            geometry["parts"].append({"ref": ref, "sheet": 3, "pins": [pin]})
            items.append({"object_id": uid, "symbol_id": symbol, "revision": "r1",
                          "definition_sha256": project.digest(symbol), "contacts": [{"pin": "1", "at": [5, 10]}]})
        expected_scope = symbol_source.scope(case.design, case.circuit, case.plan,
                                             project_id=PROJECT, project_revision=REV, symbols=tuple(versions))
        raw = emit.encode({"schema": 1, "scope_sha256": expected_scope, "source": asdict(SOURCE),
                           "frame": "symbol_local_single_unit", "unit": "sheet units", "items": items}).encode()
        path = case.root/"nc-review.json"
        path.write_bytes(raw)
        review = symbol_source.SymbolReview(path, sha256(raw).hexdigest(), PROJECT, REV, tuple(versions), SOURCE)
        original = case.generator
        wire_calls = []

        class WireReached(ValueError):
            pass

        def wire(d, g):
            wire_calls.append(True)
            actual = control.wire(d, g)
            self.assertIsNone(actual["wires"][0]["net"])
            raise WireReached("NC evidence reached the consumer, not a routing or delivery claim")

        with patch.object(builder, "run", side_effect=lambda cmd: emit.encode(geometry)
                          if "--geometry" in cmd else original(cmd)):
            options = dict(assembly_intent=case.intent, verify_symbol_source=True, symbol_review=review)
            with self.assertRaises(WireReached):
                builder.build(args, cli.export, case.circuit, case.design, {}, gates.grid.Rules(),
                              wire, lambda *args: {}, emit_plan=case.plan, **options)
            pin = geometry["parts"][0]["pins"][0]
            pin.update(at=[6, 10], sheetAt=[86, 10])
            with self.assertRaisesRegex(ValueError, "符号来源 FAIL"):
                builder.build(args, cli.export, case.circuit, case.design, {}, gates.grid.Rules(),
                              wire, lambda *args: {}, emit_plan=case.plan, **options)
        self.assertEqual(wire_calls, [True])
        self.assertEqual(list(case.out.iterdir()), [])
