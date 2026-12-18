"""The explicit PCB stage service, independently of editor/save evidence."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import board, emit, pcb_preflight, project

if __package__:
    from . import test_build_join as edge
else:
    import test_build_join as edge


def edit(path, domain, uuid, action):
    docs = emit.sections(path, "PCB")
    target, = [doc for doc in docs if doc[0][1]["docType"] == domain and doc[0][1]["uuid"] == uuid]
    action(target)
    path.write_bytes("".join(emit.encode(h) + "||" + (emit.encode(b) if b is not None else "") + "|\n"
                             for doc in docs for h, b in doc).encode())


BOTTOM = edge.PACKAGES[2]
PAD_OWNER = "local:uid-b"
BOUNDARY, FILLED = edge.saved_ground()


def record(kind, key, body):
    return dict(type=kind, id=json.dumps(key) if type(key) is list else key, ticket=9000), body


def location(path, document, key):
    """Independently locate the fixed raw fixture row, not an API locator."""
    current = None
    for n, line in enumerate(path.read_bytes().splitlines(), 1):
        frame, _, payload = line.partition(b"||")
        parsed = json.loads(frame)
        if parsed["type"] == "DOCHEAD":
            current = json.loads(payload[:-1])["uuid"]
        elif current == document and board.normalized(parsed["id"]) == key:
            return n
    raise AssertionError((document, key))


class PCBPreflightTests(unittest.TestCase):
    def setUp(self):
        self.case = edge.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.scratch = Path(folder.name)

    def fixture(self, *, library_first=True):
        case = self.case
        case.set_case(library_first=library_first)
        stage = self.scratch / f"stage-{len(list(self.scratch.iterdir()))}"
        pcb = stage/"pcb"/"generated.epcb2"
        pcb.parent.mkdir(parents=True)
        case.make_doc(pcb, (3, 2, 0, 1), tracks=[
            dict(net="B", layer=2, width=10, points=[[200, 60], [200, 90]]),
            dict(net="A", layer=1, width=10, points=[[400, 300], [420, 300]]),
        ], vias=[dict(net="A", at=[400, 310], drill=12, diameter=24)])
        (stage/"entry.eprj3").write_text(emit.encode(dict(format="folder", name="stage",
            profile={"pcbs": {"p-b": {}}, "sheets": {"not-opened": {}}})), encoding="utf-8")
        # Deliberately unusable schematic bytes: PCB preflight may enumerate
        # the directory, but must not read or validate this neighboring file.
        (stage/"not-opened.esch2").write_bytes(b"not the PCB authority")
        return stage, pcb

    def checked(self, stage, *, outline=edge.BOARD):
        original = project.snapshot(stage)
        result = pcb_preflight.preflight(stage, outline=outline)
        self.assertEqual(project.snapshot(stage), original)
        self.assertFalse((stage/"project").exists())
        self.assertFalse((stage/"nets.json").exists())
        self.assertFalse((stage/"design.json").exists())
        self.assertNotEqual(result["status"], "PASS")
        self.assertIn("write_authority_and_manufacturing", result["unverified"])
        return result

    def blocked(self, stage, pcb, code, *, domain=None, document=None, key=None, kind=None):
        got = self.checked(stage)
        self.assertEqual(got["status"], "UNKNOWN", got)
        self.assertEqual(got["issue"]["code"], code, got)
        at = got["issue"]["location"]
        if document is not None:
            self.assertEqual((at["domain"], at["document"], at["kind"], at["object_id"]),
                             (domain, document, kind, key))
            self.assertEqual(at["line"], location(pcb, document, key))
            self.assertEqual(at["path"], pcb.relative_to(stage).as_posix())
        return got

    def test_real_mixed_stage_at_report_before_materialize_in_both_library_orders(self):
        for library_first in (True, False):
            with self.subTest(library_first=library_first):
                case = self.case
                case.set_case(library_first=library_first, rename=not library_first)
                generate = case.generator
                before_copy = []
                phases = []

                def observe(command):
                    result = generate(command)
                    if "--report" in command:
                        raw = Path(command[command.index("--report")+1]).parent/"raw"
                        saved = raw.parent/"project"
                        self.assertFalse(saved.exists())
                        self.assertFalse(case.final.exists())
                        before = project.snapshot(raw)
                        board_doc, = [doc for doc in emit.sections(raw/"b.epcb2", "PCB")
                                      if doc[0][1]["docType"] == "PCB"]
                        through = [body["netName"] for head, body in board_doc if head["type"] == "VIA"]
                        self.assertTrue(through)
                        self.assertTrue(all(type(name) is str and name for name in through))
                        with patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
                            got = self.checked(raw)
                        self.assertEqual([call.args[1] for call in read.call_args_list],
                                         ["b.epcb2", "synthetic.eprj3"] * 2)
                        self.assertFalse(saved.exists())
                        self.assertEqual(got["sources"], {name: before[name] for name in ("b.epcb2", "synthetic.eprj3")})
                        self.assertEqual(got["coverage"], dict(components=4, linked_pads=8, library_footprints=4))
                        self.assertEqual(got["ground"], dict(status="NOT_GENERATED_IN_STAGE", boundaries=0, filled=0))
                        before_copy.append(got["status"])
                        phases.append("preflight")
                    elif "--file" in command:
                        phases.append("native-save")
                    return result

                with patch.object(case, "generator", side_effect=observe):
                    delivered = case.run_join(escape=None)
                self.assertEqual(before_copy, ["SUPPORTED"])
                self.assertEqual(phases, ["preflight", "native-save"])
                self.assertEqual(delivered["saved_pads"], 8)
                self.assertTrue(case.final.exists())

    def test_unknown_board_and_libraries_are_local_and_silk_is_not_pcb_copper(self):
        local_silk = ("LAYER", ["LAYER", 4], dict(layerId=4, layerType="BOT_SILK", use=True))
        shape = dict(layerId=4, width=5, startX=1, startY=2, endX=3, endY=4)
        for before in (True, False):
            with self.subTest(before=before):
                stage, pcb = self.fixture(library_first=before)
                edit(pcb, "PCB", "p-b", lambda doc: doc.extend(
                    [record(*local_silk), record("LINE", "silk", shape)]))
                edit(pcb, "FOOTPRINT", BOTTOM, lambda doc: doc.extend(
                    [record(*local_silk), record("LINE", "silk", shape)]))
                self.assertEqual(self.checked(stage)["status"], "SUPPORTED")
                for domain, uuid, kind, sample, code in (
                    ("PCB", "p-b", "FILL", dict(layerId=2), "PCB_OBJECT_UNKNOWN"),
                    ("PCB", "p-b", "CONNECT", dict(relatedIds=[PAD_OWNER]), "PCB_OBJECT_UNKNOWN"),
                    ("FOOTPRINT", BOTTOM, "LINE", shape | {"layerId": 2}, "FOOTPRINT_OBJECT_UNKNOWN"),
                    ("FOOTPRINT", BOTTOM, "EVOLVED_NATIVE_ROW", {}, "FOOTPRINT_OBJECT_UNKNOWN"),
                    ("SYMBOL", "simple", "LINE", shape, "NATIVE_RECORD"),
                    ("DEVICE", "device:uid-b", "PAD_NET", {}, "NATIVE_RECORD"),
                ):
                    with self.subTest(domain=domain, kind=kind):
                        stage, pcb = self.fixture(library_first=before)
                        edit(pcb, domain, uuid, lambda doc: doc.append(record(kind, "unknown-record", sample)))
                        self.blocked(stage, pcb, code, domain=domain, document=uuid, key="unknown-record", kind=kind)

    def test_same_silk_row_cannot_borrow_another_documents_layers(self):
        stage, pcb = self.fixture()
        local = dict(layerId=4, layerType="BOT_SILK", use=True)
        edit(pcb, "PCB", "p-b", lambda doc: doc.append(record("LAYER", ["LAYER", 4], local)))
        edit(pcb, "FOOTPRINT", BOTTOM, lambda doc: doc.append(record("LINE", "local-line",
            dict(layerId=4, width=10, startX=0, startY=0, endX=10, endY=20))))
        self.blocked(stage, pcb, "FOOTPRINT_OBJECT_UNKNOWN", domain="FOOTPRINT", document=BOTTOM,
                     key="local-line", kind="LINE")
        edit(pcb, "FOOTPRINT", BOTTOM, lambda doc: doc.append(record("LAYER", ["LAYER", 4], local)))
        self.assertEqual(self.checked(stage)["status"], "SUPPORTED")

    def test_stage_never_admits_existing_boundary_or_solid_even_if_both_present(self):
        for rows, code, at in (((BOUNDARY,), "EXISTING_BOUNDARY", BOUNDARY),
                               ((FILLED,), "EXISTING_FILL", FILLED),
                               ((BOUNDARY, FILLED), "EXISTING_FILL", FILLED)):
            with self.subTest(code=code, count=len(rows)):
                stage, pcb = self.fixture()
                edit(pcb, "PCB", "p-b", lambda doc: doc.extend(record(*row) for row in rows))
                kind, raw_key, _ = at
                key = board.normalized(json.dumps(raw_key)) if type(raw_key) is list else raw_key
                got = self.blocked(stage, pcb, code, domain="PCB", document="p-b", key=key, kind=kind)
                self.assertEqual(got["ground"], dict(status="EXISTING_UNVERIFIED",
                    boundaries=int(BOUNDARY in rows), filled=int(FILLED in rows)))

    def test_layer_frame_and_board_geometries_have_independent_evidence(self):
        stage, pcb = self.fixture()
        got = self.checked(stage, outline={"width":601, "height":450})
        self.assertEqual((got["issue"]["code"], got["issue"]["location"]["object_id"]),
                         ("BOARD_OUTLINE", "frame"))
        self.assertEqual(self.checked(stage, outline={"width":False, "height":450})["issue"]["code"],
                         "OUTLINE_INPUT")
        for domain, uuid, kind, raw, body, code in (
            ("PCB", "p-b", "LAYER", ["LAYER", 15], dict(layerId=15, layerType="SIGNAL", use=True), "LAYER_EVIDENCE"),
            ("PCB", "p-b", "LAYER_PHYS", ["LAYER_PHYS", 3], dict(zIndex=False), "LAYER_EVIDENCE"),
            ("FOOTPRINT", BOTTOM, "LAYER", ["LAYER", 4], dict(layerId=3, layerType="BOT_SILK", use=True), "FOOTPRINT_LAYER"),
            ("PCB", "p-b", "VIA", "new", dict(viaType="NORMAL", centerX=1, centerY=2, holeDiameter=12,
                                                 viaDiameter=11), "COPPER_GEOMETRY"),
            ("PCB", "p-b", "LINE", "new", dict(layerId=2, netName="B", width=5, startX=10, startY=10,
                                                 endX=900, endY=10), "COPPER_BOUNDARY"),
        ):
            with self.subTest(kind=kind, code=code):
                stage, pcb = self.fixture()
                edit(pcb, domain, uuid, lambda d: d.append(record(kind, raw, body)))
                key = board.normalized(json.dumps(raw)) if type(raw) is list else raw
                self.blocked(stage, pcb, code, domain=domain, document=uuid, key=key, kind=kind)
        stage, pcb = self.fixture()
        edit(pcb, "PCB", "p-b", lambda doc: doc.__setitem__(slice(None),
            [(h,b) for h,b in doc if h["id"] != json.dumps(["LAYER_PHYS", 2])]))
        got = self.checked(stage)
        self.assertEqual(got["issue"]["code"], "LAYER_STACK")
        self.assertTrue(any(r["kind"] == "LAYER_PHYS" for r in got["issue"]["related"]))

    def test_through_via_requires_an_actual_native_net_name(self):
        for label in ("named", "missing", "empty", "boolean"):
            with self.subTest(label=label):
                stage, pcb = self.fixture()

                def vary(doc):
                    via, = (body for head, body in doc if head["type"] == "VIA")
                    self.assertEqual(via["netName"], "A")
                    if label == "missing":
                        del via["netName"]
                    elif label != "named":
                        via["netName"] = "" if label == "empty" else False

                edit(pcb, "PCB", "p-b", vary)
                if label == "named":
                    self.assertEqual(self.checked(stage)["status"], "SUPPORTED")
                else:
                    self.blocked(stage, pcb, "COPPER_NET", domain="PCB", document="p-b", key="via:0", kind="VIA")

    def test_stage_associations_do_not_borrow_other_owners_or_footprint_pads(self):
        for case in ("parent", "footprint", "pad-local", "pad-string", "pad-owner", "pad-missing",
                     "pad-layer", "pad-position", "device-domain"):
            with self.subTest(case=case):
                stage, pcb = self.fixture()
                if case == "pad-layer":
                    edit(pcb, "FOOTPRINT", BOTTOM, lambda d: next(b for h,b in d if h["id"] == "e6").update(layerId=1))
                    self.blocked(stage, pcb, "FOOTPRINT_PAD", domain="FOOTPRINT", document=BOTTOM,
                                 key="e6", kind="PAD")
                    continue

                def change(doc):
                    def take(key):
                        return next(b for h,b in doc if h["id"] == key)
                    if case == "parent":
                        take(PAD_OWNER+":Footprint")["parentId"] = "e6"
                    elif case == "footprint":
                        take(PAD_OWNER+":Footprint")["value"] = "device:uid-b"
                    elif case == "device-domain":
                        take(PAD_OWNER+":Device")["value"] = BOTTOM
                    elif case == "pad-position":
                        take(PAD_OWNER)["x"] = 5
                    else:
                        raw = json.dumps(["PAD_NET", PAD_OWNER, "01", "e6"])
                        i = next(i for i,(h,b) in enumerate(doc) if h["id"] == raw)
                        if case == "pad-missing":
                            doc.pop(i)
                            return
                        a = json.loads(raw)
                        j, wrong = {"pad-local": (3, "stray-pad"), "pad-string": (2, 1),
                                    "pad-owner": (1, "e6")}[case]
                        a[j] = wrong
                        doc[i][0]["id"] = json.dumps(a)

                edit(pcb, "PCB", "p-b", change)
                cases = {
                    "parent": ("ATTR_OWNER", PAD_OWNER+":Footprint", "ATTR"),
                    "footprint": ("COMPONENT_LIBRARY", PAD_OWNER+":Footprint", "ATTR"),
                    "device-domain": ("COMPONENT_LIBRARY", PAD_OWNER+":Device", "ATTR"),
                    "pad-position": ("PAD_BOUNDARY", PAD_OWNER, "COMPONENT"),
                    "pad-missing": ("PAD_NET_COVERAGE", PAD_OWNER, "COMPONENT"),
                    "pad-local": ("PAD_NET_OWNER", f'["PAD_NET","{PAD_OWNER}","01","stray-pad"]', "PAD_NET"),
                    "pad-string": ("PAD_NET_OWNER", f'["PAD_NET","{PAD_OWNER}",1,"e6"]', "PAD_NET"),
                    "pad-owner": ("PAD_NET_OWNER", '["PAD_NET","e6","01","e6"]', "PAD_NET"),
                }
                code, key, kind = cases[case]
                self.blocked(stage, pcb, code, domain="PCB", document="p-b", key=key, kind=kind)

    def test_scope_and_stage_drift_fail_closed_without_reading_other_paths(self):
        stage, pcb = self.fixture()
        (stage/"entry.eprj3").write_text('{"format":"folder","profile":{"pcbs":["wrong"]}}', encoding="utf-8")
        result = self.checked(stage)
        self.assertEqual(result["issue"]["code"], "NATIVE_RECORD")
        self.assertEqual(result["issue"]["location"]["kind"], "DOCHEAD")
        self.assertEqual(result["issue"]["location"]["document"], "p-b")
        for name in ("pcb/generated.epcb2", "entry.eprj3"):
            with self.subTest(name=name):
                again, _ = self.fixture()
                orig = pcb_preflight._inspect

                def drift(*args):
                    orig(*args)
                    with (again/name).open("ab") as f:
                        f.write(b" ")

                with patch.object(pcb_preflight, "_inspect", side_effect=drift):
                    result = pcb_preflight.preflight(again, outline=edge.BOARD)
                self.assertEqual(result["issue"]["code"], "STAGE_DRIFT")
                self.assertNotIn("coverage", result)
                self.assertNotIn("ground", result)
        stage, _ = self.fixture()
        (stage/"second.epcb2").write_bytes(b"not the board")
        with patch.object(pcb_preflight, "_read") as native:
            result = self.checked(stage)
        native.assert_not_called()
        self.assertEqual(result["issue"]["code"], "STAGE_SCOPE")

    def test_links_are_not_a_way_to_read_a_second_file_authority(self):
        stage, pcb = self.fixture()
        hidden = self.scratch/"outside.epcb2"
        hidden.write_bytes(pcb.read_bytes())
        pcb.unlink()
        try:
            pcb.symlink_to(hidden)
        except (OSError, NotImplementedError):
            self.skipTest("real symlinks unavailable")
        with patch.object(pcb_preflight, "_read") as native:
            report = pcb_preflight.preflight(stage, outline=edge.BOARD)
        native.assert_not_called()
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertNotIn("sources", report)
        self.assertNotIn(str(hidden), str(report))


if __name__ == "__main__":
    unittest.main()
