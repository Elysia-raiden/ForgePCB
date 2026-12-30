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
                case.set_case(library_first=library_first, rename=not library_first, exact_reopen=True)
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
                        self.assertFalse(any(head["type"] == "NET" for head, _ in board_doc))
                        with patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
                            got = self.checked(raw)
                        self.assertEqual([call.args[1] for call in read.call_args_list],
                                         ["b.epcb2", "synthetic.eprj3"] * 2)
                        self.assertFalse(saved.exists())
                        self.assertEqual(got["sources"], {name: before[name] for name in ("b.epcb2", "synthetic.eprj3")})
                        self.assertEqual(got["coverage"], dict(components=4, linked_pads=8, library_footprints=4))
                        for net in got["copper_net_evidence"]:
                            witness, = net["witnesses"]
                            self.assertEqual((witness["domain"], witness["kind"]), ("PCB", "PAD_NET"))
                            self.assertEqual(witness["line"], location(raw/"b.epcb2", "p-b", witness["object_id"]))
                            _, row = next((head, body) for head, body in board_doc
                                          if board.normalized(head["id"]) == witness["object_id"])
                            self.assertEqual(row["padNet"], net["net_name"])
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

    def test_actual_generated_stage_rejects_one_unregistered_through_via_before_copy(self):
        case = self.case
        case.set_case(library_first=True)
        generate = case.generator
        phases = []

        class StopAtPreflight(Exception):
            pass

        def observe(command):
            result = generate(command)
            if "--report" in command:
                stage = Path(command[command.index("--report")+1]).parent/"raw"
                pcb = stage/"b.epcb2"
                self.assertFalse((stage.parent/"project").exists())
                self.assertEqual(self.checked(stage)["status"], "SUPPORTED")
                keys = []

                def change(rows):
                    key, body = next((h["id"], b) for h, b in rows if h["type"] == "VIA")
                    keys.append(key)
                    body["netName"] = "unregistered-native-net"

                edit(pcb, "PCB", "p-b", change)
                self.blocked(stage, pcb, "COPPER_NET_UNPROVEN", domain="PCB", document="p-b",
                             key=keys[0], kind="VIA")
                self.assertFalse((stage.parent/"project").exists())
                phases.append("preflight")
                raise StopAtPreflight
            elif "--file" in command:
                phases.append("native-save")
            return result

        with patch.object(case, "generator", side_effect=observe), self.assertRaises(StopAtPreflight):
            case.run_join(escape=None)
        self.assertEqual(phases, ["preflight"])
        self.assertFalse(case.final.exists())

    def test_exact_copper_names_require_board_net_or_bound_pad_not_a_complete_net_table(self):
        stage, pcb = self.fixture()
        # A valid declaration with no attached pad is enough to identify a name,
        # but not to prove that the resulting copper is connected to anything.
        def declared(rows):
            rows.extend((record("NET", ["NET", "aux/唯一"], {"retLine": True}),
                         record("NET", ["NET", "A"], {"specialColor": "#0000aa"}),
                         record("NET", ["NET", ""], {"retLine": False})))
            next(b for h, b in rows if h["id"] == "via:0")["netName"] = "aux/唯一"

        edit(pcb, "PCB", "p-b", declared)
        report = self.checked(stage)
        self.assertEqual(report["status"], "SUPPORTED")
        found = {row["net_name"]: row["witnesses"] for row in report["copper_net_evidence"]}
        self.assertEqual(set(found), {"A", "B", "aux/唯一"})
        self.assertEqual([w["kind"] for w in found["A"]], ["NET", "PAD_NET"])
        self.assertEqual([w["kind"] for w in found["B"]], ["PAD_NET"])
        self.assertEqual([w["kind"] for w in found["aux/唯一"]], ["NET"])
        for witnesses in found.values():
            for witness in witnesses:
                self.assertEqual(witness["line"], location(pcb, "p-b", witness["object_id"]))
                self.assertEqual(witness["path"], pcb.relative_to(stage).as_posix())
        self.assertIn("design_conformance_and_electrical_connectivity", report["unverified"])

    def test_copper_cannot_witness_itself_with_another_track_via_or_retired_net(self):
        for case in ("line-alone", "same-name-line-via", "case-changed", "retired-net"):
            with self.subTest(case=case):
                stage, pcb = self.fixture()
                name = "a" if case == "case-changed" else "not-in-pcb-declarations"

                def vary(rows):
                    if case in ("line-alone", "same-name-line-via"):
                        next(b for h, b in rows if h["id"] == "track:0")["netName"] = name
                    if case != "line-alone":
                        next(b for h, b in rows if h["id"] == "via:0")["netName"] = name
                    if case == "retired-net":
                        head, payload = record("NET", ["NET", name], {"retLine": True})
                        rows.extend(((head | {"ticket": 8999}, payload), record("NET", ["NET", name], None)))

                edit(pcb, "PCB", "p-b", vary)
                kind, key = ("LINE", "track:0") if case in ("line-alone", "same-name-line-via") else ("VIA", "via:0")
                got = self.blocked(stage, pcb, "COPPER_NET_UNPROVEN", domain="PCB", document="p-b", key=key, kind=kind)
                self.assertNotIn("copper_net_evidence", got)

    def test_wrong_domain_or_conflicting_declaration_is_not_independent_evidence(self):
        ghost = "extra-net"
        for case, kind, key0, code in (
            ("wrong-kind-id", "NET", ["LINE", ghost], "NET_EVIDENCE"),
            ("contradictory-declaration", "NET", ["NET", ghost], "PCB_OBJECT_UNKNOWN"),
            ("local-library", "NET", ["NET", ghost], "FOOTPRINT_OBJECT_UNKNOWN"),
            ("unowned-pad", "PAD_NET", ["PAD_NET", "unowned", "01", "e6"], "PAD_NET_OWNER"),
        ):
            with self.subTest(case=case):
                stage, pcb = self.fixture()
                edit(pcb, "PCB", "p-b", lambda doc: next(b for h, b in doc if h["id"] == "via:0").update(netName=ghost))
                body = {"retLine": True}
                if case == "contradictory-declaration":
                    body["net"] = "A"
                elif case == "local-library":
                    body["isPositiveNet"] = False
                elif case == "unowned-pad":
                    body = {"padNet": ghost}
                domain, document = ("FOOTPRINT", BOTTOM) if case == "local-library" else ("PCB", "p-b")
                edit(pcb, domain, document, lambda doc: doc.append(record(kind, key0, body)))
                key = board.normalized(json.dumps(key0))
                got = self.blocked(stage, pcb, code, domain=domain, document=document, key=key, kind=kind)
                self.assertNotIn("copper_net_evidence", got)

    def test_same_native_key_cannot_change_between_pcb_line_and_via(self):
        bodies = {
            "LINE": dict(layerId=1, netName="A", width=8, startX=350, startY=300, endX=365, endY=300),
            "VIA": dict(viaType="NORMAL", netName="A", centerX=380, centerY=300, holeDiameter=10, viaDiameter=22),
        }
        key = "铜行键: native-41"
        for earlier, current in (("LINE", "VIA"), ("VIA", "LINE")):
            for newest_written_first in (False, True):
                with self.subTest(earlier=earlier, current=current, newest_written_first=newest_written_first):
                    stage, pcb = self.fixture(library_first=not newest_written_first)
                    edit(pcb, "PCB", "p-b", lambda rows: rows.append(record("NET", ["NET", "A"], dict(retLine=True))))
                    clean = self.checked(stage)
                    self.assertEqual(clean["status"], "SUPPORTED")
                    evidence, = [row["witnesses"] for row in clean["copper_net_evidence"] if row["net_name"] == "A"]
                    self.assertEqual({item["kind"] for item in evidence}, {"NET", "PAD_NET"})
                    old = dict(type=earlier, id=key, ticket=7301), bodies[earlier]
                    live = dict(type=current, id=key, ticket=7302), bodies[current]
                    pairs = (live, old) if newest_written_first else (old, live)
                    edit(pcb, "PCB", "p-b", lambda rows: rows.extend(pairs))
                    got = self.checked(stage)
                    self.assertEqual(got["status"], "UNKNOWN", got)
                    issue = got["issue"]
                    self.assertEqual(issue["code"], "COPPER_LIFECYCLE")
                    self.assertNotIn("copper_net_evidence", got)
                    self.assertNotIn("coverage", got)
                    prior, = issue["related"]
                    for at, (head, body) in ((issue["location"], live), (prior, old)):
                        self.assertEqual((at["domain"], at["document"], at["object_id"], at["kind"], at["path"]),
                                         ("PCB", "p-b", key, head["type"], pcb.relative_to(stage).as_posix()))
                        raw = pcb.read_bytes().split(b"\n")[at["line"]-1]
                        raw_head, _, payload = raw.partition(b"||")
                        self.assertEqual(json.loads(raw_head), head)
                        self.assertEqual(json.loads(payload[:-1]), body)

    def test_copper_same_kind_revisions_and_reused_key_in_other_documents_are_supported(self):
        for first in (True, False):
            with self.subTest(library_first=first):
                stage, pcb = self.fixture(library_first=first)
                silk = dict(layerId=4, width=6, startX=0, startY=2, endX=15, endY=2)
                edit(pcb, "FOOTPRINT", BOTTOM, lambda rows: rows.extend((
                    record("LAYER", ["LAYER", 4], dict(layerId=4, layerType="BOT_SILK", use=True)),
                    record("LINE", "via:0", silk))))
                unique_net = "证实的 NET 无焊盘"

                def revise(rows):
                    for kind, key, geometry in (("LINE", "track:0", dict(width=13)),
                                                ("VIA", "via:0", dict(centerX=401))):
                        head, body = next((h, b) for h, b in rows if h["id"] == key)
                        self.assertEqual(head["type"], kind)
                        # Writes are not in ticket order; a same-kind tombstone
                        # and successive snapshots retain the existing replay.
                        rows.extend(((head | {"ticket": 8310}, body | geometry | {"netName": unique_net}),
                                     (head | {"ticket": 8300}, None),
                                     (head | {"ticket": 8305}, body)))
                    rows.append(record("NET", ["NET", unique_net], dict(retLine=True)))

                edit(pcb, "PCB", "p-b", revise)
                got = self.checked(stage)
                self.assertEqual(got["status"], "SUPPORTED")
                net, = [row for row in got["copper_net_evidence"] if row["net_name"] == unique_net]
                self.assertEqual([(row["domain"], row["kind"]) for row in net["witnesses"]], [("PCB", "NET")])
                loc = net["witnesses"][0]
                self.assertEqual(loc["line"], location(pcb, "p-b", loc["object_id"]))

    def test_retiring_the_earlier_copper_does_not_make_the_changed_kind_unambiguous(self):
        stage, pcb = self.fixture()
        body = dict(viaType="NORMAL", netName="A", centerX=430, centerY=310, holeDiameter=12, viaDiameter=24)
        key = "track:1"
        edit(pcb, "PCB", "p-b", lambda rows: rows.extend(((dict(type="LINE", id=key, ticket=8100), None),
                                                         (dict(type="VIA", id=key, ticket=8101), body))))
        got = self.checked(stage)
        self.assertEqual(got["status"], "UNKNOWN")
        self.assertEqual(got["issue"]["code"], "COPPER_LIFECYCLE")
        self.assertEqual(got["issue"]["location"]["kind"], "VIA")
        old, = got["issue"]["related"]
        self.assertEqual((old["kind"], old["object_id"]), ("LINE", key))

    def test_actual_routed_stage_blocks_cross_category_before_copy_without_a_net_table(self):
        for earlier, current in (("LINE", "VIA"), ("VIA", "LINE")):
            with self.subTest(earlier=earlier, current=current):
                case = self.case
                case.set_case(library_first=current == "VIA")
                generate = case.generator
                seen = []

                class StopAtPreflight(Exception):
                    pass

                def observe(command):
                    result = generate(command)
                    if "--report" in command:
                        stage = Path(command[command.index("--report")+1]).parent/"raw"
                        pcb = stage/"b.epcb2"
                        clean = self.checked(stage)
                        self.assertEqual(clean["status"], "SUPPORTED")
                        self.assertTrue(clean["copper_net_evidence"])
                        self.assertTrue(all(s["kind"] == "PAD_NET" for e in clean["copper_net_evidence"] for s in e["witnesses"]))
                        self.assertFalse((stage.parent/"project").exists())

                        def change(rows):
                            header, old = next((h,b) for h,b in rows if h["type"] == earlier)
                            _, shape = next((h,b) for h,b in rows if h["type"] == current)
                            rows.append((header | {"type": current, "ticket": 7100}, shape | {"netName": old["netName"]}))

                        edit(pcb, "PCB", "p-b", change)
                        check = self.checked(stage)
                        self.assertEqual(check["status"], "UNKNOWN", check)
                        self.assertEqual(check["issue"]["code"], "COPPER_LIFECYCLE")
                        self.assertFalse((stage.parent/"project").exists())
                        seen.append("preflight")
                        raise StopAtPreflight
                    if "--file" in command:
                        seen.append("native-save")
                    return result

                with patch.object(case, "generator", side_effect=observe), self.assertRaises(StopAtPreflight):
                    case.run_join(escape=None)
                self.assertEqual(seen, ["preflight"])
                self.assertFalse(case.final.exists())

    def test_net_cannot_promote_same_native_key_from_an_old_copper_category(self):
        name = "生命周期/独立网"
        key = board.normalized(json.dumps(["NET", name]))
        for library_first in (False, True):
            for on_disk_latest_first in (False, True):
                with self.subTest(library_first=library_first, on_disk_latest_first=on_disk_latest_first):
                    stage, pcb = self.fixture(library_first=library_first)
                    old = (dict(type="LINE", id=key, ticket=7899),
                           dict(netName=name, layerId=1, width=2, startX=100, startY=100, endX=105, endY=100))
                    live = (dict(type="NET", id=key, ticket=7901), {"retLine":True})
                    rows = (live, old) if on_disk_latest_first else (old, live)

                    def vary(doc):
                        next(b for h,b in doc if h["id"]=="via:0")["netName"] = name
                        doc[1:1] = rows

                    edit(pcb,"PCB","p-b",vary)
                    report = self.checked(stage)
                    self.assertEqual(report["status"],"UNKNOWN")
                    self.assertEqual(report["issue"]["code"],"NET_LIFECYCLE")
                    self.assertNotIn("copper_net_evidence",report)
                    at = report["issue"]["location"]
                    earlier, = report["issue"]["related"]
                    for location, kind, ticket in ((at,"NET",7901),(earlier,"LINE",7899)):
                        self.assertEqual((location["kind"],location["object_id"],location["document"],
                                          location["domain"],location["path"]),
                                         (kind,key,"p-b","PCB",pcb.relative_to(stage).as_posix()))
                        header = pcb.read_bytes().splitlines()[location["line"]-1].partition(b"||")[0]
                        self.assertEqual(json.loads(header),dict(type=kind,id=key,ticket=ticket))

    def test_pad_net_proof_also_rejects_a_repurposed_copper_row_identity(self):
        stage, pcb = self.fixture()
        def vary(doc):
            real, = [(h,b) for h,b in doc if h["type"]=="PAD_NET" and b.get("padNet")=="GND"
                     and json.loads(h["id"])[1]==PAD_OWNER]
            header, body = real
            doc.extend(((header | {"type":"VIA","ticket":7804}, dict(netName="GND", centerX=400, centerY=310,
                        holeDiameter=12, viaDiameter=24, viaType="NORMAL")),
                        (header | {"ticket":7805}, body)))
        edit(pcb,"PCB","p-b",vary)
        got = self.checked(stage)
        self.assertEqual(got["issue"]["code"],"NET_LIFECYCLE")
        self.assertEqual(got["issue"]["location"]["kind"],"PAD_NET")
        related, = got["issue"]["related"]
        self.assertEqual(related["kind"],"VIA")
        self.assertEqual(related["object_id"],got["issue"]["location"]["object_id"])
        self.assertNotIn("copper_net_evidence",got)

    def test_active_declaration_requires_valid_native_settings_but_updates_remain_supported(self):
        name = "独立 网:正例"
        key = board.normalized(json.dumps(["NET",name]))
        for bad in ({}, {"retLine":"not-a-flag"}, {"retLine":1}, {"isPositiveNet": "false"},
                    {"specialColor":"#xx1234"}, {"netType":{}}, {"differentialName":[]},
                    {"equalLengthGroupName":42}):
            with self.subTest(bad=bad):
                stage,pcb = self.fixture()
                def vary(doc):
                    next(b for h,b in doc if h["id"]=="via:0")["netName"] = name
                    doc.append(record("NET", ["NET",name],bad))
                edit(pcb,"PCB","p-b",vary)
                result = self.blocked(stage,pcb,"NET_EVIDENCE",domain="PCB",document="p-b",key=key,kind="NET")
                self.assertNotIn("copper_net_evidence",result)

        for library_first in (False,True):
            stage,pcb = self.fixture(library_first=library_first)
            def vary(doc):
                next(b for h,b in doc if h["id"]=="via:0")["netName"] = name
                head,body = record("NET",["NET",name],dict(netType=None,specialColor="#00aA00",
                                     retLine=True,differentialName=None,isPositiveNet=False,
                                     equalLengthGroupName="exact",componentId="",primitiveId="",net=""))
                # Native ticket order, independent of the physical file order.
                doc[1:1] = ((head,body),(head | {"ticket":8998},dict(retLine=False)),
                            (head | {"ticket":8999},None))
            edit(pcb,"PCB","p-b",vary)
            got = self.checked(stage)
            self.assertEqual(got["status"],"SUPPORTED",got)
            witness, = next(r["witnesses"] for r in got["copper_net_evidence"] if r["net_name"]==name)
            self.assertEqual((witness["kind"],witness["object_id"],witness["line"]),
                             ("NET",key,location(pcb,"p-b",key)))
            self.assertEqual(json.loads(pcb.read_bytes().splitlines()[witness["line"]-1].partition(b"||")[0])
                             ["ticket"],9000)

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
                self.assertNotIn("copper_net_evidence", result)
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
