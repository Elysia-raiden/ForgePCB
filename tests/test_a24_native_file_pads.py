"""Explicit saved native pad links are not evidence of fabricated copper."""
from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import board, native_file_pads as pads, native_files as native, pcb_preflight, project
import test_native_poses as saved
import test_pcb_preflight as stage_fixture


class CapturedPadTests(unittest.TestCase):
    def setUp(self):
        self.scene = stage_fixture.PCBPreflightTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)

    def make_files(self, *, library_first=True, saved_ids=True):
        root, pcb = self.scene.fixture(library_first=library_first)
        entry, page = root / "entry.eprj3", root / "not-opened.esch2"
        # A selected native file set needs a true schematic document header;
        # the published stage fixture's deliberately unreadable bystander is
        # replaced with an existing minimal synthetic page, not net evidence.
        page.write_text(saved.doc("SCH_PAGE", "not-opened"), encoding="utf-8", newline="")
        if saved_ids:
            def retain_saved_ids(rows):
                rows.extend(stage_fixture.record("ATTR", f"{owner}:saved-id",
                    dict(parentId=owner, key="Unique ID", value=uid))
                    for uid in stage_fixture.edge.UIDS for owner in ("local:" + uid,))
            stage_fixture.edit(pcb, "PCB", "p-b", retain_saved_ids)
        return root, native.NativeFileSet(entry, (page,), pcb)

    def capture(self, root, files):
        rows = tuple(native.ExpectedNativeFile(
            path.relative_to(root).as_posix(), role, doc, sha256(path.read_bytes()).hexdigest())
            for path, role, doc in ((files.entry, "ENTRY", None), (files.pages[0], "SCHEMATIC", "not-opened"),
                                    (files.pcb, "PCB", "p-b")))
        identity = native.NativeFileIdentity("a24-authored-pads", "retained-v1", "stage", rows)
        fingerprint = project.digest({row.relative_path: row.sha256 for row in rows})
        report, snapshot = native._inspect(files, expected=identity)
        self.assertEqual(report.identity_state, "MATCH", report)
        self.assertEqual(snapshot.observed_fingerprint, fingerprint)
        return snapshot, fingerprint

    @staticmethod
    def outline(fingerprint, raw=b'{"unit":"mil","width":600,"height":450}'):
        return pads.PinnedBoardOutline("independent-frame", "retained-frame.json", raw,
                                       sha256(raw).hexdigest(), "retained-v1", fingerprint)

    @staticmethod
    def item(table, owner, literal_pin):
        row, = (r for r in table["items"] if (r["owner_id"], r["pin"]) == (owner, literal_pin))
        return row

    def test_complete_original_pad_links_without_frame_in_both_document_orders(self):
        for first in (True, False):
            with self.subTest(library_first=first):
                root, files = self.make_files(library_first=first)
                snapshot, fingerprint = self.capture(root, files)
                with (patch.object(Path, "open", side_effect=AssertionError("path reopened")),
                      patch.object(pcb_preflight, "_read", side_effect=AssertionError("stage reopened")),
                      patch.object(project, "snapshot", side_effect=AssertionError("directory scanned"))):
                    got = pads.inspect(snapshot)
                self.assertEqual((got["status"], got["assignments"]["state"], got["observed_fingerprint"]),
                                 ("OBSERVED", "OBSERVED", fingerprint), got)
                observed = {(r["owner_id"], r["pin"], r["pcb_pad_net"]) for r in got["assignments"]["items"]}
                expected = {("local:" + uid, pin, net)
                            for uid, bindings in zip(stage_fixture.edge.UIDS, stage_fixture.edge.PINS, strict=True)
                            for pin, net in bindings.items()}
                self.assertEqual(observed, expected)
                owner = stage_fixture.PAD_OWNER
                first_pin = self.item(got["assignments"], owner, "01")
                second_pin = self.item(got["assignments"], owner, "1")
                self.assertEqual((first_pin["uid"], first_pin["designator"]), ("uid-b", "Z2"))
                self.assertEqual((first_pin["local_pad_id"], second_pin["local_pad_id"]), ("e6", "e8"))
                key = board.normalized(json.dumps(["PAD_NET", owner, "01", "e6"]))
                for field, doc, row_kind, row_key in (
                    ("component_source", "p-b", "COMPONENT", owner),
                    ("pad_net_source", "p-b", "PAD_NET", key),
                    ("pad_source", stage_fixture.BOTTOM, "PAD", "e6"),
                ):
                    self.assertEqual(first_pin[field], {
                        "path": "pcb/generated.epcb2", "line": stage_fixture.location(files.pcb, doc, row_key),
                        "domain": "PCB" if doc == "p-b" else "FOOTPRINT", "document": doc,
                        "kind": row_kind, "object_id": row_key})
                self.assertEqual(first_pin["footprint_source"]["kind"], "DOCHEAD")
                for name in ("board_frame", "rectangular_copper", "thickness", "process"):
                    self.assertEqual(got[name]["state"], "UNVERIFIED")
                self.assertEqual(got["rectangular_copper"]["items"], [])
                self.assertEqual({g["scope"] for g in got["gaps"]},
                                 {"board_frame", "rectangular_copper", "thickness", "process"})

    def test_independent_matching_frame_controls_placed_rectangles_only(self):
        root, files = self.make_files()
        snapshot, fingerprint = self.capture(root, files)
        kept = self.outline(fingerprint)
        got = pads.inspect(snapshot, outline=kept)
        self.assertEqual(got["board_frame"]["state"], "MATCH", got)
        self.assertEqual(got["board_frame"]["source"]["sha256"], kept.expected_sha256)
        copper = got["rectangular_copper"]
        self.assertEqual((copper["state"], len(copper["items"])), ("OBSERVED", 8))
        row = self.item(copper, stage_fixture.PAD_OWNER, "1")
        self.assertEqual((row["local_pad_id"], tuple(map(Decimal, row["center_mil"])),
                          tuple(map(Decimal, row["size_mil"])), row["native_layer"]),
                         ("e8", (60, 160), (30, 30), 2))
        self.assertEqual([got[s]["state"] for s in ("thickness", "process")], ["UNVERIFIED", "UNVERIFIED"])
        for wrong, issue in (
            (self.outline(fingerprint, b'{"unit":"mil","width":599,"height":450}'), "BOARD_OUTLINE"),
            (replace(kept, revision="stale-v0"), "INDEPENDENT_OUTLINE_UNVERIFIED"),
            (self.outline(fingerprint, b'{"unit":"mm","width":600,"height":450}'), "INDEPENDENT_OUTLINE_FORMAT_UNVERIFIED"),
        ):
            with self.subTest(issue=issue):
                held = pads.inspect(snapshot, outline=wrong)
                self.assertEqual(held["assignments"], got["assignments"])
                self.assertEqual(held["board_frame"], {"state": "UNVERIFIED"})
                self.assertEqual(held["rectangular_copper"], {"state": "UNVERIFIED", "items": []})
                self.assertIn(("board_frame", issue), {(g["scope"], g["code"]) for g in held["gaps"]})

    def test_incomplete_association_never_passes_on_remaining_valid_siblings(self):
        owner = stage_fixture.PAD_OWNER
        original = ["PAD_NET", owner, "01", "e6"]
        for bad, reason in (
            (["PAD_NET", owner, "01", "e8"], "PAD_NET_OWNER"),
            (["PAD_NET", owner, 1, "e6"], "PAD_NET_OWNER"),
            (None, "PAD_NET_COVERAGE"),
        ):
            with self.subTest(bad=bad):
                root, files = self.make_files()

                def edit(doc):
                    i = next(i for i, (h, _) in enumerate(doc) if h["id"] == json.dumps(original))
                    if bad is None:
                        doc.pop(i)
                    else:
                        doc[i][0]["id"] = json.dumps(bad)
                stage_fixture.edit(files.pcb, "PCB", "p-b", edit)
                snapshot, fingerprint = self.capture(root, files)
                got = pads.inspect(snapshot, outline=self.outline(fingerprint))
                self.assertEqual((got["status"], got["assignments"]),
                                 ("UNVERIFIED", {"state": "UNVERIFIED", "items": []}), got)
                self.assertEqual(got["rectangular_copper"], {"state": "UNVERIFIED", "items": []})
                gap, = (g for g in got["gaps"] if (g["scope"], g["code"]) == ("assignments", reason))
                key = owner if bad is None else board.normalized(json.dumps(bad))
                self.assertEqual((gap["location"]["object_id"], gap["location"]["line"]),
                                 (key, stage_fixture.location(files.pcb, "p-b", key)))

    def test_empty_native_assignment_is_not_observed(self):
        root, files = self.make_files(saved_ids=False)

        def remove_assignments(rows):
            rows[:] = [(header, body) for header, body in rows
                       if header["type"] not in {"COMPONENT", "ATTR", "PAD_NET"}]
        stage_fixture.edit(files.pcb, "PCB", "p-b", remove_assignments)
        snapshot, _ = self.capture(root, files)
        got = pads.inspect(snapshot)
        self.assertEqual(got["assignments"], {"state": "UNVERIFIED", "items": []})
        self.assertIn(("assignments", "COMPONENT_SCOPE"), {(g["scope"], g["code"]) for g in got["gaps"]})

    def test_finite_nonquarter_rotation_keeps_only_local_links_in_both_orders(self):
        owner = stage_fixture.PAD_OWNER
        for first in (True, False):
            with self.subTest(library_first=first):
                root, files = self.make_files(library_first=first)
                baseline, fingerprint = self.capture(root, files)
                exact = pads.inspect(baseline, outline=self.outline(fingerprint))
                self.assertEqual(exact["rectangular_copper"]["state"], "OBSERVED")

                def rotate(doc):
                    next(body for head, body in doc if head["id"] == owner)["angle"] = 45
                stage_fixture.edit(files.pcb, "PCB", "p-b", rotate)
                turned, actual = self.capture(root, files)
                self.assertNotEqual(fingerprint, actual)

                no_frame = pads.inspect(turned)
                self.assertEqual(no_frame["assignments"], exact["assignments"], no_frame)
                self.assertEqual(no_frame["rectangular_copper"], {"state": "UNVERIFIED", "items": []})
                self.assertEqual(no_frame["board_frame"], {"state": "UNVERIFIED"})
                self.assertIn("BOUND_BOARD_FRAME_REQUIRED", {gap["code"] for gap in no_frame["gaps"]})

                framed = pads.inspect(turned, outline=self.outline(actual))
                self.assertEqual(framed["assignments"], exact["assignments"])
                self.assertEqual(framed["board_frame"]["state"], "MATCH")
                self.assertEqual(framed["rectangular_copper"], {"state": "UNVERIFIED", "items": []})
                gap, = (g for g in framed["gaps"] if g["scope"] == "rectangular_copper")
                self.assertEqual((gap["code"], gap["location"]["domain"], gap["location"]["object_id"],
                                  gap["location"]["line"]),
                                 ("PAD_PLACEMENT_ROTATION_UNVERIFIED", "PCB", owner,
                                  stage_fixture.location(files.pcb, "p-b", owner)))

                legacy = pcb_preflight.preflight(root, outline=stage_fixture.edge.BOARD)
                self.assertEqual((legacy["status"], legacy["issue"]["code"]), ("UNKNOWN", "COMPONENT_SCOPE"))

    def test_invalid_native_angle_and_geometry_overrides_remain_unverified(self):
        for update in (dict(angle=True), dict(angle="45"), dict(angle=10**12 + 1),
                       dict(angle=45, mirror=True), dict(angle=45, layerId=3),
                       dict(angle=45, layerIdReplacements={"2": 1}),
                       dict(angle=45, partitionId="another-placement")):
            with self.subTest(update=update):
                root, files = self.make_files()

                def change(doc):
                    next(body for head, body in doc if head["id"] == stage_fixture.PAD_OWNER).update(update)
                stage_fixture.edit(files.pcb, "PCB", "p-b", change)
                snapshot, _ = self.capture(root, files)
                got = pads.inspect(snapshot)
                self.assertEqual(got["assignments"], {"state": "UNVERIFIED", "items": []})
                invalid, = (g for g in got["gaps"] if g["scope"] == "assignments")
                self.assertEqual((invalid["code"], invalid["location"]["object_id"]),
                                 ("COMPONENT_SCOPE", stage_fixture.PAD_OWNER))

    def test_nonrectangular_shape_does_not_become_inferred_geometry(self):
        root, files = self.make_files(saved_ids=False)
        def round_one(rows):
            row = next(body for header, body in rows if header["id"] == "e6")
            row["defaultPad"]["padType"] = "ELLIPSE"
        stage_fixture.edit(files.pcb, "FOOTPRINT", stage_fixture.BOTTOM, round_one)
        snapshot, fingerprint = self.capture(root, files)
        got = pads.inspect(snapshot, outline=self.outline(fingerprint))
        self.assertEqual((got["assignments"]["state"], len(got["assignments"]["items"])), ("OBSERVED", 8))
        self.assertEqual((got["board_frame"]["state"], got["rectangular_copper"]["state"]), ("MATCH", "UNVERIFIED"))
        row = self.item(got["assignments"], stage_fixture.PAD_OWNER, "01")
        self.assertEqual((row["uid"], row["designator"]), (None, None))
        issue, = (g for g in got["gaps"] if g["scope"] == "rectangular_copper")
        self.assertEqual((issue["code"], issue["location"]["kind"], issue["location"]["object_id"]),
                         ("FOOTPRINT_PAD", "PAD", "e6"))
        self.assertEqual(pads.inspect(replace(snapshot, matched_identity=None))["assignments"],
                         {"state": "UNVERIFIED", "items": []})


if __name__ == "__main__":
    unittest.main()
