"""A25 cold selection through the shared CLI; existing public synthetic cuts."""

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_file_strict, native_files, project
import test_a22_native_files_combined as combined
import test_a24_native_files_pads_cli as pad_fixture
import test_pcb_preflight as preflight


class A25GeometryAndCrossCliTests(TestCase):
    def setUp(self):
        self.pad = pad_fixture.A24EmbeddedPadsCliTests()
        self.pad.setUp()
        self.addCleanup(self.pad.doCleanups)

    def set_outline(self, *, width=None, unit="mil"):
        known = preflight.edge.BOARD
        self.pad.outline.write_bytes(combined._json(
            dict(unit=unit, width=known["width"] if width is None else width, height=known["height"])))
        native_hashes = {row.relative_path: row.sha256 for row in self.pad.held.files}
        scope = dict(format="forgepcb.native-files-consumer-evidence/1",
                     project_id=self.pad.held.project_id, revision=self.pad.held.revision,
                     native_fingerprint=project.digest(native_hashes), editor="4.1.128",
                     frame=None, pin_inventory=None, netlists=None, assembly_intent=None,
                     board_outline=combined.A22NativeFilesCombinedTests._ref(self.pad.outline, "held-frame"))
        self.pad.evidence.write_bytes(combined._json(scope))

    def cold(self, domains, *, use_outline=False):
        paths = ("--evidence", self.pad.evidence, "--board-outline", self.pad.outline) if use_outline else ()
        flags = [a for domain in domains for a in ("--require", domain)]
        code, body = self.pad.run_cli(*paths, *flags)
        return code, body, {row["domain"]: row for row in body["strict"]["domains"]}

    def test_selected_board_and_copper_keep_independent_scope(self):
        self.set_outline()
        code, body, lanes = self.cold(("board-frame", "rectangular-copper", "embedded-pads"), use_outline=True)
        self.assertEqual((code, body["strict"]["state"]), (0, "MATCH"))
        self.assertEqual({key: row["state"] for key, row in lanes.items()},
                         {"board-frame": "MATCH", "rectangular-copper": "MATCH", "embedded-pads": "MATCH"})
        self.assertEqual(lanes["rectangular-copper"]["coverage"]["checked"], 8)
        self.assertIsNotNone(lanes["rectangular-copper"].get("worst_known"))
        self.assertIn("clearance", lanes["rectangular-copper"]["outside_scope"])

    def test_confirmed_wrong_frame_wins_over_required_unknown_and_local_match(self):
        self.set_outline(width=preflight.edge.BOARD["width"] + 25)
        first = []
        for order in (("embedded-pads", "layer-thickness", "board-frame"),
                      ("board-frame", "layer-thickness", "embedded-pads")):
            code, body, lanes = self.cold(order, use_outline=True)
            self.assertEqual((code, body["strict"]["state"]), (1, "MISMATCH"))
            self.assertEqual({key: row["state"] for key, row in lanes.items()},
                             {"board-frame": "MISMATCH", "layer-thickness": "UNVERIFIED", "embedded-pads": "MATCH"})
            first.append(body["strict"]["summary"]["first"])
        self.assertEqual(first[0], first[1])
        self.assertEqual((first[0]["domain"], first[0]["file"]), ("board-frame", "pcb/generated.epcb2"))
        self.assertGreater(first[0]["line"], 0)

    def test_unsupported_units_and_old_outline_are_unverified_not_definite_conflicts(self):
        self.set_outline(unit="cm")
        code, _, lanes = self.cold(("board-frame", "embedded-pads"), use_outline=True)
        self.assertEqual((code, lanes["board-frame"]["state"], lanes["embedded-pads"]["state"]),
                         (1, "UNVERIFIED", "MATCH"))
        self.set_outline()
        raw = json.loads(self.pad.evidence.read_bytes())
        raw["revision"] = "unrelated-saved-cut"
        self.pad.evidence.write_bytes(combined._json(raw))
        code, _, lanes = self.cold(("board-frame", "embedded-pads"), use_outline=True)
        self.assertEqual((code, lanes["board-frame"]["state"], lanes["embedded-pads"]["state"]),
                         (1, "UNVERIFIED", "MATCH"))

    def test_shifted_rectangle_with_equal_size_does_not_claim_size_conflict(self):
        def shift(doc):
            for idx, (head, raw) in enumerate(doc):
                if head["type"] == "POLY" and raw.get("polyType") == "BOARD_OUTLINE":
                    path = list(raw["path"])
                    self.assertEqual(path[0], "R")
                    path[1] += 10
                    doc[idx] = head, raw | {"path": path}
                    return
            self.fail("fixture has no saved rectangle")

        preflight.edit(self.pad.pcb, "PCB", "p-b", shift)
        self.pad.bind_identity()
        self.set_outline()
        code, _, lanes = self.cold(("board-frame", "rectangular-copper", "embedded-pads"), use_outline=True)
        self.assertEqual((code, lanes["board-frame"]["state"], lanes["rectangular-copper"]["state"],
                          lanes["embedded-pads"]["state"]), (1, "UNVERIFIED", "UNVERIFIED", "MATCH"))
        issues = lanes["board-frame"]["issues"]
        self.assertTrue(any("ORIGIN" in r["reason"] and r.get("line", 0) > 0 for r in issues))
        self.assertNotIn("BOARD_OUTLINE_DIMENSIONS_MISMATCH", {r["reason"] for r in issues})

    def test_proved_outside_pad_retains_first_and_worst_with_other_unsupported_rectangles(self):
        def shape(doc):
            for idx, (head, raw) in enumerate(doc):
                if head["type"] == "COMPONENT" and head["id"] == "local:uid-01":
                    doc[idx] = head, raw | {"x": 5}
                if head["type"] == "COMPONENT" and head["id"] == preflight.PAD_OWNER:
                    doc[idx] = head, raw | {"angle": 45}

        preflight.edit(self.pad.pcb, "PCB", "p-b", shape)
        self.pad.bind_identity()
        self.set_outline()
        code, body, lanes = self.cold(("layer-thickness", "rectangular-copper", "board-frame",
                                       "embedded-pads"), use_outline=True)
        self.assertEqual((code, body["strict"]["state"], lanes["board-frame"]["state"],
                          lanes["embedded-pads"]["state"]), (1, "MISMATCH", "MATCH", "MATCH"))
        copper = lanes["rectangular-copper"]
        self.assertEqual(copper["coverage"]["unverified"], 3)
        self.assertEqual(copper["worst_known"]["owner_id"], "local:uid-01")
        self.assertEqual(copper["worst_known"]["minimum_margin_mil"], "-10")
        first = body["strict"]["summary"]["first"]
        self.assertEqual((first["domain"], first["reason"], first["file"]),
                         ("rectangular-copper", "PAD_RECTANGLE_OUTSIDE_FRAME", "pcb/generated.epcb2"))
        self.assertGreater(first["line"], 0)

    def test_cross_selected_does_not_borrow_local_owner_as_uid_or_open_outline(self):
        self.set_outline()
        files = native_files.NativeFileSet(self.pad.entry, (self.pad.page,), self.pad.pcb)
        with patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as reads:
            result = native_file_strict.inspect(files, required=("endpoint-pad-crosscheck",),
                    identity_path=self.pad.identity, evidence_path=self.pad.evidence,
                    board_outline_path=self.pad.outline)
        self.assertNotIn(self.pad.outline, {c.args[0] for c in reads.call_args_list})
        self.assertNotIn(self.pad.evidence, {c.args[0] for c in reads.call_args_list})
        code, _, lanes = self.cold(("endpoint-pad-crosscheck", "embedded-pads"))
        self.assertEqual((code, result["strict"]["state"], lanes["endpoint-pad-crosscheck"]["state"],
                          lanes["embedded-pads"]["state"]), (1, "UNVERIFIED", "UNVERIFIED", "MATCH"))
        self.assertEqual(lanes["embedded-pads"]["association_count"], 8)


class A25CrossExistingFixtureTests(TestCase):
    def setUp(self):
        import test_a25_native_endpoint_pad_compare as established

        self.scene = established.A25NativeEndpointPadCompareTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)
        self.files, self.snapshot, _ = self.scene.capture()
        self.pin = self.files.entry.parent.parent / "a25-existing-cross-identity.json"
        self.pin.write_bytes(combined._json({"format": native_files.IDENTITY_FORMAT,
                                             **asdict(self.snapshot.matched_identity)}))

    def test_cold_same_saved_owners_match_without_schematic_or_geometry_claim(self):
        fixed = self.files.pcb.read_bytes()
        run = subprocess.run((sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
                              "--entry", str(self.files.entry), "--pcb", str(self.files.pcb),
                              "--page", str(self.files.pages[0]), "--identity", str(self.pin),
                              "--require", "endpoint-pad-crosscheck"), cwd=Path(__file__).resolve().parents[1],
                             encoding="utf-8", capture_output=True, check=False, timeout=40)
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        (domain,) = json.loads(run.stdout)["strict"]["domains"]
        self.assertEqual((domain["state"], domain["coverage"]["matched"]), ("MATCH", 8))
        self.assertIn("physical_connectivity", domain["outside_scope"])
        record = domain["matched_example"]
        self.assertEqual(record["saved_endpoint"]["pad_net_source"]["kind"], "PAD_NET")
        self.assertEqual(record["embedded_pad"]["pad_source"]["kind"], "PAD")
        self.assertEqual(self.files.pcb.read_bytes(), fixed)

    def test_missing_real_pad_row_retains_other_cross_rows_no_matter_which_other_domain_is_selected(self):
        from hashlib import sha256
        from dataclasses import replace

        omit = json.dumps(["PAD_NET", preflight.PAD_OWNER, "01", "e6"])
        preflight.edit(self.files.pcb, "PCB", "p-b",
                       lambda doc: doc.__setitem__(slice(None), [(h, b) for h, b in doc if h["id"] != omit]))
        identity = self.snapshot.matched_identity
        identity = replace(identity, files=tuple(replace(row, sha256=sha256(self.files.pcb.read_bytes()).hexdigest())
                        if row.role == "PCB" else row for row in identity.files))
        self.pin.write_bytes(combined._json({"format": native_files.IDENTITY_FORMAT, **asdict(identity)}))
        two = []
        for names in (("endpoint-pad-crosscheck",), ("rectangular-copper", "endpoint-pad-crosscheck")):
            result = native_file_strict.inspect(self.files, required=names, identity_path=self.pin)
            self.assertEqual(result["identity_state"], "MATCH")
            (cross,) = [row for row in result["strict"]["domains"] if row["domain"] == "endpoint-pad-crosscheck"]
            self.assertEqual((cross["state"], cross["coverage"]["matched"]), ("UNVERIFIED", 7))
            two.append(cross)
        self.assertEqual(two[0], two[1])

    def test_board_resave_during_projection_retires_actual_cross_rows(self):
        selected_bytes = native_files._selected_bytes
        reads = 0
        native_path = self.files.pcb

        def resave(root, name, stamp, *, limit):
            nonlocal reads
            if (root / name) == native_path:
                reads += 1
                if reads == 2:
                    native_path.write_bytes(native_path.read_bytes() + b"\n")
            return selected_bytes(root, name, stamp, limit=limit)

        with patch.object(native_files, "_selected_bytes", side_effect=resave):
            result = native_file_strict.inspect(self.files, required=("endpoint-pad-crosscheck",),
                                               identity_path=self.pin)
        self.assertEqual(reads, 2)
        self.assertEqual((result["state"], result["strict"]["state"]), ("HOLD", "UNVERIFIED"))
        self.assertEqual(result["strict"]["summary"]["first"]["reason"], "file_set_drifted")
        self.assertNotIn("matched_example", result["strict"]["domains"][0])


class A25LayerCliTests(TestCase):
    def setUp(self):
        self.case = combined.A22NativeFilesCombinedTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.case._external_netlists()

    def cold(self):
        before = self.case._freeze()
        code, body = self.case._cold("--identity", self.case.identity, "--evidence", self.case.evidence,
                                    "--require", "layer-thickness")
        self.assertEqual(self.case._freeze(), before)
        [domain] = body["strict"]["domains"]
        return code, domain

    def test_saved_records_not_independent_manufactured_stack(self):
        code, section = self.cold()
        self.assertEqual((code, section["state"], section["record_coverage"]["state"]), (1, "UNVERIFIED", "OBSERVED"))
        self.assertEqual(section["thickness_basis"], dict(state="UNVERIFIED", format_declared_unit="0.1mm",
                                                         reason="independent_thickness_unit_unverified"))
        self.assertEqual([r["reason"] for r in section["issues"]], ["independent_thickness_unit_unverified"])
        self.assertEqual(section["independent_constraints"]["state"], "UNVERIFIED")
        self.assertIn("total_board_thickness", section["outside_scope"])
        actual = {row["native_layer"]: row for row in section["record_coverage"]["items"]}
        self.assertEqual({row["thickness_nm"] for row in actual.values()}, {None})
        self.assertEqual({row["native_thickness_value"] for row in actual.values()}, {"0.35"})
        self.assertEqual({row["native_thickness_unit"] for row in actual.values()}, {None})
        self.assertTrue(all(row["physical_locator"] and ":" in row["physical_locator"] for row in actual.values()))

    def test_missing_editor_distinct_and_no_silent_thickness_default(self):
        data = json.loads(self.case.evidence.read_bytes())
        data["editor"] = "4.2.0"
        self.case.evidence.write_bytes(combined._json(data))
        code, section = self.cold()
        self.assertEqual((code, section["state"], section["independent_constraints"]["state"]),
                         (1, "UNVERIFIED", "UNVERIFIED"))
        self.assertFalse(section["record_coverage"]["items"])

    def test_optional_alias_does_not_revoke_independent_layer_evidence(self):
        fixed = self.case._freeze()
        code, body = self.case._cold("--identity", self.case.identity, "--evidence", self.case.evidence,
            "--board-outline", self.case.evidence, "--require", "board-frame", "--require", "layer-thickness")
        self.assertEqual((code, body["strict"]["state"]), (1, "UNVERIFIED"))
        sections = {row["domain"]: row for row in body["strict"]["domains"]}
        self.assertEqual((sections["board-frame"]["state"], sections["layer-thickness"]["state"]),
                         ("UNVERIFIED", "UNVERIFIED"))
        self.assertEqual(sections["layer-thickness"]["record_coverage"]["state"], "OBSERVED")
        self.assertEqual(sections["layer-thickness"]["issues"][0]["reason"], "independent_thickness_unit_unverified")
        self.assertIn("optional_consumer_source_alias", {r["reason"] for r in sections["board-frame"]["issues"]})
        self.assertEqual(self.case._freeze(), fixed)

    def test_old_native_version_withholds_otherwise_valid_layers(self):
        path = self.case.entries[1]
        path.write_bytes(path.read_bytes() + b"\n")
        code, section = self.cold()
        self.assertEqual((code, section["state"], section["issues"][0]["reason"]),
                         (1, "UNVERIFIED", "retained_file_mismatch"))

    def test_duplicate_physical_record_retains_the_other_layers_literal_thickness(self):
        import test_a25_layer_records as stack

        existing = stack.A25LayerRecordTests()
        existing.setUp()
        self.addCleanup(existing.doCleanups)
        raw = stack.original.board() + stack.original.row(
            "LAYER_PHYS", ["LAYER_PHYS", 2], {"zIndex": 4, "thickness": 0.35}, 8)
        files, identity, snapshot = existing.capture(raw)
        pin, meta = existing.root / "retained-layer.json", existing.root / "retained-scope.json"
        pin.write_bytes(combined._json({"format": native_files.IDENTITY_FORMAT, **asdict(identity)}))
        meta.write_bytes(combined._json(dict(format="forgepcb.native-files-consumer-evidence/1",
            project_id=identity.project_id, revision=identity.revision, editor=stack.SUPPORTED,
            native_fingerprint=snapshot.observed_fingerprint, frame=None, pin_inventory=None, netlists=None,
            assembly_intent=None)))
        run = subprocess.run((sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
            "--entry", str(files.entry), "--pcb", str(files.pcb), "--page", str(files.pages[0]),
            "--identity", str(pin), "--evidence", str(meta), "--require", "layer-thickness"),
            cwd=Path(__file__).resolve().parents[1], encoding="utf-8", capture_output=True,
            check=False, timeout=40)
        self.assertEqual((run.returncode, run.stderr), (1, ""))
        (domain,) = json.loads(run.stdout)["strict"]["domains"]
        rows = {row["native_layer"]: row for row in domain["record_coverage"]["items"]}
        self.assertEqual((rows["1"]["state"], rows["1"]["thickness_nm"], rows["1"]["physical_index"]),
                         ("OBSERVED", None, None))
        self.assertEqual(rows["1"]["native_thickness_value"], "0.35")
        self.assertEqual((rows["2"]["state"], rows["2"]["thickness_nm"]), ("UNVERIFIED", None))
        issue = next(row for row in domain["issues"] if row["reason"] == "duplicate_layer_ticket")
        self.assertEqual((issue["native_layer"], issue["file"]), ("2", files.pcb.name))
        self.assertGreater(issue["line"], 0)
        self.assertEqual(len(issue["related"]), 1)
