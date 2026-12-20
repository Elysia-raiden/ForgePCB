"""Authoritative-but-synthetic two-cut transport through the real offline command."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
from shutil import copyfile, copytree
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_file_strict, native_files, project
from forgepcb.native_file_residual_scope import RELATION_FORMAT

import test_a22_native_files_combined as common
import test_a27_saved_copper_path_cli as preceding
import test_pcb_preflight as preflight


class A28ResidualTransportTests(TestCase):
    def setUp(self):
        self.scene = preceding.A27SavedCopperPathCliTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)
        self.pad, self.current = self.scene.pad, self.scene.files
        self.parent_root = self.pad.stage.with_name("retained-parent-cut")
        copytree(self.pad.stage, self.parent_root)

        def copied(path):
            return self.parent_root / path.relative_to(self.pad.stage)

        self.parent = native_files.NativeFileSet(copied(self.current.entry), tuple(map(copied, self.current.pages)),
                                                 copied(self.current.pcb))
        def revise_track(rows):
            [body] = [value for head, value in rows if head["id"] == "track:0" and head["type"] == "LINE"]
            body["endX"] = 358
        preflight.edit(self.parent.pcb, "PCB", "p-b", revise_track)
        self.parent_id = self.parent_root.with_name("retained-parent-identity.json")
        self.manifest = self.parent_root.with_name("held-residual-relation.json")
        self._bind_parent()
        self._bind_relation()

    @staticmethod
    def _fingerprint(identity):
        return project.digest({row.relative_path: row.sha256 for row in identity.files})

    def _bind_parent(self, *, project_id=None, revision="retained-parent-revision"):
        self.parent_held = replace(self.pad.held, project_id=project_id or self.pad.held.project_id, revision=revision,
            files=tuple(replace(row, sha256=sha256((self.parent_root / row.relative_path).read_bytes()).hexdigest())
                        for row in self.pad.held.files))
        self.parent_id.write_bytes(common._json({"format": native_files.IDENTITY_FORMAT, **asdict(self.parent_held)}))

    def _bind_relation(self, *, change=None):
        def stamp(identity):
            return dict(project_id=identity.project_id, revision=identity.revision,
                        native_fingerprint=self._fingerprint(identity), mode="normal-run", variant="bare-test-fixture")

        row = dict(format=RELATION_FORMAT, source_id="externally-retained-fixture-predecessor",
                   relation="DIRECT_PARENT", parent=stamp(self.parent_held), current=stamp(self.pad.held))
        if change is not None:
            change(row)
        self.manifest.write_bytes(common._json(row))
        scope = json.loads(self.pad.evidence.read_bytes())
        scope["residual_relation"] = common.A22NativeFilesCombinedTests._ref(self.manifest, row["source_id"])
        self.pad.evidence.write_bytes(common._json(scope))

    def _strict(self, *, parent=None, parent_id=None, manifest=None,
                domains=("saved-residual",), include=False):
        return native_file_strict.inspect(self.current, required=domains, identity_path=self.pad.identity,
            evidence_path=self.pad.evidence, parent_files=self.parent if parent is None else parent,
            parent_identity_path=self.parent_id if parent_id is None else parent_id,
            residual_relation_path=self.manifest if manifest is None else manifest,
            copper_terminals_path=self.scene.terminal if include else None)

    @staticmethod
    def _residual(report):
        return next(row for row in report["strict"]["domains"] if row["domain"] == "saved-residual")

    def _cold(self, domain, *, args=()):
        past = ("--parent-entry", self.parent.entry,
                *(arg for p in self.parent.pages for arg in ("--parent-page", p)),
                "--parent-pcb", self.parent.pcb, "--parent-identity", self.parent_id, "--residual-relation", self.manifest)
        staged = (self.parent.entry, *self.parent.pages, self.parent.pcb, self.parent_id, self.manifest)
        before = [(file.read_bytes(), file.stat().st_mtime_ns) for file in staged]
        code, body = self.pad.run_cli("--evidence", self.pad.evidence, "--require", domain, *past, *args)
        self.assertEqual([(file.read_bytes(), file.stat().st_mtime_ns) for file in staged], before)
        return code, body

    def test_actual_cli_holds_two_real_byte_cuts_but_does_not_claim_residual(self):
        code, report = self._cold("saved-residual")
        lane = self._residual(report)
        self.assertEqual((code, report["state"], report["identity_state"], lane["state"], lane["custody"]["state"]),
                         (1, "OBSERVED", "MATCH", "UNVERIFIED", "BOUND"))
        self.assertEqual(lane["residual"], {"state": "UNKNOWN", "evaluated": False})
        self.assertEqual(lane["custody"]["relationship"], "DIRECT_PARENT")
        self.assertEqual((lane["custody"]["parent"]["native_fingerprint"], lane["custody"]["current"]["native_fingerprint"]),
                         (self._fingerprint(self.parent_held), self._fingerprint(self.pad.held)))
        self.assertNotEqual(lane["custody"]["parent"]["native_fingerprint"], lane["custody"]["current"]["native_fingerprint"])
        self.assertIn("deletion", lane["outside_scope"])

    def test_current_only_path_ignores_every_historical_input(self):
        watched = {self.parent.entry, *self.parent.pages, self.parent.pcb, self.parent_id, self.manifest}
        with (patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as aux,
              patch.object(native_files, "_selected_bytes", wraps=native_files._selected_bytes) as content,
              patch.object(native_files, "_stamp", wraps=native_files._stamp) as stamps):
            found = self._strict(domains=("saved-copper-path",), include=True)
        self.assertEqual(found["strict"]["state"], "MATCH")
        self.assertFalse(watched & {call.args[0] for call in aux.call_args_list})
        self.assertFalse(watched & {call.args[0] / call.args[1] for call in content.call_args_list})
        self.assertFalse(watched & {call.args[0] / call.args[1] for call in stamps.call_args_list})
        code, _ = self._cold("saved-copper-path", args=("--copper-terminals", self.scene.terminal))
        self.assertEqual(code, 0)

    def test_actual_parent_selection_wrong_version_or_project_points_to_real_blocker(self):
        self._bind_parent(project_id="different-retained-project")
        code, report = self._cold("saved-residual")
        first = self._residual(report)["issues"][0]
        self.assertEqual((code, first["input"], first["reason"]),
                         (1, "parent_identity", "residual_cross_project_unverified"))
        self._bind_parent(revision="different-retained-revision")
        _, report = self._cold("saved-residual")
        first = self._residual(report)["issues"][0]
        self.assertEqual((first["input"], first["reason"]), ("parent_identity", "residual_parent_revision_unverified"))

    def test_false_same_cut_and_discontinuous_scope_are_not_parent_relations(self):
        for value, reason in (
            (lambda doc: doc["parent"].update(mode="alternate-mode"), "residual_mode_or_variant_changed"),
            (lambda doc: doc["parent"].update(variant="alternate-variant"), "residual_mode_or_variant_changed"),
            (lambda doc: doc.update(relation="PRECEDES"), "residual_direct_parent_relation_unverified"),
            (lambda doc: doc["parent"].update(native_fingerprint=doc["current"]["native_fingerprint"]),
             "residual_distinct_native_cuts_required"),
        ):
            with self.subTest(reason=reason):
                self._bind_relation(change=value)
                with patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as opened:
                    lane = self._residual(self._strict())
                self.assertEqual((lane["custody"]["state"], lane["issues"][0]["reason"]), ("UNVERIFIED", reason))
                self.assertNotIn(self.parent_id, {call.args[0] for call in opened.call_args_list})

    def test_native_parent_must_match_independent_bytes_and_must_not_alias_current(self):
        def change_saved_track(rows):
            [track] = [raw for head, raw in rows if head["id"] == "track:0"]
            track["endX"] -= 1
        preflight.edit(self.parent.pcb, "PCB", "p-b", change_saved_track)
        lane = self._residual(self._strict())
        top = lane["issues"][0]
        self.assertEqual((top["input"], top["reason"], top["cause"]),
                         ("parent_native_files", "residual_parent_originals_unverified", "retained_file_mismatch"))
        lane = self._residual(self._strict(parent=self.current))
        self.assertEqual(lane["issues"][0]["reason"], "residual_parent_original_alias")
        lane = self._residual(self._strict(parent_id=self.pad.identity))
        self.assertEqual((lane["issues"][0]["input"], lane["issues"][0]["reason"]),
                         ("parent_identity", "residual_parent_original_alias"))

    def test_identical_files_at_other_paths_are_not_distinct_native_cuts(self):
        copyfile(self.current.pcb, self.parent.pcb)
        self._bind_parent()
        self._bind_relation()
        report = self._strict()
        lane = self._residual(report)
        self.assertEqual((report["state"], lane["issues"][0]["reason"]),
                         ("OBSERVED", "residual_distinct_native_cuts_required"))
        self.assertEqual(lane["custody"], {"state": "UNVERIFIED"})

    def test_missing_relation_or_unavailable_parent_leaves_current_verified(self):
        code, report = self.pad.run_cli("--require", "saved-residual")
        self.assertEqual((code, self._residual(report)["issues"][0]["reason"]),
                         (1, "independent_residual_relation_missing"))
        output = self._strict(parent_id=self.parent_id.with_name("not-an-original.json"),
                              domains=("saved-copper-path", "saved-residual"), include=True)
        current, residual = output["strict"]["domains"]
        self.assertEqual((current["state"], residual["state"], residual["issues"][0]["input"]),
                         ("MATCH", "UNVERIFIED", "parent_identity"))

    def test_sidecar_cannot_self_issue_or_override_the_held_expected_digest(self):
        original = self.manifest.read_bytes()
        self.manifest.write_bytes(original + b"\n")
        lane = self._residual(self._strict())
        self.assertEqual(lane["issues"][0]["reason"], "residual_relation_digest_unverified")
        held = json.loads(self.pad.evidence.read_bytes())
        held.pop("residual_relation")
        self.pad.evidence.write_bytes(common._json(held))
        lane = self._residual(self._strict())
        self.assertEqual(lane["issues"][0]["reason"], "residual_relation_independent_binding_required")

    def test_parent_resaved_during_current_closing_read_retracts_both(self):
        self._cross_resave(self.current.pcb, self.parent.pcb, "parent_native_files")

    def test_current_resaved_during_parents_closing_read_retracts_both(self):
        self._cross_resave(self.parent.pcb, self.current.pcb, "current_native_files")

    def _cross_resave(self, trigger, victim, input_name):
        real, count = native_files._selected_bytes, 0

        def resave(root, name, stamp, *, limit):
            nonlocal count
            result = real(root, name, stamp, limit=limit)
            if root / name == trigger:
                count += 1
                if count == 2:
                    victim.write_bytes(victim.read_bytes() + b"\n")
            return result

        with patch.object(native_files, "_selected_bytes", side_effect=resave):
            report = self._strict(domains=("saved-residual", "saved-copper-path"), include=True)
        self.assertGreaterEqual(count, 2)
        self.assertEqual((report["state"], report["strict"]["state"]), ("HOLD", "UNVERIFIED"))
        residual, current = report["strict"]["domains"]
        self.assertEqual((residual["custody"]["state"], current["copper_path"]["state"]), ("UNVERIFIED", "UNKNOWN"))
        self.assertEqual((residual["issues"][0]["reason"], residual["issues"][0]["input"]),
                         ("consumer_input_drifted", input_name))
