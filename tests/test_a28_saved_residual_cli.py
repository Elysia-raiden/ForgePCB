"""Two original saves and all independent evidence through the single cold CLI."""

from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_file_strict, native_files
from forgepcb.native_file_residual_scope import RELATION_FORMAT

import a28_residual_fixture as fixture
import test_a22_native_files_combined as combined
import test_a28_native_residual_intent as declared_side
import test_pcb_preflight as preflight


class A28SavedResidualCliTests(TestCase):
    def setUp(self):
        self.fixture = fixture.ResidualFixture(self)

    def setup_cuts(self, *, retired=True, middle=False, reverse=False, restore_pad=False, modify=None):
        self.parent = self.fixture.make("retained-before", middle=middle, reverse=reverse, library_first=not reverse)
        self.current = self.fixture.make("retained-after", middle=middle, reverse=reverse, retired=retired,
                                         restore_raw_pad=restore_pad, library_first=reverse,
                                         metadata_revision=not retired)
        p, c = self.parent.capture(), self.current.capture()
        parent_dir = self.current.root.parent
        self.pin = parent_dir / "current-retained-identity.json"
        self.historical_pin = parent_dir / "parent-retained-identity.json"
        self.scope, self.relation, self.intent, self.anchors, self.outline, self.rules = [
            parent_dir / name for name in ("held-common.json", "held-relation.json", "held-intent.json",
                                           "held-current-ab.json", "held-frame.json", "held-clearance.json")]
        write = self.write
        for path, cut in ((self.pin, self.current), (self.historical_pin, self.parent)):
            write(path, {"format": native_files.IDENTITY_FORMAT, **asdict(cut.identity)})
        def stamp(s):
            return dict(project_id=fixture.PROJECT, mode=fixture.MODE, variant=fixture.VARIANT,
                        revision=s.matched_identity.revision, native_fingerprint=s.observed_fingerprint)
        child = stamp(c)
        write(self.relation, dict(format=RELATION_FORMAT, source_id="held-direct-predecessor",
                                  relation="DIRECT_PARENT", parent=stamp(p), current=child))

        declared = declared_side.A28ResidualIntentTests.declaration(p, c, retired=retired)
        for side in ("parent", "current"):
            declared[side]["line_intents"].append(dict(object_id="track:0", retain=False, purpose="ROUTE",
                                                       reason="explicit retained main line purpose"))
        if modify:
            modify(declared)
        write(self.intent, declared)

        # These are real independent authored requests for A and B. No other
        # recorded PAD or a successful path can be silently selected instead.
        write(self.anchors, dict(format="forgepcb.native-files-expected-terminal-pair/1", source_id="held-ordered-A-B",
            project_id=fixture.PROJECT, revision=child["revision"], native_fingerprint=child["native_fingerprint"],
            pcb_document_id=fixture.PCB, intent="CONNECT", terminals=[
            dict(zip(("uid", "pin", "owner_id", "local_pad_id"), row, strict=True))
            for row in fixture.PAD_IDENTITIES[:2]]))
        write(self.outline, dict(unit="mil", width=600, height=450))
        write(self.rules, dict(format="forgepcb.native-files-clearance-rules/1", source_id="held-clearance-rule",
                               project_id=fixture.PROJECT, revision=child["revision"],
                               native_fingerprint=child["native_fingerprint"], unit="mil",
                               native_layers={"T": 1, "B": 2}, edge=250, clearance=200, diameter=24, drill=12))
        ref = combined.A22NativeFilesCombinedTests._ref
        write(self.scope, dict(format="forgepcb.native-files-consumer-evidence/1", editor="4.1.128",
              project_id=fixture.PROJECT, revision=child["revision"], native_fingerprint=child["native_fingerprint"],
              frame=None, pin_inventory=None, netlists=None, assembly_intent=None,
              residual_relation=ref(self.relation, "held-direct-predecessor"),
              residual_intent=ref(self.intent, declared["source_id"]), copper_terminals=ref(self.anchors, "held-ordered-A-B"),
              board_outline=ref(self.outline, "held-frame"), clearance_rules=ref(self.rules, "held-clearance-rule")))

    @staticmethod
    def write(path, value):
        path.write_bytes(combined._json(value))

    def cold(self, domains, *, anchors=True, intent_source=None):
        c, p = self.current.files, self.parent.files
        keep = [c.entry, c.pcb, *c.pages, p.entry, p.pcb, *p.pages, self.pin, self.historical_pin,
                self.scope, self.relation, self.intent, self.anchors, self.outline, self.rules]
        before = [(file.read_bytes(), file.stat().st_mtime_ns) for file in keep]
        args = ("native-files", "inspect", "--entry", c.entry, "--pcb", c.pcb,
                *(arg for file in c.pages for arg in ("--page", file)),
                "--identity", self.pin, "--evidence", self.scope,
                "--parent-entry", p.entry, "--parent-pcb", p.pcb,
                *(arg for file in p.pages for arg in ("--parent-page", file)),
                "--parent-identity", self.historical_pin, "--residual-relation", self.relation,
                "--residual-intent", self.intent if intent_source is None else intent_source,
                *(("--copper-terminals", self.anchors) if anchors else ()),
                *(("--board-outline", self.outline, "--clearance-rules", self.rules) if "saved-clearance" in domains else ()),
                *(arg for name in domains for arg in ("--require", name)))
        run = subprocess.run((sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", *map(str, args)),
                             cwd=Path(__file__).resolve().parents[1], capture_output=True,
                             encoding="utf-8", check=False, timeout=40)
        self.assertEqual(run.stderr, "")
        self.assertEqual([(file.read_bytes(), file.stat().st_mtime_ns) for file in keep], before)
        result = json.loads(run.stdout)
        return run.returncode, result, {row["domain"]: row for row in result["strict"]["domains"]}

    def test_cold_c_observed_or_physically_retired_without_changing_the_main_route(self):
        for middle, reverse, retired in ((False, False, False), (False, False, True),
                                         (True, False, True), (True, True, True)):
            with self.subTest(middle=middle, reverse=reverse, retired=retired):
                self.setup_cuts(retired=retired, middle=middle, reverse=reverse)
                code, body, scopes = self.cold(("saved-residual", "saved-copper-path"))
                lane = scopes["saved-residual"]
                info = lane["residual"]
                self.assertEqual((code, body["strict"]["state"], lane["state"], lane["custody"]["state"],
                                  lane["terminal_intent"]["state"], scopes["saved-copper-path"]["state"],
                                  info["main_path"], info["write_authorized"], info["release_authorized"]),
                                 (0, "MATCH", "MATCH", "BOUND", "BOUND", "MATCH", "CONNECTED", False, False), body)
                self.assertEqual((info["state"], info["candidates"]["total"]),
                                 ("REVIEW_ONLY" if retired else "OBSERVED", int(retired)))
                if not retired:
                    self.assertFalse(info["candidates"]["items"])
                    continue
                row, = info["candidates"]["items"]
                tail = "track:0" if middle else "track:1"
                span = ((0, 2921000) if reverse else (7747000, 10668000)) if middle else (381000, 3048000)
                self.assertEqual((row["state"], row["object_id"], tuple(row["span_nm"]), row["retired_pad_net_id"]),
                                 ("REVIEW_ONLY", tail, span, fixture.C))
                self.assertNotEqual(row["span_nm"], row["native_piece_span_nm"])
                self.assertEqual(row["retired_source"]["line"], preflight.location(self.parent.files.pcb, fixture.PCB, fixture.C))
                self.assertEqual((row["parent_piece"]["source"]["line"], row["current_piece"]["source"]["line"]),
                                 (preflight.location(self.parent.files.pcb, fixture.PCB, tail),
                                  preflight.location(self.current.files.pcb, fixture.PCB, tail)))
                self.assertGreaterEqual(row["parent_route_to_retired"]["total"], 1)

    def test_omitted_declaration_is_not_physical_removal_and_does_not_erase_path(self):
        self.setup_cuts(retired=False, modify=lambda raw: raw["current"]["terminals"].pop())
        code, body, scopes = self.cold(("saved-copper-path", "saved-residual"))
        lane = scopes["saved-residual"]
        self.assertEqual((code, lane["state"], lane["terminal_intent"]["state"], lane["residual"]["state"],
                          scopes["saved-copper-path"]["state"]), (1, "MISMATCH", "MISMATCH", "UNKNOWN", "MATCH"))
        issue = body["strict"]["summary"]["first"]
        self.assertEqual((issue["reason"], issue["native_object_id"], issue["line"]),
                         ("RESIDUAL_TERMINAL_SAVED_BUT_UNDECLARED", fixture.C,
                          preflight.location(self.current.files.pcb, fixture.PCB, fixture.C)))
        self.assertNotIn("candidates", lane["residual"])

    def test_unproved_material_absence_has_no_candidate_despite_known_current_path(self):
        self.setup_cuts(restore_pad=True)
        code, _, scopes = self.cold(("saved-residual", "saved-copper-path"))
        lane = scopes["saved-residual"]
        self.assertEqual((code, lane["custody"]["state"], lane["state"], lane["residual"]["state"],
                          scopes["saved-copper-path"]["state"]), (1, "BOUND", "UNVERIFIED", "UNKNOWN", "MATCH"))
        self.assertNotIn("candidates", lane["residual"])
        self.assertIn("RESIDUAL_TERMINAL_SAVED_COVERAGE_UNVERIFIED", {issue["reason"] for issue in lane["issues"]})

    def test_retained_line_intent_and_missing_explicit_ab_are_not_defaulted(self):
        def protect(intent):
            for version in ("parent", "current"):
                intent[version]["line_intents"][0]["retain"] = True

        self.setup_cuts(modify=protect)
        code, _, scopes = self.cold(("saved-residual",))
        lane = scopes["saved-residual"]
        self.assertEqual((code, lane["residual"]["state"], lane["residual"]["main_path"],
                          lane["residual"]["candidates"]["total"]), (0, "OBSERVED", "CONNECTED", 0))
        code, _, scopes = self.cold(("saved-residual",), anchors=False)
        lane = scopes["saved-residual"]
        self.assertEqual((code, lane["custody"]["state"], lane["terminal_intent"]["state"],
                          lane["anchor_evidence"]["state"], lane["residual"]["state"]),
                         (1, "BOUND", "BOUND", "UNVERIFIED", "UNKNOWN"))
        self.assertNotIn("candidates", lane["residual"])

    def test_review_only_advisory_and_actual_clearance_conflict_are_separate_in_both_orders(self):
        self.setup_cuts()
        order = ("saved-residual", "saved-copper-path", "saved-clearance")
        first = []
        for domains in (order, order[::-1]):
            code, body, scopes = self.cold(domains)
            lane = scopes["saved-residual"]
            self.assertEqual((code, body["strict"]["state"], lane["state"], lane["residual"]["state"],
                              lane["residual"]["candidates"]["total"], scopes["saved-copper-path"]["state"],
                              scopes["saved-clearance"]["clearance_check"]["state"]),
                             (1, "MISMATCH", "MATCH", "REVIEW_ONLY", 1, "MATCH", "MISMATCH"))
            first.append(body["strict"]["summary"]["first"])
        self.assertEqual(*first)
        self.assertEqual(first[0]["domain"], "saved-clearance")

    def test_relation_intent_and_current_anchor_originals_must_be_distinct_roles(self):
        self.setup_cuts()
        for other in (self.relation, self.anchors):
            with self.subTest(alias=other.name):
                code, _, scopes = self.cold(("saved-copper-path", "saved-residual"), intent_source=other)
                lane = scopes["saved-residual"]
                self.assertEqual((code, lane["custody"]["state"], lane["residual"]["state"],
                                  scopes["saved-copper-path"]["state"]),
                                 (1, "BOUND", "UNKNOWN", "MATCH"))
                self.assertEqual((lane["issues"][0]["reason"], lane["issues"][0]["input"]),
                                 ("optional_consumer_source_alias", "residual_intent"))
        evidence = json.loads(self.scope.read_bytes())
        intent_data = json.loads(self.intent.read_bytes())
        intent_data["source_id"] = evidence["copper_terminals"]["source_id"]
        self.write(self.intent, intent_data)
        evidence["residual_intent"] = combined.A22NativeFilesCombinedTests._ref(self.intent, intent_data["source_id"])
        self.write(self.scope, evidence)
        code, _, scopes = self.cold(("saved-copper-path", "saved-residual"))
        lane = scopes["saved-residual"]
        self.assertEqual((code, lane["custody"]["state"], lane["terminal_intent"]["state"],
                          scopes["saved-copper-path"]["state"]), (1, "BOUND", "UNVERIFIED", "MATCH"))
        self.assertEqual(lane["issues"][0]["reason"], "RESIDUAL_INTENT_SOURCE_NOT_DISTINCT")

    def test_severe_actual_roster_contradictions_remain_visible_after_cap(self):
        def omit_most_raw_roster(intent):
            intent["current"]["terminals"] = intent["current"]["terminals"][:1]

        self.setup_cuts(retired=False, modify=omit_most_raw_roster)
        order = ("saved-residual", "saved-copper-path")
        summaries = []
        for domains in (order, order[::-1]):
            code, report, scopes = self.cold(domains)
            residual = scopes["saved-residual"]
            self.assertEqual((code, residual["state"], scopes["saved-copper-path"]["state"]),
                             (1, "MISMATCH", "MATCH"))
            self.assertGreater(residual["by_state"]["MISMATCH"], len(residual["issues"]))
            self.assertEqual(residual["omitted"], residual["total"] - len(residual["issues"]))
            self.assertTrue(all(row["state"] == "MISMATCH" and row["line"] > 0 for row in residual["issues"]))
            summaries.append(report["strict"]["summary"])
        self.assertEqual(*summaries)
        self.assertEqual(summaries[0]["first"]["reason"], "RESIDUAL_TERMINAL_SAVED_BUT_UNDECLARED")

    def test_shared_anchor_original_is_captured_once_for_both_scopes_and_fenced(self):
        self.setup_cuts()
        with patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as reads:
            body = native_file_strict.inspect(self.current.files, required=("saved-copper-path", "saved-residual"),
                identity_path=self.pin, evidence_path=self.scope, parent_files=self.parent.files,
                parent_identity_path=self.historical_pin, residual_relation_path=self.relation,
                residual_intent_path=self.intent, copper_terminals_path=self.anchors)
        self.assertEqual(sum(call.args[0] == self.anchors for call in reads.call_args_list), 1)
        self.assertEqual(body["strict"]["state"], "MATCH")
