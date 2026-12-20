"""Saved-piece agreement via the same cold CLI; declaration is never assembly proof."""

import json
from pathlib import Path
import subprocess
import sys
from unittest import TestCase

import test_a22_native_files_combined as source


class A23AssemblyCliTests(TestCase):
    def setUp(self):
        fixture = source.A22NativeFilesCombinedTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture._external_netlists()
        self.fixture = fixture
        self.declaration = json.loads(fixture.intent.read_bytes())
        self.evidence = json.loads(fixture.evidence.read_bytes())
        self.declaration["parts"][0]["pins"] = {"01": "$3", "1": "$3"}
        self._store()

    def _store(self):
        self.fixture.intent.write_bytes(source._json(self.declaration))
        self.evidence["assembly_intent"] = self.fixture._ref(self.fixture.intent, "assembly-declaration-holder")
        self.fixture.evidence.write_bytes(source._json(self.evidence))

    def test_readable_declaration_and_actual_piece_agreement_are_two_results(self):
        before = self.fixture._freeze()
        args = self.fixture._arguments()
        code, measured = self.fixture._cold(*args, "--require", "assembly")
        self.assertEqual((code, measured["strict"]["state"]), (0, "MATCH"))
        matched, = measured["strict"]["domains"]
        self.assertEqual(matched["scope"], "declared_vs_saved_component_only")
        self.assertIn("physical_assembly", matched["outside_scope"])
        code, report = self.fixture._cold(*args)
        self.assertEqual((code, report["state"]), (0, "OBSERVED"))
        assembly = report["consumers"]["endpoints"]["assembly"]
        self.assertEqual((assembly["state"], assembly["intent"]["state"], assembly["saved_comparison"]["state"]),
                         ("UNVERIFIED", "READ", "MATCH"))
        self.assertEqual(self.fixture._freeze(), before)

    def test_known_wrong_footprint_and_face_are_not_masked_by_readable_intent(self):
        # These are contradictory declarations, not edited EDA or physical facts.
        self.declaration["parts"][0]["footprint"]["name"] = "PKG-DECLARATION-WRONG"
        self.declaration["assembly"]["items"][0]["layer"] = "T"
        self._store()
        before = self.fixture._freeze()
        args = self.fixture._arguments()
        code, observed = self.fixture._cold(*args)
        self.assertEqual((code, observed["state"]), (0, "OBSERVED"))
        self.assertEqual(observed["consumers"]["endpoints"]["assembly"]["intent"]["state"], "READ")
        self.assertEqual(observed["consumers"]["endpoints"]["assembly"]["state"], "UNVERIFIED")
        code, verdict = self.fixture._cold(*args, "--require", "assembly")
        self.assertEqual((code, verdict["strict"]["state"]), (1, "MISMATCH"))
        chosen, = verdict["strict"]["domains"]
        self.assertEqual({issue["object_id"] for issue in chosen["issues"] if issue["state"] == "MISMATCH"},
                         {source.UID})
        self.assertGreaterEqual(chosen["total"], 2)
        both_code, both = self.fixture._cold(*args, "--require", "saved-poses", "--require", "assembly")
        self.assertEqual((both_code, both["strict"]["state"]), (1, "MISMATCH"))
        self.assertEqual({r["domain"]: r["state"] for r in both["strict"]["domains"]},
                         {"saved-poses": "UNVERIFIED", "assembly": "MISMATCH"})
        self.assertEqual(both["strict"]["summary"]["first"]["domain"], "assembly")
        self.assertEqual(self.fixture._freeze(), before)

    def test_reverse_explicit_page_order_keeps_same_cold_strict_result(self):
        entry, pcb, first, second = self.fixture.entries
        args = self.fixture._arguments()
        before = self.fixture._freeze()
        expected_code, expected = self.fixture._cold(*args, "--require", "assembly")
        run = subprocess.run((sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files",
                              "inspect", "--entry", str(entry), "--pcb", str(pcb), "--page", str(second),
                              "--page", str(first), *map(str, args), "--require", "assembly"),
                             cwd=Path(__file__).resolve().parents[1], capture_output=True,
                             encoding="utf-8", timeout=45)
        self.assertEqual((run.returncode, json.loads(run.stdout), run.stderr), (expected_code, expected, ""))
        self.assertEqual(self.fixture._freeze(), before)

    def test_wrong_shared_revision_is_reported_once_per_selected_domain_without_blaming_sources(self):
        self.evidence["revision"] = "previous-revision"
        self.fixture.evidence.write_bytes(source._json(self.evidence))
        before = self.fixture._freeze()
        code, report = self.fixture._cold(*self.fixture._arguments(),
                                         "--require", "assembly", "--require", "saved-poses")
        self.assertEqual((code, report["identity_state"], report["strict"]["state"]),
                         (1, "MATCH", "UNVERIFIED"))
        self.assertEqual(len(report["strict"]["domains"]), 2)
        for domain in report["strict"]["domains"]:
            row, = domain["issues"]
            self.assertEqual((row["input"], row["reason"], row["next_step"]),
                             ("evidence", "consumer_evidence_scope_unverified", "select_same_cut_evidence"))
        self.assertEqual(self.fixture._freeze(), before)
