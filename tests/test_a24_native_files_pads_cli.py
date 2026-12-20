"""Offline CLI only; existing small PCB preflight fragment, never a formed board."""

from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from unittest import TestCase

from forgepcb import native_files
import test_a22_native_files_combined as combined
import test_pcb_preflight as previous


class A24EmbeddedPadsCliTests(TestCase):
    def setUp(self):
        fixture = previous.PCBPreflightTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        stage, self.pcb = fixture.fixture()
        self.entry, self.page = stage / "entry.eprj3", stage / "not-opened.esch2"
        # The legacy board-only fixture intentionally supplies an invalid page.
        # This CLI requires a real header for the selected folder set; use its
        # pre-existing declared page ID, with no parts or added board objects.
        self.page.write_bytes(b'{"type":"DOCHEAD"}||{"docType":"SCH_PAGE","uuid":"not-opened","client":"fixture"}|\n')
        self.stage = stage
        self.identity = stage.parent / "offline-pad-identity.json"
        self.evidence = stage.parent / "offline-pad-evidence.json"
        self.outline = stage.parent / "offline-pad-outline.json"
        self.bind_identity()

    def bind_identity(self):
        rows = tuple(native_files.ExpectedNativeFile(p.relative_to(self.stage).as_posix(), role, uid,
                     sha256(p.read_bytes()).hexdigest()) for p, role, uid in (
                         (self.entry, "ENTRY", None), (self.page, "SCHEMATIC", "not-opened"),
                         (self.pcb, "PCB", "p-b")))
        self.held = native_files.NativeFileIdentity("existing-public-preflight-fragment", "isolated-fixture", "stage", rows)
        self.identity.write_bytes(combined._json({"format": native_files.IDENTITY_FORMAT, **asdict(self.held)}))

    def run_cli(self, *extra):
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in
                  (self.entry, self.page, self.pcb, self.identity, self.evidence, self.outline) if p.exists()}
        run = subprocess.run((sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", "native-files", "inspect",
                              "--entry", str(self.entry), "--page", str(self.page), "--pcb", str(self.pcb),
                              "--identity", str(self.identity), *map(str, extra)),
                             cwd=Path(__file__).resolve().parents[1], capture_output=True,
                             encoding="utf-8", timeout=40, check=False)
        self.assertEqual(run.stderr, "")
        self.assertEqual({p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before}, before)
        return run.returncode, json.loads(run.stdout)

    def test_cold_local_saved_associations_independent_of_missing_board_and_process_proof(self):
        code, observed = self.run_cli()
        self.assertEqual((code, observed["state"], observed["identity_state"]), (0, "OBSERVED", "MATCH"))
        self.assertNotIn("strict", observed)
        code, report = self.run_cli("--require", "embedded-pads")
        domain, = report["strict"]["domains"]
        self.assertEqual((code, domain["state"], domain["association_count"]), (0, "MATCH", 8))
        self.assertEqual(domain["separate_checks"], {"board_frame": "UNVERIFIED", "rectangular_copper": "UNVERIFIED",
                                                     "thickness": "UNVERIFIED", "process": "UNVERIFIED"})
        self.assertIn("electrical_connectivity", domain["outside_scope"])
        for row in domain["associations_preview"]:
            self.assertEqual(row["pcb_source"]["kind"], "PAD_NET")
            self.assertEqual(row["embedded_source"]["kind"], "PAD")
            for loc in (row["pcb_source"], row["embedded_source"]):
                self.assertEqual(loc["path"], "pcb/generated.epcb2")
                self.assertGreater(loc["line"], 0)

    def test_stale_saved_file_invalidates_local_observation(self):
        self.pcb.write_bytes(self.pcb.read_bytes() + b"\n")
        code, result = self.run_cli("--require", "embedded-pads")
        issue = result["strict"]["summary"]["first"]
        self.assertEqual((code, result["state"], result["identity_state"], issue["reason"]),
                         (1, "HOLD", "MISMATCH", "retained_file_mismatch"))

    def test_optional_independently_declared_fixture_outline_only_adds_shape_comparison(self):
        # Existing preflight fixture dimensions are authored independently of
        # its saved polygon, exactly as the legacy fixture calls preflight.
        exported = {"unit": "mil", "width": previous.edge.BOARD["width"],
                    "height": previous.edge.BOARD["height"]}
        self.outline.write_bytes(combined._json(exported))
        from forgepcb import project
        metadata = dict(format="forgepcb.native-files-consumer-evidence/1",
                        project_id=self.held.project_id, revision=self.held.revision, editor="4.1.128",
                        native_fingerprint=project.digest({r.relative_path: r.sha256 for r in self.held.files}),
                        frame=None, pin_inventory=None, netlists=None, assembly_intent=None,
                        board_outline=combined.A22NativeFilesCombinedTests._ref(self.outline, "held-fixture-outline"))
        self.evidence.write_bytes(combined._json(metadata))
        flags = ("--require", "embedded-pads", "--evidence", self.evidence, "--board-outline", self.outline)
        code, report = self.run_cli(*flags)
        domain, = report["strict"]["domains"]
        self.assertEqual((code, domain["state"], domain["separate_checks"]["board_frame"],
                          domain["separate_checks"]["rectangular_copper"]), (0, "MATCH", "MATCH", "OBSERVED"))
        self.assertEqual((domain["rectangles_count"], domain["separate_checks"]["thickness"]), (8, "UNVERIFIED"))
        for row in domain["rectangles_preview"]:
            self.assertTrue(all(type(value) is str for value in (*row["center_mil"], *row["size_mil"])))
        self.outline.write_bytes(combined._json(exported | {"width": exported["width"] + 10}))
        code, report = self.run_cli(*flags)
        domain, = report["strict"]["domains"]
        self.assertEqual((code, domain["state"], domain["separate_checks"]["board_frame"],
                          domain["separate_checks"]["rectangular_copper"]), (0, "MATCH", "UNVERIFIED", "UNVERIFIED"))
        self.assertEqual(domain["association_count"], 8)

    def test_literal_pad_owner_key_failure_does_not_guess_connectivity(self):
        def wrong(doc):
            for index, (head, raw) in enumerate(doc):
                if head["type"] == "PAD_NET":
                    key = json.loads(head["id"])
                    key[-1] = "wrong-local-pad-key"
                    doc[index] = (dict(head, id=json.dumps(key)), raw)
                    return
            self.fail("fixture has no PAD_NET")
        previous.edit(self.pcb, "PCB", "p-b", wrong)
        self.bind_identity()  # Independent harness freezes this deliberately bad synthetic cut.
        code, report = self.run_cli("--require", "embedded-pads")
        issue = report["strict"]["summary"]["first"]
        self.assertEqual((code, report["identity_state"], issue["state"], issue["input"]),
                         (1, "MATCH", "UNVERIFIED", "saved_pcb"))
        self.assertEqual((issue["reason"], issue["file"]), ("PAD_NET_OWNER", "pcb/generated.epcb2"))
        self.assertGreater(issue["line"], 0)

    def test_noncatalogue_pose_angle_does_not_erase_local_association(self):
        def rotate(doc):
            for index, (head, body) in enumerate(doc):
                if head["type"] == "COMPONENT" and head["id"] == "local:uid-b":
                    doc[index] = head, body | {"angle": 45}
                    return
            self.fail("fixture body is missing")
        previous.edit(self.pcb, "PCB", "p-b", rotate)
        self.bind_identity()
        code, report = self.run_cli("--require", "embedded-pads")
        domain, = report["strict"]["domains"]
        self.assertEqual((code, domain["state"], domain.get("association_count"),
                          domain["separate_checks"]["rectangular_copper"]),
                         (0, "MATCH", 8, "UNVERIFIED"))
