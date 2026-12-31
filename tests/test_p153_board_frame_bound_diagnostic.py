"""Board-frame only: a supplied, unbound outline is not an absent one."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import native_file_strict, native_files, project
from test_jlc_adapter import doc, row


def wire(value):
    return json.dumps(value, separators=(",", ":")).encode()


def digest(raw):
    return sha256(raw).hexdigest()


class BoardFrameBoundDiagnostic(TestCase):
    def check(self, *, revision="fresh", binding=True, supplied=True, domains=("board-frame",)):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            project_id, pcb_id, page_id = "P153-regression", "new-board", "new-page"
            entry = wire(dict(format="folder", name=project_id,
                              profile=dict(pcbs={pcb_id: {}}, sheets={page_id: {}})))
            board = doc("PCB", pcb_id) + row("CANVAS", "CANVAS", dict(originX=0, originY=0, unit="mil"), 1)
            for t, layer, role in ((2, 1, "TOP"), (3, 2, "BOTTOM"), (4, 11, "OUTLINE")):
                board += row("LAYER", ["LAYER", layer], dict(layerId=layer, layerType=role, use=True), t)
            board += row("POLY", "frame-z", dict(layerId=11, polyType="BOARD_OUTLINE",
                        path=["R", 0, 177, 503, 177, 0, 0]), 5)
            originals = {"entry.eprj3": entry, "board.epcb2": board.encode(),
                         "page.esch2": doc("SCH_PAGE", page_id).encode()}
            fp = project.digest({k: digest(v) for k, v in originals.items()})
            identity = dict(format="forgepcb.native-files-identity/1", project_id=project_id, revision="fresh",
                            project_name=project_id, files=[
                dict(relative_path=k, role=role, document_id=did, sha256=digest(originals[k]))
                for k, role, did in (("entry.eprj3", "ENTRY", None),
                                     ("board.epcb2", "PCB", pcb_id),
                                     ("page.esch2", "SCHEMATIC", page_id))])
            outline = wire(dict(unit="mil", width=503, height=177))
            ev = dict(format="forgepcb.native-files-consumer-evidence/1", project_id=project_id,
                      revision=revision, native_fingerprint=fp, editor="4.1.128", frame=None,
                      pin_inventory=None, netlists=None, assembly_intent=None)
            if binding:
                ev["board_outline"] = dict(source_id="held-frame", sha256=digest(outline))
            originals.update({"identity.json": wire(identity), "evidence.json": wire(ev)})
            if supplied:
                originals["held.json"] = outline
            for name, raw in originals.items():
                (root / name).write_bytes(raw)
            before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}
            f = native_files.NativeFileSet(root / "entry.eprj3", (root / "page.esch2",), root / "board.epcb2")
            report = native_file_strict.inspect(f, required=domains, identity_path=root / "identity.json",
                         evidence_path=root / "evidence.json",
                         board_outline_path=root / "held.json" if supplied else None)
            self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()})
            self.assertEqual(report["identity_state"], "MATCH")
            return report["strict"]

    def test_stale_supplied_outline_reports_concrete_blocker(self):
        strict = self.check(revision="historical")
        lane, = strict["domains"]
        self.assertEqual(strict["state"], "UNVERIFIED")
        self.assertEqual(strict["summary"]["first"]["reason"], "board_outline_evidence_scope_unverified")
        self.assertEqual([r["reason"] for r in lane["issues"]], ["board_outline_evidence_scope_unverified"])
        self.assertFalse(any(k in lane for k in ("observed_bounds_mil", "expected_size_mil", "location")))

    def test_explicit_unbound_and_really_missing_are_distinct(self):
        blocked = self.check(binding=False)
        missing = self.check(supplied=False)
        self.assertEqual(blocked["summary"]["first"]["reason"], "independent_board_outline_binding_required")
        self.assertEqual(missing["summary"]["first"]["reason"], "INDEPENDENT_OUTLINE_MISSING")
        self.assertEqual([r["reason"] for r in blocked["domains"][0]["issues"]],
                         ["independent_board_outline_binding_required"])
        self.assertEqual([r["reason"] for r in missing["domains"][0]["issues"]], ["INDEPENDENT_OUTLINE_MISSING"])
        valid = self.check()
        self.assertEqual(valid["state"], "MATCH")
        self.assertEqual(valid["domains"][0]["observed_size_mil"], ("503", "177"))

    def test_rectangle_dependency_not_rewritten(self):
        combined = self.check(revision="historical", domains=("board-frame", "rectangular-copper"))
        one = self.check(revision="historical", domains=("rectangular-copper",))
        frame, copper = combined["domains"]
        self.assertEqual([r["reason"] for r in frame["issues"]], ["board_outline_evidence_scope_unverified"])
        self.assertEqual(copper, one["domains"][0])
        self.assertIn("board_outline_evidence_scope_unverified", {r["reason"] for r in copper["issues"]})
