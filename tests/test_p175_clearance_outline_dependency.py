"""Actual prepared LINE/VIA input scope; supplied but unbound frame is not absent."""
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from forgepcb import native_files, native_file_strict, project
import test_build_join as helper


def wire(v):
    return json.dumps(v, separators=(",", ":")).encode()


def digest(v):
    return sha256(v).hexdigest()


class ClearanceOutlineDependencyTests(TestCase):
    def inspect(self, *, supplied=True, stale=False, binding=True, bad_hash=False,
                bad_line=False, width=600, domains=("clearance-inputs",)):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            case = helper.BuildJoinTests()
            try:
                case.setUp()
                case.set_case(library_first=False)
                pcb = root / "board.epcb2"
                case.make_doc(pcb, (2, 3, 0, 1),
                              tracks=[dict(net="B", layer=2, width=7, points=[[245, 81], [245, 115]])],
                              vias=[dict(net="A", at=[412, 326], drill=10, diameter=23)])
            finally:
                case.doCleanups()
            raw = pcb.read_bytes()
            if bad_line:
                parts = raw.splitlines(keepends=True)
                head, body = parts[8].split(b"||", 1)
                self.assertEqual(json.loads(head)["id"], "track:0")
                obj = json.loads(body.rstrip(b"\r\n").removesuffix(b"|"))
                obj["layerIdReplacements"] = {"2": 1}
                parts[8] = head + b"||" + wire(obj) + b"|\n"
                raw = b"".join(parts)
                pcb.write_bytes(raw)
            pid, board, page = "P175-regression", "p-b", "p175-page"
            entry = wire(dict(format="folder", name=pid, profile=dict(pcbs={board: {}}, sheets={page: {}})))
            page_raw = helper.text_doc("SCH_PAGE", page, []).encode()
            originals = {"entry.eprj3": entry, "board.epcb2": raw, "page.esch2": page_raw}
            fp = project.digest({k: digest(v) for k, v in originals.items()})
            identity = dict(format="forgepcb.native-files-identity/1", project_id=pid,
                            project_name=pid, revision="current", files=[
                dict(relative_path=k, role=role, document_id=uid, sha256=digest(originals[k]))
                for k, role, uid in (("entry.eprj3", "ENTRY", None), ("board.epcb2", "PCB", board),
                                     ("page.esch2", "SCHEMATIC", page))])
            outline = wire(dict(unit="mil", width=width, height=450))
            evidence = dict(format="forgepcb.native-files-consumer-evidence/1", project_id=pid,
                            revision="stale" if stale else "current", native_fingerprint=fp,
                            editor="4.1.128", frame=None, pin_inventory=None, netlists=None, assembly_intent=None)
            if binding:
                evidence["board_outline"] = dict(source_id="own-held-outline", sha256="0"*64 if bad_hash else digest(outline))
            originals.update({"identity.json": wire(identity), "evidence.json": wire(evidence)})
            if supplied:
                originals["outline.json"] = outline
            for key,b in originals.items():
                if key != "board.epcb2":
                    (root/key).write_bytes(b)
            before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}
            files = native_files.NativeFileSet(root/"entry.eprj3", (root/"page.esch2",), pcb)
            report = native_file_strict.inspect(files, required=domains, identity_path=root/"identity.json",
                      evidence_path=root/"evidence.json", board_outline_path=root/"outline.json" if supplied else None)
            self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()})
            self.assertEqual(report["identity_state"], "MATCH")
            return report["strict"]

    def denial(self, strict, expected):
        lane = strict["domains"][0]
        self.assertEqual(lane["state"], "UNVERIFIED")
        self.assertEqual([r["reason"] for r in lane["issues"]], [expected])
        self.assertEqual(strict["summary"]["first"]["reason"], expected)
        self.assertEqual(lane["input_coverage"], dict(lines=0, vias=0, total=0, omitted=0))
        self.assertEqual(lane["input_preview"], ())
        self.assertFalse(lane["clearance_check"]["evaluated"])

    def test_missing_distinct_from_supplied_rejected(self):
        self.denial(self.inspect(supplied=False), "INDEPENDENT_OUTLINE_MISSING")
        self.denial(self.inspect(stale=True), "board_outline_evidence_scope_unverified")
        self.denial(self.inspect(stale=True,bad_line=True), "board_outline_evidence_scope_unverified")
        self.denial(self.inspect(binding=False), "independent_board_outline_binding_required")
        self.denial(self.inspect(bad_hash=True), "INDEPENDENT_OUTLINE_UNVERIFIED")

    def test_original_hard_and_local_input_refusal_and_valid_data(self):
        valid = self.inspect()["domains"][0]
        self.assertEqual(valid["state"], "MATCH")
        self.assertEqual(valid["input_coverage"], dict(lines=1, vias=1, total=2, omitted=0))
        self.assertFalse(valid["clearance_check"]["evaluated"])
        for width, bad, reason, line, state in ((597, False, "BOARD_OUTLINE_DIMENSIONS_MISMATCH", 8, "MISMATCH"),
                                               (600, True, "COPPER_INPUT_FIELDS_UNVERIFIED", 9, "UNVERIFIED")):
            strict = self.inspect(width=width,bad_line=bad)
            self.assertEqual(strict["state"],state)
            self.assertEqual((strict["summary"]["first"]["reason"],strict["summary"]["first"]["line"]), (reason,line))
            self.assertEqual(strict["domains"][0]["input_preview"], ())
            self.assertFalse(strict["domains"][0]["clearance_check"]["evaluated"])

    def test_board_frame_other_projector_unchanged(self):
        both = self.inspect(stale=True,domains=("clearance-inputs","board-frame"))
        only = self.inspect(stale=True,domains=("board-frame",))
        self.assertEqual(both["domains"][1],only["domains"][0])
        self.assertEqual([r["reason"] for r in both["domains"][0]["issues"]],["board_outline_evidence_scope_unverified"])
        self.assertEqual(both["summary"]["first"]["domain"],"board-frame")
