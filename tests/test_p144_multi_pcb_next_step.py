"""Ordinary multi-PCB refusal stays a refusal, with a precise next input."""
from contextlib import redirect_stdout, redirect_stderr
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from forgepcb import __main__ as cli, native_files, jlc_adapter

NEXT = "select_current_independently_retained_board_and_document_roles"


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def original(kind, uid):
    return b'{"type":"DOCHEAD"}||' + encoded({"docType": kind, "uuid": uid, "client": "new-unit-test"}) + b"|\n"


def private_fixture(root, count):
    root.mkdir()
    a, b, p = "private-test-board-a", "private-test-board-b", "private-test-page"
    boards = {a: {"title": "private-test-title-a"}, b: {"title": "private-test-title-b"}}
    doc = {"name": "private-test-project", "format": "folder",
           "profile": {"pcbs": dict(list(boards.items())[:count]), "sheets": {p: {}}}}
    bodies = {"entry.eprj3": encoded(doc), "chosen.epcb2": original("PCB", a),
              "chosen.esch2": original("SCH_PAGE", p),
              "unselected.epcb2": b"private-test-unselected-invalid-bytes"}
    for file, raw in bodies.items():
        (root / file).write_bytes(raw)
    def identity(stale=False):
        rows = [
            {"relative_path": file, "role": role, "document_id": uid,
             "sha256": ("d"*64 if stale and role == "ENTRY" else sha256(bodies[file]).hexdigest())}
            for file, role, uid in (("entry.eprj3", "ENTRY", None), ("chosen.epcb2", "PCB", a),
                                    ("chosen.esch2", "SCHEMATIC", p))]
        return encoded({"format": native_files.IDENTITY_FORMAT, "project_id": "private-test-project-id",
                        "revision": "old-test" if stale else "current-test",
                        "project_name": doc["name"], "files": rows})
    (root / "current.json").write_bytes(identity())
    (root / "old.json").write_bytes(identity(True))


def snapshot(root):
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir() if p.is_file()}


class MultiPcbNextStep(TestCase):
    def observe(self, root, *, identity=None, strict=True):
        args = ["native-files", "inspect", "--entry", str(root/"entry.eprj3"),
                "--page", str(root/"chosen.esch2"), "--pcb", str(root/"chosen.epcb2")]
        if identity:
            args += ["--identity", str(root/identity)]
        if strict:
            args += ["--require", "assembly"]
        prev = snapshot(root)
        output, errors = StringIO(), StringIO()
        with (mock.patch.object(native_files, "_read", wraps=native_files._read) as read,
              mock.patch.object(jlc_adapter, "_records", wraps=jlc_adapter._records) as parse,
              redirect_stdout(output), redirect_stderr(errors)):
            exit_code = cli.main(args)
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(snapshot(root), prev)
        selected = {call.args[1] for call in read.call_args_list}
        self.assertEqual(selected, {"entry.eprj3", "chosen.esch2", "chosen.epcb2"} |
                         ({identity} if identity else set()))
        return exit_code, json.loads(output.getvalue()), output.getvalue(), parse.call_count

    def test_multi_ordinary_and_strict_need_independent_current_roles(self):
        with TemporaryDirectory(prefix="forgepcb-p144-own-") as temp:
            root = Path(temp) / "multi"
            private_fixture(root, 2)
            for identity, strict in ((None, False), (None, True), ("current.json", True), ("old.json", True)):
                with self.subTest(identity=identity, strict=strict):
                    exit_code, body, raw, parsed = self.observe(root, identity=identity, strict=strict)
                    self.assertEqual((exit_code, body["state"], body["identity_state"], parsed),
                                     (1, "HOLD", "UNVERIFIED" if identity else "UNBOUND", 0))
                    self.assertEqual(body["gaps"][0], {
                        "reason": "exactly_one_declared_pcb_required",
                        "location": "entry.eprj3#/profile/pcbs", "object_id": None, "next_step": NEXT})
                    self.assertEqual(body["files"], [])
                    self.assertEqual(body["supported_domains"], [])
                    self.assertIsNone(body["observed_fingerprint"])
                    self.assertIsNone(body["expected_revision"])
                    self.assertNotIn("private-test-", raw)
                    if strict:
                        self.assertEqual(body["strict"]["state"], "UNVERIFIED")
                        self.assertEqual(body["strict"]["summary"]["first"]["next_step"], NEXT)

    def test_zero_and_single_preserve_old_semantics(self):
        with TemporaryDirectory(prefix="forgepcb-p144-own-") as temp:
            base = Path(temp)
            zero = base / "zero"
            private_fixture(zero, 0)
            exit_code, body, _, parsed = self.observe(zero)
            self.assertEqual((exit_code, body["state"], parsed), (1, "HOLD", 0))
            self.assertEqual(body["gaps"][0]["next_step"], "select_explicit_folder_files")
            single = base / "single"
            private_fixture(single, 1)
            exit_code, body, _, parsed = self.observe(single, identity="current.json", strict=False)
            self.assertEqual((exit_code, body["state"], body["identity_state"]), (0, "OBSERVED", "MATCH"))
            self.assertGreater(parsed, 0)
            self.assertEqual(len(body["files"]), 3)
