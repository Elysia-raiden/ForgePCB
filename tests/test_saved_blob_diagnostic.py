"""Offline native CLI regressions for the non-authoritative BLOB subitem."""
from base64 import b64encode
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase


ROOT = Path(__file__).resolve().parents[1]
KEY, OTHER = "a" * 64, "b" * 64
OBJ_ID = "synthetic-blob-reference"
SLOT = "blob_resources"


def row(kind, body, *, uid=None, ticket=1):
    head = {"type": kind, "ticket": ticket}
    if uid is not None:
        head["id"] = uid
    return (json.dumps(head, separators=(",", ":")) + "||"
            + json.dumps(body, separators=(",", ":")) + "|\n").encode("utf-8")


def doc(kind, uid):
    return row("DOCHEAD", {"docType": kind, "uuid": uid, "client": "synthetic"}, ticket=0)


def resource(payload, key=KEY, filename=""):
    encoded = b64encode(payload).decode("ascii")
    return row("BLOB", {"filename": filename, "content": "data:image/png;base64," + encoded}, uid=key)


def ref(key=KEY):
    return row("OBJ", {"content": "blob:" + key}, uid=OBJ_ID)


def page(uid, picture_rows, asset_rows=(), *, companion="BLOB"):
    return doc("SCH_PAGE", uid) + b"".join(picture_rows) + doc(companion, "BLOB") + b"".join(asset_rows)


class SavedBlobDiagnosticTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.entry, self.board, self.first, self.second = (
            root / name for name in ("project.eprj3", "layout.epcb2", "one.esch2", "two.esch2"))
        self.entry.write_text(json.dumps({"format": "folder", "name": "synthetic-blob-cut",
                                          "profile": {"pcbs": {"pcb": {}}, "sheets": {"p1": {}, "p2": {}}}}),
                              encoding="utf-8")
        self.board.write_bytes(doc("PCB", "pcb"))
        self.a = resource(b"synthetic-image-A")

    def examine(self, left, right, *, required=False):
        self.first.write_bytes(left)
        self.second.write_bytes(right)
        args = ["native-files", "inspect", "--entry", str(self.entry), "--pcb", str(self.board),
                "--page", str(self.first), "--page", str(self.second)]
        if required:
            args.extend(("--require", "saved-poses"))
        ran = subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", *args],
                             cwd=ROOT, capture_output=True, timeout=30)
        self.assertEqual((ran.returncode, ran.stderr), (1, b""), ran.stdout)
        report = json.loads(ran.stdout)
        self.assertEqual((report["state"], report["identity_state"]), ("HOLD", "UNBOUND"))
        self.assertEqual(report["supported_domains"], ["file_bytes"])
        self.assertEqual(report["gaps"][0]["reason"], "duplicate_document_uuid")
        if required:
            strict = report["strict"]
            self.assertEqual(strict["state"], "UNVERIFIED")
            self.assertEqual(strict["summary"]["first"]["reason"], "duplicate_document_uuid")
        else:
            self.assertNotIn("strict", report)
        gap, = [g for g in report["gaps"] if g["reason"] == "duplicate_document_uuid" and g["object_id"] == "BLOB"]
        self.assertEqual(gap["severity"], "BLOCKING")
        self.assertNotIn("section_byte_relation", gap)
        self.assertNotIn("BLOB", report["duplicate_document_counts"]["embedded_by_type"])
        return report, gap, ran.stdout

    def check_history(self, order, *, required):
        left = page("p1", (ref(),), (self.a,))
        right = page("p2", order, (self.a,))
        report, _, _ = self.examine(left, right, required=required)
        witness = report["duplicate_document_counts"][SLOT]
        self.assertEqual(witness["coverage"], "unverified")
        self.assertEqual(witness["fault_counts"], {"blob_reference_history_unverified": 1})
        self.assertEqual(witness["key_counts"], {"ambiguous": 2})
        old_reference, = [item for item in witness["rows"] if item["key"] == OTHER]
        self.assertEqual((old_reference["file"], old_reference["status"]), ("two.esch2", "ambiguous"))
        self.assertNotIn("resource_lines", old_reference)
        self.assertFalse(any(item["status"] == "missing" for item in witness["rows"]))
        return report

    def test_higher_ticket_meta_masks_old_obj_in_both_orders(self):
        obsolete = ref(OTHER)
        winner = row("META", {"title": "later record"}, uid=OBJ_ID, ticket=2)
        for required in (False, True):
            for order in ((obsolete, winner), (winner, obsolete)):
                with self.subTest(required=required, reversed=order[0] == winner):
                    self.check_history(order, required=required)

    def test_equal_ticket_cross_kind_conflict_cannot_supply_missing_evidence(self):
        obsolete = ref(OTHER)
        peer = row("META", {"title": "equal ticket"}, uid=OBJ_ID, ticket=1)
        for required in (False, True):
            with self.subTest(required=required):
                report = self.check_history((obsolete, peer), required=required)
                conflicts = sorted(g["location"] for g in report["gaps"] if g["reason"] == "conflicting_ticket")
                self.assertEqual(conflicts, ["two.esch2:2", "two.esch2:3"])

    def test_mixed_blob_and_device_uuid_remains_blocked_without_subitem(self):
        for required in (False, True):
            for reverse in (False, True):
                with self.subTest(required=required, reversed=reverse):
                    one = page("p1", (), companion="DEVICE") if reverse else page("p1", (ref(),), (self.a,))
                    two = page("p2", (ref(),), (self.a,)) if reverse else page("p2", (), companion="DEVICE")
                    report, gap, _ = self.examine(one, two, required=required)
                    self.assertEqual(gap["conflict_kind"], "different_document_type")
                    self.assertNotIn(SLOT, report["duplicate_document_counts"])

    def test_same_key_across_carriers_distinguishes_equal_and_different_payload(self):
        different = resource(b"synthetic-image-B")
        for required in (False, True):
            for left, right, expected in ((self.a, self.a, "same_payload"),
                                          (self.a, different, "ambiguous"),
                                          (different, self.a, "ambiguous")):
                with self.subTest(required=required, expected=expected, reversed=left == different):
                    report, gap, _ = self.examine(page("p1", (ref(),), (left,)), page("p2", (ref(),), (right,)),
                                                  required=required)
                    self.assertEqual(gap["conflict_kind"], "other_document_type")
                    witness = report["duplicate_document_counts"][SLOT]
                    self.assertEqual(witness["key_counts"], {expected: 1})
                    self.assertEqual({(r["file"], r["key"], r["status"]) for r in witness["rows"]},
                                     {("one.esch2", KEY, expected), ("two.esch2", KEY, expected)})
                    if expected == "ambiguous":
                        self.assertEqual({r["reason"] for r in witness["rows"]}, {"payload_disagreement"})

    def test_genuine_local_absence_not_filled_from_other_carrier(self):
        for required in (False, True):
            with self.subTest(required=required):
                report, _, _ = self.examine(page("p1", (ref(),), (self.a,)),
                                             page("p2", (ref(),), (resource(b"other", key=OTHER),)),
                                             required=required)
                witness = report["duplicate_document_counts"][SLOT]
                self.assertEqual(witness["key_counts"], {"missing": 1, "extra": 1})
                missing, = [r for r in witness["rows"] if r["status"] == "missing"]
                self.assertEqual((missing["file"], missing["key"], missing["reference_lines"]),
                                 ("two.esch2", KEY, [2]))
                self.assertNotIn("resource_lines", missing)

    def test_large_inline_payload_and_filename_are_not_echoed(self):
        canary = b"synthetic-private-bytes-for-redaction"
        large = resource(canary * 6300, filename="never-echo-blob-filename")
        encoded_canary = b64encode(canary)
        for required in (False, True):
            with self.subTest(required=required):
                def outputs(data):
                    return self.examine(page("p1", (ref(),), (data,)), page("p2", (ref(),), (data,)),
                                        required=required)
                _, _, small = outputs(self.a)
                report, _, big = outputs(large)
                self.assertLess(abs(len(big) - len(small)), 128)
                for forbidden in (canary, encoded_canary, b"never-echo-blob-filename", b"data:image/png;base64,"):
                    self.assertNotIn(forbidden, big)
                witness = report["duplicate_document_counts"][SLOT]
                self.assertEqual(witness["key_counts"], {"same_payload": 1})
                self.assertNotIn(OBJ_ID, json.dumps(witness))
