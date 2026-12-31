"""Ordinary saved-BLOB diagnostic: narrow local observations, no image consumer."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import test_saved_blob_diagnostic as support


ROOT = Path(__file__).resolve().parents[1]
EQUAL, DIFF, HIST, MEDIA = (c * 64 for c in "abcd")
PAYLOAD = b"literal-P312-not-an-image"
OTHER = b"literal-P312-different-raw"
CANARY = "p312-private-filename"


def resource(key, value=PAYLOAD, *, media="image/png", ticket=1, invalid=False):
    encoded = "!!!" if invalid else base64.b64encode(value).decode("ascii")
    return support.row("BLOB", {"filename": CANARY, "content": "data:" + media + ";base64," + encoded},
                       uid=key, ticket=ticket)


def ref(key, owner):
    return support.row("OBJ", {"content": "blob:" + key}, uid=owner)


def history(key):
    return (ref(key, "historic"), support.row("META", {"title": "toy"}, uid="historic", ticket=2))


def page(uid, refs, assets, *, companion="BLOB"):
    return support.page(uid, refs, assets, companion=companion)


class SavedBlobLocalObservationTests(unittest.TestCase):
    def examine(self, left, right):
        # Each case owns exactly its four literal files; no strict or additional sources.
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            entry, board, one, two = [root / n for n in
                                     ("project.eprj3", "layout.epcb2", "one.esch2", "two.esch2")]
            entry.write_bytes(json.dumps({"format": "folder", "name": "p312-toy",
                                          "profile": {"pcbs": {"pcb": {}}, "sheets": {"p1": {}, "p2": {}}}}).encode())
            board.write_bytes(support.doc("PCB", "pcb"))
            one.write_bytes(left)
            two.write_bytes(right)
            originals = {p: p.read_bytes() for p in (entry, board, one, two)}
            ran = subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "forgepcb",
                                  "native-files", "inspect", "--entry", str(entry), "--pcb", str(board),
                                  "--page", str(one), "--page", str(two)], cwd=ROOT,
                                 stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            self.assertEqual((ran.returncode, ran.stderr), (1, b""))
            self.assertEqual(originals, {p: p.read_bytes() for p in originals})
            report = json.loads(ran.stdout)
            self.assertEqual((report["state"], report["identity_state"]), ("HOLD", "UNBOUND"))
            self.assertEqual(report["gaps"][0]["reason"], "duplicate_document_uuid")
            self.assertEqual(report["supported_domains"], ["file_bytes"])
            self.assertNotIn("strict", report)
            for value in (CANARY.encode(), PAYLOAD, OTHER, base64.b64encode(PAYLOAD),
                          base64.b64encode(OTHER), b"data:image/",
                          hashlib.sha256(PAYLOAD).hexdigest().encode(), hashlib.sha256(OTHER).hexdigest().encode()):
                self.assertNotIn(value, ran.stdout)
            return report["duplicate_document_counts"].get("blob_resources")

    def assert_no_local(self, witness):
        self.assertTrue(witness is None or all("observed_resource_row" not in r and
                                              "observed_payload_bytes_differ" not in r for r in witness["rows"]))

    def test_mixed_separate_history_keeps_original_hold(self):
        witness = self.examine(page("p1", (ref(EQUAL, "e"), ref(DIFF, "d")),
                                   (resource(EQUAL), resource(DIFF))),
                               page("p2", (ref(EQUAL, "e"), ref(DIFF, "d"), *history(HIST)),
                                    (resource(EQUAL), resource(DIFF, OTHER))))
        self.assertEqual(witness["coverage"], "unverified")
        self.assertEqual(witness["fault_counts"], {"blob_reference_history_unverified": 1})
        self.assertEqual(witness["key_counts"], {"ambiguous": 3})
        self.assertEqual(witness["rows_omitted"], 0)
        self.assertEqual(len(witness["rows"]), 5)
        for r in witness["rows"]:
            self.assertEqual((r["status"], r["reason"]), ("ambiguous", "carrier_scope_unverified"))
            if r["key"] == HIST:
                self.assertNotIn("observed_resource_row", r)
                self.assertNotIn("observed_payload_bytes_differ", r)
            else:
                self.assertEqual(r["observed_resource_row"], r["resource_lines"][0])
                if r["key"] == DIFF:
                    self.assertIs(r["observed_payload_bytes_differ"], True)
                else:
                    self.assertNotIn("observed_payload_bytes_differ", r)

    def test_media_difference_is_not_payload_difference(self):
        witness = self.examine(page("p1", (ref(MEDIA, "m"),), (resource(MEDIA),)),
                               page("p2", (ref(MEDIA, "m"), *history(HIST)),
                                    (resource(MEDIA, media="image/jpeg"),)))
        observed = [r for r in witness["rows"] if r["key"] == MEDIA]
        self.assertEqual(len(observed), 2)
        for r in observed:
            self.assertEqual(r["observed_resource_row"], r["resource_lines"][0])
            self.assertNotIn("observed_payload_bytes_differ", r)

    def test_same_key_history_is_not_local_observation(self):
        witness = self.examine(page("p1", (ref(HIST, "h"),), (resource(HIST),)),
                               page("p2", history(HIST), (resource(HIST, OTHER),)))
        self.assert_no_local(witness)

    def test_duplicate_local_resource_is_not_local_observation(self):
        witness = self.examine(page("p1", (ref(EQUAL, "e"),),
                                   (resource(EQUAL), resource(EQUAL, OTHER, ticket=2))),
                               page("p2", (ref(EQUAL, "e"), *history(HIST)), (resource(EQUAL),)))
        self.assert_no_local(witness)

    def test_clean_old_result_has_no_extra_field(self):
        witness = self.examine(page("p1", (ref(DIFF, "d"),), (resource(DIFF),)),
                               page("p2", (ref(DIFF, "d"),), (resource(DIFF, OTHER),)))
        self.assertEqual(witness["coverage"], "observed")
        self.assertEqual(witness["key_counts"], {"ambiguous": 1})
        self.assert_no_local(witness)

    def test_invalid_resource_is_not_local_observation(self):
        witness = self.examine(page("p1", (ref(EQUAL, "e"),), (resource(EQUAL),)),
                               page("p2", (ref(EQUAL, "e"), *history(HIST)), (resource(EQUAL, invalid=True),)))
        self.assert_no_local(witness)

    def test_cross_role_has_no_blob_subitem(self):
        witness = self.examine(page("p1", (ref(EQUAL, "e"),), (resource(EQUAL),)),
                               page("p2", (), (), companion="DEVICE"))
        self.assertIsNone(witness)
