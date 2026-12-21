"""The existing positions CLI pages a replaced UID without unstable ties."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


class StablePositionPagesTests(unittest.TestCase):
    def test_same_ref_replacement_order_survives_hash_seed_and_input_order(self):
        header = "Designator\tMid X\tMid Y\tLayer\tRotation\n"
        retained = ("a70-uid-protected", "Z1\t5mm\t6mm\tB\t135")
        before = (("a70-uid-old", "U1\t1mm\t2mm\tT\t0"),
                  ("a70-uid-move", "U2\t3mm\t4mm\tB\t-90"), retained)
        after = (("a70-uid-new", "U1\t7mm\t8mm\tT\t180"),
                 ("a70-uid-move", "U2\t3mm\t5mm\tB\t270"), retained)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for reverse, seed in ((False, "0"), (True, "1")):
                with self.subTest(reverse=reverse, hash_seed=seed):
                    paths, manifests = [], []
                    for label, rows in (("before", before), ("after", after)):
                        order = rows[::-1] if reverse else rows
                        table = root / (label + ".tsv")
                        table.write_text(header + "\n".join(row for _, row in order) + "\n", encoding="utf-8")
                        paths.append(str(table))
                        components = {
                            uid: {"props": {"Unique ID": uid, "Designator": row.split("\t")[0]},
                                  "pinInfoMap": {"01": {"number": "01", "net": "N"}}}
                            for uid, row in order
                        }
                        doc = {"projectId": "public-synthetic-A70", "version": "2.0.0", "components": components}
                        manifest = root / (label + ".json")
                        manifest.write_text(json.dumps({"ok": True, "value": {"sch": doc, "pcb": doc}}), encoding="utf-8")
                        manifests.append(str(manifest))

                    def read(*flags):
                        result = subprocess.run([sys.executable, "-B", "-m", "forgepcb", "positions",
                                                 *paths, *flags], env=dict(os.environ, PYTHONHASHSEED=seed),
                                                capture_output=True, check=True)
                        return json.loads(result.stdout)

                    uid = ["--nets", *manifests]
                    report = read(*uid)
                    pages = [read(*uid, "--limit", "1", "--offset", str(i)) for i in range(4)]
                    self.assertEqual([p["count"] for p in pages], [3] * 4)
                    self.assertEqual([p["offset"] for p in pages], list(range(4)))
                    self.assertEqual(pages[-1]["changes"], [])
                    self.assertEqual([x for p in pages for x in p["changes"]], report["changes"])
                    self.assertEqual(report["identity"], "Unique ID")
                    self.assertEqual([((r["after"] or r["before"])["ref"], r["fields"])
                                      for r in report["changes"]],
                                     [("U1", ["added"]), ("U1", ["removed"]), ("U2", ["y_nm"])])
                    self.assertEqual(read()["identity"], "Designator")
                    self.assertEqual([r["fields"] for r in read()["changes"]],
                                     [["x_nm", "y_nm", "rotation_mdeg"], ["y_nm"]])
