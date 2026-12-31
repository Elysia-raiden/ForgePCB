"""Assembly material in the existing member-held offline consumer (synthetic archives)."""
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import assembly_cut as cut, assembly_disk_source as disk, assembly_dual_archive as dual
from forgepcb import assembly_dual_disk as entry, assembly_material as material
from test_assembly_dual_archive import _log, _wire
from test_assembly_material import archive, UID, REF, UNSET
from test_assembly_workbook import MISSING


@unittest.skipUnless(os.name == "nt", "member-held delivery requires Windows")
class MaterialDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.scope = Path(self.temp.name).resolve()

    def stage(self, first, second):
        a, b = (dual.ArchiveWindow(x.held, x.registration, x.files, x.artifacts, x.journal)
                for x in (first, second))
        trace = _wire(_log(a, b))
        sequence = dual.HeldArchiveSequence(sha256(trace).hexdigest(), a.held.session, b.held.session)
        paths = tuple((key, f"original-{i}.bin") for i, key in enumerate(a.artifacts))
        operands = []
        for n, obj in (("first", a), ("second", b)):
            root = self.scope / n
            files = {"saved/"+name: data for name, data in obj.files.items()}
            files.update({"artifacts/"+path: obj.artifacts[role] for role, path in paths})
            files.update({"retained-journal.json": obj.journal, "source-capture.log": trace})
            for path, data in files.items():
                dst = root/path
                dst.parent.mkdir(parents=True, exist_ok=True)
                with dst.open("xb") as store:
                    store.write(data)
            stamp = cut.Stamp("source-capture.log", len(trace), sequence.trace_sha256)
            operands.append(entry.RecoveryWindow(root, obj.held, obj.registration, (stamp,)))
        return sequence, tuple(operands), paths

    def pair(self):
        first = archive("material-first", sch_value="5.6k\u03a9", pcb_value="3.3k\u03a9",
                        bom_value="3.3k\u03a9", sch_supplier="C22978", pcb_supplier="C22978",
                        bom_supplier="C22978")
        second = archive("material-second", sch_value="6.8k\u03a9", pcb_value="6.8k\u03a9",
                         bom_value="6.8k\u03a9", sch_supplier="C22978", pcb_supplier="", bom_supplier="")
        return first, second

    def deliver(self, staged, sink):
        seq, sides, paths = staged
        result = entry.deliver_offline_recovery_windows(seq, *sides, artifact_files=paths,
                                                        sink=sink, controlled_offline=True)
        return result

    def test_value_and_empty_supplier_reach_existing_text_delivery_with_original_sources(self):
        first, second = self.pair()
        staged = self.stage(first, second)
        sink = StringIO()
        result = self.deliver(staged, sink)
        wire = json.loads(sink.getvalue())
        self.assertEqual(wire, json.loads(json.dumps(result)))
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertFalse(result["same_source"])
        for key in ("authorizes_write", "authorizes_release", "engineering_approval", "live_grant"):
            self.assertIs(wire[key], False)
        report = wire["material_report"]["comparison"]
        self.assertEqual(report["procurement_identity"], "UNVERIFIED")
        self.assertEqual(report["physical_identity"], "UNVERIFIED")
        for key in ("authorizes_write", "authorizes_release", "engineering_approval", "live_grant"):
            self.assertIs(report[key], False)
        records = {(x["field"], tuple(x["sides"])): x for x in report["conflict_lifecycle"]}
        for side in ("pcb", "bom"):
            value = records[("Value", ("schematic", side))]
            self.assertEqual((value["uid"], value["baseline_ref"], value["current_ref"]), (UID, REF, REF))
            self.assertEqual(value["lifecycle"], "LITERAL_CONFLICT_RESOLVED")
            self.assertEqual(value["baseline"]["schematic"]["value"], "5.6k\u03a9")
            self.assertEqual(value["baseline"][side]["value"], "3.3k\u03a9")
            self.assertEqual(value["current"][side]["value"], "6.8k\u03a9")
            part = records[("Supplier Part", ("schematic", side))]
            self.assertEqual(part["lifecycle"], "NEW_CONFLICT_AGAINST_KNOWN_BASELINE")
            self.assertEqual(part["current"]["schematic"]["value"], "C22978")
            self.assertEqual((part["current"][side]["state"], part["current"][side]["value"]), ("EMPTY", ""))
            if side == "bom":
                self.assertEqual(part["current"][side]["cell"], "I2")
        sources = wire["material_report"]["source_windows"]
        self.assertNotEqual(sources[0]["journal_sha256"], sources[1]["journal_sha256"])
        self.assertEqual(sources[0]["saved_snapshot_sha256"], sources[1]["saved_snapshot_sha256"])
        for role, source, original in zip(("FIRST", "SECOND"), sources, (first, second), strict=True):
            self.assertEqual((source["role"], source["session"]), (role, original.held.session))
            self.assertEqual([r["page"] for r in source["pages"]], list(original.held.page_order))
            self.assertGreater(len(source["pages"]), 1)
            for page in source["pages"]:
                self.assertEqual(page["page_sha256"], sha256(original.artifacts["PAGE:"+page["page"]]).hexdigest())
                self.assertEqual(page["schematic_sha256"], sha256(original.artifacts["PAGE_SCH:"+page["page"]]).hexdigest())
        self.assertNotEqual(sources[0]["pages"][1]["schematic_sha256"], sources[1]["pages"][1]["schematic_sha256"])
        # The existing unlocked comparison has not been silently given a new wire contract.
        seq, sides, paths = staged
        ordinary = entry.compare_offline_recovery_windows(seq, *sides, artifact_files=paths, controlled_offline=True)
        self.assertNotIn("material_report", ordinary)

    def test_borrowed_bom_or_other_page_rejected_before_any_sink_output(self):
        first, second = self.pair()
        seq, sides, paths = self.stage(first, second)
        for role in ("BOM", "PAGE_SCH:"+second.held.page_order[1]):
            with self.subTest(role=role):
                target = sides[1].root/"artifacts"/dict(paths)[role]
                self.assertNotEqual(first.artifacts[role], second.artifacts[role])
                target.write_bytes(first.artifacts[role])
                sink = StringIO()
                try:
                    with self.assertRaises(disk.DiskSourceError):
                        self.deliver((seq, sides, paths), sink)
                    self.assertEqual(sink.getvalue(), "")
                finally:
                    target.write_bytes(second.artifacts[role])

    def test_absent_observation_remains_unverified_and_old_conflict_not_cleared(self):
        first = archive("lost-first", sch_supplier="C22978", pcb_supplier="", bom_supplier="")
        second = archive("lost-second", sch_supplier=UNSET, pcb_supplier="", bom_supplier=MISSING)
        sink = StringIO()
        self.deliver(self.stage(first, second), sink)
        report = json.loads(sink.getvalue())["material_report"]["comparison"]
        hits = [x for x in report["conflict_lifecycle"] if x["field"] == "Supplier Part"
                and tuple(x["sides"]) == ("schematic", "bom")]
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["lifecycle"], "PRIOR_CONFLICT_NOW_UNVERIFIED")
        self.assertEqual(hit["baseline"]["schematic"]["value"], "C22978")
        self.assertEqual(hit["baseline"]["bom"]["state"], "EMPTY")
        self.assertEqual(hit["current"]["schematic"]["state"], "ABSENT")
        self.assertEqual(hit["current"]["bom"]["state"], "MISSING_CELL")
        self.assertEqual(report["procurement_identity"], "UNVERIFIED")

    def test_material_rejection_never_delivers_old_report_as_success(self):
        staged = self.stage(*self.pair())
        sink = StringIO()
        with patch.object(material, "compare_material_windows", side_effect=material.MaterialMismatch("fixture rejection")):
            with self.assertRaises(material.MaterialMismatch):
                self.deliver(staged, sink)
        self.assertEqual(sink.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
