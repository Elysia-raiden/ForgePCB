"""Original native duplicate diagnostics: no intake or path-read expansion."""
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import native_files as native, native_file_strict as strict
from test_a22_native_files_entry import NativeFilesFixture
import test_jlc_adapter as authored


def library(kind, uid, payload, *, newline="\r\n"):
    return (authored.doc(kind, uid) + authored.row("META", "local-meta", payload)).replace("\r\n", newline)


class NativeDuplicateDiagnosticsTests(unittest.TestCase):
    def fixture(self):
        return NativeFilesFixture(Path(self.enterContext(TemporaryDirectory())) / "saved")

    @staticmethod
    def append(path, fragment):
        path.write_bytes(path.read_bytes() + fragment.encode())

    def test_complete_library_blocks_report_exact_raw_bytes_without_outputting_content(self):
        f = self.fixture()
        a, b = f.files.pages
        secret = "unpublished synthetic payload"
        one = {"attributes":{"Description":secret}}
        original = library("DEVICE","shared-device",one)
        first = library("FOOTPRINT","shared-land",one)
        glyph = library("SYMBOL","shared-symbol",{"points":[1,2,3], "comment":secret})
        self.append(f.files.pcb, original + first + glyph)
        self.append(a, original + first.replace("\r\n","\n")
                    + library("SYMBOL","shared-symbol",{"comment":secret,"points":[1,2,3]}))
        self.append(b, library("DEVICE","shared-device",{"attributes":{"Description":"other"}}))
        out = native.inspect(f.files).record()
        self.assertEqual(out["state"],"HOLD")
        gaps = [row for row in out["gaps"] if row["reason"] == "duplicate_document_uuid"]
        self.assertEqual([g["section_byte_relation"] for g in gaps],
                         ["IDENTICAL","DIFFERENT","DIFFERENT","DIFFERENT"])
        self.assertTrue(all(g["conflict_kind"] == "shared_embedded_library" for g in gaps))
        counts = out["duplicate_document_counts"]
        self.assertEqual((counts["total"],counts["omitted"]), (4,0))
        self.assertEqual(counts["by_kind"],{"shared_embedded_library":4})
        self.assertEqual(counts["groups_by_kind"],{"shared_embedded_library":3})
        self.assertEqual(counts["embedded_by_type"],{
            "DEVICE":{"total":2,"identical":1,"different":1,"not_compared":0},
            "FOOTPRINT":{"total":1,"identical":0,"different":1,"not_compared":0},
            "SYMBOL":{"total":1,"identical":0,"different":1,"not_compared":0},
        })
        self.assertNotIn(secret,json.dumps(out))
        projected = strict.record(native.inspect(f.files), required=("dual-netlist",))
        selected = projected["strict"]["summary"]["first"]
        self.assertEqual({key:selected[key] for key in ("reason","sources","conflict_kind","section_byte_relation")},
                         {key:gaps[0][key] for key in ("reason","sources","conflict_kind","section_byte_relation")})

    def test_unseen_truncated_section_not_compared_and_capture_reads_do_not_increase(self):
        f = self.fixture()
        a, b = f.files.pages
        block = library("DEVICE","shared-device",{"attributes":{"Description":"fixture"}})
        self.append(f.files.pcb,block)
        self.append(a,block)
        self.append(b,block + '{"type":"ATTR","id":"partial","ticket":4}||{"parentId":\n'
                    + library("DEVICE","unreached",{}))
        actual = native._selected_bytes
        def captured(root, name, *args, **kwargs):
            reads[name] += 1
            return actual(root,name,*args,**kwargs)
        reads = Counter()
        with patch.object(native,"_selected_bytes",side_effect=captured):
            out = native.inspect(f.files).record()
        # Existing admission performs capture plus its payload close fence.
        self.assertEqual(reads,Counter({p.name:2 for p in (f.files.entry,f.files.pcb,*f.files.pages)}))
        self.assertEqual(out["state"],"HOLD")
        counts = out["duplicate_document_counts"]["embedded_by_type"]
        self.assertEqual(counts["DEVICE"],{"total":2,"identical":1,"different":0,"not_compared":1})
        self.assertNotIn("unreached",json.dumps(out))

    def test_pre_cap_group_witness_preserves_true_non_anchor_primary_conflict(self):
        f = self.fixture()
        a, b = f.files.pages
        repeated = "".join(library("DEVICE",f"shared-{n:02}",{}) for n in range(41))
        self.append(f.files.pcb, repeated + library("DEVICE","p",{}))
        a.write_bytes(repeated.encode() + a.read_bytes())
        original = b.read_bytes()
        self.assertEqual(original.count(b'"uuid": "added"'),1)
        b.write_bytes(original.replace(b'"uuid": "added"',b'"uuid": "p"',1))
        out = native.inspect(f.files).record()
        self.assertEqual(out["state"],"HOLD")
        self.assertEqual(out["gaps"][0]["object_id"],"shared-00")
        pairs = [row for row in out["gaps"] if row["reason"] == "duplicate_document_uuid"]
        self.assertEqual(len(pairs),40)
        counts = out["duplicate_document_counts"]
        self.assertEqual((counts["total"],counts["omitted"]),(43,3))
        self.assertEqual(counts["by_kind"],{"shared_embedded_library":41,"different_document_type":2})
        self.assertEqual(counts["groups_by_kind"],{
            "shared_embedded_library":41,"different_document_type":1,"primary_document":1,
        })
        first = counts["first_by_kind"]["primary_document"]
        self.assertEqual([(r["file"],r["line"],r["document_type"],r["object_id"]) for r in first],
                         [(a.name,83,"SCH_PAGE","p"),(b.name,1,"SCH_PAGE","p")])
        self.assertEqual(out["native_gap_counts"]["blocking_omitted"],
                         out["native_gap_counts"]["blocking_total"]-40)

    def test_utf16_retains_original_section_endings_and_no_conflict_additions(self):
        f = self.fixture()
        a, _ = f.files.pages
        empty = native.inspect(f.files).record()
        self.assertNotIn("duplicate_document_counts",empty)
        self.assertTrue(all("conflict_kind" not in gap and "section_byte_relation" not in gap
                            for gap in empty["gaps"]))
        fragment = library("DEVICE","wide-encoding",{"attributes":{"Description":"合成"}})
        for path in (a,f.files.pcb):
            path.write_bytes((path.read_bytes().decode("utf-8") + fragment).encode("utf-16"))
        conflict = native.inspect(f.files).record()["gaps"][0]
        self.assertEqual((conflict["reason"],conflict["section_byte_relation"]),
                         ("duplicate_document_uuid","IDENTICAL"))
        saved = a.read_bytes().decode("utf-16")
        a.write_bytes(saved.replace(fragment,fragment.replace("\r\n","\n")).encode("utf-16"))
        conflict = native.inspect(f.files).record()["gaps"][0]
        self.assertEqual(conflict["section_byte_relation"],"DIFFERENT")
