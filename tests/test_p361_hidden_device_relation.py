"""P361: bounded original DEVICE pair relation, never an ownership verdict."""
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files as native


def record(kind, body, key=None):
    h = {"type": kind}
    if key is not None:
        h.update(id=key, ticket=2)
    return json.dumps(h) + "||" + json.dumps(body) + "|\n"


def head(kind, uid):
    return record("DOCHEAD", {"docType": kind, "uuid": uid, "client": "synthetic"})


def device(uid, marker):
    return head("DEVICE", uid) + record("META", {"title": marker, "attributes": {}}, "META")


def natural_page(suffix, target):
    return (head("SCH_PAGE", "sheet-" + suffix)
            + record("COMPONENT", {"x": 2, "y": 3, "attrs": {}}, "local")
            + record("ATTR", {"parentId": "local", "key": "Device", "value": target}, "attr"))


def fixture(root, *, three=False, broken=False):
    fs = native.NativeFileSet(root / "entry.eprj3", (root / "a.esch2", root / "b.esch2"), root / "board.epcb2")
    entry = dict(name="P361 independent synthetic", format="folder",
                 profile=dict(pcbs={"board": {}}, sheets={"sheet-a": {}, "sheet-b": {}}))
    fs.entry.write_bytes(json.dumps(entry).encode())
    prefix = "".join(device(f"a-padding-{i:02}", "private-padding") for i in range(43))
    alpha, beta = "z-one", "z-two"
    a = natural_page("a", alpha) + prefix + device(alpha, "private-one") + device(beta, "private-a")
    b = natural_page("b", beta) + (prefix + device(alpha, "private-one") if three else "")
    board = (head("PCB", "board") + ("" if three else prefix)
             + device(alpha, "private-third" if three else "private-one") + device(beta, "private-b"))
    if broken:
        board += '{"type":"META","id":"broken","ticket":500}||{"title":\n'
    for path, content in zip((*fs.pages, fs.pcb), (a, b, board), strict=True):
        path.write_bytes(content.encode())
    return fs


class HiddenPairRelationTests(TestCase):
    def test_existing_two_pairs_and_original_read_bounds(self):
        with TemporaryDirectory() as tmp:
            fs = fixture(Path(tmp))
            paths = (fs.entry, *fs.pages, fs.pcb)
            original = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
            reads, pages, sections = Counter(), Counter(), Counter()
            read, pristine, split = native._selected_bytes, native._pristine_page, native._original_sections

            def observed_read(root, key, *args, **kwargs):
                reads[key] += 1
                return read(root, key, *args, **kwargs)

            def observed_page(artifact, *args, **kwargs):
                pages[artifact.location] += 1
                return pristine(artifact, *args, **kwargs)

            def observed_section(artifact, *args, **kwargs):
                sections[artifact.location] += 1
                return split(artifact, *args, **kwargs)

            with (patch.object(native, "_selected_bytes", side_effect=observed_read),
                  patch.object(native, "_pristine_page", side_effect=observed_page),
                  patch.object(native, "_original_sections", side_effect=observed_section)):
                report = native.inspect(fs).record()
            self.assertEqual((report["state"], report["identity_state"]), ("HOLD", "UNBOUND"))
            hidden = report["hidden_device_references"]
            self.assertEqual({i["object_id"]: i["section_byte_relation"] for i in hidden["items"]},
                             {"z-one": "IDENTICAL", "z-two": "DIFFERENT"})
            self.assertEqual(reads, Counter({p.name: 2 for p in paths}))
            self.assertEqual(pages, Counter({"a.esch2": 1, "b.esch2": 1}))
            self.assertEqual(sections, Counter({"a.esch2": 1, "board.epcb2": 1}))
            self.assertEqual(original, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths})
            self.assertTrue(all(i["device_reference"]["selected_library"] is None for i in hidden["items"]))

    def test_identical_pair_does_not_prove_three_candidates(self):
        with TemporaryDirectory() as tmp:
            fs = fixture(Path(tmp), three=True)
            report = native.inspect(fs).record()
            items = {i["object_id"]: i for i in report["hidden_device_references"]["items"]}
            self.assertEqual(items["z-one"]["device_reference"]["candidate_total"], 3)
            self.assertNotIn("section_byte_relation", items["z-one"])
            self.assertEqual(items["z-two"]["section_byte_relation"], "DIFFERENT")
            self.assertEqual(report["state"], "HOLD")

    def test_incomplete_section_is_not_a_relation(self):
        with TemporaryDirectory() as tmp:
            fs = fixture(Path(tmp), broken=True)
            report = native.inspect(fs).record()
            items = report["hidden_device_references"]["items"]
            self.assertEqual([i["object_id"] for i in items], ["z-one", "z-two"])
            self.assertTrue(all("section_byte_relation" not in i for i in items))
            self.assertEqual(report["state"], "HOLD")
