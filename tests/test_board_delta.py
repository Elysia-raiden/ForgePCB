"""Real static adapter projections, explicit independent native stack and outline variants."""
from dataclasses import replace
import json
import unittest

from forgepcb import adapters, board_delta, jlc_adapter

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


STACK = ((1, "TOP", 0, 0.35), (16, "SIGNAL", 1, 0.16), (17, "PLANE", 2, 0.28), (2, "BOTTOM", 3, 0.35))
RECT = ["R", 0, 80, 100, 80, 0, 0]
REVERSED = [100, 0, "L", 100, 80, 0, 80, 0, 0, 100, 0]


def capture(*, stack=STACK, path=RECT, version="pre", pcb_id="board-id", body_extra="", composite=False,
            frame=native.FRAME, order=None, project=native.PROJECT):
    entry, _, sheet = native.files()
    if pcb_id != "board-id":
        obj = json.loads(entry.text())
        obj["profile"]["pcbs"] = {pcb_id: {}}
        entry = jlc_adapter.artifact(native.encode(obj).encode(), location=entry.location)
    header = native.doc("PCB", pcb_id)
    rows = native.row("LAYER", ["LAYER", 11], dict(layerType="OUTLINE", use=True, layerId=11))
    for i in (range(len(stack)) if order is None else order):
        uid, role, pos, size = stack[i]
        rows += native.row("LAYER", ["LAYER", uid], dict(layerType=role, use=True, layerId=uid), 2)
        if pos is not None:
            phys = dict(zIndex=pos)
            if size is not None:
                phys["thickness"] = size
            rows += native.row("LAYER_PHYS", ["LAYER_PHYS", uid], phys, 3)
    rows += native.row("POLY", "original-edge", dict(layerId=11, polyType="BOARD_OUTLINE", path=path), 4)
    bottom, = [uid for uid, role, _, _ in stack if role == "BOTTOM"]
    rows += native.row("COMPONENT", "component-key", dict(x=12.5, y=-5, angle=90, layerId=bottom,
                                                          attrs={"Unique ID":"stable-placement"}), 5)
    saved = header+rows+body_extra
    if composite:
        saved = (native.doc("DEVICE", "embedded-not-pcb")
                 + native.row("META", "META", dict(title="light", attributes={"Name": "display"}))+saved)
    original = jlc_adapter.artifact(saved.encode("utf-16"), location="Document without a file suffix: 板")
    group = (entry, original, sheet)
    pin = jlc_adapter.Binding(project, version, "4.1.128", tuple((a.location, a.sha256) for a in group), frame)
    adapter = jlc_adapter.CompositeJLC if composite else jlc_adapter.StaticJLC
    observation = adapters.read(adapter(pin, group[1:]), entry, jlc_adapter.GEOMETRY,
                                project_id=project, revision=version)
    return observation, original


class BoardDeltaTests(unittest.TestCase):
    def compare(self, before, after):
        a, old = before
        b, new = after
        original = old.raw, new.raw, old.sha256, new.sha256
        result = board_delta.compare(a, b)
        self.assertEqual((old.raw, new.raw, old.sha256, new.sha256), original)
        self.assertIn("impedance_and_manufacturing", result["unverified"])
        self.assertIn("write_authority", result["unverified"])
        self.assertNotIn(result["status"], ("PASS", "AUTHORIZED"))
        return result

    def test_real_adapter_renumber_zindex_reorder_cycle_reverse_and_composite_are_not_physical_changes(self):
        before = capture()
        renumbered = ((101, "TOP", -20, 0.35), (120, "SIGNAL", 9, 0.16),
                      (122, "PLANE", 41, 0.28), (129, "BOTTOM", 52, 0.35))
        after = capture(stack=renumbered, path=REVERSED, version="post", composite=True, order=(3,1,0,2),
                        frame=replace(native.FRAME, observed_face="front"))
        self.assertEqual((before[0].status, after[0].status), ("READ", "READ"))
        self.assertNotEqual(before[0].outline.outer_nm, after[0].outline.outer_nm)
        self.assertNotEqual(before[1].sha256, after[1].sha256)
        result = self.compare(before, after)
        self.assertEqual((result["status"], result["stack"]["status"], result["outline"]["status"]),
                         ("MATCH", "MATCH", "MATCH"))
        self.assertTrue(result["stack"]["native_layer_labels_changed"])
        self.assertEqual((result["stack"]["numeric_status"], result["stack"]["physical_order_status"]),
                         ("MATCH", "MATCH"))
        self.assertFalse(result["stack"]["changes"])
        self.assertEqual([r["thickness_nm"] for r in result["stack"]["before"]], [35000, 16000, 28000, 35000])
        self.assertEqual(result["outline"]["before"]["outline_nm"], result["outline"]["after"]["outline_nm"])
        for side, original in (("before", before[1]), ("after", after[1])):
            source = result["outline"][side]["source"]
            locator = source["locator"]
            self.assertEqual(locator.rsplit(":", 1)[0], original.location)
            line = original.text().splitlines()[int(locator.rsplit(":", 1)[1])-1]
            self.assertEqual(json.loads(line.split("||")[0])["id"], "original-edge")
            for row in result["stack"][side]:
                for name, kind in (("layer_source", "LAYER"), ("physical_source", "LAYER_PHYS")):
                    at = row[name]["locator"]
                    data = original.text().splitlines()[int(at.rsplit(":", 1)[1])-1]
                    self.assertEqual(json.loads(json.loads(data.split("||")[0])["id"]), [kind, int(row["native_layer"])])
            self.assertIn(original.sha256, result["captures"][side]["related_sha256"])

    def test_renumbering_can_reuse_old_ids_in_distinguishable_physical_slots(self):
        renumbered = ((2, "TOP", 0, 0.35), (17, "SIGNAL", 1, 0.16),
                      (16, "PLANE", 2, 0.28), (1, "BOTTOM", 3, 0.35))
        result = self.compare(capture(), capture(stack=renumbered, version="after"))
        self.assertEqual((result["status"], result["stack"]["status"]), ("MATCH", "MATCH"))
        self.assertTrue(result["stack"]["native_layer_labels_changed"])

    def test_physical_order_role_swap_alone_is_changed_despite_same_thickness_and_count(self):
        old = tuple((uid, role, pos, 0.35) for uid, role, pos, _ in STACK)
        swapped = tuple((uid, role, {1:2, 2:1}.get(pos, pos), size) for uid, role, pos, size in old)
        result = self.compare(capture(stack=old), capture(stack=swapped, version="post"))
        self.assertEqual((result["status"], result["outline"]["status"]), ("CHANGED", "MATCH"))
        self.assertEqual((result["stack"]["numeric_status"], result["stack"]["physical_order_status"]),
                         ("CHANGED", "CHANGED"))
        self.assertEqual([(r["physical_index"], r["fields"], r["before"]["role"], r["after"]["role"])
                          for r in result["stack"]["changes"]],
                         [(1, ["role"], "SIGNAL", "PLANE"), (2, ["role"], "PLANE", "SIGNAL")])

    def test_actual_thickness_and_outline_changes_are_separate_on_same_label(self):
        thickness = (STACK[0], (16,"SIGNAL",1,0.17), *STACK[2:])
        before = capture()
        thick = self.compare(before, capture(stack=thickness))
        self.assertEqual((thick["stack"]["status"], thick["outline"]["status"]), ("CHANGED", "MATCH"))
        self.assertEqual((thick["stack"]["numeric_status"], thick["stack"]["physical_order_status"]),
                         ("CHANGED", "UNKNOWN"))
        change, = thick["stack"]["changes"]
        self.assertEqual((change["fields"], change["before"]["thickness_nm"], change["after"]["thickness_nm"]),
                         (["thickness_nm"], 16000, 17000))
        resized = self.compare(before, capture(path=["R",0,80,101,80,0,0], version="post"))
        self.assertEqual((resized["stack"]["status"], resized["outline"]["status"]), ("MATCH", "CHANGED"))
        changed = self.compare(before, capture(path=["R",0,80,101,80,0,0], stack=thickness, version="post"))
        self.assertEqual((changed["stack"]["status"], changed["outline"]["status"]), ("CHANGED", "CHANGED"))

    def test_equal_physical_descriptors_with_reused_id_reorder_are_ambiguous_not_equal(self):
        same = (STACK[0], (16,"SIGNAL",1,0.16), (17,"SIGNAL",2,0.16), STACK[-1])
        reordered = (same[0], (16,"SIGNAL",2,0.16), (17,"SIGNAL",1,0.16), same[-1])
        result = self.compare(capture(stack=same), capture(stack=reordered, version="post"))
        self.assertEqual((result["status"], result["outline"]["status"]), ("UNKNOWN", "MATCH"))
        issue, = result["stack"]["issues"]
        self.assertEqual(issue["code"], "ambiguous_layer_order_vs_relabel")
        self.assertTrue(all(row["before"]["physical_index"] != row["after"]["physical_index"] for row in issue["sources"]))

    def test_homogeneous_layer_fresh_renumber_and_hidden_z_swap_have_same_numbers_not_same_order(self):
        same = (STACK[0], (16,"SIGNAL",1,0.16), (17,"SIGNAL",2,0.16), STACK[-1])
        fresh = (same[0], (31,"SIGNAL",1,0.16), (32,"SIGNAL",2,0.16), same[-1])
        fresh_swap = (fresh[0], (31,"SIGNAL",2,0.16), (32,"SIGNAL",1,0.16), fresh[-1])
        initial = capture(stack=same)
        for ordinal, (after, raw_order) in enumerate(((same, ["16", "17"]), (fresh, ["31", "32"]),
                                                       (fresh_swap, ["32", "31"]))):
            with self.subTest(raw_order=raw_order):
                later = capture(stack=after, version=f"later-{ordinal}", order=(3,2,1,0))
                self.assertEqual((initial[0].status, later[0].status), ("READ", "READ"))
                out = self.compare(initial, later)
                self.assertEqual((out["status"], out["stack"]["status"], out["outline"]["status"]),
                                 ("UNKNOWN", "UNKNOWN", "MATCH"))
                self.assertEqual((out["stack"]["numeric_status"], out["stack"]["physical_order_status"]),
                                 ("MATCH", "UNKNOWN"))
                self.assertFalse(out["stack"]["changes"])
                issue, = out["stack"]["issues"]
                group, = issue["groups"]
                self.assertEqual((group["role"], group["thickness_nm"]), ("SIGNAL", 16000))
                self.assertEqual([r["native_layer"] for r in group["before"]], ["16", "17"])
                self.assertEqual([r["native_layer"] for r in group["after"]], raw_order)
                self.assertFalse(issue["sources"])  # no asserted reuse or old->new mapping
                for side, original in (("before", initial[1]), ("after", later[1])):
                    for item in group[side]:
                        loc = item["physical_source"]["locator"]
                        exact = original.text().splitlines()[int(loc.rsplit(":", 1)[1])-1]
                        head = json.loads(exact.split("||")[0])
                        self.assertEqual(json.loads(head["id"]), ["LAYER_PHYS", int(item["native_layer"])])

    def test_unproved_other_order_does_not_hide_a_known_thickness_delta(self):
        same = (STACK[0], (16,"SIGNAL",1,0.16), (17,"SIGNAL",2,0.16), STACK[-1])
        after = (same[0], (31,"SIGNAL",2,0.16), (32,"SIGNAL",1,0.16), (2,"BOTTOM",3,0.36))
        out = self.compare(capture(stack=same), capture(stack=after, version="post"))
        self.assertEqual((out["status"], out["stack"]["numeric_status"], out["stack"]["physical_order_status"]),
                         ("CHANGED", "CHANGED", "UNKNOWN"))
        delta, = out["stack"]["changes"]
        self.assertEqual((delta["physical_index"], delta["fields"], delta["after"]["thickness_nm"]),
                         (3, ["thickness_nm"], 36000))

    def test_missing_thickness_shape_can_still_be_known_but_no_whole_match(self):
        before = capture()
        missing = capture(stack=(STACK[0], (16,"SIGNAL",1,None), *STACK[2:]), version="post")
        self.assertEqual(missing[0].status, "READ")
        result = self.compare(before, missing)
        self.assertEqual((result["status"], result["stack"]["status"], result["outline"]["status"]),
                         ("UNKNOWN", "UNKNOWN", "MATCH"))
        issue, = result["stack"]["issues"]
        self.assertEqual((issue["code"], issue["side"], issue["physical_index"]), ("missing_layer_thickness", "after", 1))
        self.assertTrue(issue["source"]["locator"].startswith(missing[1].location+":"))

    def test_missing_mapping_curves_and_multiple_outlines_from_producer_never_equal(self):
        before = capture()
        bad_inputs = (capture(stack=(STACK[0], (16,"SIGNAL",None,0.16), *STACK[2:]), version="post"),
                      capture(path=["R",0,80,100,80,0,3], version="post"),
                      capture(body_extra=native.row("POLY", "second", dict(layerId=11, polyType="BOARD_OUTLINE", path=RECT)),
                              version="post"),
                      capture(body_extra=native.row("ARC", "not-read", dict(layerId=11)), version="post"))
        for variant in bad_inputs:
            with self.subTest(gaps=variant[0].gaps):
                self.assertEqual(variant[0].status, "UNKNOWN")
                result = self.compare(before, variant)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertIn("locator", result["issues"][0])
                self.assertEqual(result["issues"][0]["side"], "after")

    def test_project_or_native_board_mismatch_malformed_mapping_and_stale_are_not_repaired(self):
        before = capture()
        different = (capture(pcb_id="not-same", version="post"), capture(project="not-same", version="post"))
        for bad in different:
            self.assertEqual(self.compare(before, bad)["issues"][0]["code"], "project_or_board_identity_mismatch")
        obs, raw = capture(version="post")
        corrupt = replace(obs, layers=(("1", 0), ("16", 2), ("17", 1), ("2", 3)))
        result = self.compare(before, (corrupt, raw))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["stack"]["issues"][0]["code"], "unverified_layer_mapping_or_thickness_source")
        self.assertEqual(self.compare(before, (replace(obs, status="STALE"), raw))["issues"][0]["code"],
                         "stale_or_invalid_capture")
