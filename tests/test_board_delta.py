"""Real static adapter projections, explicit independent native stack and outline variants."""
from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import adapters, board_delta, frame_audit, jlc_adapter, original_index, source_locator

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


STACK = ((1, "TOP", 0, 0.35), (16, "SIGNAL", 1, 0.16), (17, "PLANE", 2, 0.28), (2, "BOTTOM", 3, 0.35))
RECT = ["R", 0, 80, 100, 80, 0, 0]
REVERSED = [100, 0, "L", 100, 80, 0, 80, 0, 0, 100, 0]


def capture(*, stack=STACK, path=RECT, version="pre", pcb_id="board-id", body_extra="", composite=False,
            frame=native.FRAME, order=None, project=native.PROJECT, admit=None):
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
    if admit is not None:
        # The fixture's trusted side freezes the authored native artifacts
        # and frame before adapter output exists; never derive permission or
        # expected checksums from the returned Observation.
        admit(pin, group)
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
        self.assertEqual(result["stack"]["absolute_thickness_status"], "UNKNOWN")
        self.assertEqual([r["thickness_nm"] for r in result["stack"]["before"]], [None] * 4)
        self.assertEqual([r["native_thickness_value"] for r in result["stack"]["before"]],
                         ["0.35", "0.16", "0.28", "0.35"])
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

    def test_equal_decimal_spelling_and_injected_unit(self):
        first = capture(stack=(*STACK[:1], (16, "SIGNAL", 1, 1), *STACK[2:]))
        last = capture(stack=(*STACK[:1], (16, "SIGNAL", 1, 1.0), *STACK[2:]), version="post")
        stack = self.compare(first, last)["stack"]
        self.assertEqual([stack[k][1]["native_thickness_value"] for k in ("before", "after")], ["1", "1.0"])
        self.assertEqual((stack["numeric_status"], stack["changes"]), ("MATCH", []))
        forged = tuple(replace(t, source=adapters.Quantity(t.source.value, "0.1mm"))
                       if t.layer == "16" else t for t in last[0].thicknesses)
        rejected = self.compare(first, (replace(last[0], thicknesses=forged), last[1]))
        self.assertEqual(rejected["stack"]["status"], "UNKNOWN")
        self.assertEqual(rejected["stack"]["after"], [])
        self.assertEqual(rejected["outline"]["status"], "MATCH")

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
        self.assertEqual(change["fields"], ["native_thickness_value"])
        self.assertEqual([change[s]["native_thickness_value"] for s in ("before", "after")], ["0.16", "0.17"])
        self.assertIsNone(change["after"]["thickness_nm"])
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
                self.assertEqual((group["role"], group["native_thickness_value"]), ("SIGNAL", "0.16"))
                self.assertIsNone(group["thickness_nm"])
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
        self.assertEqual((delta["physical_index"], delta["fields"], delta["after"]["native_thickness_value"]),
                         (3, ["native_thickness_value"], "0.36"))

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


class BoardDeltaSourceTests(unittest.TestCase):
    def fixture(self, *, frame_scope="project-physical-origin-and-axes", **options):
        reviews = []

        def admit(binding, originals):
            entries = tuple(source_locator.Entry(
                data.location, original_index.OriginalBinding(
                    binding.project_id, binding.revision,
                    f"local-private-path/not-printed-{binding.revision}/{i}", data.sha256))
                for i, data in enumerate(originals))
            grants = {entry.binding.artifact_id:
                      original_index.OriginalGrant(entry.binding, 1, 200, 200, 1_000_000)
                      for entry in entries}
            manifest = source_locator.Manifest(binding.project_id, binding.revision, entries)
            reviews.append(board_delta.SourceReview(binding, frame_scope, entries, manifest, grants))

        observation, original = capture(admit=admit, **options)
        return observation, original, reviews[0]

    def compare(self, before, after):
        outs = board_delta.compare_with_sources(before[0], after[0], before_review=before[2], after_review=after[2])
        self.assertFalse(outs["write_authorized"])
        rendered = json.dumps(outs, ensure_ascii=False)
        for obs, original, review in (before, after):
            self.assertNotIn(original.location, rendered)
            self.assertNotIn(obs.artifact.location, rendered)
            self.assertNotIn("local-private-path", rendered)
        self.assertNotIn('"locator":', rendered)
        self.assertNotIn('"offset":', rendered)
        self.assertNotIn('"physical_source":', rendered)
        self.assertNotIn('"layer_source":', rendered)
        return outs

    def true_line(self, proof, original, key, fields, source_review):
        self.assertEqual(proof["status"], "BOUND")
        self.assertEqual(proof["artifact_sha256"], original.sha256)
        self.assertEqual(proof["subkeys"], fields)
        proper = next(e.binding for e in source_review.whole_read if e.location == original.location)
        self.assertEqual(proof["artifact_id_sha256"], sha256(proper.artifact_id.encode()).hexdigest())
        text = original.text().splitlines(keepends=True)[proof["line"] - 1]
        head, body = text.rstrip("\r\n").split("||")
        self.assertEqual(json.loads(head)["id"], key)
        values = json.loads(body[:-1])
        self.assertTrue(all(field[1:] in values for field in fields))
        codec = "utf-16-le" if original.raw[:2] == b"\xff\xfe" else "utf-16-be"
        self.assertEqual(proof["fragment_sha256"], sha256(text.encode(codec)).hexdigest())
        return values

    def test_actual_adapters_frames_and_exact_field_proofs_with_old_only_default_preserved(self):
        before = self.fixture()
        changed = (STACK[0], (16, "SIGNAL", 1, 0.17), *STACK[2:])
        after = self.fixture(path=["R", 0, 80, 101, 80, 0, 0], stack=changed, version="post",
                             composite=True, order=(3, 2, 1, 0))
        _real = frame_audit.audit
        with patch.object(frame_audit, "audit", wraps=_real) as audited, patch.object(
                source_locator, "locate", wraps=source_locator.locate) as located:
            result = self.compare(before, after)
        self.assertEqual([call.args[0] for call in audited.call_args_list], [before[0], after[0]])
        self.assertEqual(located.call_count, 4)
        self.assertTrue(all(c.kwargs["include_bytes"] is False for c in located.call_args_list))
        self.assertEqual((result["status"], result["evidence_status"]), ("CHANGED", "BOUND"))
        layer, = result["stack"]["changes"]
        self.assertEqual(layer["fields"], ["native_thickness_value"])
        for side, case in (("before", before), ("after", after)):
            _, original, review = case
            self.true_line(result["outline"]["evidence"][side], original, "original-edge", ["/path"], review)
            item, = layer["evidence"][side]
            substantiated = self.true_line(item, original, native.encode(["LAYER_PHYS", 16]),
                                           ["/zIndex", "/thickness"], review)
            self.assertEqual(substantiated["zIndex"], 1)
            self.assertEqual(substantiated["thickness"], 0.16 if side == "before" else 0.17)
        legacy = board_delta.compare(before[0], after[0])
        self.assertIn("locator", legacy["outline"]["before"]["source"])
        self.assertNotIn("evidence", legacy["outline"])

    def test_same_numbers_with_different_frame_domains_are_not_necessarily_comparable(self):
        before = self.fixture()
        # Same canonical rectangle reached by a different independent origin
        # and handedness, not by accepting equal raw X/Y as a common frame.
        other_frame = adapters.Frame((2_000_000 - 100*25_400, 3_000_000), (1, 0), (0, 1), "front")
        after = self.fixture(frame=other_frame, version="post")
        self.assertNotEqual(before[0].frame, after[0].frame)
        a = self.compare(before, after)
        self.assertEqual((a["status"], a["evidence_status"]), ("MATCH", "NOT_APPLICABLE"))
        alternate_scope = (*after[:2], replace(after[2], frame_scope="other-zero-and-axes"))
        b = self.compare(before, alternate_scope)
        self.assertEqual(b["issues"], [{"code": "canonical_frame_scope_mismatch"}])
        c = self.compare(before, (*after[:2], replace(after[2], binding=replace(after[2].binding, frame=native.FRAME))))
        self.assertEqual(c["issues"], [{"side": "after", "code": "review_frame_mismatch"}])
        self.assertEqual((b["status"], c["status"]), ("UNKNOWN", "UNKNOWN"))

    def test_old_original_replacement_and_no_read_authority_keep_side_unverified(self):
        before = self.fixture()
        after = self.fixture(path=["R", 0, 80, 101, 80, 0, 0], version="post")
        old_bytes = replace(after[0], related=(before[1], after[0].related[1]))
        with patch.object(frame_audit, "audit", wraps=frame_audit.audit) as checked:
            held = self.compare(before, (old_bytes, before[1], after[2]))
        self.assertEqual(checked.call_count, 1)  # only the approved original side
        self.assertEqual(held["issues"], [{"side": "after", "code": "original_digest_or_scope_mismatch"}])
        denied = self.compare(before, (*after[:2], replace(after[2], whole_read=())))
        self.assertEqual(denied["issues"], [{"side": "after", "code": "original_read_not_authorized"}])
        self.assertNotIn(after[1].sha256, json.dumps(denied))
        no_review = self.compare(before, (*after[:2], None))
        self.assertEqual(no_review["issues"], [{"side": "after", "code": "independent_source_review_required"}])

    def test_two_stable_placements_at_same_position_are_not_two_objects_at_one_locator(self):
        before = self.fixture()
        same_xy = native.row("COMPONENT", "peer-key", dict(
            x=12.5, y=-5, angle=90, layerId=2, attrs={"Unique ID": "peer-placement"}), 5)
        real = self.fixture(body_extra=same_xy, version="post")
        placement, another = real[0].placements
        self.assertEqual(placement.pose, another.pose)
        self.assertNotEqual(placement.source.locator, another.source.locator)
        self.assertEqual(self.compare(before, real)["status"], "MATCH")
        swapped = replace(another, source=replace(another.source, locator=placement.source.locator))
        fabricated = replace(real[0], placements=(placement, swapped))
        self.assertEqual(frame_audit.audit(fabricated)["status"], "MATCH")
        result = self.compare(before, (fabricated, *real[1:]))
        self.assertEqual((result["status"], result["issues"]),
                         ("UNKNOWN", [{"side": "after", "code": "unproven_native_record_ownership"}]))

    def test_known_outline_delta_outweighs_unknown_or_corrupt_stack_without_filling(self):
        for stack_mode in ("homogeneous", "missing-thickness", "bad-thickness-observation"):
            with self.subTest(stack_mode=stack_mode):
                alike = (STACK[0], (16, "SIGNAL", 1, 0.16), (17, "SIGNAL", 2, 0.16), STACK[-1])
                before = self.fixture(stack=alike if stack_mode == "homogeneous" else STACK)
                after_stack = (alike[0], (31, "SIGNAL", 1, 0.16), (32, "SIGNAL", 2, 0.16), alike[-1])
                if stack_mode != "homogeneous":
                    after_stack = (STACK[0], (16, "SIGNAL", 1, None), *STACK[2:]) if (
                        stack_mode == "missing-thickness") else STACK
                after = self.fixture(stack=after_stack, path=["R", 0, 80, 101, 80, 0, 0], version="post")
                if stack_mode == "bad-thickness-observation":
                    corrupt = tuple(replace(item, source=adapters.Quantity("1.34", "0.1mm"))
                                    if item.layer == "16" else item for item in after[0].thicknesses)
                    after = (replace(after[0], thicknesses=corrupt), *after[1:])
                result = self.compare(before, after)
                self.assertEqual((result["status"], result["stack"]["status"], result["outline"]["status"],
                                  result["evidence_status"]), ("CHANGED", "UNKNOWN", "CHANGED", "BOUND"))
                self.assertEqual(result["outline"]["evidence"]["after"]["subkeys"], ["/path"])

    def test_current_grant_denial_and_ambiguous_locator_only_affect_line_evidence(self):
        before = self.fixture()
        after = self.fixture(path=["R", 0, 80, 101, 80, 0, 0], version="post")
        _, original, review = after
        own = next(e for e in review.whole_read if e.location == original.location)
        for policy, reason in (
            (replace(review, grants=None), "not_authorized"),
            (replace(review, grants={own.binding.artifact_id: original_index.OriginalGrant(
                own.binding, 1, 2, 2, 1_000_000)}), "outside_scope"),
            (replace(review, manifest=replace(review.manifest, entries=(*review.manifest.entries,
                replace(own, binding=replace(own.binding, artifact_id="ambiguous-other-id"))))), "ambiguous_locator"),
        ):
            with self.subTest(reason=reason):
                result = self.compare(before, (*after[:2], policy))
                self.assertEqual((result["status"], result["evidence_status"]), ("CHANGED", "UNKNOWN"))
                self.assertEqual(result["outline"]["evidence"]["before"]["status"], "BOUND")
                self.assertEqual(result["outline"]["evidence"]["after"], {"status": "UNKNOWN", "reason": reason})
                self.assertNotIn(original.sha256, json.dumps(result))

        alternate_binding = replace(own.binding, artifact_id="rebinding-same-hash-to-another-owner")
        substituted = replace(review, manifest=replace(review.manifest, entries=tuple(
            replace(e, binding=alternate_binding) if e == own else e for e in review.manifest.entries)),
            grants={alternate_binding.artifact_id:
                    original_index.OriginalGrant(alternate_binding, 1, 200, 200, 1_000_000)})
        bad = self.compare(before, (*after[:2], substituted))
        self.assertEqual(bad["outline"]["evidence"]["after"],
                         {"status": "UNKNOWN", "reason": "original_artifact_binding_mismatch"})

    def test_single_line_budget_cannot_be_multiplied_but_its_distinct_fields_share_the_proof(self):
        before = self.fixture()
        changed = (STACK[0], (16, "SIGNAL", 1, 0.17), *STACK[2:])
        after = self.fixture(stack=changed, path=["R", 0, 80, 101, 80, 0, 0], version="post")
        entry = next(e for e in after[2].whole_read if e.location == after[1].location)
        grant = original_index.OriginalGrant(entry.binding, 1, 200, 1, 1_000_000)
        review = replace(after[2], grants={entry.binding.artifact_id: grant})
        result = self.compare(before, (*after[:2], review))
        self.assertEqual(result["outline"]["evidence"]["after"]["status"], "BOUND")
        self.assertEqual(result["stack"]["changes"][0]["evidence"]["after"],
                         [{"status": "UNKNOWN", "reason": "response_budget"}])
        outline_id = result["outline"]["evidence"]["after"]["line"]
        outline_length = len(after[1].text().splitlines(keepends=True)[outline_id - 1].encode("utf-16-le"))
        limited_bytes = replace(grant, max_lines=200, max_bytes=outline_length)
        byte_test = self.compare(before, (*after[:2], replace(review, grants={entry.binding.artifact_id: limited_bytes})))
        self.assertEqual(byte_test["outline"]["evidence"]["after"]["status"], "BOUND")
        self.assertEqual(byte_test["stack"]["changes"][0]["evidence"]["after"],
                         [{"status": "UNKNOWN", "reason": "response_budget"}])
        only_thickness = self.fixture(stack=changed, version="post")
        entry2 = next(e for e in only_thickness[2].whole_read if e.location == only_thickness[1].location)
        grant2 = replace(grant, binding=entry2.binding)
        only = self.compare(before, (*only_thickness[:2],
            replace(only_thickness[2], grants={entry2.binding.artifact_id: grant2})))
        self.assertEqual(only["evidence_status"], "BOUND")
        self.assertEqual(only["stack"]["changes"][0]["evidence"]["after"][0]["subkeys"], ["/zIndex", "/thickness"])

    def test_equal_uuid_duplicate_document_does_not_give_an_independent_host(self):
        before = self.fixture()
        repeated = self.fixture(body_extra=native.doc("PCB", "board-id"), version="post")
        self.assertEqual(repeated[0].status, "READ")  # legacy format reader can merge repeated headers
        result = self.compare(before, repeated)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["issues"][0]["code"], "unverified_native_scope_or_sources")
        self.assertEqual(result["issues"][0]["upstream_reason"], "duplicate_document_uuid")

    def test_native_local_stack_diagnostics_preserve_independent_outline_and_grant(self):
        before = self.fixture(path=["R", 0, 80, 107, 80, 0, 0])
        expected = before[0].outline.outer_nm
        orphan = native.row("LAYER_PHYS", ["LAYER_PHYS", 881],
                            dict(zIndex=955, thickness=0.60), 17)
        for mode, options in (
            ("negative-copper-thickness", dict(stack=(STACK[0], (16, "SIGNAL", 1, -0.02), *STACK[2:]))),
            ("orphan-physical-row", dict(body_extra=orphan, composite=True)),
        ):
            with self.subTest(mode=mode):
                after = self.fixture(path=["R", 0, 80, 116, 80, 0, 0], version=mode, **options)
                self.assertEqual(after[0].status, "UNKNOWN")
                self.assertEqual([gap.reason for gap in after[0].gaps], ["invalid_layer"])
                self.assertTrue(after[0].outline.rectangular)
                self.assertEqual(abs(min(x for x, _ in expected) - min(x for x, _ in after[0].outline.outer_nm)), 228600)
                self.assertEqual(frame_audit.audit(after[0])["status"], "UNKNOWN")
                self.assertEqual(board_delta.compare(before[0], after[0])["outline"]["status"], "UNKNOWN")
                result = self.compare(before, after)
                self.assertEqual((result["status"], result["stack"]["status"], result["stack"]["numeric_status"],
                                  result["outline"]["status"], result["evidence_status"]),
                                 ("CHANGED", "UNKNOWN", "UNKNOWN", "CHANGED", "BOUND"))
                for side, scene in (("before", before), ("after", after)):
                    self.true_line(result["outline"]["evidence"][side], scene[1],
                                   "original-edge", ["/path"], scene[2])
                denied = self.compare(before, (*after[:2], replace(after[2], grants=None)))
                self.assertEqual((denied["status"], denied["stack"]["status"], denied["evidence_status"]),
                                 ("CHANGED", "UNKNOWN", "UNKNOWN"))
                self.assertEqual(denied["outline"]["evidence"]["after"],
                                 {"status": "UNKNOWN", "reason": "not_authorized"})
                self.assertNotIn(after[1].sha256, json.dumps(denied))
                same = self.fixture(path=["R", 0, 80, 107, 80, 0, 0], version=mode + "-same", **options)
                unchanged_outline = self.compare(before, same)
                self.assertEqual((unchanged_outline["status"], unchanged_outline["outline"]["status"],
                                  unchanged_outline["evidence_status"]), ("UNKNOWN", "MATCH", "NOT_APPLICABLE"))

    def test_physical_stack_gap_uses_format_precision_only(self):
        before = self.fixture(path=["R", 0, 80, 107, 80, 0, 0])
        changed_path = ["R", 0, 80, 116, 80, 0, 0]
        for raw, format_ticks in ((-0.00001, -1), (-0.20001, -20001), (0.00001, 1), (0.60001, 60001)):
            with self.subTest(raw=raw):
                if raw < 0:
                    options = {"stack": (STACK[0], (16, "SIGNAL", 1, raw), *STACK[2:])}
                else:
                    orphan = native.row("LAYER_PHYS", ["LAYER_PHYS", 881],
                                        dict(zIndex=955, thickness=raw), 17)
                    options = {"body_extra": orphan, "composite": True}
                after = self.fixture(path=changed_path, version=f"raw-{format_ticks}", **options)
                observation, original, review = after
                gap, = observation.gaps
                self.assertEqual((observation.status, gap.reason), ("UNKNOWN", "invalid_layer"))
                self.assertTrue(observation.outline.rectangular)
                line = original.text().splitlines()[int(gap.locator.rsplit(":", 1)[1]) - 1]
                operand = json.loads(line.split("||")[1][:-1], parse_float=Decimal)["thickness"]
                self.assertEqual(operand * 100_000, format_ticks)  # precision, not physical scale
                out = self.compare(before, after)
                self.assertEqual((out["status"], out["outline"]["status"], out["stack"]["status"],
                                  out["stack"]["numeric_status"], out["evidence_status"]),
                                 ("CHANGED", "CHANGED", "UNKNOWN", "UNKNOWN", "BOUND"))
                self.assertEqual(out["stack"]["changes"], [])
                xs_before, xs_after = ([x for x, _ in out["outline"][side]["outline_nm"]]
                                       for side in ("before", "after"))
                self.assertEqual((max(xs_after) - min(xs_after)) - (max(xs_before) - min(xs_before)), 228600)
                self.assertEqual(self.true_line(out["outline"]["evidence"]["after"], original,
                                                "original-edge", ["/path"], review)["path"], changed_path)
                self.assertEqual(board_delta.compare(before[0], observation)["outline"]["status"], "UNKNOWN")

    def test_unrepresentable_physical_thickness_remains_unknown(self):
        before = self.fixture()
        # One tenth of a nanometre beyond the representable values, not a
        # licence to round or to widen the original physical-only exception.
        orphan = native.row("LAYER_PHYS", ["LAYER_PHYS", 881], dict(zIndex=955, thickness=0.600001), 17)
        for options in ({"stack": (STACK[0], (16, "SIGNAL", 1, -0.200001), *STACK[2:])},
                        {"body_extra": orphan, "composite": True}):
            with self.subTest(options=options):
                after = self.fixture(path=["R", 0, 80, 116, 80, 0, 0], version="unrepresentable", **options)
                self.assertEqual([gap.reason for gap in after[0].gaps], ["invalid_layer"])
                self.assertTrue(after[0].outline.rectangular)
                out = self.compare(before, after)
                self.assertEqual((out["status"], out["outline"]["status"], out["evidence_status"]),
                                 ("UNKNOWN", "UNKNOWN", "UNKNOWN"))
                self.assertNotIn("evidence", out["outline"])

    def test_not_every_invalid_layer_is_isolated_to_a_recognized_physical_field(self):
        before = self.fixture()
        variants = (
            # Bad zIndex on the actual outline layer is an invalid_layer
            # diagnostic although the native view still retains its rectangle.
            (native.row("LAYER_PHYS", ["LAYER_PHYS", 11], dict(zIndex="unresolved"), 17), False),
            # Same copper-layer key and negative number as the positive
            # control, but a presently unrecognized extra field.
            (native.row("LAYER_PHYS", ["LAYER_PHYS", 16],
                        dict(zIndex=1, thickness=-0.02, unresolvedAction="unknown"), 17), False),
            # Another active unsupported board object, even alongside a
            # genuine bad thickness, cannot be swept into the local case.
            (native.row("LAYER_PHYS", ["LAYER_PHYS", 16], dict(zIndex=1, thickness=-0.02), 17)
             + native.row("ARC", "unknown-geometry", dict(layerId=11), 18), False),
        )
        for raw, compound in variants:
            with self.subTest(records=raw):
                after = self.fixture(path=["R", 0, 80, 116, 80, 0, 0], version="not-local",
                                     body_extra=raw, composite=compound)
                self.assertEqual(after[0].status, "UNKNOWN")
                self.assertEqual(after[0].outline.rectangular, True)
                excluded = self.compare(before, after)
                self.assertEqual((excluded["status"], excluded["outline"]["status"], excluded["evidence_status"]),
                                 ("UNKNOWN", "UNKNOWN", "UNKNOWN"))
                self.assertNotIn("evidence", excluded["outline"])
                self.assertNotIn(after[1].sha256, json.dumps(excluded))

    def test_local_recovery_demands_exact_fresh_gap_projection_and_original_frame(self):
        before = self.fixture()
        after = self.fixture(path=["R", 0, 80, 116, 80, 0, 0], version="isolated",
                             stack=(STACK[0], (16, "SIGNAL", 1, -0.02), *STACK[2:]))
        ob, source, review = after
        gap, = ob.gaps
        forged = replace(ob, gaps=(replace(gap, locator=ob.outline.source.locator),))
        invalid = self.compare(before, (forged, source, review))
        self.assertEqual((invalid["status"], invalid["outline"]["status"]), ("UNKNOWN", "UNKNOWN"))
        wrong_frame = replace(review, binding=replace(review.binding, frame=replace(review.binding.frame,
                                                                                      observed_face="front")))
        invalid = self.compare(before, (ob, source, wrong_frame))
        self.assertEqual(invalid["issues"], [{"side": "after", "code": "review_frame_mismatch"}])
