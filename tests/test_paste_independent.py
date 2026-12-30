"""Independent shape/scope negative controls through the composed public reader."""
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb import native_board_selection as boards, sync_review
from test_sync_paste_consumer import export, record
from test_sync_review_portable import UID, PEER, OLD, NEW, wire


def mutate(after, transform):
    """Repin ONLY the synthetic after-image, retaining all role export bytes."""
    pin = after.registration.inventory
    path = next(d.path for d in pin.documents if d.uid == pin.request.pcb)
    source = after.members[path]
    here = None
    chunks, changed = [], 0
    for line in source.splitlines(keepends=True):
        head, body = line.split(b"||", 1)
        head = json.loads(head)
        body = json.loads(body.removesuffix(b"|\n"))
        if head["type"] == "DOCHEAD":
            here = body["docType"], body["uuid"]
        result = transform(here, head, body)
        if result is not None:
            changed += 1
            chunks.append(result)
        else:
            chunks.append(line)
    assert changed > 0
    raw = b"".join(chunks)
    assert raw != source
    new_docs = tuple(replace(d, sha256=sha256(raw).hexdigest()) if d.path == path else d for d in pin.documents)
    return replace(after, members=after.members | {path: raw},
                   registration=replace(after.registration, inventory=replace(pin, documents=new_docs)))


def body(row, fields):
    return record(row["type"], row.get("id"), fields)


def on_footprint(label, kind, edit):
    def each(doc, head, values):
        if doc == ("FOOTPRINT", f"lib-{label}-1") and head["type"] == kind:
            return edit(head, values)
        return None
    return each


def on_instance(uid, edit):
    def each(doc, head, values):
        if doc[0] == "PCB" and head["type"] == "COMPONENT" and values.get("attrs", {}).get("Unique ID") == uid:
            return edit(head, values)
        return None
    return each


def rope(points):
    return [*points[0], "L", *(n for point in (*points[1:], points[0]) for n in point)]


class IndependentPasteScopeTests(unittest.TestCase):
    def setUp(self):
        self.before = export("before-decision", OLD)
        self.request = self.before.registration.inventory.request

    def review(self, after, *, limit=8, roster=(PEER,)):
        args = dict(requested=self.request, uid=UID, previous=OLD, expected=NEW, limit=limit)
        untouched = sync_review.review_value_sync(self.before, after, **args)
        got = sync_review.review_value_sync(self.before, after, protected_uids=roster, **args)
        self.assertEqual(got["value_review"], untouched)
        self.assertEqual(untouched["status"], "REFERENCE_ONLY")
        for key in ("engineering_approval", "authorizes_write", "authorizes_release", "authorizes_dispatch"):
            self.assertIs(got[key], False)
        return got

    def state(self, after, expected, reason=None, **kwargs):
        out = self.review(after, **kwargs)
        paste = out["paste_review"]
        self.assertEqual((out["status"], paste["state"]),
                         ("REFERENCE_ONLY" if expected == "MATCH" else "BLOCKED", expected))
        if reason:
            member = paste["members"][0]
            self.assertEqual(member["reason"], reason)
        return paste

    def test_missing_selected_outline_and_outline_moved_to_bottom(self):
        self.state(export("no-outline", NEW, without=(PEER,)), "UNVERIFIED", "no_observed_explicit_apertures")
        label = "bottom-outline"
        after = mutate(export(label, NEW), on_footprint(
            label, "FILL", lambda h, v: body(h, v | {"layerId": 8})))
        self.state(after, "UNVERIFIED", "no_observed_explicit_apertures")

    def test_board_and_footprint_layer_declarations_separately_required(self):
        label = "layer-role"
        for target in ("PCB", "FOOTPRINT"):
            with self.subTest(target=target):
                def wrong(doc, head, payload):
                    if head["type"] != "LAYER" or doc[0] != target:
                        return None
                    if target == "PCB" or doc[1] == f"lib-{label}-1":
                        return body(head, payload | {"layerType": "BOTTOM_PASTE_MASK"})
                    return None
                after = mutate(export(label, NEW), wrong)
                report = self.state(after, "UNVERIFIED")
                if target == "PCB":
                    self.assertEqual(report["detail"], "top_paste_layer_not_bound")
                else:
                    self.assertEqual(report["members"][0]["reason"], "top_paste_layer_not_bound")

    def test_wrong_layer_for_one_of_two_apertures_is_changed_at_zero_preview(self):
        self.before = export("two-before", OLD, duplicate=1)
        label = "one-wrong"
        after = mutate(export(label, NEW, duplicate=1), on_footprint(
            label, "FILL", lambda h, v: body(h, v | {"layerId": 8}) if h.get("id") == "repeated-0" else None))
        for limit in (0, 1, 32):
            with self.subTest(limit=limit):
                member = self.state(after, "CHANGED", limit=limit)["members"][0]
                self.assertEqual((member["apertures"], member["before_only_count"], member["after_only_count"]),
                                 ([2, 1], 1, 0))
                self.assertEqual(member["omitted"], [int(limit == 0), 0])

    def test_winding_and_start_vertex_are_invariant(self):
        label = "same-winding"
        after = mutate(export(label, NEW), on_footprint(label, "FILL", lambda h, v: body(
            h, v | {"path": rope(((8, 6), (8, 0), (0, 0), (0, 6)))})))
        self.state(after, "MATCH")

    def test_pose_direction_and_board_side_fail_closed(self):
        label = "changed-pose"
        after = export(label, NEW)
        for params, why in (({"angle": 270}, "instance_pose_changed"),
                            ({"mirror": True}, "unsupported_instance_transform"),
                            ({"layerId": 2}, "unsupported_instance_transform")):
            with self.subTest(params=params):
                edited = mutate(after, on_instance(PEER, lambda h, v: body(h, v | params)))
                self.state(edited, "UNVERIFIED", why)

    def test_same_designator_with_other_saved_uid_is_not_a_substitute(self):
        label = "uid-replaced"
        created = export(label, NEW)
        def add_designator(doc, h, v):
            if doc[0] == "PCB" and h["type"] == "COMPONENT" and v.get("attrs", {}).get("Unique ID") == PEER:
                return body(h, v) + record("ATTR", "designator-protected-peer", {
                    "parentId": h["id"], "key": "Designator", "value": "R2"})
            return None
        self.before = mutate(self.before, add_designator)
        created = mutate(created, add_designator)
        after = mutate(created, on_instance(PEER, lambda h, v: body(
            h, v | {"attrs": {"Unique ID": "another-saved-uid-same-R2"}})))
        self.state(after, "UNVERIFIED", "uid_unresolved_or_ambiguous")

    def test_coordinate_excess_open_outline_and_overlong_outline_fail_closed(self):
        label = "limits"
        many = tuple((i, i*i) for i in range(130))
        cases = (
            ([0, 0, "L", 10**9+1, 0, 8, 6, 0, 6, 0, 0], "non_exact_coordinate"),
            ([0, 0, "L", 8, 0, 8, 6, 0, 6, 0, 1], "unsupported_aperture_path"),
            (rope(many), "unsupported_aperture_path"),
            (rope(((0, 0), (8, 6), (0, 6), (8, 0))), "unsupported_aperture_path"),
        )
        after = export(label, NEW)
        for path, reason in cases:
            with self.subTest(reason=reason, vertices=len(path)):
                edited = mutate(after, on_footprint(label, "FILL", lambda h, v: body(h, v | {"path": path})))
                self.state(edited, "UNVERIFIED", reason)

    def test_member_byte_bound_and_query_limits_are_enforced(self):
        label = "over-size"
        after = export(label, NEW)
        # Board checksum is synthetic and recomputed; admission must fail on size first.
        edited = mutate(after, on_footprint(label, "FILL", lambda h, v: body(h, v) + b" " * 12_000_001))
        with self.assertRaisesRegex(boards.Rejected, "^member_bounds$"):
            self.review(edited)
        for limit in (-1, 33, True):
            with self.subTest(limit=limit), self.assertRaisesRegex(ValueError, "^invalid Value change$"):
                self.review(after, limit=limit)
        for roster in ((), (PEER,)*2, tuple(f"uid-{i}" for i in range(33))):
            with self.subTest(roster_size=len(roster)), self.assertRaisesRegex(ValueError, "explicit unique"):
                self.review(after, roster=roster)

    def test_duplicate_top_paste_role_cannot_hide_changed_outline_on_other_layer(self):
        label = "aliased-top"
        after = export(label, NEW)
        def changed(doc, h, v):
            if doc != ("FOOTPRINT", f"lib-{label}-1"):
                return None
            if h["type"] == "LAYER":
                return body(h, v) + record("LAYER", ["LAYER", 8], dict(layerType="TOP_PASTE_MASK", use=True))
            if h["type"] == "FILL":
                return body(h, v) + record("FILL", "aliased-other-outline", v | {
                    "layerId": 8, "path": rope(((0, 0), (8, 0), (8, 11), (0, 11)))})
            return None
        self.state(mutate(after, changed), "UNVERIFIED")

    def test_nonlocal_footprint_attribution_cannot_certify_selected_ring(self):
        label = "other-attr-space"
        after = export(label, NEW)
        for fields in ({"partitionId": "other-partition"}, {"docType": "SCH_PAGE"}, {"lineGroup": "different-owner"}):
            with self.subTest(fields=fields):
                def foreign(doc, h, v):
                    if doc[0] == "PCB" and h["type"] == "ATTR" and v.get("parentId") == f"owner-{label}-1":
                        return body(h, v | fields)
                    return None
                self.state(mutate(after, foreign), "UNVERIFIED")


    def test_competing_board_role_is_unknown_even_if_duplicate_is_disabled(self):
        label = "conflicting-board-role"
        original = export(label, NEW)
        for use in (True, False):
            with self.subTest(duplicate_enabled=use):
                def edit(doc, head, payload):
                    if doc[0] == "PCB" and head["type"] == "LAYER":
                        return body(head, payload) + record(
                            "LAYER", ["LAYER", 8], {"layerType": "TOP_PASTE_MASK", "use": use}
                        )
                    return None
                result = self.state(mutate(original, edit), "UNVERIFIED")
                self.assertEqual(result["detail"], "top_paste_layer_role_ambiguous")

    def test_competing_role_in_unselected_footprint_does_not_expand_scope(self):
        label = "unselected-role"
        def edit(doc, head, payload):
            if doc == ("FOOTPRINT", f"lib-{label}-0") and head["type"] == "LAYER":
                return body(head, payload) + record(
                    "LAYER", ["LAYER", 8], {"layerType": "TOP_PASTE_MASK", "use": True}
                )
            return None
        after = mutate(export(label, NEW), edit)
        self.state(after, "MATCH")
        result = self.review(after, roster=(PEER, UID))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual([row["state"] for row in result["paste_review"]["members"]], ["MATCH", "UNVERIFIED"])
        self.assertEqual(result["paste_review"]["members"][1]["reason"], "top_paste_layer_role_ambiguous")

    def test_same_owner_needs_a_local_external_uid_and_local_footprint_attr(self):
        label = "explicit-ownership"
        after = export(label, NEW)
        markers = {"docType": "PCB", "partitionId": "", "lineGroup": None, "groupId": 0, "groupID": 0}

        def update(doc, head, payload, extra):
            if doc[0] != "PCB" or head["type"] != "ATTR" or payload.get("parentId") != f"owner-{label}-1":
                return None
            return body(head, payload | markers) + record(
                "ATTR", "parallel-uid-witness",
                {"parentId": payload["parentId"], "key": "Unique ID", "value": PEER} | markers | extra,
            )

        self.state(mutate(after, lambda d, h, p: update(d, h, p, {})), "MATCH")
        for invalid in ({"partitionId": "foreign"}, {"docType": "SCH_PAGE"},
                        {"lineGroup": "foreign"}, {"groupID": False}):
            with self.subTest(invalid=invalid):
                self.state(mutate(after, lambda d, h, p: update(d, h, p, invalid)),
                           "UNVERIFIED", "uid_unresolved_or_ambiguous")

    def test_foreign_footprint_attr_does_not_disappear_behind_equal_inline_reference(self):
        label = "claimed-inline"
        after = export(label, NEW)

        def edit(doc, head, payload):
            if doc[0] != "PCB":
                return None
            if head["type"] == "COMPONENT" and payload.get("attrs", {}).get("Unique ID") == PEER:
                return body(head, payload | {"attrs": payload["attrs"] | {"Footprint": f"lib-{label}-1"}})
            if head["type"] == "ATTR" and payload.get("parentId") == f"owner-{label}-1":
                return body(head, payload | {"groupId": 7})
            return None

        self.state(mutate(after, edit), "UNVERIFIED", "footprint_link_unbound")

    def test_component_row_must_itself_belong_to_selected_pcb(self):
        original_before = self.before
        after = export("r3-component-scope", NEW)
        local = {"docType": "PCB", "partitionId": "", "lineGroup": None,
                 "groupId": 0, "groupID": 0, "parentId": None}
        self.state(after, "MATCH")
        self.state(mutate(after, on_instance(PEER, lambda h, v: body(h, v | local))), "MATCH")
        for side, bad in (("after", {"docType": "SCH_PAGE"}),
                          ("after", {"lineGroup": "other-owner"}),
                          ("after", {"parentId": "other-owner"}),
                          ("after", {"groupID": False}),
                          ("before", {"parentId": "other-owner"})):
            with self.subTest(side=side, bad=bad):
                cut = after if side == "after" else original_before
                invalid = mutate(cut, on_instance(PEER, lambda h, v: body(h, v | local | bad)))
                try:
                    if side == "before":
                        self.before = invalid
                    finding, = self.state(invalid if side == "after" else after, "UNVERIFIED",
                                          "component_owner_unbound")["members"]
                    self.assertEqual(finding["side"], side)
                    self.assertNotIn("selected_component", finding)
                finally:
                    self.before = original_before

    def test_explicit_instance_layer_must_agree_with_top_side(self):
        initial = export("r3-layer-role", NEW)

        def attach_record(payload, key=1):
            def edit(doc, h, v):
                if doc[0] == "PCB" and h["type"] == "LAYER":
                    return body(h, v) + record("LAYER", ["LAYER", key], payload)
                return None
            return edit

        # Old portable exports omit this optional declaration; retained originals
        # use an enabled TOP via the header, with no repeated layerId body field.
        self.state(initial, "MATCH")
        for recorded in ({"layerType": "TOP", "use": True},
                         {"layerType": "TOP", "use": True, "layerId": 1}):
            self.state(mutate(initial, attach_record(recorded)), "MATCH")
        for payload, key in (({"layerType": "BOTTOM", "use": True}, 1),
                             ({"layerType": "TOP", "use": False}, 1),
                             ({"layerType": "TOP", "use": True, "layerId": 2}, 1),
                             ({"layerType": "TOP", "use": True, "layerId": True}, 1),
                             ({"layerType": "BOTTOM", "use": True, "layerId": 1}, 2),
                             (None, 1)):
            with self.subTest(payload=payload, key=key):
                edited = mutate(initial, attach_record(payload, key))
                finding, = self.state(edited, "UNVERIFIED", "instance_top_layer_unverified")["members"]
                self.assertEqual(finding["side"], "after")
                self.assertNotIn("apertures", finding)

    def test_foreign_component_outside_roster_does_not_block_selected_local_peer(self):
        after = mutate(export("r3-unselected-owner", NEW),
                       on_instance(UID, lambda h, v: body(h, v | {"parentId": "other-owner"})))
        self.state(after, "MATCH")
        both = self.review(after, roster=(PEER, UID))
        self.assertEqual(both["status"], "BLOCKED")
        self.assertEqual(both["blockers"], ["selected_saved_paste_unverified"])
        self.assertEqual([r["state"] for r in both["paste_review"]["members"]], ["MATCH", "UNVERIFIED"])
        self.assertEqual(both["paste_review"]["members"][1]["reason"], "component_owner_unbound")
