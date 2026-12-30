"""Public synthetic saved PCB/dual-netlist producers and independent variant intents."""
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_plan, assembly_variant_delta as variant, fabrication, nets, project

if __package__:
    from . import test_build_join as joined
else:
    import test_build_join as joined


U, V, W = "stable-top", "stable-bottom", "stable-pad"
UIDS = (U, V, W)
REFS = {U: "R1", V: "R2", W: "TP1"}
MPNS = {U: "same-family-01", V: "same-family-01", W: "bare-terminal"}
VALUES = dict.fromkeys(UIDS, "display value")
NAMES = {U: "RECT-T", V: "RECT-B", W: "RECT-PAD"}
NATIVE_POSES = {U: (70, 110, 0, 1), V: (200, 50, -90, 2), W: (90, 140, 0, 1)}
NATIVE_PADS = {
    U: (("1", "GROUND", 0, 0, 8, 12),),
    V: (("01", "SIGNAL", 10, 0, 8, 12), ("1", "GROUND", -10, 0, 8, 12)),
    W: (("1", "GROUND", 0, 0, 12, 12),),
}
DESIGN_PINS = {U: {"1": "GROUND"}, V: {"01": "SIGNAL", "1": "GROUND"}, W: {"1": "GROUND"}}
DESIGN_PADS = {U: [["1", 0, 0, 8, 12]],
               V: [["01", 10, 0, 8, 12], ["1", -10, 0, 8, 12]], W: [["1", 0, 0, 12, 12]]}
DESIGN_PLACES = {U: [70, 110, 0], V: [200, 50, 270], W: [90, 140, 0]}
BASE_ROLES = {U: ("FIT", "machine", "T"), V: ("FIT", "hand", "B"), W: ("DNP", None, "T")}
FRAME = {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"}


def literal(value):
    return project.canonical(value).encode()


def document(kind, uid, rows, *, reverse=False):
    header = ("DOCHEAD", uid, {"docType": kind, "uuid": uid, "client": "native-producer"})
    numbered = list(enumerate(rows, 2))
    if reverse:
        numbered.reverse()
    return "".join(f"{project.canonical(dict(type=typ, id=key, ticket=ticket))}"
                   f"||{project.canonical(body)}|\n"
                   for ticket, (typ, key, body) in [(1, header), *numbered])


def attr(component, key, value):
    return "ATTR", component + "/" + key, {"parentId": component, "key": key, "value": value}


def saved_documents(refs, poses, pads, names, pcb_id, reverse, declarations):
    contents = {}
    for domain, key, file in (("PCB", pcb_id, "b.epcb2"), ("SCH_PAGE", "p-logged", "s.esch2")):
        rows, libraries = [], []
        if domain == "PCB":
            for layer, role in ((1, "TOP"), (2, "BOTTOM")):
                rows.extend((("LAYER", json.dumps(["LAYER", layer]), dict(use=True, layerType=role, layerId=layer)),
                             ("LAYER_PHYS", json.dumps(["LAYER_PHYS", layer]), dict(zIndex=layer))))
            # Display canvas is not the physical coordinate origin or a bottom-view transform.
            rows.append(("CANVAS", "CANVAS", dict(originX=991, originY=-774, unit="mm")))
        for uid in (tuple(refs)[::-1] if reverse else refs):
            owner, device, package = "record/" + uid, "device/" + uid, names[uid]
            x, y, angle, layer = poses[uid]
            inner, outer, library_claims = declarations.get((domain, uid), ({}, {}, {}))
            embedded = {"Unique ID": uid, "DeviceName": json.dumps({"uuid": device, "name": "display-only"})} | inner
            rows.append(("COMPONENT", owner,
                         dict(x=x, y=y, angle=angle, layerId=layer, locked=uid == V, attrs=embedded)))
            rows.extend(attr(owner, field, value) for field, value in
                        (("Designator", refs[uid]), ("Unique ID", uid), ("Footprint", package), ("Device", device)))
            rows.extend(attr(owner, field, value) for field, value in outer.items())
            libraries.append(document("DEVICE", device, [
                ("META", "meta", {"attributes": {"Symbol": "symbol-" + uid, "Footprint": package} | library_claims})]))
            if domain != "PCB":
                continue
            lib = [("CANVAS", "CANVAS", dict(originX=0, originY=0))]
            for pin, net, px, py, w, h in pads[uid]:
                local = "pad-" + pin
                lib.append(("PAD", local, dict(num=pin, centerX=px, centerY=py, layerId=layer, padAngle=0,
                            hole=None, specialPad=[], defaultPad=dict(padType="RECT", width=w, height=h, radius=0))))
                rows.append(("PAD_NET", json.dumps(["PAD_NET", owner, pin, local]), {"padNet": net}))
            libraries.append(document("FOOTPRINT", package, lib, reverse=reverse))
        board = document(domain, key, rows, reverse=reverse)
        lib = "".join(libraries if not reverse else libraries[::-1])
        contents[file] = (lib + board if reverse else board + lib).encode()
    contents["source.eprj3"] = literal({"name": "display name", "format": "folder",
                                       "profile": {"pcbs": {pcb_id: {}}, "sheets": {"p-logged": {}}}})
    return contents


def independent_intent(fingerprint, name, refs=REFS, *, roles=BASE_ROLES, places=DESIGN_PLACES,
                       pads=DESIGN_PADS, pins=DESIGN_PINS, names=NAMES, values=None, reorder=False):
    order = tuple(refs)[::-1] if reorder else tuple(refs)
    parts = [dict(id=refs[uid], object_id=uid, value="display value" if values is None else values[uid], pins=pins[uid],
                  footprint={"name": names[uid], "pads": pads[uid][::-1] if reorder else pads[uid]})
             for uid in order]
    return {"parts": parts, "revision": fingerprint, "variant": name,
            "pcb": {"place": {refs[uid]: places[uid] for uid in order}},
            "assembly": {"variant": name, "revision": fingerprint, "coordinates": dict(FRAME),
                         "items": [dict(object_id=uid, state=roles[uid][0], installation=roles[uid][1], layer=roles[uid][2])
                                   for uid in order]}}


def original_export(fingerprint, refs, poses, pins, mpns, packages, project_id, *,
                    poses_present=True, values=None):
    sides = {}
    for domain, order in (("sch", tuple(refs)[::-1]), ("pcb", tuple(refs))):
        components = {}
        for uid in order:
            props = {"Unique ID": uid, "Designator": refs[uid],
                     "Value": "display value" if values is None else values[uid], "Footprint": packages[uid]}
            if mpns[domain].get(uid) is not None:
                props["Manufacturer Part"] = mpns[domain][uid]
            components["export/" + uid] = {"props": props,
                                          "pinInfoMap": {key: {"number": key, "net": net}
                                                         for key, net in sorted(pins[uid].items(), reverse=True)}}
        sides[domain] = {"projectId": project_id, "version": "2.0.0", "components": components}
    value = dict(sides)
    if poses_present:
        value["poses"] = [dict(object_id=uid, ref=refs[uid], layer=poses[uid][3], x=poses[uid][0],
                               y=poses[uid][1], angle=poses[uid][2], locked=uid == V)
                          for uid in reversed(tuple(refs))]
    raw = {"ok": True, "value": value}
    raw["forgepcb"] = nets.seal(raw, fingerprint, "synthetic independent reopen")
    return literal(raw)


class AssemblyVariantDeltaTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def fixture(self, *, name="prototype-a", refs=REFS, native_poses=NATIVE_POSES, native_pads=NATIVE_PADS,
                native_packages=NAMES, obs_poses=None, obs_pins=DESIGN_PINS, mpns=None, obs_packages=None,
                project_id="independent engineering project", pcb_id="source-board-uuid",
                reversed_rows=False, intent=None, obs_show_poses=True, native_claims=None, obs_values=None):
        root = self.root / str(len(list(self.root.iterdir())))
        root.mkdir()
        native_bytes = saved_documents(refs, native_poses, native_pads, native_packages, pcb_id, reversed_rows,
                                       native_claims or {})
        # Producer pins the authored set before any use of the actual saved directory.
        expected = project.digest({key: sha256(raw).hexdigest() for key, raw in native_bytes.items()})
        original = original_export(expected, refs, obs_poses or native_poses, obs_pins,
                                   mpns or {"sch": MPNS, "pcb": MPNS}, obs_packages or native_packages, project_id,
                                   poses_present=obs_show_poses, values=obs_values)
        design = literal(independent_intent(expected, name, refs, **(intent or {})))
        pins = variant.Anchors(expected, sha256(design).hexdigest(), sha256(original).hexdigest(),
                               project_id, pcb_id, "reviewed common native-top axes and origin", name)
        for key, raw in native_bytes.items():
            (root / key).write_bytes(raw)
        return variant.Candidate(root, design, original), pins

    def compare(self, old, new):
        snapshots = [project.snapshot(c.root) for c, _ in (old, new)]
        result = variant.compare(old[0], new[0], before_anchors=old[1], after_anchors=new[1])
        self.assertFalse(result["authorizes_manufacturing"])
        self.assertNotIn("report.tsv", json.dumps(result))
        self.assertEqual(snapshots, [project.snapshot(c.root) for c, _ in (old, new)])
        return result

    def test_two_explicit_variants_on_exact_same_candidate_distinguish_manual_dnp_and_pad(self):
        first = self.fixture()
        second = self.fixture(name="prototype-b", intent={"roles":
                              {U: ("FIT", "hand", "T"), V: ("DNP", None, "B"), W: ("PAD", None, "T")}})
        self.assertEqual(first[1].fingerprint, second[1].fingerprint)
        self.assertNotEqual(first[1].design_sha256, second[1].design_sha256)
        with patch.object(assembly_plan, "resolve", wraps=assembly_plan.resolve) as resolved:
            result = self.compare(first, second)
        self.assertEqual(resolved.call_count, 2)
        self.assertEqual([call.args[0]["variant"] for call in resolved.call_args_list], ["prototype-a", "prototype-b"])
        self.assertEqual([call.kwargs["native"] for call in resolved.call_args_list],
                         [{ref: uid for uid, ref in REFS.items()}] * 2)
        self.assertEqual(result["status"], "CHANGED")
        by_uid = {row["object_id"]: row for row in result["changes"]}
        self.assertEqual(by_uid[U]["assembly"], {"before": {"state": "FIT", "installation": "machine"},
                                                 "after": {"state": "FIT", "installation": "hand"}})
        self.assertEqual(by_uid[V]["assembly"]["after"], {"state": "DNP", "installation": None})
        self.assertEqual(by_uid[W]["assembly"]["after"], {"state": "PAD", "installation": None})
        self.assertTrue(all(set(row) == {"object_id", "assembly"} for row in by_uid.values()))
        self.assertEqual(result["engineering_changes"], ())

    def test_native_reorder_and_ref_swap_are_labels_only(self):
        first = self.fixture()
        second = self.fixture(name="reordered", refs={U: "R2", V: "R1", W: "TP1"},
                              reversed_rows=True, intent={"reorder": True})
        self.assertNotEqual(first[1].fingerprint, second[1].fingerprint)
        result = self.compare(first, second)
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["coordinates"], FRAME)
        self.assertEqual(result["changes"], (
            {"object_id": V, "designator": {"before": "R2", "after": "R1"}},
            {"object_id": U, "designator": {"before": "R1", "after": "R2"}},
        ))

    def test_one_bottom_instance_changes_state_pose_and_actual_world_pads_without_mirroring(self):
        first = self.fixture()
        second = self.fixture(name="moved", native_poses=NATIVE_POSES | {V: (215, 50, 90, 2)},
                              intent={"roles": BASE_ROLES | {V: ("FIT", "machine", "B")},
                                      "places": DESIGN_PLACES | {V: [215, 50, 90]}})
        result = self.compare(first, second)
        self.assertEqual(result["status"], "CHANGED")
        row, = result["changes"]
        self.assertEqual((row["object_id"], row["assembly"]["before"]["installation"],
                          row["assembly"]["after"]["installation"]), (V, "hand", "machine"))
        self.assertEqual(row["pose"], {
            "before": dict(x_mil="200", y_mil="50", rotation_mdeg=270000, layer="B", locked=True),
            "after": dict(x_mil="215", y_mil="50", rotation_mdeg=90000, layer="B", locked=True)})
        pads = {pad["pin"]: pad for pad in row["physical_pads"]}
        self.assertEqual((pads["01"]["before"]["center_mil"], pads["01"]["after"]["center_mil"]),
                         (("200", "40"), ("215", "60")))
        self.assertEqual((pads["1"]["before"]["center_mil"], pads["1"]["after"]["center_mil"]),
                         (("200", "60"), ("215", "40")))
        self.assertEqual(result["engineering_changes"], ())

    def test_material_and_pin_swaps_are_engineering_changes_even_with_equal_counts_and_display(self):
        first = self.fixture()
        changes = {**MPNS, V: "other-family-same-display"}
        second = self.fixture(name="new-part", mpns={"sch": changes, "pcb": changes})
        result = self.compare(first, second)
        self.assertEqual(result["status"], "ENGINEERING_CHANGE")
        self.assertEqual(result["engineering_changes"], ({"object_id": V, "kind": "manufacturer_part_changed"},))

        swapped_pins = DESIGN_PINS | {V: {"01": "GROUND", "1": "SIGNAL"}}
        swapped_native = NATIVE_PADS | {V: (("01", "GROUND", 10, 0, 8, 12), ("1", "SIGNAL", -10, 0, 8, 12))}
        swapped = self.fixture(name="changed-pins", native_pads=swapped_native, obs_pins=swapped_pins,
                               intent={"pins": swapped_pins, "roles": BASE_ROLES | {V: ("DNP", None, "B")}})
        result = self.compare(first, swapped)
        self.assertEqual(result["status"], "ENGINEERING_CHANGE")
        self.assertEqual(result["engineering_changes"],
                         ({"object_id": V, "kind": "pin_declaration_changed", "pins": ("01", "1")},))
        self.assertEqual(result["changes"][0]["assembly"]["after"]["state"], "DNP")
        self.assertNotIn("physical_pads", result["changes"][0])

    def test_physical_local_swap_is_separate_from_pose_and_assembly(self):
        first = self.fixture()
        pads = DESIGN_PADS | {V: [["01", -10, 0, 8, 12], ["1", 10, 0, 8, 12]]}
        actual = NATIVE_PADS | {V: (("01", "SIGNAL", -10, 0, 8, 12), ("1", "GROUND", 10, 0, 8, 12))}
        second = self.fixture(name="relocated-pads", native_pads=actual, intent={"pads": pads})
        result = self.compare(first, second)
        self.assertEqual(result["status"], "ENGINEERING_CHANGE")
        self.assertEqual(result["engineering_changes"],
                         ({"object_id": V, "kind": "local_pad_definition_changed", "pins": ("01", "1")},))
        self.assertEqual(tuple(row["pin"] for row in result["changes"][0]["physical_pads"]), ("01", "1"))
        self.assertNotIn("pose", result["changes"][0])
        self.assertNotIn("assembly", result["changes"][0])

    def test_ref_reuse_does_not_alias_two_different_stable_ids(self):
        first = self.fixture()
        new_uid = "new-stable-terminal"

        def changed(rows):
            return {(new_uid if uid == W else uid): value for uid, value in rows.items()}

        materials = changed(MPNS)
        second = self.fixture(name="new-identity", refs=changed(REFS), native_poses=changed(NATIVE_POSES),
                              native_pads=changed(NATIVE_PADS), native_packages=changed(NAMES),
                              obs_pins=changed(DESIGN_PINS), mpns={"sch": materials, "pcb": materials},
                              intent={"roles": changed(BASE_ROLES), "places": changed(DESIGN_PLACES),
                                      "pins": changed(DESIGN_PINS), "pads": changed(DESIGN_PADS),
                                      "names": changed(NAMES)})
        result = self.compare(first, second)
        self.assertEqual(result["status"], "ENGINEERING_CHANGE")
        self.assertEqual(result["engineering_changes"],
                         ({"object_id": new_uid, "kind": "component_added"},
                          {"object_id": W, "kind": "component_removed"}))
        self.assertEqual(result["changes"], ())

    def test_independent_anchors_fail_before_saved_reads_when_missing_swapped_or_wrong_scope(self):
        before = self.fixture()
        after = self.fixture(name="next", native_poses=NATIVE_POSES | {V: (215, 50, -90, 2)},
                             intent={"places": DESIGN_PLACES | {V: [215, 50, 270]}})
        for inputs, reason, status in (
            ((None, after[1]), "independent_version_anchors_unavailable", "UNKNOWN"),
            ((before[1], before[1]), "design_digest_mismatch", "MISMATCH"),
            ((before[1], replace(after[1], variant="another")), "variant_or_candidate_mismatch", "MISMATCH"),
            ((before[1], replace(after[1], frame_scope="other native axes")), "different_board_or_frame_scope", "MISMATCH"),
            ((before[1], replace(after[1], pcb_id="foreign PCB")), "different_board_or_frame_scope", "MISMATCH"),
        ):
            with self.subTest(reason=reason), patch.object(project, "snapshot",
                                                           side_effect=AssertionError("late original read")):
                report = variant.compare(before[0], after[0], before_anchors=inputs[0], after_anchors=inputs[1])
            self.assertEqual((report["issues"][0]["reason"], report["status"]), (reason, status))
            self.assertEqual(report["changes"], ())

    def test_stale_resealed_export_or_same_revision_of_another_board_never_gives_a_delta(self):
        first = self.fixture()
        second = self.fixture(name="changed", refs={U: "R2", V: "R1", W: "TP1"})
        stale = replace(second[0], observations=first[0].observations)
        self.assertEqual(self.compare(first, (stale, second[1]))["issues"][0]["reason"], "export_digest_mismatch")
        wrapped = json.loads(first[0].observations)
        wrapped["forgepcb"] = nets.seal(wrapped, second[1].fingerprint, "synthetic independent reopen")
        raw = literal(wrapped)
        still_untrusted = replace(second[0], observations=raw)
        self.assertEqual(self.compare(first, (still_untrusted, second[1]))["issues"][0]["reason"],
                         "export_digest_mismatch")
        # Even an independently pinned, wrong proposal cannot overwrite the
        # observed ref/UID association or gain a new native candidate.
        pinned = replace(second[1], observations_sha256=sha256(raw).hexdigest())
        report = self.compare(first, (still_untrusted, pinned))
        self.assertEqual(report["issues"][0]["reason"], "invalid_or_unbound_assembly_intent")
        self.assertEqual(report["changes"], ())
        different = self.fixture(name="foreign", pcb_id="foreign PCB")
        self.assertEqual(self.compare(first, different)["status"], "MISMATCH")
        spoofed = replace(first[1], pcb_id="fake board")
        report = self.compare((first[0], spoofed), (first[0], spoofed))
        self.assertEqual(report["issues"][0]["reason"], "saved_board_identity_mismatch")

    def test_independent_plan_cannot_fill_missing_or_wrong_pad_layers_poses_or_footprints(self):
        first = self.fixture()
        wrong_native = self.fixture(name="bad-position", native_poses=NATIVE_POSES | {V: (203, 50, -90, 2)})
        wrong_observed = self.fixture(name="bad-reopen", obs_poses=NATIVE_POSES | {V: (203, 50, -90, 2)})
        missing_pad = self.fixture(name="bad-pad", native_pads=NATIVE_PADS | {V: NATIVE_PADS[V][:1]})
        wrong_pkg = self.fixture(name="bad-fp", native_packages=NAMES | {V: "same-shape-other-library"},
                                 obs_packages=NAMES)
        wrong_pad = self.fixture(name="bad-size", native_pads=NATIVE_PADS |
                                 {V: (("01", "SIGNAL", 10, 0, 9, 12), NATIVE_PADS[V][1])})
        for scene, reason in (
            (wrong_native, "saved_pose_or_intent_unverified"), (wrong_observed, "saved_pose_or_intent_unverified"),
            (missing_pad, "saved_delivery_or_pad_evidence_unverified"),
            (wrong_pkg, "saved_delivery_or_pad_evidence_unverified"),
            (wrong_pad, "saved_pad_vs_independent_design_mismatch"),
        ):
            with self.subTest(reason=reason):
                report = self.compare(first, scene)
                self.assertIn(report["status"], ("MISMATCH", "UNKNOWN"))
                self.assertEqual(report["changes"], ())
                self.assertEqual(report["issues"][0]["reason"], reason)

    def test_saved_instance_and_its_device_material_cannot_be_replaced_by_an_old_export_claim(self):
        agrees = {"Manufacturer Part": MPNS[V]}
        first = self.fixture(native_claims={("PCB", V): (agrees, agrees, agrees)})
        self.assertEqual(self.compare(first, first)["status"], "MATCH")
        for domain, declarations, reason in (
            ("PCB", ({"Manufacturer Part": "new-part"}, {}, {}), "saved_material_vs_export_mismatch"),
            ("SCH_PAGE", ({}, {"Value": "new value"}, {}), "saved_material_vs_export_mismatch"),
            ("PCB", ({}, {}, {"Manufacturer Part": "other-library-part"}), "saved_material_vs_export_mismatch"),
            ("PCB", ({"Manufacturer Part": "new-part"}, agrees, {}), "conflicting_saved_material_declarations"),
        ):
            scene = self.fixture(name="a-new-save", native_claims={(domain, V): declarations},
                                 intent={"roles": BASE_ROLES | {V: ("DNP", None, "B")}})
            # Actual candidate bytes are newly pinned and export sealed by
            # the producer. The raw asserted material is still different.
            with self.subTest(declarations=declarations):
                result = self.compare(first, scene)
                self.assertIn(result["status"], ("MISMATCH", "UNKNOWN"))
                self.assertEqual(result["issues"], ({"side": "after", "reason": reason},))
                self.assertEqual(result["changes"], ())

    def test_same_candidate_direct_mpn_conflict_preserves_other_verified_deltas(self):
        field = "Manufacturer Part"
        roles = BASE_ROLES | {U: ("FIT", "hand", "T"), V: ("DNP", None, "B")}
        old = self.fixture()
        without_bottom = {uid: material for uid, material in MPNS.items() if uid != V}
        for reversed_rows, single_export in product((False, True), repeat=2):
            with self.subTest(reversed_rows=reversed_rows, single_export=single_export):
                # The source values are ordinary native instance declarations,
                # not attributed to the independently pinned dual export.
                scene = self.fixture(name="later", reversed_rows=reversed_rows,
                                     native_claims={("SCH_PAGE", V): ({}, {field: "LEFT"}, {}),
                                                    ("PCB", V): ({field: "RIGHT"}, {}, {})},
                                     native_poses=NATIVE_POSES | {V: (215, 50, 90, 2)},
                                     intent={"roles": roles, "places": DESIGN_PLACES | {V: [215, 50, 90]}},
                                     mpns={"sch": without_bottom | ({V: "LEFT"} if single_export else {}),
                                           "pcb": without_bottom})
                for first, last, side in ((old, scene, "after"), (scene, old, "before")):
                    result = self.compare(first, last)
                    self.assertEqual(result["status"], "MISMATCH")
                    self.assertEqual(result["material_unknown"], (V,))
                    self.assertEqual(result["engineering_changes"], ())
                    self.assertEqual(result[side]["fingerprint"], scene[1].fingerprint)
                    issues, = result["issues"]
                    self.assertEqual({key: value for key, value in issues.items() if key != "sources"},
                                     {"side": side, "reason": "saved_instance_material_cross_domain_mismatch",
                                      "object_id": V, "field": field})
                    owner = "record/" + V
                    srcs = (
                        ("SCH_PAGE", "s.esch2", owner + "/" + field, "ATTR", "instance_attr", "value", "LEFT"),
                        ("PCB", "b.epcb2", owner, "COMPONENT", "inline_component", "attrs." + field, "RIGHT"),
                    )
                    for observed, (domain, path, record_id, kind, source, field_path, want) in zip(
                            issues["sources"], srcs, strict=True):
                        rows = (scene[0].root / path).read_text(encoding="utf-8").splitlines()
                        line, payload = next((i, json.loads(body.removesuffix("|")))
                                             for i, row in enumerate(rows, 1)
                                             for hdr, body in (row.split("||", 1),)
                                             if (json.loads(hdr)["type"], json.loads(hdr)["id"]) == (kind, record_id))
                        self.assertEqual(payload["value"] if kind == "ATTR" else payload["attrs"][field], want)
                        self.assertEqual(observed, dict(domain=domain, path=path, line=line, instance_id=owner,
                                                       record_id=record_id, source=source, field_path=field_path,
                                                       value=want))
                    rows = {row["object_id"]: row for row in result["changes"]}
                    was, now = ("before", "after") if side == "after" else ("after", "before")
                    self.assertEqual(rows[U]["assembly"][now], {"state": "FIT", "installation": "hand"})
                    self.assertEqual(rows[V]["assembly"][was], {"state": "FIT", "installation": "hand"})
                    self.assertEqual(rows[V]["assembly"][now], {"state": "DNP", "installation": None})
                    self.assertEqual((rows[V]["pose"][was]["rotation_mdeg"], rows[V]["pose"][now]["rotation_mdeg"]),
                                     (270000, 90000))
                    self.assertTrue(all(row["layer"] == "B" for row in rows[V]["pose"].values()))
                    self.assertEqual(tuple(row["pin"] for row in rows[V]["physical_pads"]), ("01", "1"))

    def test_missing_equal_unsupported_and_unrelated_native_material_do_not_create_comparability(self):
        field = "Manufacturer Part"
        left = {field: "LEFT"}
        right = {field: "RIGHT"}
        unreported = {W: MPNS[W]}
        mpns = {"sch": unreported, "pcb": unreported}
        roles = {"roles": BASE_ROLES | {V: ("DNP", None, "B")}}
        left_only = {("SCH_PAGE", V): ({}, left, {})}
        empty = self.fixture(mpns=mpns)
        left_before = self.fixture(mpns=mpns, native_claims=left_only)
        for label, old, claims in (
                ("equal", empty, left_only | {("PCB", V): (left, {}, {})}),
                ("one side missing", empty, left_only),
                ("null", empty, left_only | {("PCB", V): ({field: None}, {}, {})}),
                ("empty", empty, left_only | {("PCB", V): ({}, {field: ""}, {})}),
                ("whitespace", empty, left_only | {("PCB", V): ({field: "  "}, {}, {})}),
                ("padded", empty, left_only | {("PCB", V): ({field: " RIGHT "}, {}, {})}),
                ("library-only", empty, left_only | {("PCB", V): ({}, {}, right)}),
                ("different UID same candidate", empty, left_only | {("PCB", U): (right, {}, {})}),
                ("same UID two candidates", left_before, {("PCB", V): (right, {}, {})})):
            with self.subTest(label=label):
                scene = self.fixture(name="later", native_claims=claims, mpns=mpns, intent=roles)
                out = self.compare(old, scene)
                self.assertEqual((out["status"], out["material_unknown"], out["issues"], out["engineering_changes"]),
                                 ("UNKNOWN", tuple(sorted((U, V))), (), ()))
                self.assertEqual(out["changes"][0]["assembly"]["after"]["state"], "DNP")

    def test_direct_mpn_conflict_coexists_with_separate_proven_change_and_missing_coverage(self):
        field = "Manufacturer Part"
        old = self.fixture()
        newer = self.fixture(name="later", refs={U: "R2", V: "R1", W: "TP1"},
                             native_claims={("SCH_PAGE", V): ({}, {field: "LEFT"}, {}),
                                            ("PCB", V): ({field: "RIGHT"}, {}, {})},
                             mpns={"sch": {U: "verified replacement"}, "pcb": {U: "verified replacement"}})
        report = self.compare(old, newer)
        self.assertEqual(report["status"], "MISMATCH")
        self.assertEqual(report["material_unknown"], tuple(sorted((V, W))))
        self.assertEqual(report["engineering_changes"], ({"object_id": U, "kind": "manufacturer_part_changed"},))
        issue, = report["issues"]
        self.assertEqual((issue["object_id"], issue["side"]), (V, "after"))
        self.assertEqual(report["changes"], (
            {"object_id": V, "designator": {"before": "R2", "after": "R1"}},
            {"object_id": U, "designator": {"before": "R1", "after": "R2"}},
        ))

    def test_material_rows_use_pinned_bytes_at_the_actual_parse(self):
        field = "Manufacturer Part"
        claims = {("SCH_PAGE", V): ({}, {field: "LEFT"}, {}), ("PCB", V): ({field: "LEFT"}, {}, {})}
        mpns = {"sch": {}, "pcb": {}}
        old, new = self.fixture(mpns=mpns), self.fixture(name="later", mpns=mpns, native_claims=claims)
        path = new[0].root / "s.esch2"
        original = path.read_bytes()
        drifted = original.replace(b'"LEFT"', b'"DRFT"', 1)
        self.assertEqual(len(drifted), len(original))
        self.assertNotEqual(drifted, original)
        read_bytes = Path.read_bytes
        verify_delivery = variant.build_binding.verify_delivery
        ready = False
        substitutions = []

        def verified(root, *args):
            nonlocal ready
            verify_delivery(root, *args)
            ready = root == new[0].root

        def read_file(chosen):
            if ready and chosen == path and not substitutions:
                substitutions.append(chosen)
                return drifted
            return read_bytes(chosen)

        with patch.object(Path, "read_bytes", read_file), patch.object(variant.build_binding, "verify_delivery", verified):
            report = self.compare(old, new)
        self.assertEqual(substitutions, [path])
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual((report["status"], report["issues"], report["changes"]),
                         ("UNKNOWN", ({"side": "after", "reason": "saved_delivery_or_pad_evidence_unverified"},), ()))

    def test_explicit_empty_and_null_do_not_resurrect_old_material_from_a_current_seal(self):
        material = {"Manufacturer Part": MPNS[V]}
        before = self.fixture(native_claims={(side, V): (material, {}, {}) for side in ("SCH_PAGE", "PCB")})
        for scalar in ("", None):
            for exported in (MPNS, MPNS | {V: "another-unproven-code"}):
                with self.subTest(scalar=scalar, exported=exported[V]):
                    # No current source for this UID in either saved domain.
                    # Other component DEVICE MPNs, even identical, are irrelevant.
                    claims = {("SCH_PAGE", V): ({"Manufacturer Part": scalar}, {}, {}),
                              ("PCB", V): ({}, {"Manufacturer Part": scalar}, {}),
                              ("PCB", U): ({}, {}, material)}
                    after = self.fixture(name="clear", native_claims=claims,
                                         mpns={"sch": exported, "pcb": exported},
                                         intent={"roles": BASE_ROLES | {V: ("DNP", None, "B")}})
                    self.assertNotEqual(before[1].fingerprint, after[1].fingerprint)
                    self.assertEqual(nets.decode(after[0].observations)[2]["fingerprint"], after[1].fingerprint)
                    report = self.compare(before, after)
                    self.assertEqual((report["status"], report["material_unknown"]), ("UNKNOWN", (V,)))
                    self.assertEqual(report["engineering_changes"], ())
                    row, = report["changes"]
                    self.assertEqual((row["object_id"], row["assembly"]["after"]["state"]), (V, "DNP"))
                    self.assertEqual(self.compare(after, before)["material_unknown"], (V,))

    def test_missing_optional_field_and_valid_current_bound_material_are_not_clears(self):
        material = {"Manufacturer Part": MPNS[V]}
        before = self.fixture(native_claims={(side, V): (material, {}, {}) for side in ("SCH_PAGE", "PCB")})
        roles = {"roles": BASE_ROLES | {V: ("DNP", None, "B")}}
        legacy_omission = self.fixture(name="legacy", intent=roles)
        report = self.compare(before, legacy_omission)
        self.assertEqual((report["status"], report["material_unknown"]), ("CHANGED", ()))
        current_binding = self.fixture(name="bound-device", intent=roles,
                                       native_claims={("PCB", V): ({"Manufacturer Part": None}, {}, material),
                                                      ("SCH_PAGE", V): ({}, {"Manufacturer Part": ""}, material)})
        report = self.compare(before, current_binding)
        self.assertEqual((report["status"], report["material_unknown"]), ("CHANGED", ()))
        self.assertEqual(report["changes"][0]["assembly"]["after"]["state"], "DNP")

        # A bound library with an explicit empty field is also not evidence.
        # A valid source on the opposite document alone cannot settle that
        # document's explicit clearing without a supported precedence rule.
        one_sided_clear = self.fixture(name="unresolved", intent=roles,
                                       native_claims={("PCB", V): ({}, {}, {"Manufacturer Part": ""}),
                                                      ("SCH_PAGE", V): (material, {}, {})})
        report = self.compare(before, one_sided_clear)
        self.assertEqual((report["status"], report["material_unknown"]), ("UNKNOWN", (V,)))
        self.assertEqual(report["changes"][0]["assembly"]["after"]["state"], "DNP")

    def test_saved_value_clear_in_either_domain_does_not_hide_proven_state_pose_or_pads(self):
        declared = {"Value": "display value", "Manufacturer Part": MPNS[V]}
        before_claims = {(side, V): (declared, {}, {}) for side in ("SCH_PAGE", "PCB")}
        before = self.fixture(native_claims=before_claims)
        for side, location, clear in product(("SCH_PAGE", "PCB"), (0, 1), ("", None)):
            with self.subTest(side=side, location=location, clear=clear):
                sources = [{}, {}, {"Value": declared["Value"]}]
                # A library default and the opposite domain show the old
                # value, but neither is the current instance's declaration.
                sources[location] = declared | {"Value": clear}
                after = self.fixture(name="value-clear", native_claims=before_claims | {(side, V): tuple(sources)},
                                     native_poses=NATIVE_POSES | {V: (215, 50, 90, 2)},
                                     intent={"places": DESIGN_PLACES | {V: [215, 50, 90]},
                                             "roles": BASE_ROLES | {V: ("DNP", None, "B")}})
                sch, pcb, receipt = nets.decode(after[0].observations)
                self.assertEqual(receipt["fingerprint"], after[1].fingerprint)
                self.assertEqual((sch[V].attrs["Value"], pcb[V].attrs["Value"]), ("display value", "display value"))
                out = self.compare(before, after)
                self.assertEqual((out["status"], out["material_unknown"], out["engineering_changes"]),
                                 ("UNKNOWN", (V,), ()))
                row, = out["changes"]
                self.assertEqual((row["object_id"], row["assembly"]["after"]["state"]), (V, "DNP"))
                self.assertEqual((row["pose"]["before"]["layer"], row["pose"]["after"]["layer"],
                                  row["pose"]["before"]["rotation_mdeg"], row["pose"]["after"]["rotation_mdeg"]),
                                 ("B", "B", 270000, 90000))
                self.assertEqual([(p["pin"], p["after"]["center_mil"]) for p in row["physical_pads"]],
                                 [("01", ("215", "60")), ("1", ("215", "40"))])
                self.assertEqual(self.compare(after, before)["material_unknown"], (V,))

    def test_same_domain_concrete_value_and_legacy_value_omission_are_not_unresolved_clears(self):
        value = {"Value": "display value"}
        material = {"Manufacturer Part": MPNS[V]}
        native = {(side, V): (value | material, {}, {}) for side in ("SCH_PAGE", "PCB")}
        before = self.fixture(native_claims=native)
        roles = {"roles": BASE_ROLES | {V: ("DNP", None, "B")}}
        for claims in (
            {(side, V): (material, {}, {}) for side in ("SCH_PAGE", "PCB")},
            native | {("PCB", V): (material | {"Value": None}, value, {}),
                      ("SCH_PAGE", V): (value | material, {"Value": ""}, {})},
        ):
            after = self.fixture(name="value-known", native_claims=claims, intent=roles)
            result = self.compare(before, after)
            self.assertEqual((result["status"], result["material_unknown"]), ("CHANGED", ()))
            self.assertEqual(result["changes"][0]["assembly"]["after"]["state"], "DNP")

    def test_explicit_empty_design_and_export_value_conflicts_with_nonempty_saved_instance_value(self):
        independent_values = VALUES | {V: ""}
        native = {(side, V): ({"Manufacturer Part": MPNS[V]}, {}, {"Value": "display default"})
                  for side in ("SCH_PAGE", "PCB")}
        before = self.fixture(native_claims=native, obs_values=independent_values,
                              intent={"values": independent_values})
        self.assertEqual(self.compare(before, before)["status"], "MATCH")
        roles = {"values": independent_values, "roles": BASE_ROLES | {V: ("DNP", None, "B")}}
        omitted = self.fixture(name="new-intent-old-bytes", native_claims=native,
                               obs_values=independent_values, intent=roles)
        out = self.compare(before, omitted)
        self.assertEqual((out["status"], out["material_unknown"]), ("CHANGED", ()))
        self.assertEqual(out["changes"][0]["assembly"]["after"]["state"], "DNP")

        for side, location in product(("SCH_PAGE", "PCB"), (0, 1)):
            with self.subTest(side=side, location=location):
                claims = [dict(source) for source in native[side, V]]
                claims[location]["Value"] = "concrete saved nonempty value"
                after = self.fixture(name="new-intent-and-saved-instance", obs_values=independent_values,
                                     native_claims=native | {(side, V): tuple(claims)}, intent=roles)
                self.assertNotEqual(before[1].fingerprint, after[1].fingerprint)
                sch, pcb, receipt = nets.decode(after[0].observations)
                self.assertEqual((sch[V].attrs["Value"], pcb[V].attrs["Value"], receipt["fingerprint"]),
                                 ("", "", after[1].fingerprint))
                for first, last, bad_side in ((before, after, "after"), (after, before, "before")):
                    report = self.compare(first, last)
                    self.assertEqual(report["status"], "MISMATCH")
                    self.assertEqual(report["issues"],
                                     ({"side": bad_side, "reason": "saved_material_vs_export_mismatch"},))

    def test_optional_empty_or_missing_exported_mpn_still_is_not_a_conflicting_value(self):
        saved = {(side, V): ({"Manufacturer Part": MPNS[V], "Value": VALUES[V]}, {}, {})
                 for side in ("SCH_PAGE", "PCB")}
        before = self.fixture(native_claims=saved)
        for optional in ("", None):
            current = MPNS | {V: optional}
            after = self.fixture(name="unspecified-mpn", native_claims=saved,
                                 mpns={"sch": current, "pcb": current},
                                 intent={"roles": BASE_ROLES | {V: ("DNP", None, "B")}})
            result = self.compare(before, after)
            self.assertEqual((result["status"], result["material_unknown"], result["issues"]), ("UNKNOWN", (V,), ()))
            self.assertEqual(result["changes"][0]["assembly"]["after"]["state"], "DNP")

    def test_only_covered_material_can_be_called_unchanged_and_old_pose_optional(self):
        first = self.fixture()
        unknown = self.fixture(name="old-reopen", obs_show_poses=False, mpns={"sch": {}, "pcb": MPNS},
                               intent={"roles": BASE_ROLES | {V: ("DNP", None, "B")}})
        report = self.compare(first, unknown)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["material_unknown"], tuple(sorted(UIDS)))
        self.assertEqual(report["changes"][0]["assembly"]["after"]["state"], "DNP")
        matching = self.fixture(name="old-reopen-known", obs_show_poses=False)
        self.assertEqual(self.compare(first, matching)["status"], "MATCH")
        disagree = self.fixture(name="conflicting-material", mpns={"sch": MPNS, "pcb": MPNS | {V: "not the same"}})
        self.assertEqual(self.compare(first, disagree)["issues"][0]["reason"], "dual_netlist_material_mismatch")

    def test_real_join_saved_output_and_independent_intents_are_actual_inputs_without_cam(self):
        source = joined.BuildJoinTests()
        source.setUp()
        self.addCleanup(source.doCleanups)
        source.set_case(library_first=True, exact_reopen=True)
        published = source.run_join()
        self.assertEqual(published["saved_pads"], 8)
        root = source.out / "project"
        native = (source.out / "nets.json").read_bytes()
        self.assertEqual(native, source.original_receipt)
        # The standalone plan producer uses the original inputs, not
        # design.json or coordinates read back from the project under test.
        fingerprint = json.loads(source.original_receipt)["forgepcb"]["fingerprint"]

        def make_intent(name, items):
            declared = source.design | {"variant": name, "revision": fingerprint,
                                        "assembly": {"variant": name, "revision": fingerprint,
                                                     "coordinates": dict(FRAME), "items": items}}
            raw = literal(declared)
            return (variant.Candidate(root, raw, native),
                    variant.Anchors(fingerprint, sha256(raw).hexdigest(), sha256(source.original_receipt).hexdigest(),
                                    "join", "p-b", "reviewed original top axes", name))

        first = make_intent("independent-first", source.intent["items"])
        second = make_intent("independent-second",
                             [item | {"state": "DNP", "installation": None} if item["object_id"] == "uid-b" else item
                              for item in source.intent["items"]])
        files = set(p.relative_to(source.out) for p in source.out.rglob("*"))
        report = self.compare(first, second)
        self.assertEqual(set(p.relative_to(source.out) for p in source.out.rglob("*")), files)
        self.assertEqual(report["status"], "UNKNOWN")  # export never attests all MPNs
        self.assertEqual(report["issues"], ())
        changed, = report["changes"]
        self.assertEqual(changed["object_id"], "uid-b")
        self.assertEqual(changed["assembly"]["after"]["state"], "DNP")
        self.assertNotIn("pose", changed)

    def test_saved_candidate_drift_during_comparison_does_not_publish_partial_changes(self):
        first, second = self.fixture(), self.fixture(name="later")
        real = fabrication._verify_saved_assembly

        def changed(*args):
            real(*args)
            if args[0] == second[0].root:
                p = first[0].root / "source.eprj3"
                p.write_bytes(p.read_bytes()+b" ")

        with patch.object(fabrication, "_verify_saved_assembly", changed):
            report = variant.compare(first[0], second[0], before_anchors=first[1], after_anchors=second[1])
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["changes"], ())
        self.assertEqual(report["issues"], ({"side": "before", "reason": "original_changed_during_read"},))
