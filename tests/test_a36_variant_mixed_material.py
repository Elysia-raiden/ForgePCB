"""A36 actual saved candidate comparisons; no manufactured variant report."""
from dataclasses import replace
from itertools import product
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_variant_delta as variant

if __package__:
    from . import test_assembly_variant_delta as fixture
else:
    import test_assembly_variant_delta as fixture


U, V, W = fixture.UIDS
FIELD = "Manufacturer Part"
LOCAL = "conflicting_saved_material_declarations"
CROSS = "saved_instance_material_cross_domain_mismatch"
MISSING = {"sch": {}, "pcb": {}}


def local(uid, domain="PCB"):
    return {(domain, uid): ({FIELD: "local-inline"}, {FIELD: "local-outer"}, {})}


def crossed(uid):
    return {("SCH_PAGE", uid): ({}, {FIELD: "left"}, {}), ("PCB", uid): ({FIELD: "right"}, {}, {})}


class MixedMaterialTests(TestCase):
    def setUp(self):
        scene = fixture.AssemblyVariantDeltaTests()
        scene.setUp()
        self.addCleanup(scene.doCleanups)
        self.make, self.compare = scene.fixture, scene.compare

    def assert_sources(self, candidate, issue, expected):
        self.assertEqual(issue["field"], FIELD)
        owner = "record/" + issue["object_id"]
        for source, (domain, label, value) in zip(issue["sources"], expected, strict=True):
            path = {"SCH_PAGE": "s.esch2", "PCB": "b.epcb2"}[domain]
            lines = (candidate.root / path).read_text(encoding="utf-8").splitlines()
            header, body = lines[source["line"] - 1].split("||", 1)
            record = json.loads(header)
            payload = json.loads(body.removesuffix("|"))
            self.assertEqual((source["domain"], source["source"], source["path"], source["instance_id"],
                              source["value"], source["record_id"]), (domain, label, path, owner, value, record["id"]))
            if label == "inline_component":
                self.assertEqual((record["type"], record["id"], source["field_path"], payload["attrs"][FIELD]),
                                 ("COMPONENT", owner, "attrs." + FIELD, value))
            else:
                self.assertEqual((record["type"], payload["parentId"], payload["key"], payload["value"],
                                  source["field_path"]), ("ATTR", owner, FIELD, value, "value"))

    def test_mixed_narrow_direct_conflicts_keep_other_actual_readbacks(self):
        original = self.make()
        for reversed_rows, swap, backwards in product((False, True), repeat=3):
            with self.subTest(reversed_rows=reversed_rows, swap=swap, backwards=backwards):
                amb, other = (V, U) if swap else (U, V)
                changed = self.make(name="later", reversed_rows=reversed_rows,
                                    native_claims=local(amb) | crossed(other), mpns=MISSING,
                                    native_poses=fixture.NATIVE_POSES | {V: (215, 50, 90, 2)},
                                    intent={"places": fixture.DESIGN_PLACES | {V: [215, 50, 90]},
                                            "roles": fixture.BASE_ROLES | {V: ("DNP", None, "B"),
                                                                          U: ("FIT", "hand", "T")}})
                first, last, side = (changed, original, "before") if backwards else (original, changed, "after")
                report = self.compare(first, last)
                self.assertEqual(report["status"], "MISMATCH")
                self.assertIsNone(report["coordinates"])
                self.assertEqual(report[side]["fingerprint"], changed[1].fingerprint)
                self.assertEqual(report["material_unknown"], tuple(sorted(fixture.UIDS)))
                self.assertEqual(report["engineering_changes"], ())
                issues = {issue["reason"]: issue for issue in report["issues"]}
                self.assertEqual(len(report["issues"]), 2)
                self.assertEqual((issues[LOCAL]["object_id"], issues[CROSS]["object_id"]), (amb, other))
                self.assertEqual({issue["side"] for issue in issues.values()}, {side})
                self.assert_sources(changed[0], issues[LOCAL], (("PCB", "inline_component", "local-inline"),
                                                                ("PCB", "instance_attr", "local-outer")))
                self.assert_sources(changed[0], issues[CROSS], (("SCH_PAGE", "instance_attr", "left"),
                                                                ("PCB", "inline_component", "right")))
                changes = {row["object_id"]: row for row in report["changes"]}
                opposite = "after" if backwards else "before"
                self.assertEqual(changes[U]["assembly"][side], {"state": "FIT", "installation": "hand"})
                self.assertEqual(changes[V]["assembly"][side], {"state": "DNP", "installation": None})
                self.assertEqual((changes[V]["pose"][opposite]["rotation_mdeg"],
                                  changes[V]["pose"][side]["rotation_mdeg"]), (270000, 90000))
                self.assertTrue(all(p["layer"] == "B" and p["locked"] for p in changes[V]["pose"].values()))
                self.assertEqual(tuple(p["pin"] for p in changes[V]["physical_pads"]), ("01", "1"))

    def test_isolated_local_conflict_keeps_unknown_and_does_not_choose_a_cross_pair(self):
        before = self.make()
        controls = ({("SCH_PAGE", V): ({}, {FIELD: "another direct code"}, {})}, local(V, "SCH_PAGE"))
        for reversed_rows, added in product((False, True), controls):
            with self.subTest(reversed_rows=reversed_rows, added=added):
                after = self.make(name="later", reversed_rows=reversed_rows, mpns=MISSING,
                                  native_claims=local(V) | added)
                report = self.compare(before, after)
                self.assertEqual((report["status"], report["coordinates"], report["engineering_changes"]),
                                 ("UNKNOWN", None, ()))
                issues = report["issues"]
                self.assertEqual({issue["reason"] for issue in issues}, {LOCAL})
                self.assertTrue(all("sources" in issue for issue in issues))
                domains = tuple(issue["sources"][0]["domain"] for issue in issues)
                self.assertEqual(domains, ("SCH_PAGE", "PCB") if added == controls[1] else ("PCB",))
                for domain, issue in zip(domains, issues, strict=True):
                    self.assertEqual((issue["side"], issue["object_id"]), ("after", V))
                    self.assert_sources(after[0], issue, ((domain, "inline_component", "local-inline"),
                                                          (domain, "instance_attr", "local-outer")))

    def test_hard_material_gates_do_not_get_softened_by_another_narrow_conflict(self):
        original = self.make()
        for reverse, hard in product((False, True), ("populated", "export", "library", "noncanonical")):
            with self.subTest(reverse=reverse, hard=hard):
                mpns = MISSING
                if hard == "populated":
                    other = local(V)
                    mpns = {"sch": {V: "local-inline"}, "pcb": {V: "local-inline"}}
                elif hard == "export":
                    other = {("PCB", V): ({FIELD: "actual"}, {}, {})}
                    mpns = {"sch": {}, "pcb": {V: "claimed"}}
                elif hard == "library":
                    other = {("PCB", V): ({FIELD: "actual"}, {}, {FIELD: "library default"})}
                else:
                    other = {("PCB", V): ({FIELD: " actual "}, {FIELD: "declared"}, {})}
                after = self.make(name="later", reversed_rows=reverse, native_claims=local(U) | other, mpns=mpns)
                report = self.compare(original, after)
                reason = "saved_material_vs_export_mismatch" if hard == "export" else LOCAL
                status = "MISMATCH" if hard == "export" else "UNKNOWN"
                self.assertEqual((report["status"], report["coordinates"], report["changes"], report["issues"]),
                                 (status, None, (), ({"side": "after", "reason": reason},)))

    def test_later_geometry_error_keeps_only_closed_local_evidence_no_delta(self):
        original = self.make()
        different = self.make(name="later", native_claims=local(U) | crossed(V), mpns=MISSING,
                              obs_poses=fixture.NATIVE_POSES | {V: (215, 50, 90, 2)},
                              intent={"roles": fixture.BASE_ROLES | {V: ("DNP", None, "B")}})
        result = self.compare(original, different)
        self.assertEqual((result["status"], result["coordinates"], result["changes"], result["engineering_changes"]),
                         ("MISMATCH", None, (), ()))
        self.assertEqual(result["issues"][0], {"side": "after", "reason": "saved_pose_or_intent_unverified",
                                               "status": "UNKNOWN"})
        self.assertEqual({i["reason"] for i in result["issues"][1:]}, {LOCAL, CROSS})
        self.assertTrue(all(i["side"] == "after" and i["sources"] for i in result["issues"][1:]))

        # A stable and fully checked earlier candidate's notes can be read,
        # while another candidate fails its pose check. Neither is compared.
        stable = self.make(native_claims=local(U) | crossed(V), mpns=MISSING)
        bad_pose = self.make(name="later", obs_poses=fixture.NATIVE_POSES | {V: (215, 50, 90, 2)})
        only_earlier = self.compare(stable, bad_pose)
        self.assertEqual((only_earlier["status"], only_earlier["coordinates"], only_earlier["changes"]),
                         ("MISMATCH", None, ()))
        self.assertEqual(only_earlier["issues"][0], {"side": "after", "reason": "saved_pose_or_intent_unverified",
                                                     "status": "UNKNOWN"})
        self.assertEqual({i["reason"] for i in only_earlier["issues"][1:]}, {LOCAL, CROSS})
        self.assertTrue(all(i["side"] == "before" and i["sources"] for i in only_earlier["issues"][1:]))

        wrong_pad = self.make(name="wrong-pad", native_claims=local(U) | crossed(V), mpns=MISSING,
                              native_pads=fixture.NATIVE_PADS | {U: (("1", "GROUND", 0, 0, 9, 12),)})
        hard_mismatch = self.compare(original, wrong_pad)
        self.assertEqual((hard_mismatch["status"], hard_mismatch["coordinates"], hard_mismatch["changes"]),
                         ("MISMATCH", None, ()))
        self.assertEqual(hard_mismatch["issues"][0], {"side": "after", "status": "MISMATCH",
                                                     "reason": "saved_pad_vs_independent_design_mismatch"})
        self.assertEqual({i["reason"] for i in hard_mismatch["issues"][1:]}, {LOCAL, CROSS})

        # If that earlier side moves during the failed geometry read, the
        # hard geometry reason remains but the old locators are withheld.
        original = variant.fabrication._verify_saved_assembly
        stale = stable[0].root / "s.esch2"

        def late(root, *args):
            if root == bad_pose[0].root:
                stale.write_bytes(stale.read_bytes() + b" ")
            return original(root, *args)

        with patch.object(variant.fabrication, "_verify_saved_assembly", late):
            withheld = variant.compare(stable[0], bad_pose[0], before_anchors=stable[1], after_anchors=bad_pose[1])
        self.assertEqual((withheld["status"], withheld["coordinates"], withheld["changes"], withheld["issues"]),
                         ("UNKNOWN", None, (), ({"side": "after", "reason": "saved_pose_or_intent_unverified"},)))

    def test_first_layout_refusal_cannot_hide_the_other_exact_candidate(self):
        for reverse, fault, backwards in product((False, True), ("pose", "pad"), (False, True)):
            with self.subTest(reverse=reverse, fault=fault, backwards=backwards):
                if fault == "pose":
                    flaw = {"obs_poses": fixture.NATIVE_POSES | {V: (215, 50, 90, 2)}}
                    reason, status = "saved_pose_or_intent_unverified", "UNKNOWN"
                else:
                    flaw = {"native_pads": fixture.NATIVE_PADS | {U: (("1", "GROUND", 0, 0, 9, 12),)}}
                    reason, status = "saved_pad_vs_independent_design_mismatch", "MISMATCH"
                invalid = self.make(name="layout-refused", reversed_rows=reverse, **flaw)
                stable = self.make(name="material-issues", reversed_rows=reverse,
                                   native_claims=local(U) | crossed(V), mpns=MISSING,
                                   intent={"roles": fixture.BASE_ROLES | {V: ("DNP", None, "B")}})
                old, new, failing, located = ((stable, invalid, "after", "before") if backwards else
                                              (invalid, stable, "before", "after"))
                result = self.compare(old, new)
                self.assertEqual((result["status"], result["coordinates"], result["changes"], result["engineering_changes"]),
                                 ("MISMATCH", None, (), ()))
                self.assertEqual(result["issues"][0], {"side": failing, "reason": reason, "status": status})
                intra, cross = result["issues"][1:]
                self.assertEqual((intra["reason"], intra["object_id"], intra["side"]), (LOCAL, U, located))
                self.assertEqual((cross["reason"], cross["object_id"], cross["side"]), (CROSS, V, located))
                self.assert_sources(stable[0], intra, (("PCB", "inline_component", "local-inline"),
                                                       ("PCB", "instance_attr", "local-outer")))
                self.assert_sources(stable[0], cross, (("SCH_PAGE", "instance_attr", "left"),
                                                       ("PCB", "inline_component", "right")))

    def test_first_layout_failure_keeps_priority_over_later_layout_or_identity_failure(self):
        first = self.make(name="earlier-pose-refused", obs_poses=fixture.NATIVE_POSES | {V: (215, 50, 90, 2)})
        second = self.make(name="later-pad-refused", native_claims=local(U) | crossed(V), mpns=MISSING,
                           native_pads=fixture.NATIVE_PADS | {U: (("1", "GROUND", 0, 0, 9, 12),)})
        for old, new, reason, status, located in (
                (first, second, "saved_pose_or_intent_unverified", "UNKNOWN", "after"),
                (second, first, "saved_pad_vs_independent_design_mismatch", "MISMATCH", "before")):
            with self.subTest(reason=reason):
                result = self.compare(old, new)
                self.assertEqual((result["status"], result["coordinates"], result["changes"]), ("MISMATCH", None, ()))
                self.assertEqual(result["issues"][0], {"side": "before", "reason": reason, "status": status})
                self.assertEqual({(i["reason"], i["side"]) for i in result["issues"][1:]},
                                 {(LOCAL, located), (CROSS, located)})
        wrong_uid = {("PCB", V): ({FIELD: "right", "Unique ID": U}, {}, {})}
        ambiguous = self.make(name="later-wrong-identity", native_claims=local(U) | crossed(V) | wrong_uid,
                              mpns=MISSING)
        result = self.compare(first, ambiguous)
        self.assertEqual((result["status"], result["coordinates"], result["issues"], result["changes"]),
                         ("UNKNOWN", None, ({"side": "before", "reason": "saved_pose_or_intent_unverified"},), ()))

    def test_later_candidate_read_after_first_layout_failure_still_has_to_close(self):
        first = self.make(name="earlier-pose-refused", obs_poses=fixture.NATIVE_POSES | {V: (215, 50, 90, 2)})
        stable = self.make(name="later-material-issues", native_claims=local(U) | crossed(V), mpns=MISSING)
        original = variant.fabrication._verify_saved_assembly
        path = stable[0].root / "s.esch2"
        checked = []

        def late(root, *args):
            result = original(root, *args)
            if root == stable[0].root:
                checked.append(root)
                path.write_bytes(path.read_bytes() + b" ")
            return result

        with patch.object(variant.fabrication, "_verify_saved_assembly", late):
            result = variant.compare(first[0], stable[0], before_anchors=first[1], after_anchors=stable[1])
        self.assertEqual(checked, [stable[0].root])
        self.assertEqual((result["status"], result["coordinates"], result["issues"], result["changes"]),
                         ("UNKNOWN", None, ({"side": "before", "reason": "saved_pose_or_intent_unverified"},), ()))

    def test_peer_payload_close_does_not_release_a_changed_earlier_original(self):
        for reverse, blocked, replacement in product((False, True), repeat=3):
            with self.subTest(reverse=reverse, blocked=blocked, same_bytes_replacement=replacement):
                flaw = {"obs_poses": fixture.NATIVE_POSES | {V: (215, 50, 90, 2)}} if blocked else {}
                earlier = self.make(name="earlier", reversed_rows=reverse, native_claims=local(U) | crossed(V),
                                    mpns=MISSING, **flaw)
                peer = self.make(name="peer", reversed_rows=reverse)
                path = earlier[0].root / "s.esch2"
                old = path.read_bytes()
                new = old.replace(b'"left"', b'"swap"', 1)
                self.assertNotEqual(old, new)
                self.assertEqual(len(old), len(new))
                temp = path.with_suffix(".replacement")
                if replacement:
                    temp.write_bytes(old)
                    self.assertNotEqual(path.lstat().st_ino, temp.lstat().st_ino)
                snapshots = {earlier[0].root: 0, peer[0].root: 0}
                changed = []
                read = variant.project.snapshot

                def close(root, *args, **kwargs):
                    snapshots[root] += 1
                    if root == peer[0].root and snapshots[root] == 3:
                        self.assertEqual(snapshots[earlier[0].root], 2 if blocked else 3)
                        self.assertEqual(path.read_bytes(), old)
                        if replacement:
                            temp.replace(path)
                        else:
                            path.write_bytes(new)
                        changed.append(root)
                    return read(root, *args, **kwargs)

                with patch.object(variant.project, "snapshot", close):
                    result = variant.compare(earlier[0], peer[0], before_anchors=earlier[1], after_anchors=peer[1])
                self.assertEqual(changed, [peer[0].root])
                self.assertEqual(path.read_bytes(), old if replacement else new)
                expected = "saved_pose_or_intent_unverified" if blocked else "original_changed_during_read"
                self.assertEqual((result["status"], result["coordinates"], result["issues"], result["changes"]),
                                 ("UNKNOWN", None, ({"side": "before", "reason": expected},), ()))

    def test_moving_source_and_wrong_identity_or_export_withhold_saved_claims(self):
        old = self.make()
        claims = local(U) | crossed(V)
        wrong_id = {("PCB", V): ({FIELD: "right", "Unique ID": U}, {}, {})}
        ambiguous = self.make(name="ambiguous", native_claims=claims | wrong_id, mpns=MISSING)
        result = self.compare(old, ambiguous)
        self.assertEqual(result["issues"], ({"side": "after", "reason": "saved_delivery_or_pad_evidence_unverified"},))
        later = self.make(name="later", native_claims=claims, mpns=MISSING)
        wrong_export = replace(later[0], observations=old[0].observations)
        result = self.compare(old, (wrong_export, later[1]))
        self.assertEqual(result["issues"], ({"side": "after", "reason": "export_digest_mismatch"},))
        # The actual file changes after reading qualified material and before
        # the non-material gate; no locators should leave that moving cut.
        original = variant.fabrication._verify_saved_assembly
        changed = later[0].root / "s.esch2"

        def late(root, *args):
            original(root, *args)
            if root == later[0].root:
                changed.write_bytes(changed.read_bytes() + b" ")

        with patch.object(variant.fabrication, "_verify_saved_assembly", late):
            result = variant.compare(old[0], later[0], before_anchors=old[1], after_anchors=later[1])
        self.assertEqual((result["status"], result["coordinates"], result["issues"], result["changes"]),
                         ("UNKNOWN", None, ({"side": "after", "reason": "original_changed_during_read"},), ()))
