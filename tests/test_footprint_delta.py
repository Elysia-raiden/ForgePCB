"""Public synthetic files through actual StaticJLC, export and trusted lineage."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import adapters, assembly_plan, footprint_audit as upstream, footprint_delta as delta
from forgepcb import identity_history as lineage
from forgepcb import jlc_adapter as jlc, nets, project
import test_footprint_audit as fixture


A, B, PROJECT = fixture.A, fixture.B, fixture.PROJECT
OLD, NEW = "native-old-approved", "native-new-reviewed"
SWAP = {A: fixture.EXACT[B], B: fixture.EXACT[A]}
RENUMBER = {A: "X2", B: "X1"}


def pins(side, anchors, history_digest):
    # Reviewed by the fixture's independent holder, not by the candidate under test.
    return delta.VersionPin(anchors, history_digest, sha256(side.delivered).hexdigest(),
                            side.capture.pin_inventory.sha256)


class FootprintDeltaTests(TestCase):
    observed = fixture.AuditTests.observed
    delivery = fixture.AuditTests.delivery
    source_map = fixture.AuditTests.map

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def make(self, version, *, design=None, intent=None, document=fixture.EXACT, exports=fixture.EXACT,
             refs=fixture.REFS, inventory=None, aliases=False, pcb_change=None):
        self.design = fixture.design(refs) if design is None else deepcopy(design)
        self.intent = deepcopy(fixture.INTENT if intent is None else intent)
        self.plan = upstream.plan_scope(self.design, self.intent, project_id=PROJECT)
        with patch.object(fixture, "REV", version):
            anchor, capture, raw = self.observed(document=document, inventory=document if inventory is None
                                                 else inventory, exports=exports, refs=refs, inventory_revision=version)
        historical_pins = capture.pin_inventory
        historical_binding = capture.binding
        if inventory is not None:
            # Separate valid historical inventory for the same project bytes,
            # never supplied as current evidence to the audited pair.
            contents = json.loads(historical_pins.raw)
            contents["components"] = [dict(native_id=uid, package=package, pins=["1", "01"])
                                      for uid, package in document.items()]
            historical_pins = jlc.artifact(project.canonical(contents).encode(), location=historical_pins.location)
            historical_binding = replace(historical_binding, pin_inventory_sha256=historical_pins.sha256)
        history_fact = adapters.read(jlc.StaticJLC(historical_binding, capture.documents, historical_pins),
                                     capture.entry, jlc.LOGICAL, project_id=PROJECT, revision=version)
        self.assertEqual(history_fact.status, "READ")
        if pcb_change is not None:
            # Independently supplied contradictory but current sealed export.
            doc = json.loads(raw)
            for p in doc["value"]["pcb"]["components"].values():
                uid = p["props"]["Unique ID"]
                if uid in pcb_change:
                    p["props"]["Footprint"] = pcb_change[uid]
            doc["forgepcb"] = nets.seal(doc, anchor.saved_fingerprint, fixture.EDITOR)
            raw = project.canonical(doc).encode()
            anchor = replace(anchor, netlist_sha256=sha256(raw).hexdigest())
        mapping = self.source_map(exports=exports, docs=document) if aliases else None
        if mapping:
            mapping["source"].update(reference="/synthetic/private/review-input", revision=version + "-review")
        review = upstream.MappingReview(project.digest(mapping), 20, 30) if mapping else None
        return (delta.Side(self.design, self.intent, self.delivery(anchor), raw, capture, mapping, review),
                anchor, history_fact.logical)

    def check(self, a, b, **changes):
        first, before, previous_native = a
        second, after, current_native = b
        history = lineage.History.bootstrap(lineage.Revision(OLD, 1, None, previous_native))
        candidate = lineage.Revision(NEW, 2, history.head, current_native)
        args = dict(history=history, expected_parent=history.head, candidate=candidate, now=24,
                    before_pin=pins(first, before, history.head.digest),
                    after_pin=pins(second, after, candidate.fingerprint())) | changes
        prior = history.dumps()
        files = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        intents = deepcopy((first.design, first.intent, second.design, second.intent))
        with (patch.object(Path, "open", side_effect=AssertionError("no path reads in audit")),
              patch.object(upstream, "audit", wraps=upstream.audit) as real):
            result = delta.compare(first, second, **args)
        self.assertEqual(args["history"].dumps(), prior)
        self.assertEqual(intents, (first.design, first.intent, second.design, second.intent))
        self.assertEqual(files, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
        self.assertFalse(result["write_authorized"])
        self.assertIn("physical_footprint_geometry_and_pin_order", result["unverified"])
        self.assertNotIn("/synthetic/private/review-input", json.dumps(result))
        if all(v["status"] in ("MATCH", "DIFFERENT") for v in result["versions"].values()):
            self.assertEqual([c.args[3] for c in real.call_args_list], [first.netlist, second.netlist])
        return result

    @staticmethod
    def row(result, uid):
        return next(item for item in result["parts"] if item["before_object_id"] == uid)

    def test_two_intentional_synchronous_design_swaps(self):
        a = self.make(OLD)
        intended = fixture.design()
        p, q = intended["parts"]
        p["footprint"], q["footprint"] = q["footprint"], p["footprint"]
        b = self.make(NEW, design=intended, document=SWAP, exports=SWAP)
        result = self.check(a, b)
        self.assertEqual((result["status"], result["lineage"]), ("CHANGED", "VERIFIED_PARENT_PREVIEW"))
        self.assertEqual({r["status"] for r in result["versions"].values()}, {"MATCH"})
        for uid in (A, B):
            row = self.row(result, uid)
            self.assertEqual((row["status"], row["changes"], row["review_domains"]),
                             ("CHANGED", ("design_footprint_changed",), ("design_footprint",)))
            self.assertIn(row["persistent_id"], result["review_instances"])
            self.assertEqual(row["after"]["footprints"]["native_document"], SWAP[uid])

    def test_equal_wrong_packages_in_both_versions_do_not_cancel(self):
        a = self.make(OLD, document=SWAP, exports=SWAP)
        b = self.make(NEW, document=SWAP, exports=SWAP, refs=RENUMBER)
        result = self.check(a, b)
        self.assertEqual(result["status"], "DIFFERENT")
        for row in result["parts"]:
            self.assertEqual((row["status"], row["changes"]), ("DIFFERENT", ("designator_changed",)))
            for side in ("before", "after"):
                self.assertEqual(row[side]["differences"], ("sch_netlist_footprint_mismatch",
                                                           "pcb_netlist_footprint_mismatch",
                                                           "native_document_footprint_mismatch"))

    def test_same_name_distinct_definitions_and_wrong_delivery(self):
        old = fixture.design(same_display=True)
        new = deepcopy(old)
        new["parts"][0]["footprint"]["pads"][0][3] += 2
        docs, exports = fixture.DOC, fixture.LIST
        a = self.make(OLD, design=old, document=docs, exports=exports, aliases=True)
        b = self.make(NEW, design=new, document=docs, exports=exports, aliases=True)
        result = self.check(a, b)
        row = self.row(result, A)
        self.assertEqual((row["changes"], row["verified_alias_domains"]), (("design_footprint_changed",), ()))
        self.assertEqual(self.row(result, B)["status"], "MATCH")
        self.assertEqual(result["review_instances"], (row["persistent_id"],))
        faulty = deepcopy(new)
        faulty["parts"][0]["footprint"] = deepcopy(new["parts"][1]["footprint"])
        delivered = self.delivery(b[1], draft=faulty)
        adverse = (replace(b[0], delivered=delivered), b[1], b[2])
        self.assertEqual(self.row(self.check(a, adverse), A)["after"]["differences"],
                         ("delivery_design_footprint_mismatch",))

    def test_independently_reviewed_alias_rollover_and_renumber_only(self):
        a = self.make(OLD, document=fixture.DOC, exports=fixture.LIST, aliases=True)
        b = self.make(NEW, document=fixture.DOC | {A: "native-alias-v2"},
                      exports=fixture.LIST | {A: "netlist-alias-v2"}, aliases=True)
        result = self.check(a, b)
        row = self.row(result, A)
        self.assertEqual((result["status"], row["changes"], result["review_instances"]),
                         ("CHANGED", ("reviewed_alias_changed",), ()))
        self.assertEqual(set(row["verified_alias_domains"]), {"sch_netlist", "pcb_netlist", "native_document"})
        renumber = self.make(NEW, document=fixture.DOC, exports=fixture.LIST, aliases=True, refs=RENUMBER)
        cosmetic = self.check(a, renumber)
        self.assertEqual(cosmetic["status"], "CHANGED")
        self.assertEqual(cosmetic["review_instances"], ())
        self.assertEqual(self.row(cosmetic, A)["designator_change"], ("X1", "X2"))
        self.assertEqual({p["changes"] for p in cosmetic["parts"]}, {("designator_changed",)})
        self.assertNotEqual(cosmetic["versions"]["before"]["review_sha256"], cosmetic["versions"]["after"]["review_sha256"])

    def test_variant_and_intended_role_remain_independent_of_definition(self):
        a = self.make(OLD)
        intent = deepcopy(fixture.INTENT)
        intent["variant"] = "fit-second"
        intent["items"][1].update(state="FIT", installation="hand")
        result = self.check(a, self.make(NEW, intent=intent))
        self.assertEqual((result["status"], result["variant_change"]), ("CHANGED", ("safe", "fit-second")))
        row = self.row(result, B)
        self.assertEqual((row["changes"], row["review_domains"]), (("assembly_role_changed",), ("assembly_intent",)))
        self.assertEqual(self.row(result, A)["status"], "MATCH")
        self.assertEqual(result["review_instances"], (row["persistent_id"],))

    def test_one_export_drift_or_unbound_original_is_local(self):
        a = self.make(OLD)
        b = self.make(NEW, refs={A: "Y1", B: "Y2"}, pcb_change={A: "wrong PCB alias"})
        out = self.check(a, b)
        self.assertEqual(self.row(out, A)["after"]["differences"], ("pcb_netlist_footprint_mismatch",))
        self.assertEqual(out["review_instances"], (self.row(out, A)["persistent_id"],))
        new = b[0].capture
        swapped = replace(new, documents=(new.documents[0], a[0].capture.documents[1]))
        result = self.check(a, (replace(b[0], capture=swapped), b[1], b[2]))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["versions"]["after"]["issues"], ("native_originals_unbound",))
        self.assertEqual(self.row(result, A)["after"]["footprints"], {})

    def test_native_gap_keeps_known_export_conflict_without_history_fill(self):
        a = self.make(OLD)
        b = self.make(NEW, inventory={A: "wrong pin witness", B: fixture.EXACT[B]}, pcb_change={A: "bad PCB package"})
        result = self.check(a, b)
        item = self.row(result, A)["after"]
        self.assertEqual((result["status"], self.row(result, B)["status"]), ("DIFFERENT", "UNKNOWN"))
        self.assertEqual(item["differences"], ("pcb_netlist_footprint_mismatch",))
        self.assertEqual(item["unknown"], ("native_document_footprint_unproved",))
        self.assertIsNone(item["footprints"]["native_document"])
        self.assertIn("pin_inventory_package_mismatch", result["versions"]["after"]["native_gaps"])

    def test_withdrawn_or_missing_review_cannot_hide_admitted_before_conflict(self):
        a = self.make(OLD, document=SWAP, exports=SWAP)
        b = self.make(NEW, document=fixture.DOC, exports=fixture.LIST, aliases=True)
        variants = (replace(b[0], mapping_review=replace(b[0].mapping_review, withdrawn=True)),
                    replace(b[0], mapping_review=None), replace(b[0], mapping=None))
        for item in variants:
            result = self.check(a, (item, b[1], b[2]))
            self.assertEqual((result["status"], result["versions"]["after"]["status"]), ("DIFFERENT", "UNKNOWN"))
            self.assertTrue(all(p["status"] == "DIFFERENT" and not p["verified_alias_domains"]
                                and not p["after"]["footprints"] for p in result["parts"]))
        expired = self.check(a, b, now=30)
        self.assertEqual(expired["versions"]["after"]["issues"], ("mapping_review_inactive",))

    @staticmethod
    def with_map_source(case, source_sha, *, reference="separately reviewed synthetic catalog"):
        side, anchor, native = case
        mapping = deepcopy(side.mapping)
        mapping["source"].update(reference=reference, sha256=source_sha)
        return replace(side, mapping=mapping,
                       mapping_review=replace(side.mapping_review, sha256=project.digest(mapping))), anchor, native

    def test_no_member_of_the_retained_pair_can_supply_independent_alias_review(self):
        first = self.make(OLD, document=SWAP, exports=SWAP, aliases=True)
        second = self.make(NEW, document=SWAP, exports=SWAP, aliases=True, refs=RENUMBER)
        no_maps = tuple((replace(x[0], mapping=None, mapping_review=None), x[1], x[2]) for x in (first, second))
        self.assertEqual(self.check(*no_maps)["status"], "DIFFERENT")
        # Both alias declarations are otherwise admissible in one-version
        # scope. Only the source pin changes in these counterpart negatives.
        clean = self.check(self.with_map_source(first, sha256(b"external independent catalog A").hexdigest()),
                           self.with_map_source(second, sha256(b"external independent catalog B").hexdigest()))
        self.assertEqual(tuple(s["status"] for s in clean["versions"].values()), ("MATCH", "MATCH"))

        def source_digests(case):
            side, anchor, _ = case
            _, _, seal = nets.decode(side.netlist)
            return {"delivery": sha256(side.delivered).hexdigest(), "netlist": sha256(side.netlist).hexdigest(),
                    "envelope": seal["sha256"], "entry": side.capture.entry.sha256,
                    "schematic": side.capture.documents[0].sha256, "PCB": side.capture.documents[1].sha256,
                    "config": side.capture.fingerprint_only[0].sha256, "inventory": side.capture.pin_inventory.sha256,
                    "saved_manifest": anchor.saved_fingerprint}
        a, b = source_digests(first), source_digests(second)
        for artifact in a:
            with self.subTest(artifact=artifact):
                rejected = self.check(self.with_map_source(first, b[artifact]), self.with_map_source(second, a[artifact]))
                self.assertEqual(rejected["status"], "UNKNOWN")
                self.assertTrue(all(v["issues"] == ("mapping_not_independent_of_delivery_pair",)
                                    for v in rejected["versions"].values()))
                self.assertTrue(all(not p["verified_alias_domains"] and p["status"] == "UNKNOWN"
                                    for p in rejected["parts"]))
                self.assertNotIn(a[artifact], json.dumps(rejected))
                self.assertNotIn(b[artifact], json.dumps(rejected))

    def test_unbound_peer_member_is_not_a_source_collision_with_independent_catalog(self):
        a = self.make(OLD, document=fixture.DOC, exports=fixture.LIST, aliases=True)
        b = self.make(NEW, document=fixture.DOC, exports=fixture.LIST, aliases=True, refs=RENUMBER)
        legitimate = b"independent reviewed catalog statement, separately acquired"
        source = sha256(legitimate).hexdigest()
        orig = b[0].capture.documents[0]
        injected = replace(orig, raw=legitimate)
        peer = (replace(b[0], capture=replace(b[0].capture, documents=(injected, b[0].capture.documents[1]))),
                b[1], b[2])
        result = self.check(self.with_map_source(a, source), peer)
        self.assertEqual((result["versions"]["before"]["status"], result["versions"]["after"]["issues"]),
                         ("MATCH", ("native_originals_unbound",)))
        self.assertEqual(result["status"], "UNKNOWN")

    def test_only_pinned_manifest_labels_can_conflict_with_an_independent_source(self):
        a = self.make(OLD, document=fixture.DOC, exports=fixture.LIST, aliases=True)
        b = self.make(NEW, document=fixture.DOC, exports=fixture.LIST, aliases=True, refs=RENUMBER)
        reference = "external-catalog/independent-table.json"
        independent_sha = sha256(b"separately reviewed footprint mapping catalog").hexdigest()
        a = self.with_map_source(a, independent_sha, reference=reference)
        baseline = self.check(a, b)
        self.assertEqual(tuple(v["status"] for v in baseline["versions"].values()), ("MATCH", "MATCH"))
        capture = b[0].capture
        relabeled = replace(capture, pin_inventory=replace(capture.pin_inventory, location=reference))
        self.assertEqual(upstream._native_inputs(capture, b[1]), upstream._native_inputs(relabeled, b[1]))
        self.assertEqual(relabeled.pin_inventory.raw, capture.pin_inventory.raw)
        self.assertEqual(relabeled.pin_inventory.sha256, capture.pin_inventory.sha256)
        self.assertEqual(self.check(a, (replace(b[0], capture=relabeled), *b[1:])), baseline)

        # The literal inventory label is only transport metadata; the same
        # artifact's independently pinned full digest still excludes its use.
        excluded_hash = self.with_map_source(a, capture.pin_inventory.sha256, reference=reference)
        excluded_label = self.with_map_source(a, independent_sha, reference=capture.documents[0].location)
        for source in (excluded_hash, excluded_label):
            with self.subTest(source=source[0].mapping["source"]):
                report = self.check(source, b)
                self.assertEqual(report["versions"]["before"]["issues"],
                                 ("mapping_not_independent_of_delivery_pair",))
                self.assertEqual(report["versions"]["after"]["status"], "MATCH")
                self.assertFalse(self.row(report, A)["verified_alias_domains"])

    def test_missing_delivered_part_survives_unavailable_aliases_only_with_independent_coverage(self):
        before = self.make(OLD)
        side, anchor, history_fact = self.make(NEW, document=fixture.DOC, exports=fixture.LIST, aliases=True)
        reduced, intent = deepcopy((side.design, side.intent))
        removed = next(p for p in reduced["parts"] if p["object_id"] == B)
        reduced["parts"].remove(removed)
        del reduced["pcb"]["place"][removed["id"]]
        intent["items"] = [item for item in intent["items"] if item["object_id"] != B]
        delivered = self.delivery(anchor, draft=reduced, intent=intent)
        resolved = assembly_plan.resolve(upstream._decode(delivered), fingerprint=anchor.saved_fingerprint)
        self.assertEqual({p["object_id"] for p in resolved["items"]}, {A})
        sch, pcb, seal = nets.decode(side.netlist)
        self.assertEqual(sch.keys() & pcb.keys(), {A, B})
        self.assertEqual(seal["fingerprint"], anchor.saved_fingerprint)
        complete_review = self.check(before, (replace(side, delivered=delivered), anchor, history_fact))
        self.assertEqual(self.row(complete_review, B)["after"]["differences"], ("delivery_missing_component",))

        revoked = replace(side, delivered=delivered, mapping_review=replace(side.mapping_review, withdrawn=True))
        for incomplete, reason in ((revoked, "mapping_review_withdrawn"),
                                   (replace(revoked, mapping_review=None), "mapping_review_unverified")):
            with self.subTest(reason=reason):
                report = self.check(before, (incomplete, anchor, history_fact))
                self.assertEqual(report["status"], "DIFFERENT")
                version = report["versions"]["after"]
                self.assertEqual(version["issues"], (reason,))
                self.assertEqual(version["contradictions"],
                                 ({"object_id": B, "differences": ("delivery_missing_component",)},))
                missing = self.row(report, B)
                self.assertEqual(missing["after"]["footprints"], {})
                self.assertEqual(set(missing["after"]["unknown"]), {f + "_footprint_unproved" for f in
                                 ("sch_netlist", "pcb_netlist", "native_document")})
                self.assertEqual(missing["review_domains"],
                                 ("after:delivery", "after:native_document", "after:pcb_netlist", "after:sch_netlist"))
                self.assertFalse(missing["verified_alias_domains"])
                self.assertEqual(self.row(report, A)["status"], "UNKNOWN")

        # Same admitted plan and zero evidence against its aliases: no
        # single netlist or present-in-history membership can supply missing
        # corroboration. Resealing each input pins the real reduced view.
        for incomplete_domains in (("sch",), ("pcb",), ("sch", "pcb")):
            with self.subTest(incomplete=incomplete_domains):
                export = json.loads(side.netlist)
                for domain in incomplete_domains:
                    slots = export["value"][domain]["components"]
                    del slots[next(k for k, p in slots.items() if p["props"]["Unique ID"] == B)]
                export["forgepcb"] = nets.seal(export, anchor.saved_fingerprint, fixture.EDITOR)
                raw = project.canonical(export).encode()
                partial = replace(anchor, netlist_sha256=sha256(raw).hexdigest())
                output = self.check(before, (replace(revoked, netlist=raw), partial, history_fact))
                self.assertEqual(output["status"], "UNKNOWN")
                self.assertEqual(output["versions"]["after"]["contradictions"], ())
                self.assertEqual(self.row(output, B)["after"]["differences"], ())

        stale = json.loads(delivered)
        stale["revision"] = stale["assembly"]["revision"] = before[1].saved_fingerprint
        for unproved in (replace(revoked, delivered=project.canonical(stale).encode()),
                         replace(revoked, netlist=before[0].netlist),
                         replace(revoked, delivered=b"bad delivery input")):
            report = self.check(before, (unproved, anchor, history_fact))
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertEqual(report["versions"]["after"]["contradictions"], ())

    def test_extra_membership_remains_independent_of_alias_review_and_is_scoped_by_domain(self):
        before = self.make(OLD)
        full = self.make(NEW, document=fixture.DOC, exports=fixture.LIST, refs=RENUMBER, aliases=True)[0]
        draft, intent = deepcopy((full.design, full.intent))
        b = next(part for part in draft["parts"] if part["object_id"] == B)
        draft["parts"].remove(b)
        del draft["pcb"]["place"][b["id"]]
        intent["items"] = [item for item in intent["items"] if item["object_id"] != B]
        side, anchor, typed = self.make(NEW, design=draft, intent=intent, document=fixture.DOC,
                                       exports=fixture.LIST, refs=RENUMBER, aliases=True)
        delivered = self.delivery(anchor, draft=full.design, intent=full.intent)
        actual = assembly_plan.resolve(upstream._decode(delivered), fingerprint=anchor.saved_fingerprint)
        self.assertEqual({item["object_id"] for item in actual["items"]}, {A, B})
        native = adapters.read(jlc.StaticJLC(side.capture.binding, side.capture.documents, side.capture.pin_inventory),
                               side.capture.entry, jlc.LOGICAL, project_id=PROJECT, revision=NEW)
        self.assertEqual(native.status, "READ")
        self.assertEqual({p.native_id for p in native.logical.components}, {A, B})
        sch, pcb, packet = nets.decode(side.netlist)
        self.assertEqual((set(sch), set(pcb), packet["fingerprint"]), ({A, B}, {A, B}, anchor.saved_fingerprint))
        self.assertEqual(upstream.plan_scope(side.design, side.intent, project_id=PROJECT), anchor.plan_sha256)
        complete = {"delivery": [B], "sch_netlist": [B], "pcb_netlist": [B], "native_document": [B]}
        present = replace(side, delivered=delivered)
        self.assertEqual(self.check(before, (present, anchor, typed))["versions"]["after"]["extras"], complete)
        exact, exact_anchor, exact_typed = self.make(NEW, design=draft, intent=intent, refs=RENUMBER)
        exact_issued = self.delivery(exact_anchor, draft=full.design, intent=full.intent)
        exact_report = self.check(before, (replace(exact, delivered=exact_issued), exact_anchor, exact_typed))
        self.assertEqual(exact_report["versions"]["after"]["extras"], complete)
        self.assertEqual(set(self.row(exact_report, B)["after"]["differences"]),
                         {d + "_extra_component" for d in complete})
        for review, reason in ((replace(side.mapping_review, withdrawn=True), "mapping_review_withdrawn"),
                               (None, "mapping_review_unverified"),
                               (replace(side.mapping_review, expires_at=24), "mapping_review_inactive")):
            with self.subTest(reason=reason):
                changed = self.check(before, (replace(present, mapping_review=review), anchor, typed))
                after = changed["versions"]["after"]
                self.assertEqual((changed["status"], after["status"], after["extras"]),
                                 ("DIFFERENT", "DIFFERENT", complete))
                self.assertIn(reason, after["issues"])
                item = self.row(changed, B)
                self.assertEqual(set(item["after"]["differences"]), {d + "_extra_component" for d in complete})
                self.assertEqual(item["after"]["footprints"], {})
                self.assertFalse(item["verified_alias_domains"])
                self.assertIsNone(after["review_sha256"])
        withdrawn = replace(present, mapping_review=replace(side.mapping_review, withdrawn=True))
        # Delivery agrees with the approved plan; the three admitted reads
        # still see the real unplanned part. Do not copy domains into each other.
        local = self.check(before, (replace(withdrawn, delivered=side.delivered), anchor, typed))
        self.assertEqual(local["versions"]["after"]["extras"], complete | {"delivery": []})
        self.assertNotIn("delivery_extra_component", self.row(local, B)["after"]["differences"])

        # The independent inventory cannot vouch for native logical coverage;
        # kept manifest and dual export can still corroborate other domains.
        adrift, variant_anchor, unchanged = self.make(NEW, design=draft, intent=intent, document=fixture.DOC,
                exports=fixture.LIST, refs=RENUMBER, inventory=fixture.DOC | {A: "unproved pin inventory package"},
                aliases=True)
        self.assertEqual(variant_anchor.saved_fingerprint, anchor.saved_fingerprint)
        gap = self.check(before, (replace(adrift, delivered=delivered, mapping_review=None), variant_anchor, unchanged))
        self.assertEqual(gap["versions"]["after"]["extras"], complete | {"native_document": None})
        self.assertNotIn("native_document_extra_component", self.row(gap, B)["after"]["differences"])
        self.assertIn("pin_inventory_package_mismatch", gap["versions"]["after"]["native_gaps"])

        # Stable current identity is not corroborated by a one-sided export
        # or by both exports omitting it, even with access to other files.
        for domains in (("sch",), ("pcb",), ("sch", "pcb")):
            with self.subTest(missing_from=domains):
                raw = json.loads(present.netlist)
                for d in domains:
                    slots = raw["value"][d]["components"]
                    del slots[next(k for k, row in slots.items() if row["props"]["Unique ID"] == B)]
                raw["forgepcb"] = nets.seal(raw, anchor.saved_fingerprint, fixture.EDITOR)
                wire = project.canonical(raw).encode()
                pin = replace(anchor, netlist_sha256=sha256(wire).hexdigest())
                out = self.check(before, (replace(withdrawn, netlist=wire), pin, typed))
                self.assertEqual(out["status"], "UNKNOWN")
                self.assertEqual(out["versions"]["after"]["contradictions"], ())
                self.assertTrue(all(not extra for extra in out["versions"]["after"]["extras"].values()))
                self.assertEqual(self.row(out, B)["after"]["differences"], ())

        raw = json.loads(present.netlist)
        slots = raw["value"]["sch"]["components"]
        orphan = deepcopy(next(iter(slots.values())))
        hidden = "synthetic-one-sided-unconfirmed-id"
        orphan["props"].update({"Unique ID": hidden, "Designator": "observable-slot-other"})
        slots["sole-export-slot"] = orphan
        raw["forgepcb"] = nets.seal(raw, anchor.saved_fingerprint, fixture.EDITOR)
        wire = project.canonical(raw).encode()
        partly_confirmed = self.check(before, (replace(withdrawn, netlist=wire),
                                     replace(anchor, netlist_sha256=sha256(wire).hexdigest()), typed))
        self.assertEqual(partly_confirmed["status"], "DIFFERENT")
        self.assertEqual(partly_confirmed["versions"]["after"]["extras"], complete)
        self.assertEqual(partly_confirmed["versions"]["after"]["membership_gaps"], ("sch_netlist",))
        self.assertNotIn(hidden, json.dumps(partly_confirmed))
        approved_partial = self.check(before, (replace(present, netlist=wire),
                                      replace(anchor, netlist_sha256=sha256(wire).hexdigest()), typed))
        self.assertEqual(approved_partial["status"], "DIFFERENT")
        self.assertEqual(approved_partial["versions"]["after"]["extras"], complete)
        self.assertEqual(approved_partial["versions"]["after"]["membership_gaps"], ("sch_netlist",))
        self.assertEqual(set(self.row(approved_partial, B)["after"]["differences"]),
                         {d + "_extra_component" for d in complete})
        self.assertNotIn(hidden, json.dumps(approved_partial))

        wrong_history = pins(withdrawn, anchor, before[1].saved_fingerprint)
        refused = self.check(before, (withdrawn, anchor, typed), after_pin=wrong_history)
        self.assertEqual(refused["status"], "UNKNOWN")
        self.assertEqual(refused["issues"], ("independent_candidate_history_mismatch",))
        self.assertEqual(refused["versions"]["after"]["contradictions"], ())
        self.assertEqual(refused["versions"]["after"]["extras"], {})

        old, old_anchor, old_typed = self.make(OLD, document=fixture.DOC, exports=fixture.LIST, aliases=True)
        geometry = deepcopy(old.design)
        geometry["parts"][0]["footprint"]["pads"][0][3] += 3
        old = replace(old, delivered=self.delivery(old_anchor, draft=geometry), mapping_review=None)
        retained = self.check((old, old_anchor, old_typed), (withdrawn, anchor, typed), after_pin=wrong_history)
        self.assertEqual(retained["lineage"], "UNKNOWN")
        self.assertEqual(retained["versions"]["before"]["contradictions"],
                         ({"object_id": A, "differences": ("delivery_design_footprint_mismatch",)},))
        self.assertEqual(retained["versions"]["after"]["contradictions"], ())

        wrong_version = json.loads(delivered)
        wrong_version["revision"] = wrong_version["assembly"]["revision"] = before[1].saved_fingerprint
        stale_export = replace(anchor, netlist_sha256=sha256(before[0].netlist).hexdigest())
        for label, x, y in (("wrong delivery", replace(withdrawn, delivered=project.canonical(wrong_version).encode()), anchor),
                            ("wrong export", replace(withdrawn, netlist=before[0].netlist), stale_export),
                            ("unbound original", replace(withdrawn, capture=replace(
                                 side.capture, documents=before[0].capture.documents)), anchor)):
            with self.subTest(source=label):
                out = self.check(before, (x, y, typed))
                self.assertEqual(out["status"], "UNKNOWN")
                self.assertEqual(out["versions"]["after"]["contradictions"], ())
                self.assertEqual(out["versions"]["after"]["extras"], {})

    def test_no_alias_policy_discloses_uncorroborated_membership_or_its_size(self):
        before = self.make(OLD)
        for mode in ("reviewed", "exact", "withdrawn"):
            aliases = mode != "exact"
            documents, exports = ((fixture.DOC, fixture.LIST) if aliases else (fixture.EXACT, fixture.EXACT))
            side, anchor, native = self.make(NEW, document=documents, exports=exports, refs=RENUMBER, aliases=aliases)
            clean = self.check(before, (side, anchor, native))
            self.assertEqual(clean["versions"]["after"]["status"], "MATCH")
            if mode == "withdrawn":
                side = replace(side, mapping_review=replace(side.mapping_review, withdrawn=True))
            for domain in ("sch", "pcb", "both"):
                visible_domains = ("pcb", "sch") if domain == "both" else (domain,)
                outside = tuple(f + "_netlist" for f in visible_domains)
                expected = {f: None if f in outside else [] for f in
                            ("delivery", "sch_netlist", "pcb_netlist", "native_document")}
                previous_public = None
                for size in (1, 3):
                    with self.subTest(mode=mode, domain=domain, size=size):
                        raw = json.loads(side.netlist)
                        for field in visible_domains:
                            slots = raw["value"][field]["components"]
                            template = deepcopy(next(iter(slots.values())))
                            for i in range(size):
                                clone = deepcopy(template)
                                clone["props"].update({"Unique ID": f"outside-scope:{i}", "Designator": f"outside-ref:{i}",
                                                       "Footprint": f"outside-package:{i}", "Value": f"outside-raw:{i}"})
                                slots[f"outside-slot:{i}"] = clone
                        raw["forgepcb"] = nets.seal(raw, anchor.saved_fingerprint, fixture.EDITOR)
                        wire = project.canonical(raw).encode()
                        sch, pcb, seal = nets.decode(wire)
                        witnesses = {f"outside-scope:{i}" for i in range(size)}
                        self.assertEqual((set(sch), set(pcb)), ({A, B} | (witnesses if "sch" in visible_domains else set()),
                                                            {A, B} | (witnesses if "pcb" in visible_domains else set())))
                        self.assertEqual(seal["fingerprint"], anchor.saved_fingerprint)
                        reviewed = replace(anchor, netlist_sha256=sha256(wire).hexdigest())
                        altered = (replace(side, netlist=wire), reviewed, native)
                        output = self.check(before, altered)
                        self.assertEqual((output["status"], output["lineage"]), ("UNKNOWN", "VERIFIED_PARENT_PREVIEW"))
                        after = output["versions"]["after"]
                        self.assertEqual((after["status"], after["extras"], after["membership_gaps"], after["contradictions"]),
                                         ("UNKNOWN", expected, outside, ()))
                        self.assertEqual({p["after_object_id"] for p in output["parts"]}, {A, B})
                        self.assertNotIn("outside-", json.dumps(output))
                        if previous_public is not None:
                            self.assertEqual(output, previous_public)
                        previous_public = output

                # A real geometry contradiction on authorized A is not
                # downgraded just because a separate member lacks coverage.
                self.design, self.intent = side.design, side.intent
                wrong = deepcopy(side.design)
                wrong["parts"][0]["footprint"]["pads"][0][3] += 10
                issued = self.delivery(reviewed, draft=wrong)
                result = self.check(before, (replace(altered[0], delivered=issued), reviewed, native))
                self.assertEqual(result["status"], "DIFFERENT")
                self.assertEqual(self.row(result, A)["after"]["differences"], ("delivery_design_footprint_mismatch",))
                self.assertEqual(result["versions"]["after"]["extras"], expected)
                self.assertNotIn("outside-", json.dumps(result))

    def test_delivery_only_identity_is_not_public_even_with_exact_current_contract_bytes(self):
        before = self.make(OLD)
        side, anchor, native = self.make(NEW, refs=RENUMBER)
        draft, intent = deepcopy((side.design, side.intent))
        not_admitted = "delivery-only-unknown"
        extra = deepcopy(draft["parts"][0])
        extra.update(id="delivery-only-display", object_id=not_admitted)
        extra["footprint"]["name"] = "delivery-only-package"
        draft["parts"].append(extra)
        draft["pcb"]["place"][extra["id"]] = [3, 4, 0]
        intent["items"].append({"object_id": not_admitted, "state": "DNP", "installation": None, "layer": "T"})
        wire = self.delivery(anchor, draft=draft, intent=intent)
        actual = assembly_plan.resolve(upstream._decode(wire), fingerprint=anchor.saved_fingerprint)
        self.assertEqual({r["object_id"] for r in actual["items"]}, {A, B, not_admitted})
        self.assertEqual(set(nets.decode(side.netlist)[0]) & set(nets.decode(side.netlist)[1]), {A, B})
        blocked = self.check(before, (replace(side, delivered=wire), anchor, native))
        self.assertEqual(blocked["status"], "UNKNOWN")
        final = blocked["versions"]["after"]
        self.assertEqual(final["extras"], {"delivery": None, "sch_netlist": [], "pcb_netlist": [], "native_document": []})
        self.assertEqual(final["membership_gaps"], ("delivery",))
        self.assertEqual(final["contradictions"], ())
        self.assertNotIn("delivery-only-", json.dumps(blocked))

    def test_revoked_map_preserves_only_independently_bound_delivery_conflicts(self):
        a = self.make(OLD)
        b = self.make(NEW, document=fixture.DOC, exports=fixture.LIST, aliases=True)
        # Independent actual delivered contract for this exact candidate.
        expected = b[0]
        changed_footprint = deepcopy(expected.design)
        changed_footprint["parts"][0]["footprint"]["pads"][0][3] += 13
        changed_state = deepcopy(expected.intent)
        changed_state["items"][1].update(state="FIT", installation="hand")
        self.design, self.intent = expected.design, expected.intent
        delivered = self.delivery(b[1], draft=changed_footprint, intent=changed_state)
        revoked = replace(expected, delivered=delivered,
                          mapping_review=replace(expected.mapping_review, withdrawn=True))
        case = (revoked, b[1], b[2])
        result = self.check(a, case)
        self.assertEqual(result["status"], "DIFFERENT")
        self.assertEqual(result["versions"]["after"]["issues"], ("mapping_review_withdrawn",))
        p = self.row(result, A)["after"]
        self.assertEqual(p["differences"], ("delivery_design_footprint_mismatch",))
        self.assertEqual(p["footprints"], {})
        self.assertEqual(set(p["unknown"]), {"sch_netlist_footprint_unproved", "pcb_netlist_footprint_unproved",
                                            "native_document_footprint_unproved"})
        self.assertEqual(self.row(result, B)["after"]["differences"],
                         ("assembly_state_mismatch", "assembly_installation_mismatch"))
        rejected_single = self.check(a, (replace(revoked, delivered=expected.delivered), b[1], b[2]))
        self.assertEqual(rejected_single["status"], "UNKNOWN")  # No invented positive or negative alias fact.

        # Merely re-pinning a wrong-version delivery cannot prove a current
        # contradiction; neither can unbinding the real current export.
        stale = json.loads(delivered)
        stale["revision"] = stale["assembly"]["revision"] = "old-candidate-version"
        for wrong in (replace(revoked, delivered=project.canonical(stale).encode()),
                      replace(revoked, netlist=a[0].netlist)):
            result = self.check(a, (wrong, b[1], b[2]))
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertEqual(result["versions"]["after"]["contradictions"], ())

    def test_uid_change_uses_independent_history_migration_not_same_ref_or_footprint(self):
        a = self.make(OLD)
        replacement = "reviewed-new-native-id"
        layout = fixture.design()
        layout["parts"][0]["object_id"] = replacement
        intent = deepcopy(fixture.INTENT)
        intent["items"][0]["object_id"] = replacement
        refs = {replacement: fixture.REFS[A], B: fixture.REFS[B]}
        definitions = {replacement: fixture.EXACT[A], B: fixture.EXACT[B]}
        b = self.make(NEW, design=layout, intent=intent, document=definitions, exports=definitions, refs=refs)
        unknown = self.check(a, b)
        self.assertEqual((unknown["status"], unknown["parts"], unknown["issues"]),
                         ("UNKNOWN", (), ("stable_identity_correspondence_unproved",)))
        h = lineage.History.bootstrap(lineage.Revision(OLD, 1, None, a[2]))
        incoming = lineage.Revision(NEW, 2, h.head, b[2])
        permission = lineage.Migration(h.head, incoming.fingerprint(), (), A, replacement,
                                       "independent synthetic identity witness")
        verified = self.check(a, b, history=h, expected_parent=h.head, candidate=incoming,
                              trusted_migrations=(permission,))
        item = self.row(verified, A)
        stable = next(row["persistent_id"] for row in h.bindings(h.head) if row["native_id"] == A)
        self.assertEqual((item["persistent_id"], item["after_object_id"], item["changes"]),
                         (stable, replacement, ("reviewed_native_identity_migration",)))
        self.assertEqual(verified["review_instances"], ())

    def test_independent_history_and_issuance_pins_are_required(self):
        a, b = self.make(OLD), self.make(NEW, refs=RENUMBER)
        h = lineage.History.bootstrap(lineage.Revision(OLD, 1, None, a[2]))
        candidate = lineage.Revision(NEW, 2, h.head, b[2])
        pin = pins(b[0], b[1], candidate.fingerprint())
        for kwargs, error in ((dict(candidate=replace(candidate, generation=3)), "independent_history_version_mismatch"),
                              (dict(after_pin=replace(pin, history_sha256="1"*64)),
                               "independent_candidate_history_mismatch"),
                              (dict(expected_parent=replace(h.head, digest="e"*64)),
                               "independent_history_version_mismatch")):
            out = self.check(a, b, **kwargs)
            self.assertEqual((out["status"], out["parts"], out["issues"]), ("UNKNOWN", (), (error,)))
        for changed, issue in ((replace(pin, delivery_sha256="f"*64), "delivery_version_bytes_unbound"),
                               (replace(pin, pin_inventory_sha256="a"*64), "pin_inventory_version_unbound")):
            result = self.check(a, b, after_pin=changed)
            self.assertEqual(result["versions"]["after"]["issues"], (issue,))
            self.assertEqual(result["status"], "UNKNOWN")
