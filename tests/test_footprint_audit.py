"""Actual exporter, StaticJLC and assembly resolver; public synthetic evidence only."""

from argparse import Namespace
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli
from forgepcb import adapters, build_binding, footprint_audit as audit, jlc_adapter as jlc, nets, project


PROJECT, REV, EDITOR = "footprint-project", "reviewed-native-17", "4.1.128"
A, B = "stable:A", "stable:B"
REFS = {A: "X1", B: "X2"}
EXACT = {A: "P-design", B: "Q-design"}
DOC = {A: "doc-uuid-a", B: "doc-uuid-b"}
LIST = {A: "export-code-7", B: "export-code-9"}
FRAME = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
INTENT = dict(variant="safe", coordinates=dict(frame="native_top", length_unit="mil", angle_unit="deg"),
              items=[dict(object_id=A, state="FIT", installation="machine", layer="T"),
                     dict(object_id=B, state="DNP", installation=None, layer="T")])
ENTRY, PCB, SCH, CFG = "candidate.eprj3", "board.epcb2", "page.esch2", "editor.ecfg"


def design(refs=REFS, *, same_display=False):
    names = EXACT if not same_display else {A: "shared-name", B: "shared-name"}
    return dict(name="independent CAD intent", pcb={"place": {v: [4, 5, 0] for v in refs.values()}},
                parts=[dict(id=refs[uid], object_id=uid,
                            footprint=dict(name=names[uid], pads=[["01", 0, 0, size, size],
                                                                  ["1", 20, 0, size, size]]))
                       for uid, size in ((A, 4), (B, 7))])


def write_document(folder, file, kind, ident, components, refs):
    def row(kind, key, body, ticket):
        head = dict(type=kind)
        if key is not None:
            head.update(id=json.dumps(key) if type(key) is list else key, ticket=ticket)
        return f"{json.dumps(head)}||{json.dumps(body)}|\n"

    entries = [("DOCHEAD", None, dict(docType=kind, uuid=ident, client="saved-synthetic"))]
    if kind == "PCB":
        entries += [("NET", ["NET", "signed-net"], {"retLine": True})]
    else:
        entries += [("WIRE", "n-1", {"zIndex": 1}),
                    ("ATTR", "wire-net", dict(parentId="n-1", key="NET", value="signed-net"))]
    for count, uid in enumerate(reversed(tuple(components))):
        key = f"local-{kind}-{count}"
        entries.append(("COMPONENT", key, dict(attrs={"Unique ID": uid}, x=10, y=20)))
        fields = dict(Designator=refs[uid], Footprint=components[uid])
        if kind != "PCB":
            fields["Unique ID"] = uid
        entries.extend(("ATTR", key + field, dict(parentId=key, key=field, value=val))
                       for field, val in fields.items())
        if kind == "PCB":
            entries.extend(("PAD_NET", ["PAD_NET", key, pin, "row-" + pin], dict(padNet="signed-net"))
                           for pin in ("01", "1"))
    (folder/file).write_text("".join(row(k, i, b, t) for t, (k, i, b) in enumerate(entries, 1)), encoding="utf-8")


class AuditTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.design = design()
        self.intent = deepcopy(INTENT)
        self.plan = audit.plan_scope(self.design, self.intent, project_id=PROJECT)

    def observed(self, *, document=EXACT, inventory=EXACT, exports=EXACT, refs=REFS,
                 exported_project=PROJECT, embedded=False, inventory_revision=REV):
        # Inventory is the fixture's independent declaration, not generated
        # from saved files, designed pad geometry, or an exported packet.
        folder = self.root/("project-" + str(len(list(self.root.iterdir()))))
        folder.mkdir()
        (folder/ENTRY).write_text(json.dumps(dict(name="saved label", format="folder",
                       profile=dict(pcbs={"board-id": {}}, sheets={"page-id": {}}))), encoding="utf-8")
        write_document(folder, PCB, "PCB", "board-id", document, refs)
        write_document(folder, SCH, "SCH_PAGE", "page-id", document, refs)
        if embedded:
            # A normal-looking companion is still outside StaticJLC's logical
            # scope. Do not strip it to manufacture a supported result.
            with (folder/PCB).open("a", encoding="utf-8") as stream:
                stream.write('{"type":"DOCHEAD"}||{"docType":"DEVICE","uuid":"lib","client":"saved-synthetic"}|\n')
                stream.write('{"type":"META","id":"META","ticket":1}||{"attributes":{"Footprint":"P-design"}}|\n')
        (folder/CFG).write_bytes(b"opaque same-revision config")
        manifest = project.snapshot(folder)
        fingerprint = project.digest(manifest)
        pins = jlc.artifact(project.canonical(dict(
            format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT, revision=inventory_revision,
            components=[dict(native_id=uid, package=package, pins=["1", "01"])
                        for uid, package in inventory.items()])).encode(), location="pinned-independent-inventory")
        binding = jlc.Binding(PROJECT, REV, EDITOR, tuple((key, manifest[key]) for key in (SCH, PCB, ENTRY)),
                              FRAME, pin_inventory_sha256=pins.sha256)

        def original(relative):
            return jlc.artifact((folder/relative).read_bytes(), location=relative)

        capture = audit.Capture(binding, original(ENTRY), (original(SCH), original(PCB)), pins, (original(CFG),))

        def side(uids):
            return dict(projectId=exported_project, version="2.0.0", components={
                ("export-slot/" + str(i)): dict(props={"Unique ID": uid, "Designator": refs[uid],
                                                      "Footprint": exports[uid], "Value": "same",
                                                      "Add into BOM": "true"},
                                               pinInfoMap={n: dict(number=n, net="signed-net") for n in ("1", "01")})
                for i, uid in enumerate(uids)})

        good = {"pass": True, "issues": []}
        payload = dict(ok=True, value=dict(sch=side(exports), pcb=side(reversed(exports)),
                                           drc=dict(schematic=good, layout=good,
                                                    ratlines=dict(items=[], hasMore=False))))
        # The test's trusted observation producer externally freezes exact
        # known payload+current manifest before CLI publishes. Never seal or
        # learn the expected export digest from the candidate output.
        proof = nets.seal(payload, fingerprint, EDITOR)
        expected_raw = project.canonical(payload | {"forgepcb": proof}).encode()
        anchor = audit.Anchors(PROJECT, REV, fingerprint, sha256(expected_raw).hexdigest(), self.plan)
        out = self.root/(folder.name + "-export.json")
        args = Namespace(project=folder, out=out, scripts=self.root, limit=5, node="unused",
                         drc=True, ground=False)

        def edge(command):
            if command[-1] == "doctor":
                return json.dumps(dict(ok=True, value=dict(ok=True, version=EDITOR)))
            self.assertEqual((Path(command[command.index("--dir")+1])/PCB).read_bytes(), capture.documents[1].raw)
            return json.dumps(payload)

        with patch.object(cli, "run", side_effect=edge) as producer:
            result = cli.export(args)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(producer.call_count, 2)
        raw = out.read_bytes()
        self.assertEqual(raw, expected_raw)
        self.assertEqual(project.snapshot(folder), manifest)
        return anchor, capture, raw

    def delivery(self, anchors, draft=None, intent=None):
        draft = deepcopy(self.design if draft is None else draft)
        hint = deepcopy(self.intent if intent is None else intent)
        identity = {p["id"]: p["object_id"] for p in draft["parts"]}
        # This is the builder's actual contract constructor. No audit result
        # participates in the delivered bytes.
        return project.canonical(build_binding.finalize(draft, hint, identity, anchors.saved_fingerprint)).encode()

    def map(self, *, editor=EDITOR, exports=LIST, docs=DOC):
        return dict(schema=1, scope=build_binding.footprint_scope(self.design, self.intent["variant"]),
                    editor=editor, source=dict(reference="independent mapping editorial review",
                                               revision="library-r4", sha256="b"*64),
                    items=[dict(object_id=p["object_id"], design=p["footprint"]["name"],
                                netlist=exports[p["object_id"]], document=docs[p["object_id"]])
                           for p in self.design["parts"][::-1]])

    def evaluate(self, observation=None, *, delivered=None, **options):
        anchor, capture, raw = self.observed() if observation is None else observation
        delivered = self.delivery(anchor) if delivered is None else delivered
        with patch.object(Path, "open", side_effect=AssertionError("audit cannot open paths")):
            report = audit.audit(self.design, self.intent, delivered, raw,
                                 **(dict(anchors=anchor, capture=capture) | options))
        self.assertFalse(report["write_authorized"])
        json.dumps(report, allow_nan=False)
        return report

    def test_actual_plan_and_adapter_with_exact_and_cross_domain_aliases(self):
        self.assertEqual(self.evaluate()["status"], "MATCH")
        observed = self.observed(document=DOC, inventory=DOC, exports=LIST)
        mapping = self.map()
        reviewed = audit.MappingReview(project.digest(mapping), 10, 20)
        original = jlc.StaticJLC.extract
        with patch.object(build_binding, "footprints", wraps=build_binding.footprints) as planned, patch.object(
                jlc.StaticJLC, "extract", autospec=True, side_effect=original) as read:
            result = self.evaluate(observed, mapping=mapping, mapping_review=reviewed, now=10)
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["provenance"]["sha256"], reviewed.sha256)
        planned.assert_called_once_with(self.design, self.intent["variant"], mapping, reviewed.sha256)
        read.assert_called_once()
        self.assertEqual(read.call_args.args[2], jlc.LOGICAL)
        self.assertEqual(result["parts"][0]["footprints"], {
            "sch_netlist": LIST[A], "pcb_netlist": LIST[A], "native_document": DOC[A]})

    def test_resealed_same_count_swaps_fail_even_with_consensus_of_all_observed_sources(self):
        opposite = {A: EXACT[B], B: EXACT[A]}
        original = self.observed()
        swapped = self.observed(document=opposite, inventory=opposite, exports=opposite)
        self.assertNotEqual(original[0].saved_fingerprint, swapped[0].saved_fingerprint)
        self.assertEqual(original[0].plan_sha256, swapped[0].plan_sha256)
        sch, pcb, seal = nets.decode(swapped[2])
        self.assertEqual(nets.check(sch, pcb)["properties"], "MATCH")
        self.assertEqual(seal["fingerprint"], swapped[0].saved_fingerprint)
        result = self.evaluate(swapped)
        self.assertEqual(result["status"], "DIFFERENT")
        for row in result["parts"]:
            self.assertEqual(row["differences"], ["sch_netlist_footprint_mismatch",
                                                   "pcb_netlist_footprint_mismatch",
                                                   "native_document_footprint_mismatch"])

    def test_document_change_is_not_inferred_from_netlist_when_native_producer_needs_more_evidence(self):
        changed = EXACT | {A: "wrong-document-package"}
        report = self.evaluate(self.observed(document=changed, inventory=changed))
        self.assertEqual(report["parts"][0]["differences"], ["native_document_footprint_mismatch"])
        self.assertEqual(report["parts"][1]["status"], "MATCH")
        gap = self.evaluate(self.observed(document=changed, inventory=EXACT))
        self.assertEqual(gap["status"], "UNKNOWN")
        self.assertIn("pin_inventory_package_mismatch", gap["native_gaps"])
        self.assertIsNone(gap["parts"][0]["footprints"]["native_document"])
        self.assertIsNone(gap["extras"]["native_document"])

    def test_wrong_assembly_roles_and_variant_with_identical_footprints(self):
        observed = self.observed()
        wrong = deepcopy(self.intent)
        wrong["items"][1].update(state="FIT", installation="machine")
        result = self.evaluate(observed, delivered=self.delivery(observed[0], intent=wrong))
        self.assertEqual(result["status"], "DIFFERENT")
        second = result["parts"][1]
        self.assertEqual(second["expected_assembly"]["state"], "DNP")
        self.assertEqual(second["delivered_assembly"]["state"], "FIT")
        self.assertEqual(second["differences"], ["assembly_state_mismatch", "assembly_installation_mismatch"])
        wrong["variant"] = "wrong-variant"
        result = self.evaluate(observed, delivered=self.delivery(observed[0], intent=wrong))
        self.assertEqual((result["status"], result["issues"]), ("DIFFERENT", ["delivery_variant_mismatch"]))

    def test_mapping_review_expiry_withdrawal_previous_map_and_editor(self):
        observed = self.observed(document=DOC, inventory=DOC, exports=LIST)
        mapping = self.map()
        current = audit.MappingReview(project.digest(mapping), 10, 20)
        for review, now, reason in (
            (current, 20, "mapping_review_inactive"),
            (current, 9, "mapping_review_inactive"),
            (current, None, "mapping_review_validity_unknown"),
            (replace(current, withdrawn=True), 12, "mapping_review_withdrawn"),
            (replace(current, sha256="c"*64), 12, "footprint_review_or_plan_unverified"),
        ):
            with self.subTest(reason=reason, now=now):
                result = self.evaluate(observed, mapping=mapping, mapping_review=review, now=now)
                self.assertEqual((result["status"], result["issues"], result["parts"]), ("UNKNOWN", [reason], []))
        old = self.map(editor="4.1.127")
        result = self.evaluate(observed, mapping=old, mapping_review=audit.MappingReview(project.digest(old)))
        self.assertEqual(result["issues"], ["mapping_editor_mismatch"])

    def test_alias_source_cannot_be_actual_delivered_contract_under_any_label(self):
        seen = self.observed(document=DOC, inventory=DOC, exports=LIST)
        delivered = self.delivery(seen[0])  # actual build_binding.finalize contract
        alternate = json.dumps(json.loads(delivered), indent=2).encode()
        self.assertEqual(json.loads(delivered), json.loads(alternate))
        self.assertNotEqual(sha256(delivered).digest(), sha256(alternate).digest())
        independent = b"Independent public fixture: catalog mapping reviewed before delivery."

        def with_source(reference, source_bytes):
            mapping = self.map()
            mapping["source"].update(reference=reference, sha256=sha256(source_bytes).hexdigest())
            return dict(mapping=mapping, mapping_review=audit.MappingReview(project.digest(mapping), 10, 20),
                        now=12)

        for raw in (delivered, alternate):
            for label in ("design.json", "独立文档显示名"):
                with self.subTest(serialization=raw is alternate, label=label):
                    # Change only the source SHA and recompute the map review;
                    # the independently fixed design, assembly, netlist and
                    # native capture (and the supplied delivered bytes) stay put.
                    normal = self.evaluate(seen, delivered=raw, **with_source(label, independent))
                    self.assertEqual((normal["status"], normal["issues"]), ("MATCH", []))
                    same_source = self.evaluate(seen, delivered=raw, **with_source(label, raw))
                    self.assertEqual((same_source["status"], same_source["issues"], same_source["parts"]),
                                     ("UNKNOWN", ["mapping_not_independent_of_delivery"], []))

    def test_renumber_and_reorder_remain_stable_under_the_same_independent_mapping(self):
        mapping = self.map()
        renamed = {A: "X2", B: "X1"}
        seen = self.observed(document=DOC, inventory=DOC, exports=LIST, refs=renamed)
        self.design = design(renamed)
        self.design["parts"].reverse()
        self.intent["items"].reverse()
        self.assertEqual(audit.plan_scope(self.design, self.intent, project_id=PROJECT), self.plan)
        report = self.evaluate(seen, mapping=mapping, mapping_review=audit.MappingReview(project.digest(mapping)))
        self.assertEqual(report["status"], "MATCH")
        self.assertEqual([p["object_id"] for p in report["parts"]], [A, B])

    def test_distinct_definitions_with_same_name_need_independent_exact_aliases(self):
        self.design = design(same_display=True)
        self.plan = audit.plan_scope(self.design, self.intent, project_id=PROJECT)
        shared = {A: "shared-name", B: "shared-name"}
        ambiguous = self.evaluate(self.observed(document=shared, inventory=shared, exports=shared))
        self.assertEqual((ambiguous["status"], ambiguous["issues"]),
                         ("UNKNOWN", ["footprint_review_or_plan_unverified"]))
        # Both aliases are known and different, but the delivered design
        # substituted a different pad definition with the same display name.
        observed = self.observed(document=DOC, inventory=DOC, exports=LIST)
        mapping = self.map()
        approved = audit.MappingReview(project.digest(mapping))
        self.assertEqual(self.evaluate(observed, mapping=mapping, mapping_review=approved)["status"], "MATCH")
        draft = deepcopy(self.design)
        draft["parts"][0]["footprint"] = deepcopy(self.design["parts"][1]["footprint"])
        result = self.evaluate(observed, delivered=self.delivery(observed[0], draft=draft),
                               mapping=mapping, mapping_review=approved)
        self.assertEqual(result["parts"][0]["differences"], ["delivery_design_footprint_mismatch"])

    def test_missing_component_is_reported_per_source_and_not_filled_from_plan(self):
        only_a = {A: EXACT[A]}
        observed = self.observed(document=only_a, inventory=only_a, exports=only_a)
        draft, intent = deepcopy(self.design), deepcopy(self.intent)
        draft["parts"], intent["items"] = draft["parts"][:1], intent["items"][:1]
        draft["pcb"]["place"].pop(REFS[B])
        result = self.evaluate(observed, delivered=self.delivery(observed[0], draft=draft, intent=intent))
        self.assertEqual(result["status"], "DIFFERENT")
        self.assertEqual(result["parts"][1]["differences"],
                         ["sch_netlist_missing_component", "pcb_netlist_missing_component",
                          "native_document_missing_component", "delivery_missing_component"])

    def test_inline_library_and_stale_pin_witness_do_not_promote_an_opaque_native_domain(self):
        for observed, gap in ((self.observed(embedded=True), "unsupported_document"),
                              (self.observed(inventory_revision="old-native"),
                               "pin_inventory_binding_mismatch")):
            with self.subTest(gap=gap):
                report = self.evaluate(observed)
                self.assertEqual(report["status"], "UNKNOWN")
                self.assertIn(gap, report["native_gaps"])
                self.assertTrue(all(row["footprints"]["native_document"] is None for row in report["parts"]))
        observed = self.observed()
        stale = json.loads(self.delivery(observed[0]))
        stale["assembly"]["revision"] = stale["revision"] = "a"*64
        report = self.evaluate(observed, delivered=project.canonical(stale).encode())
        self.assertEqual(report["issues"], ["delivery_contract_unproved"])

    def test_unbound_stale_wrong_project_and_self_derived_mapping_remain_unknown(self):
        observed = self.observed()
        anchors, capture, _ = observed
        for options, cause in (
            (dict(anchors=replace(anchors, plan_sha256="d"*64)), "design_intent_scope_mismatch"),
            (dict(anchors=replace(anchors, netlist_sha256="c"*64)), "netlist_original_unbound"),
            (dict(anchors=replace(anchors, saved_fingerprint="e"*64)), "native_originals_unbound"),
            (dict(anchors=replace(anchors, native_revision="previous")), "native_originals_unbound"),
            (dict(capture=replace(capture, fingerprint_only=())), "native_originals_unbound"),
            (dict(capture=replace(capture, pin_inventory=None)), "native_originals_unbound"),
        ):
            with self.subTest(cause=cause):
                result = self.evaluate(observed, **options)
                self.assertEqual((result["status"], result["issues"], result["parts"]), ("UNKNOWN", [cause], []))
        self.assertEqual(self.evaluate(self.observed(exported_project="other-project"))["issues"],
                         ["netlist_scope_mismatch"])
        mapping = self.map(exports=EXACT, docs=EXACT)
        mapping["source"]["sha256"] = capture.documents[1].sha256
        self.assertEqual(self.evaluate(observed, mapping=mapping,
                                       mapping_review=audit.MappingReview(project.digest(mapping)))["issues"],
                         ["mapping_not_independent_of_delivery"])
