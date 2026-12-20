"""Offline synthetic file facts, plus separately retained native-format netlists."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import native_file_endpoints as consumer
from forgepcb import project
from forgepcb.jlc_adapter import artifact
from forgepcb.native_files import ExpectedNativeFile, NativeFileIdentity, NativeFileSet, _inspect
import test_jlc_adapter as fixture


# Independent test producer inputs, fixed before the saved fixture is read.
# The map keys are side-local, and never substitutes for stable UID.
def _original(side, uid="gge-稳定-3"):
    return json.dumps({
        "version": "2.0.0", "projectId": "测试::工程",
        "components": {side: {
            "props": {"Unique ID": uid, "Designator": "β-417", "Footprint": "PKG-8"},
            "pinInfoMap": {"01": {"number": "01", "net": "$3"}, "1": {"number": "1", "net": "$3"}},
        }},
    }, ensure_ascii=False).encode("utf-8")


class NativeFileEndpointsTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def capture(self, *, bound=True, schematic_part=True):
        raw = fixture.files(move=True)
        if not schematic_part:
            raw = tuple(artifact(fixture.page("added", "新 页", None, "$3", None).encode(),
                                 location=x.location) if x.location == "页 added.esch2" else x for x in raw)
        # The synthetic owner pre-retains exact originals and a declaration.
        # No observed report is used to create this expected identity.
        roles = (("ENTRY", None), ("PCB", "board-id"), ("SCHEMATIC", "p"), ("SCHEMATIC", "added"))
        files = tuple(ExpectedNativeFile(item.location, role, uid, item.sha256)
                      for item, (role, uid) in zip(raw, roles, strict=True))
        expected = NativeFileIdentity(fixture.PROJECT, "r1", "工程", files)
        held_fingerprint = project.digest({x.relative_path: x.sha256 for x in files})
        for fn in raw:
            (self.root / fn.location).write_bytes(fn.raw)
        original_bytes = {p.name: p.read_bytes() for p in self.root.iterdir()}
        entry, board, *pages = (self.root / fn.location for fn in raw)
        _, snapshot = _inspect(NativeFileSet(entry, tuple(pages), board), expected=expected if bound else None)
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot.observed_fingerprint, held_fingerprint)
        self.assertEqual(snapshot.matched_identity, expected if bound else None)
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, original_bytes)
        return snapshot, held_fingerprint

    def inventory(self):
        original = fixture.expected_pins()
        return consumer.PinInventoryInput("separate-fixture-pin-register", original.location, original.raw,
                                          original.sha256, "4.1.128", fixture.FRAME)

    def netlists(self, native_fingerprint, *, pcb_uid="gge-稳定-3"):
        def pinned(role, label, contents):
            return consumer.PinnedNetlist(role, label, label + ".json", contents, sha256(contents).hexdigest(),
                                          "r1", native_fingerprint)
        return consumer.IndependentNetlists(pinned("SCHEMATIC", "retained-sch", _original("sch:8")),
                                           pinned("PCB", "retained-pcb", _original("pcb:71", pcb_uid)))

    def assembly_intent(self, fp, *, uid="gge-稳定-3"):
        # A declared bottom DNP that uses the existing independent fixture
        # convention. The design pose is deliberately not a surveyed PCB pose.
        intended = dict(revision=fp, variant="fixture-intent", parts=[
            {"id": "β-417", "object_id": uid, "footprint": {"name": "PKG-8"}}
        ], pcb={"place": {"β-417": [97, 22, 270]}}, assembly=dict(
            revision=fp, variant="fixture-intent",
            coordinates={"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
            items=[{"object_id": uid, "state": "DNP", "installation": None, "layer": "B"}]))
        raw = json.dumps(intended, ensure_ascii=False).encode("utf-8")
        path = self.root / "retained-assembly-intent.json"
        path.write_bytes(raw)
        return consumer.PinnedAssemblyIntent("retained-assembly-intent", path.name, path.read_bytes(),
                                             sha256(raw).hexdigest(), "r1", fp)

    def test_literal_endpoint_sources_and_independent_content_comparison(self):
        snapshot, fingerprint = self.capture()
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        projection = consumer.inspect(snapshot, pin_inventory=self.inventory())
        base = projection["native_endpoints"]
        self.assertEqual((base["state"], base["gaps"]), ("READ", ()))
        self.assertEqual({row["page"] for row in base["pages"]}, {"p", "added"})
        component, = base["components"]
        self.assertEqual((component["page"], component["uid"], component["designator"], component["footprint"]),
                         ("added", fixture.UID, "β-417", "PKG-8"))
        self.assertTrue(component["schematic_component"]["locator"].startswith("页 added.esch2:"))
        self.assertEqual(component["pcb_component"]["native_id"], fixture.PCB_ID)
        pins = component["pins"]
        self.assertEqual([(p["number"], p["local_pad_id"], p["pcb_pad_net"]) for p in pins],
                         [("01", "e7", "$3"), ("1", "e8", "$3")])
        for item in pins:
            source = item["pad_net_source"]
            self.assertEqual(source["kind"], "PAD_NET")
            self.assertTrue(source["locator"].startswith("图 .epcb2:"))
        self.assertEqual(projection["dual_netlist"]["reason"], "independent_dual_netlists_missing")
        self.assertEqual(projection["assembly"]["state"], "UNVERIFIED")
        self.assertIn("footprint_pad_geometry", projection["unverified"])
        self.assertIn("schematic_pin_connectivity", projection["unverified"])

        good = consumer.inspect(snapshot, pin_inventory=self.inventory(), netlists=self.netlists(fingerprint))
        self.assertEqual(good["native_endpoints"], base)
        self.assertEqual((good["dual_netlist"]["state"], good["dual_netlist"]["report"]["connectivity"],
                          good["dual_netlist"]["native_link"]["state"]), ("MATCH", "PASS", "MATCH"))
        bad = consumer.inspect(snapshot, pin_inventory=self.inventory(),
                               netlists=self.netlists(fingerprint, pcb_uid="wrong-preserved-count"))
        row = bad["dual_netlist"]
        self.assertEqual(row["state"], "MISMATCH")
        self.assertEqual(row["report"]["before"], row["report"]["after"])
        self.assertEqual(row["report"]["counts"], {"removed": 1, "added": 1})
        issues = {(i["role"], i["uid"], i["reason"]) for i in row["native_link"]["issues"]}
        self.assertEqual(issues, {("PCB", fixture.UID, "missing_uid"),
                                  ("PCB", "wrong-preserved-count", "uid_not_in_native_endpoints")})
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_predeclared_dnp_intent_does_not_establish_observed_assembly(self):
        snapshot, fp = self.capture()
        supplied = self.assembly_intent(fp)
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        unlinked = consumer.inspect(snapshot, pin_inventory=self.inventory(), assembly_intent=supplied)
        self.assertEqual(unlinked["assembly"]["intent"]["reason"],
                         "assembly_intent_requires_current_independent_netlist_identities")
        result = consumer.inspect(snapshot, pin_inventory=self.inventory(), netlists=self.netlists(fp),
                                  assembly_intent=supplied)["assembly"]
        self.assertEqual(result["state"], "UNVERIFIED")
        self.assertEqual(result["intent"]["scope"], "declared_intent_only")
        item, = result["intent"]["plan"]["items"]
        self.assertEqual((item["object_id"], item["state"], item["included"], item["pose"]["layer"]),
                         (fixture.UID, "DNP", False, "B"))
        self.assertTrue(result["reconcile"].startswith("missing_same_cut"))
        self.assertTrue(result["pose_audit"].startswith("missing_same_cut"))
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)
        unrelated = self.assembly_intent(fp, uid="separately-declared-wrong-uid")
        blocked = consumer.inspect(snapshot, pin_inventory=self.inventory(), netlists=self.netlists(fp),
                                   assembly_intent=unrelated)["assembly"]
        self.assertEqual(blocked["intent"]["reason"], "assembly_intent_identity_or_declaration_unverified")

    def test_absent_component_and_unbound_or_shared_sources_do_not_claim_evidence(self):
        snapshot, fp = self.capture(schematic_part=False)
        result = consumer.inspect(snapshot, pin_inventory=self.inventory())
        self.assertEqual((result["native_endpoints"]["state"], result["native_endpoints"]["components"]),
                         ("UNKNOWN", ()))
        self.assertTrue(any(row["reason"] == "unverified_component_or_pins"
                            and row["locator"].startswith("图 .epcb2:")
                            for row in result["native_endpoints"]["gaps"]))
        bad_pin = replace(self.inventory(), data=b"changed")
        self.assertEqual(consumer.inspect(snapshot, pin_inventory=bad_pin)["native_endpoints"]["gaps"][0]["reason"],
                         "independent_pin_inventory_unverified")
        retained = self.netlists(fp)
        for changed, reason in (
            (replace(retained.pcb, source_id=retained.schematic.source_id), "netlist_sources_not_distinct"),
            (replace(retained.pcb, data=retained.schematic.data,
                     expected_sha256=retained.schematic.expected_sha256), "netlist_sources_not_distinct"),
            (replace(retained.pcb, revision="older"), "netlist_source_or_cut_unverified"),
        ):
            one = consumer.inspect(snapshot, netlists=replace(retained, pcb=changed))["dual_netlist"]
            self.assertEqual(one, dict(state="UNVERIFIED", reason=reason))

    def test_observation_without_independent_native_binding_does_not_open_consumers(self):
        snapshot, fp = self.capture(bound=False)
        endpoint = consumer.inspect(snapshot, pin_inventory=self.inventory(), netlists=self.netlists(fp))
        self.assertEqual(endpoint["native_endpoints"]["gaps"], ({"reason": "independent_native_identity_required"},))
        self.assertEqual(endpoint["dual_netlist"]["reason"], "independent_native_identity_required")
