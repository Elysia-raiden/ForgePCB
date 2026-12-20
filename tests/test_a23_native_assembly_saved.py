"""Two independently authored, same-version synthetic file/declaration inputs."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import native_file_endpoints as consumer, project
from forgepcb.jlc_adapter import artifact
from forgepcb.native_files import ExpectedNativeFile, NativeFileIdentity, NativeFileSet, _inspect
import test_a22_native_file_endpoints as endpoints
import test_jlc_adapter as fixture


class A23SavedAssemblyTests(TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def capture(self, *, layer=2):
        originals = []
        for item in fixture.files(move=True):
            if item.location.endswith(".epcb2"):
                old = b'"angle": 15.625, "layerId": 2'
                self.assertEqual(item.raw.count(old), 1)
                edit = f'"angle": 270, "layerId": {layer}'.encode("ascii")
                item = artifact(item.raw.replace(old, edit), location=item.location)
            originals.append(item)
            (self.root / item.location).write_bytes(item.raw)
        roles = (("ENTRY", None), ("PCB", "board-id"), ("SCHEMATIC", "p"), ("SCHEMATIC", "added"))
        retained = tuple(ExpectedNativeFile(item.location, role, uid, item.sha256)
                         for item, (role, uid) in zip(originals, roles, strict=True))
        self.fp = project.digest({item.relative_path: item.sha256 for item in retained})
        expected = NativeFileIdentity(fixture.PROJECT, "r1", "工程", retained)
        entry, pcb, *pages = (self.root / item.location for item in originals)
        report, self.snapshot = _inspect(NativeFileSet(entry, tuple(pages), pcb), expected=expected)
        self.assertEqual((report.state, self.snapshot.observed_fingerprint), ("OBSERVED", self.fp))

    def declaration(self):
        # Pins, package, face and DNP are independent statements. These
        # hypothetical pose coordinates deliberately differ from raw PCB XY.
        return dict(revision=self.fp, variant="offline-example", parts=[
            {"id": "β-417", "object_id": "gge-稳定-3", "pins": {"01": "$3", "1": "$3"},
             "footprint": {"name": "PKG-8"}}
        ], pcb={"place": {"β-417": [97, 22, 270]}}, assembly=dict(
            revision=self.fp, variant="offline-example",
            coordinates={"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
            items=[{"object_id": "gge-稳定-3", "state": "DNP", "installation": None, "layer": "B"}]))

    def inspect(self, declared, *, use_netlists=True, use_pin_inventory=True, rebind=lambda item: item):
        path = self.root / "intent.json"
        original = json.dumps(declared, ensure_ascii=False).encode("utf-8")
        path.write_bytes(original)
        source = rebind(consumer.PinnedAssemblyIntent("held-assembly-declaration", path.name, path.read_bytes(),
                                                     sha256(original).hexdigest(), "r1", self.fp))
        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()}
        pins = endpoints.NativeFileEndpointsTests.inventory(self) if use_pin_inventory else None
        pair = endpoints.NativeFileEndpointsTests.netlists(self, self.fp) if use_netlists else None
        result = consumer.inspect(self.snapshot, pin_inventory=pins, netlists=pair, assembly_intent=source)
        self.assertEqual({p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()}, before)
        return result

    def test_saved_bottom_270_and_literal_roster_match_declared_dnp_not_physical_assembly(self):
        self.capture()
        result = self.inspect(self.declaration())["assembly"]
        self.assertEqual((result["intent"]["state"], result["state"]), ("READ", "UNVERIFIED"))
        check = result["saved_comparison"]
        self.assertEqual((check["state"], check["issues"]), ("MATCH", ()))
        item, = check["objects"]
        self.assertEqual((item["uid"], item["saved_angle_deg"], item["position_state"]),
                         (fixture.UID, "270", "UNVERIFIED"))
        self.assertEqual(item["fields"]["pins"]["saved"], ("01", "1"))
        self.assertEqual((item["fields"]["face"]["saved"], item["fields"]["footprint"]["saved"]), ("B", "PKG-8"))
        self.assertEqual((item["declared_disposition"]["state"], item["declared_disposition"]["value"]),
                         ("DECLARED_ONLY", "DNP"))
        self.assertTrue(item["saved_locator"].startswith("图 .epcb2:"))
        self.assertTrue(item["declared_locator"].endswith("#/parts/0"))
        self.assertEqual(result["intent"]["plan"]["items"][0]["pose"]["rotation_mdeg"], 270_000)

    def test_footprint_and_face_conflicts_survive_unverified_pins_and_coordinates(self):
        self.capture()
        source = self.declaration()
        source["parts"][0]["footprint"]["name"] = "PKG-OTHER"
        first = self.inspect(source)["assembly"]
        self.assertEqual((first["intent"]["state"], first["saved_comparison"]["state"]), ("READ", "MISMATCH"))
        issue, = first["saved_comparison"]["issues"]
        self.assertEqual((issue["reason"], issue["locator"], issue["uid"]),
                         ("saved_footprint_name_mismatch", "intent.json#/parts/0/footprint/name", fixture.UID))
        self.assertTrue(issue["related_locator"].startswith("图 .epcb2:"))
        source["assembly"]["items"][0]["layer"] = "T"
        source["assembly"]["coordinates"]["frame"] = "bottom_mirrored"
        source["parts"][0].pop("pins")
        result = self.inspect(source, use_netlists=False)["assembly"]
        check = result["saved_comparison"]
        self.assertEqual((result["intent"]["state"], check["state"]), ("UNVERIFIED", "MISMATCH"))
        self.assertEqual({i["reason"]: i["state"] for i in check["issues"]}, {
            "saved_footprint_name_mismatch": "MISMATCH",
            "saved_mount_face_mismatch": "MISMATCH",
            "assembly_declared_pin_roster_unverified": "UNVERIFIED",
        })
        item, = check["objects"]
        self.assertEqual((item["fields"]["face"]["declared"], item["fields"]["face"]["saved"]), ("T", "B"))
        self.assertEqual(item["position_state"], "UNVERIFIED")

    def test_same_count_pin_change_and_wrong_same_ref_uid_keep_native_locators(self):
        self.capture()
        source = self.declaration()
        source["parts"][0]["pins"] = {"1": "$3", "001": "$3"}
        changed = self.inspect(source)["assembly"]["saved_comparison"]
        self.assertEqual(changed["state"], "MISMATCH")
        self.assertEqual({(i["reason"], i["number"]) for i in changed["issues"]},
                         {("missing_saved_pin", "001"), ("unexpected_saved_pin", "01")})
        self.assertTrue(next(i["locator"] for i in changed["issues"] if i["number"] == "01").startswith("图 .epcb2:"))
        source["parts"][0]["object_id"] = source["assembly"]["items"][0]["object_id"] = "other-uid"
        check = self.inspect(source)["assembly"]["saved_comparison"]
        self.assertEqual([(issue["reason"], issue["uid"]) for issue in check["issues"]],
                         [("saved_object_uid_mismatch", "other-uid"), ("assembly_item_uid_not_saved", "other-uid")])
        self.assertEqual(check["issues"][1]["locator"], "intent.json#/assembly/items/0/object_id")
        item, = check["objects"]
        self.assertEqual(item["fields"]["uid"]["saved"], fixture.UID)
        self.assertEqual({item["fields"][name]["state"] for name in ("pins", "footprint", "face")}, {"UNVERIFIED"})
        self.assertNotIn("saved_angle_deg", item)

    def test_missing_extra_and_alias_do_not_erase_unrelated_exact_matches(self):
        self.capture()
        source = self.declaration()
        source["parts"].append({"id": "other-ref", "object_id": "extra-uid",
                                "pins": {"1": "N"}, "footprint": {"name": "extra-footprint"}})
        source["assembly"]["items"].append(dict(object_id="extra-uid", state="DNP", installation=None, layer="T"))
        source["pcb"]["place"]["other-ref"] = [0, 0, 0]
        check = self.inspect(source)["assembly"]["saved_comparison"]
        self.assertEqual({item["uid"]: item["state"] for item in check["objects"]},
                         {"extra-uid": "MISMATCH", fixture.UID: "MATCH"})
        self.assertEqual(check["issues"][0]["reason"], "declared_object_missing_from_saved")
        source = self.declaration()
        source["parts"], source["assembly"]["items"], source["pcb"]["place"] = [], [], {}
        check = self.inspect(source)["assembly"]["saved_comparison"]
        self.assertEqual((check["state"], check["issues"][0]["reason"]), ("MISMATCH", "saved_object_not_declared"))
        source = self.declaration()
        source["parts"][0]["footprint"] = {"name": "catalogue-name", "aliases": ["PKG-8"]}
        check = self.inspect(source)["assembly"]["saved_comparison"]
        self.assertEqual((check["state"], check["issues"][0]["reason"]),
                         ("UNVERIFIED", "assembly_footprint_name_basis_unverified"))
        self.assertEqual(check["objects"][0]["fields"]["face"]["state"], "MATCH")

    def test_inner_layer_has_no_mount_face_and_assembly_source_staleness_is_local(self):
        self.capture(layer=16)
        result = self.inspect(self.declaration())
        check = result["assembly"]["saved_comparison"]
        self.assertEqual((check["state"], check["issues"][0]["reason"]), ("UNVERIFIED", "saved_mount_face_unverified"))
        self.assertEqual(check["objects"][0]["fields"]["footprint"]["state"], "MATCH")
        expired = self.inspect(self.declaration(), rebind=lambda item: replace(item, revision="earlier"))
        self.assertEqual(expired["native_endpoints"], result["native_endpoints"])
        self.assertEqual(expired["dual_netlist"], result["dual_netlist"])
        self.assertEqual(expired["assembly"]["saved_comparison"]["issues"][0]["reason"],
                         "assembly_intent_source_or_cut_unverified")


    def test_explicit_unclaimed_disposition_is_located_and_requires_complete_saved_inventory(self):
        self.capture()
        declared = self.declaration()
        declared["assembly"]["items"].append(dict(object_id="unclaimed-dnp", state="DNP",
                                                  installation=None, layer="B"))
        found = self.inspect(declared)["assembly"]["saved_comparison"]
        issue, = found["issues"]
        self.assertEqual((found["state"], issue["state"], issue["reason"], issue["uid"], issue["locator"]),
                         ("MISMATCH", "MISMATCH", "assembly_item_uid_unclaimed", "unclaimed-dnp",
                          "intent.json#/assembly/items/1/object_id"))
        self.assertEqual(found["objects"][0]["state"], "MATCH")
        incomplete = self.inspect(declared, use_pin_inventory=False)["assembly"]["saved_comparison"]
        self.assertEqual((incomplete["state"], incomplete["objects"]), ("UNVERIFIED", ()))
        unmatched = [i for i in incomplete["issues"] if i["uid"] == "unclaimed-dnp"]
        self.assertEqual([(i["state"], i["reason"], i["locator"]) for i in unmatched],
                         [("UNVERIFIED", "assembly_item_uid_without_saved_inventory",
                           "intent.json#/assembly/items/1/object_id")])

        declared["parts"], declared["pcb"]["place"] = [], {}
        found = self.inspect(declared)["assembly"]["saved_comparison"]
        locations = {i["reason"]: i["locator"] for i in found["issues"]}
        self.assertEqual(locations["assembly_item_uid_not_declared"], "intent.json#/assembly/items/0/object_id")
        self.assertEqual(locations["assembly_item_uid_unclaimed"], "intent.json#/assembly/items/1/object_id")

    def test_disposition_missing_unsupported_and_duplicate_are_not_match(self):
        self.capture()
        good = self.declaration()["assembly"]["items"][0]
        cases = (
            ([{k: v for k, v in good.items() if k != "state"}], "assembly_disposition_unverified"),
            ([{k: v for k, v in good.items() if k != "installation"}], "assembly_disposition_unverified"),
            ([good | {"state": "FIT", "installation": "unproved"}], "assembly_disposition_unverified"),
            ([good | {"state": "HOLD"}], "assembly_disposition_unverified"),
            ([good, good.copy()], "duplicate_assembly_disposition"),
            ([], "missing_assembly_disposition"),
            (None, "assembly_disposition_inventory_unverified"),
        )
        for rows, reason in cases:
            with self.subTest(reason=reason, rows=rows):
                declared = self.declaration()
                declared["assembly"]["items"] = rows
                check = self.inspect(declared)["assembly"]["saved_comparison"]
                self.assertEqual(check["state"], "UNVERIFIED")
                self.assertIn(reason, {i["reason"] for i in check["issues"]})
                item, = check["objects"]
                self.assertEqual(item["declared_disposition"]["state"], "UNVERIFIED")
                self.assertEqual({item["fields"][field]["state"] for field in ("uid", "pins", "footprint")},
                                 {"MATCH"})
                if reason == "duplicate_assembly_disposition":
                    self.assertEqual([i["locator"] for i in check["issues"] if i["reason"] == reason],
                                     ["intent.json#/assembly/items/0", "intent.json#/assembly/items/1"])

    def test_malformed_disposition_retains_unrelated_fields_and_mismatch_priority(self):
        self.capture()
        declared = self.declaration()
        declared["assembly"]["items"].append({"layer": "B"})
        comparison = self.inspect(declared)["assembly"]["saved_comparison"]
        issue, = comparison["issues"]
        self.assertEqual((comparison["state"], issue["reason"], issue["locator"]),
                         ("UNVERIFIED", "assembly_disposition_uid_unverified",
                          "intent.json#/assembly/items/1/object_id"))
        self.assertEqual(comparison["objects"][0]["state"], "MATCH")

        declared["assembly"]["items"][0].pop("state")
        declared["parts"][0]["footprint"]["name"] = "PKG-OTHER"
        comparison = self.inspect(declared)["assembly"]["saved_comparison"]
        self.assertEqual(comparison["state"], "MISMATCH")
        self.assertEqual({i["reason"]: i["state"] for i in comparison["issues"]}, {
            "saved_footprint_name_mismatch": "MISMATCH",
            "assembly_disposition_uid_unverified": "UNVERIFIED",
            "assembly_disposition_unverified": "UNVERIFIED",
        })
