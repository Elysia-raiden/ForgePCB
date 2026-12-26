"""A257-R: same-field source separation for the native/netlist link."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import native_file_endpoints as consumer, project
from forgepcb.native_files import ExpectedNativeFile, NativeFile, NativeFileIdentity, NativeFileSnapshot
import test_jlc_adapter as fixture


def _bytes(value):
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


class A257SourceSeparationTests(TestCase):
    def setUp(self):
        artifacts = fixture.files(move=True)
        roles = (("ENTRY", None), ("PCB", "board-id"), ("SCHEMATIC", "p"), ("SCHEMATIC", "added"))
        identities = tuple(ExpectedNativeFile(a.location, role, doc, a.sha256)
                           for a, (role, doc) in zip(artifacts, roles, strict=True))
        identity = NativeFileIdentity("测试::工程", "r1", "工程", identities)
        fingerprint = project.digest({r.relative_path: r.sha256 for r in identities})
        entry, pcb, *pages = (NativeFile(row.relative_path, row.role, row.document_id, row.sha256, a.raw)
                              for row, a in zip(identities, artifacts, strict=True))
        self.snapshot = NativeFileSnapshot("工程", entry, tuple(pages), pcb, fingerprint, identity)
        pins = fixture.expected_pins()
        self.pin = consumer.PinInventoryInput("pin-register", pins.location, pins.raw, pins.sha256,
                                              "4.1.128", fixture.FRAME)
        self.fp = fingerprint
        self.tables = self.netlists()
        raw = _bytes(dict(revision=fingerprint, variant="declared", parts=[
            {"id": "β-417", "object_id": fixture.UID, "footprint": {"name": "PKG-8"}}
        ], pcb={"place": {"β-417": [97, 22, 270]}}, assembly=dict(
            revision=fingerprint, variant="declared",
            coordinates={"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
            items=[{"object_id": fixture.UID, "state": "DNP", "installation": None, "layer": "B"}])))
        self.intent = consumer.PinnedAssemblyIntent("declared-intent", "retained-intent.json", raw,
                                                   sha256(raw).hexdigest(), "r1", fingerprint)

    def netlists(self, schematic_uid=fixture.UID, pcb_uid=fixture.UID):
        def make(role, key, source_id, uid):
            data = _bytes({"version": "2.0.0", "projectId": "测试::工程", "components": {key: {
                "props": {"Unique ID": uid, "Designator": "β-417", "Footprint": "PKG-8"},
                "pinInfoMap": {"01": {"number": "01", "net": "$3"}, "1": {"number": "1", "net": "$3"}}
            }}})
            return consumer.PinnedNetlist(role, source_id, source_id + ".json", data,
                                          sha256(data).hexdigest(), "r1", self.fp)
        return consumer.IndependentNetlists(make("SCHEMATIC", "sch:8", "retained-sch", schematic_uid),
                                            make("PCB", "pcb:71", "retained-pcb", pcb_uid))

    def inspect(self, pin=None, tables=None):
        return consumer.inspect(self.snapshot, pin_inventory=self.pin if pin is None else pin,
                                netlists=self.tables if tables is None else tables, assembly_intent=self.intent)

    def without_pin_metadata(self, value):
        value = deepcopy(value)
        value["native_endpoints"].pop("pin_inventory", None)
        return value

    def test_distinct_and_recovery(self):
        base = self.inspect()
        self.assertEqual(base["native_endpoints"]["state"], "READ")
        self.assertEqual(base["dual_netlist"]["native_link"], dict(state="MATCH", issues=()))
        self.assertEqual(base["assembly"]["intent"]["scope"], "declared_intent_only")
        self.inspect(replace(self.pin, source_id=self.tables.pcb.source_id))
        self.assertEqual(self.inspect(), base)

    def test_same_field_collisions_only_lower_original_link_and_assembly_gate(self):
        base = self.inspect()
        variants = (dict(source_id=self.tables.schematic.source_id), dict(location=self.tables.schematic.location),
                    dict(source_id=self.tables.pcb.source_id), dict(location=self.tables.pcb.location),
                    dict(source_id=self.tables.pcb.source_id, location=self.tables.schematic.location))
        for changes in variants:
            with self.subTest(changes=changes):
                pin = replace(self.pin, **changes)
                actual = self.inspect(pin)
                expected = deepcopy(base)
                expected["native_endpoints"]["pin_inventory"].update(changes)
                expected["dual_netlist"]["native_link"] = dict(
                    state="UNVERIFIED", issues=(), reason="pin_inventory_netlist_source_not_distinct")
                expected["assembly"]["intent"] = dict(
                    state="UNVERIFIED", reason="assembly_intent_requires_current_independent_netlist_identities")
                self.assertEqual(actual, expected)

    def test_cross_field_and_case_controls(self):
        base = self.without_pin_metadata(self.inspect())
        for side in (self.tables.schematic, self.tables.pcb):
            for changes in (dict(source_id=side.location), dict(location=side.source_id),
                            dict(source_id=side.source_id.upper()), dict(location=side.location.upper())):
                with self.subTest(changes=changes):
                    actual = self.inspect(replace(self.pin, **changes))
                    self.assertEqual(self.without_pin_metadata(actual), base)

    def test_existing_mismatch_and_unverified_are_unchanged(self):
        for tables in (self.netlists(pcb_uid="bad-retained-uid"),
                       self.netlists(schematic_uid="bad-retained-uid", pcb_uid="bad-retained-uid")):
            base = self.inspect(tables=tables)
            self.assertEqual(base["dual_netlist"]["native_link"]["state"], "MISMATCH")
            for side in (tables.schematic, tables.pcb):
                for changes in (dict(source_id=side.source_id), dict(location=side.location)):
                    with self.subTest(changes=changes):
                        actual = self.inspect(replace(self.pin, **changes), tables)
                        self.assertEqual(self.without_pin_metadata(actual), self.without_pin_metadata(base))
        invalid = replace(self.pin, data=b"wrong")
        base = self.inspect(invalid)
        self.assertEqual(base["dual_netlist"]["native_link"], dict(
            state="UNVERIFIED", issues=(), reason="native_endpoints_unavailable"))
        self.assertEqual(self.inspect(replace(invalid, location=self.tables.schematic.location)), base)
