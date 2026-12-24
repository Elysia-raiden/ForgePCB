"""Read-only paired source checks on independently initialized workspaces."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb.configuration_service import ConfigurationService
from forgepcb.resistor_origin import ResistorBinding
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import IncompleteLogicalInput, TaskPackage, decode, encode
from test_configuration_cli import prepare_fixture
from test_event_inputs import design


TARGET = "part/test/load"


def pair():
    def table(key):
        props = {"Unique ID": "load", "Channel ID": "channel-01", "Device": "r",
                 "Manufacturer Part": "r", "Designator": "R5", "Value": "0.05 kΩ"}
        pins = {k: dict(number=k, net=v) for k, v in (("p", "in"), ("n", "gnd"))}
        return dict(projectId="demo", version="2.0.0",
                    components={key: dict(props=props, pinInfoMap=pins)})
    return dict(scope=dict(project="demo", mode="run", cut="a", board="top", variant="base",
                           page="power", tab="tab-01"), sch=table("R/5"), pcb=table("R~5"), bom={"R5": "50 Ω"})


class ResistorOriginTests(unittest.TestCase):
    def workspace(self, doc, *, extra="", model="reviewed"):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        inputs = root / "inputs"
        prepare_fixture(inputs)
        bundle = json.loads((inputs / "bundle.json").read_bytes())
        task = decode(TaskPackage, bundle["task"])
        text = json.dumps(doc, ensure_ascii=False) + extra
        source = Source("fixture:pair", "a", sha256(text.encode()).hexdigest())
        task = replace(task, sources=task.sources + ((source, text),))
        logical = design()
        circuit = replace(logical.circuits[0], source=source, locator="/sch/components")
        logical = replace(logical, circuits=(circuit,), models=tuple(
            replace(m, state=model) if m.id == "r" else m for m in logical.models))
        db, anchor = root / "workspace", root / "origin"
        inputs_doc = json.loads(json.dumps(dict(task=encode(task), logical=encode(logical))))
        info = ConfigurationService.initialize(db, anchor, inputs_doc)
        pin = info["pin"]
        service = ConfigurationService.open(db, anchor, expected_pin=pin)
        binding = ResistorBinding(pin, "demo", "1", "run", "base", "power", "tab-01", "top",
                                  source, TARGET, "r", "channel-01", "R/5", "R~5")
        return service, binding

    def test_exact_current_keys_no_write_or_promotion(self):
        service, b = self.workspace(pair())
        def files():
            return [(p.read_bytes(), p.stat().st_mtime_ns) for p in (service.database_path, service.origin_path)]
        before = files()
        ordinary = service.query(TARGET, expected_pin=b.pin)
        self.assertIn("target_original_location_not_verified", ordinary["gaps"])
        found = service.resistor_origin(TARGET, expected_pin=b.pin, binding=b)
        self.assertEqual(found["status"], "LOCATED")
        self.assertEqual((found["value"], found["unit"]), (50, "ohm"))
        self.assertEqual(found["pointers"], {"sch": "/sch/components/R~15/props/Value",
                                            "pcb": "/pcb/components/R~05/props/Value"})
        self.assertEqual(ordinary, service.query(TARGET, expected_pin=b.pin))
        self.assertEqual(before, files())

    def test_no_binding_or_other_scope_gives_no_value(self):
        service, b = self.workspace(pair())
        for key in ("project", "revision", "pin", "page", "tab", "board", "variant", "target",
                    "mode", "schematic_key", "board_key", "channel", "model", "source", None):
            with self.subTest(field=key):
                other = replace(b.source, revision="old") if key == "source" else "other"
                grant = replace(b, **{key: other}) if key else None
                self.assertEqual(service.resistor_origin(TARGET, expected_pin=b.pin, binding=grant),
                                 dict(status="UNKNOWN", reason="resistor_origin_unverified"))
        with self.assertRaises(ValueError):
            service.resistor_origin(TARGET, expected_pin="0" * 64, binding=b)

    def test_bad_sources_are_registered_but_not_used(self):
        for kind in ("wrong_id", "missing", "missing_side", "wrong_pin", "wrong_net", "uid_twice",
                     "unit", "fraction", "boolean", "mismatch", "wrong_part", "invalid", "foreign",
                     "wrong_scope", "wrong_cut"):
            with self.subTest(kind=kind):
                doc = pair()
                for side in ("sch", "pcb"):
                    table = doc[side]["components"]
                    node = next(iter(table.values()))
                    props, pins = node["props"], node["pinInfoMap"]
                    if kind == "wrong_id":
                        props["Unique ID"] = "R5"
                    elif kind == "missing":
                        del props["Value"]
                    elif kind == "wrong_pin":
                        pins["01"] = dict(number="01", net=pins.pop("p")["net"])
                    elif kind == "wrong_net":
                        pins["p"]["net"] = "elsewhere"
                    elif kind == "uid_twice":
                        table["extra"] = node
                    elif kind == "unit":
                        props["Value"] = "50 mΩ"
                    elif kind == "fraction":
                        props["Value"] = "50.000001 Ω"
                    elif kind == "boolean":
                        props["Value"] = True
                    elif kind == "mismatch" and side == "pcb":
                        props["Value"] = "49 Ω"
                    elif kind == "wrong_part":
                        props["Manufacturer Part"] = "other"
                if kind == "missing_side":
                    del doc["pcb"]
                elif kind == "foreign":
                    doc["pcb"]["projectId"] = "other"
                elif kind == "wrong_scope":
                    doc["scope"]["tab"] = "tab-1"
                elif kind == "wrong_cut":
                    doc["scope"]["cut"] = "older"
                service, b = self.workspace(doc, extra="!" if kind == "invalid" else "")
                self.assertEqual(service.resistor_origin(TARGET, expected_pin=b.pin, binding=b),
                                 dict(status="UNKNOWN", reason="resistor_origin_unverified"))

    def test_unreviewed_model_is_rejected_before_query(self):
        with self.assertRaises(IncompleteLogicalInput) as cm:
            self.workspace(pair(), model="proposed")
        self.assertIn({"object_id": "model/r", "state": "proposed"}, cm.exception.model_gaps)
