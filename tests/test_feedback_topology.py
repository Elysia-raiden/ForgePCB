"""Closed feedback projection on real, isolated logical workspaces."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb.circuit_evidence import Circuit, Part
from forgepcb.configuration_service import ConfigurationService
from forgepcb.feedback_topology import DeviceBinding, FeedbackBinding
from forgepcb.resistor_origin import ResistorBinding
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from test_configuration_cli import prepare_fixture
from test_event_inputs import design


def device(uid, ref, model, value, pins):
    props = {"Unique ID": uid, "Designator": ref, "Channel ID": "ch:" + uid, "Value": value,
             "Manufacturer Part": model, "Device": model, "Add into BOM": "yes"}
    return dict(props=props, pinInfoMap={n: dict(number=n, net=net) for n, net in pins.items()})


def pair():
    def table(side):
        return dict(projectId="demo", version="2.0.0", components={
            side + "a": device("01", "R9", "r", "37 Ω", {"p": "OUT", "n": "X"}),
            side + "b": device("1", "R1", "r", "37 Ω", {"p": "X", "n": "RET"}),
            "ic": device("ctrl", "U3", "A", "A", {"01": "X", "1": "OUT", "2": "RET"}),
            "j": device("load", "J1", "B", "B", {"1": "OUT", "2": "RET"})})
    return dict(scope=dict(project="demo", mode="run", cut="v", board="board", variant="base",
                           page="A", tab="page:A"), sch=table("s/"), pcb=table("b~"))


class FeedbackTopologyTests(unittest.TestCase):
    def make(self, doc, *, duplicate_arm=False, extra_part=False, reference="RET",
             swap=False, another_circuit=False):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        inputs = root / "inputs"
        prepare_fixture(inputs)
        task = decode(TaskPackage, json.loads((inputs / "bundle.json").read_bytes())["task"])
        text = json.dumps(doc, ensure_ascii=False)
        source = Source("registered:pair", "v", sha256(text.encode()).hexdigest())
        task = replace(task, sources=task.sources + ((source, text),))
        a = Part("01", "r", 37, "ohm", (("p", "OUT"), ("n", "X")))
        b = Part("1", "r", 37, "ohm", (("p", "X"), ("n", "OUT" if duplicate_arm else "RET")))
        if swap:
            a, b = replace(a, pins=b.pins), replace(b, pins=a.pins)
        parts = (a, b, replace(a, id="3")) if extra_part else (a, b)
        circuit = Circuit("fb", reference, parts, source, "/sch/components", True)
        logical = design()
        added = (circuit, replace(circuit, id="alias")) if another_circuit else (circuit,)
        logical = replace(logical, circuits=logical.circuits + added)
        bundle = json.loads(json.dumps(dict(task=encode(task), logical=encode(logical))))
        db, origin = root / "workspace", root / "anchor"
        pin = ConfigurationService.initialize(db, origin, bundle)["pin"]

        def resistor(uid, key):
            return ResistorBinding(pin, "demo", "1", "run", "base", "A", "page:A", "board", source,
                                   "part/fb/" + uid, "r", "ch:" + uid, "s/" + key, "b~" + key)

        binding = FeedbackBinding((resistor("1", "b"), resistor("01", "a")),
                                  DeviceBinding("ctrl", "A", "ch:ctrl"), DeviceBinding("load", "B", "ch:load"),
                                  "1", "01", "2", "1", "2", "OUT", "RET")
        return ConfigurationService.open(db, origin), pin, binding

    def test_roles_follow_actual_nets_not_order_labels_or_values(self):
        for rename in (False, True):
            doc = pair()
            if rename:
                for side, prefix in (("sch", "s/"), ("pcb", "b~")):
                    rows = doc[side]["components"]
                    rows[prefix + "a"]["props"]["Designator"] = "R1"
                    rows[prefix + "b"]["props"]["Designator"] = "R9"
            service, pin, b = self.make(doc)

            def snapshot():
                return [(p.read_bytes(), p.stat().st_mtime_ns) for p in (service.database_path, service.origin_path)]
            before = snapshot()
            answer = service.feedback_topology(expected_pin=pin, binding=b)
            self.assertEqual(answer["status"], "IDENTIFIED")
            self.assertEqual(answer, service.feedback_topology(expected_pin=pin,
                             binding=replace(b, resistors=b.resistors[::-1])))
            self.assertEqual(answer["controller"]["sense"], "01")
            self.assertEqual(answer["load"]["supply"], "1")
            self.assertEqual(answer["sense"], "X")
            self.assertNotIn("verdict", answer)
            for role, uid, key, terminal in (("upper", "01", "a", "n"), ("lower", "1", "b", "p")):
                self.assertEqual(answer["arms"][role], {
                    "target": "part/fb/" + uid, "ohm": 37, "sense_pin": terminal,
                    "pointers": {"sch": "/sch/components/s~1" + key + "/props/Value",
                                 "pcb": "/pcb/components/b~0" + key + "/props/Value"}})
            self.assertEqual(before, snapshot())

    def test_exchanging_only_connections_reverses_the_roles(self):
        doc = pair()
        for side, prefix in (("sch", "s/"), ("pcb", "b~")):
            rows = doc[side]["components"]
            a, b = rows[prefix + "a"], rows[prefix + "b"]
            a["pinInfoMap"], b["pinInfoMap"] = b["pinInfoMap"], a["pinInfoMap"]
        service, pin, binding = self.make(doc, swap=True)
        result = service.feedback_topology(expected_pin=pin, binding=binding)
        self.assertEqual(result["arms"]["upper"]["target"], "part/fb/1")
        self.assertEqual(result["arms"]["lower"]["target"], "part/fb/01")

    def test_same_pair_different_logical_parents_do_not_compose(self):
        service, pin, b = self.make(pair(), another_circuit=True)
        a, z = b.resistors
        other = replace(z, target="part/alias/01")
        self.assertEqual(service.resistor_origin(other.target, expected_pin=pin, binding=other)["status"],
                         "LOCATED")
        self.assertEqual(service.feedback_topology(expected_pin=pin, binding=replace(b, resistors=(a, other))),
                         dict(status="UNKNOWN", reason="feedback_topology_unverified"))

    def test_unknown_is_not_a_partial_answer(self):
        service, pin, b = self.make(pair())
        a, z = b.resistors
        other = replace(a.source, revision="prior")
        cases = [None, replace(b, resistors=(a, a)), replace(b, resistors=(a, replace(z, source=other))),
                 replace(b, resistors=(a, replace(z, pin="0" * 64))), replace(b, sense_pin="1"),
                 replace(b, load=b.controller), replace(b, load_pin="2"), replace(b, reference="OUT"),
                 replace(b, controller=replace(b.controller, model="B")),
                 replace(b, load=replace(b.load, channel="other"))]
        for i, binding in enumerate(cases):
            with self.subTest(case=i):
                self.assertEqual(service.feedback_topology(expected_pin=pin, binding=binding),
                                 dict(status="UNKNOWN", reason="feedback_topology_unverified"))
        with self.assertRaises(ValueError):
            service.feedback_topology(expected_pin="0" * 64, binding=b)

    def test_located_values_do_not_prove_feedback(self):
        for case in ("another_member", "extra_sense", "missing_controller", "unmounted", "pin_swap",
                     "load", "return", "short", "two_upper", "logical_extra", "logical_reference"):
            with self.subTest(case=case):
                doc = pair()
                for side, prefix in (("sch", "s/"), ("pcb", "b~")):
                    rows = doc[side]["components"]
                    ctrl, load = rows["ic"]["pinInfoMap"], rows["j"]["pinInfoMap"]
                    if case == "another_member":
                        rows["probe"] = device("probe", "TP1", "C", "C", {"1": "X"})
                    elif case == "extra_sense":
                        load["3"] = dict(number="3", net="X")
                    elif case == "missing_controller":
                        del rows["ic"]
                    elif case == "unmounted":
                        rows[prefix + "a"]["props"]["Add into BOM"] = "no"
                    elif case == "pin_swap" and side == "pcb":
                        ctrl["01"]["net"], ctrl["1"]["net"] = "OUT", "X"
                    elif case == "load":
                        load["1"]["net"] = "X"
                    elif case == "return":
                        load["2"]["net"] = "OUT"
                    elif case == "short":
                        ctrl["01"]["net"] = "RET"
                    elif case == "two_upper":
                        rows[prefix + "b"]["pinInfoMap"]["n"]["net"] = "OUT"
                service, pin, b = self.make(doc, duplicate_arm=case == "two_upper",
                                            extra_part=case == "logical_extra",
                                            reference="OTHER" if case == "logical_reference" else "RET")
                for r in b.resistors:
                    self.assertEqual(service.resistor_origin(r.target, expected_pin=pin,
                                                            binding=r)["status"], "LOCATED")
                self.assertEqual(service.feedback_topology(expected_pin=pin, binding=b),
                                 dict(status="UNKNOWN", reason="feedback_topology_unverified"))
