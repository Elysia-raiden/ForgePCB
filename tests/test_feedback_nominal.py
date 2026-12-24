"""Pinned service tests for a closed, synthetic ideal feedback network."""
from dataclasses import asdict, replace
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb.circuit_evidence import Circuit, Part
from forgepcb.configuration_service import ConfigurationService
from forgepcb.feedback_nominal import NominalReview, topology_digest
from forgepcb.feedback_topology import DeviceBinding, FeedbackBinding
from forgepcb.project import digest
from forgepcb.resistor_origin import ResistorBinding
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from test_configuration_cli import prepare_fixture
from test_event_inputs import design
from test_feedback_topology import pair


def source_doc(upper):
    doc = pair()
    for side, prefix in (("sch", "s/"), ("pcb", "b~")):
        rows = doc[side]["components"]
        rows[prefix + "a"]["props"]["Value"] = f"{upper} Ω"
        rows[prefix + "b"]["props"]["Value"] = "10 kΩ"
    doc["bom"] = {"01": f"{upper} Ω", "1": "10000 Ω"}
    doc["model"] = dict(id="ideal-adjustable-v1", part_number="A", approved=True, base_mv=800)
    doc["target"] = dict(id="declared", rail="OUT", min_mv=3250, max_mv=3350)
    return doc


class FeedbackNominalTests(unittest.TestCase):
    def open_pair(self, upper, doc):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        inputs = root / "inputs"
        prepare_fixture(inputs)
        task = decode(TaskPackage, json.loads((inputs / "bundle.json").read_bytes())["task"])
        text = json.dumps(doc, ensure_ascii=False)
        source = Source("paired:test", "v", sha256(text.encode()).hexdigest())
        task = replace(task, sources=task.sources + ((source, text),))
        parts = (Part("01", "r", upper, "ohm", (("p", "OUT"), ("n", "X"))),
                 Part("1", "r", 10000, "ohm", (("p", "X"), ("n", "RET"))))
        logical = design(model=100000)
        circuit = Circuit("fb", "RET", parts, source, "/sch/components", True)
        logical = replace(logical, circuits=logical.circuits + (circuit,))
        bundle = json.loads(json.dumps(dict(task=encode(task), logical=encode(logical))))
        db, origin = root / "workspace", root / "anchor"
        pin = ConfigurationService.initialize(db, origin, bundle)["pin"]

        def resistor(uid, key):
            return ResistorBinding(pin, "demo", "1", "run", "base", "A", "page:A", "board", source,
                                   "part/fb/" + uid, "r", "ch:" + uid, "s/" + key, "b~" + key)

        b = FeedbackBinding((resistor("01", "a"), resistor("1", "b")),
                            DeviceBinding("ctrl", "A", "ch:ctrl"), DeviceBinding("load", "B", "ch:load"),
                            "1", "01", "2", "1", "2", "OUT", "RET")
        # This fixture declares arm targets in canonical order.
        review = NominalReview(digest(asdict(b)), True, "ideal-adjustable-v1", "A", 800,
                               "declared", "OUT", 3250, 3350)
        return ConfigurationService.open(db, origin), pin, b, review

    def test_exact_setpoint_and_closed_boundaries(self):
        for upper, mv, margin in [(31250, "3300", "50"), (3120, "5248/5", "-11002/5"),
                                  (30625, "3250", "0"), (30624, "81248/25", "-2/25"),
                                  (31875, "3350", "0"), (31876, "83752/25", "-2/25")]:
            with self.subTest(upper=upper):
                s, pin, b, review = self.open_pair(upper, source_doc(upper))
                other = replace(b, resistors=b.resistors[::-1])
                self.assertEqual(topology_digest(other), review.topology_sha256)
                actual = s.feedback_nominal(expected_pin=pin, binding=other, review=review)
                self.assertEqual(actual["topology"], s.feedback_topology(expected_pin=pin, binding=b))
                self.assertEqual(actual["verdict"], "FAIL" if Fraction(margin) < 0 else "PASS")
                self.assertEqual((actual["nominal_mv"], actual["margin_mv"], actual["gaps"]), (mv, margin, []))

    def test_bom_cannot_hide_failure_or_supply_a_value(self):
        for upper, verdict in [(31250, "UNKNOWN"), (3120, "FAIL")]:
            doc = source_doc(upper)
            doc["bom"]["01"] = "32 kΩ"
            s, pin, b, review = self.open_pair(upper, doc)
            answer = s.feedback_nominal(expected_pin=pin, binding=b, review=review)
            self.assertEqual(answer["verdict"], verdict)
            self.assertEqual(answer["gaps"], [dict(reason="bom_value_unverified", role="upper",
                                                   target="part/fb/01")])
        doc = source_doc(31250)
        del doc["bom"]
        s, pin, b, review = self.open_pair(31250, doc)
        missing = s.feedback_nominal(expected_pin=pin, binding=b, review=review)
        self.assertEqual(missing["verdict"], "UNKNOWN")
        self.assertEqual({g["role"] for g in missing["gaps"]}, {"upper", "lower"})

        doc = source_doc(31250)
        del doc["sch"]["components"]["s/a"]["props"]["Value"]
        s, pin, b, review = self.open_pair(31250, doc)
        self.assert_unavailable(s, pin, b, review)

    def assert_unavailable(self, service, pin, binding, review):
        self.assertEqual(service.feedback_nominal(expected_pin=pin, binding=binding, review=review),
                         dict(verdict="UNKNOWN", reason="nominal_basis_unverified"))

    def test_untrusted_or_stale_basis_has_no_voltage(self):
        s, pin, b, review = self.open_pair(31250, source_doc(31250))
        self.assert_unavailable(s, pin, None, review)
        self.assert_unavailable(s, pin, b, None)
        for patch in [dict(approved=1), dict(approved=False), dict(topology_sha256="0" * 64),
                      dict(model_id="divider"), dict(part_number="A2"), dict(base_mv=800.0),
                      dict(target_id="other"), dict(rail="RET"), dict(max_mv=3350.0),
                      dict(min_mv=3400), dict(min_mv=3200)]:
            with self.subTest(patch=patch):
                self.assert_unavailable(s, pin, b, replace(review, **patch))
        with self.assertRaises(ValueError):
            s.feedback_nominal(expected_pin="0" * 64, binding=b, review=review)

    def test_equal_value_with_different_source_cannot_reuse_review(self):
        _, _, _, review = self.open_pair(31250, source_doc(31250))
        doc = source_doc(31250)
        doc["bom"]["01"] = "31.25 kΩ"
        s, pin, b, current = self.open_pair(31250, doc)
        self.assert_unavailable(s, pin, b, review)
        self.assertEqual(s.feedback_nominal(expected_pin=pin, binding=b, review=current)["verdict"], "PASS")

    def test_paired_document_cannot_authorize_itself(self):
        for field, key, value in [("model", "approved", 1), ("model", "approved", False),
                                  ("model", "part_number", "A2"), ("model", "base_mv", 800.0),
                                  ("target", "min_mv", 3250.0), ("target", "id", "changed"),
                                  ("target", "rail", "RET"), ("target", "max_mv", 4000)]:
            with self.subTest(field=field, key=key, value=value):
                doc = source_doc(31250)
                doc[field][key] = value
                s, pin, b, review = self.open_pair(31250, doc)
                self.assertEqual(s.feedback_topology(expected_pin=pin, binding=b)["status"], "IDENTIFIED")
                self.assert_unavailable(s, pin, b, review)
