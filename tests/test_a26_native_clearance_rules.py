"""Pure-domain synthetic constraints, independently authored, not DRC evidence."""

from dataclasses import FrozenInstanceError, replace
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb.native_file_clearance_rules import RULES_FORMAT, PinnedClearanceRules, read_rules
import test_a24_native_file_pads as fixtures


class NativeClearanceRulesTests(unittest.TestCase):
    def setUp(self):
        scenario = fixtures.CapturedPadTests()
        scenario.setUp()
        self.addCleanup(scenario.doCleanups)
        self.scenario = scenario
        self.root, self.files = scenario.make_files()
        self.snapshot, _ = scenario.capture(self.root, self.files)

    def declaration(self):
        identity = self.snapshot.matched_identity
        # Authored independent values, not auto-router defaults, current
        # measurements, generated board data, or a purported real ruleset.
        return dict(format=RULES_FORMAT, source_id="literal-rule-custody",
                    project_id=identity.project_id, revision=identity.revision,
                    native_fingerprint=self.snapshot.observed_fingerprint,
                    unit="mil", native_layers={"T": 1, "B": 2},
                    edge=8.125, clearance=0, diameter=24.25, drill=11.125)

    def original(self, data=None, **kwargs):
        if type(data) is not bytes:
            data = self.declaration() | (data or {})
            data = json.dumps(data, ensure_ascii=False).encode()
        identity = self.snapshot.matched_identity
        held = PinnedClearanceRules("literal-rule-custody", "rules/clearance.json", data,
                                    sha256(data).hexdigest(), identity.project_id, identity.revision,
                                    self.snapshot.observed_fingerprint)
        return replace(held, **kwargs)

    def denied(self, supplied, code, *, key=None, snapshot=None):
        limits, report = read_rules(self.snapshot if snapshot is None else snapshot, supplied=supplied)
        self.assertIsNone(limits)
        self.assertEqual(report["state"], "UNVERIFIED")
        for which in ("thresholds_mil", "native_layers", "source"):
            self.assertIsNone(report[which])
        issue = next(issue for issue in report["issues"] if issue["code"] == code)
        self.assertEqual(issue["state"], "UNVERIFIED")
        if key is not None:
            self.assertEqual((issue["location"]["path"], issue["location"]["object_id"]),
                             ("rules/clearance.json", key))

    def test_exact_bound_synthetic_thresholds_by_cut_and_custody_without_any_reopen(self):
        raw = self.original().data.replace(b"8.125", b"8.12500000000000000001")
        retained = self.original(raw)
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.rglob("*") if p.is_file()}
        with patch.object(Path, "open", side_effect=AssertionError("must consume captured bytes only")):
            rules, report = read_rules(self.snapshot, supplied=retained)
        self.assertEqual((rules.edge, rules.clearance, rules.diameter, rules.drill),
                         (Fraction("8.12500000000000000001"), Fraction(0), Fraction("24.25"), Fraction("11.125")))
        self.assertEqual(rules.native_layers, (("T", 1), ("B", 2)))
        self.assertFalse(hasattr(rules, "step") or hasattr(rules, "tight_bounds"))
        with self.assertRaises(FrozenInstanceError):
            rules.edge = 0
        self.assertEqual(report["state"], "BOUND")
        self.assertEqual(report["thresholds_mil"], dict(edge="8.12500000000000000001",
                                                        clearance="0", diameter="24.25", drill="11.125"))
        self.assertEqual(report["source"], dict(source_id=retained.source_id, locator=retained.locator,
                                               sha256=retained.expected_sha256, project_id=retained.project_id,
                                               revision=retained.revision, native_fingerprint=retained.native_fingerprint))
        self.assertFalse(report["issues"])
        self.assertEqual({p: (p.read_bytes(), p.stat().st_mtime_ns)
                          for p in self.root.rglob("*") if p.is_file()}, before)

    def test_missing_held_source_identity_and_wrong_sha_never_default(self):
        retained = self.original()
        self.denied(None, "INDEPENDENT_CLEARANCE_RULES_MISSING")
        self.denied(replace(retained, expected_sha256=""), "CLEARANCE_RULE_SOURCE_UNVERIFIED")
        self.denied(replace(retained, locator=""), "CLEARANCE_RULE_SOURCE_UNVERIFIED")
        self.denied(replace(retained, data=retained.data+b"\n"), "CLEARANCE_RULE_DIGEST_UNVERIFIED")
        self.denied(retained, "INDEPENDENT_NATIVE_IDENTITY_REQUIRED",
                    snapshot=replace(self.snapshot, matched_identity=None))
        # Full matched identity exists, but its captured bytes are no longer
        # the same immutable set. Rule metadata cannot reinstate the cut.
        pcb = replace(self.snapshot.pcb, data=self.snapshot.pcb.data+b"\n")
        self.denied(retained, "NATIVE_FILE_CUT_UNVERIFIED", snapshot=replace(self.snapshot, pcb=pcb))

    def test_stale_scope_rejected_at_outer_and_original_cut_then_independently_updated(self):
        original = self.original()
        self.assertEqual(read_rules(self.snapshot, supplied=original)[1]["state"], "BOUND")
        for change in (dict(project_id="other-project"), dict(revision="other-logical-revision"),
                       dict(native_fingerprint="0"*64)):
            with self.subTest(change=change):
                self.denied(replace(original, **change), "CLEARANCE_RULE_CUT_UNVERIFIED")
        for key, value in (("source_id", "other-custody"), ("project_id", "other-project"),
                           ("revision", "other-version"), ("native_fingerprint", "0"*64)):
            with self.subTest(key=key):
                self.denied(self.original({key: value}), "CLEARANCE_RULE_SCOPE_UNVERIFIED", key=key)

        # Benign new saved bytes, authenticated independently by the existing
        # synthetic host. Older native bindings remain unchanged and invalid.
        pcb = self.files.pcb
        pcb.write_bytes(pcb.read_bytes()+b"\n")
        self.snapshot, _ = self.scenario.capture(self.root, self.files)
        self.assertNotEqual(original.native_fingerprint, self.snapshot.observed_fingerprint)
        self.denied(original, "CLEARANCE_RULE_CUT_UNVERIFIED")
        self.denied(self.original(original.data), "CLEARANCE_RULE_SCOPE_UNVERIFIED", key="native_fingerprint")
        new_rules = self.original(dict(edge=9))
        self.assertEqual(read_rules(self.snapshot, supplied=new_rules)[0].edge, 9)

    def test_unit_unknown_layer_roles_missing_and_router_only_fields_are_unverified(self):
        self.denied(self.original(dict(unit="mm")), "CLEARANCE_RULE_UNIT_UNVERIFIED", key="unit")
        for layers in ({"T": 2, "B": 1}, {"T": 1, "B": 2, "inner": 3}, {"T": 1},
                       {"F": 1, "B": 2}, {"T": True, "B": 2}, {"T": 1.0, "B": 2}):
            with self.subTest(layers=layers):
                self.denied(self.original(dict(native_layers=layers)), "CLEARANCE_RULE_LAYER_SCOPE_UNVERIFIED",
                            key="native_layers")
        self.denied(self.original(dict(step=10)), "CLEARANCE_RULE_FIELD_UNSUPPORTED")
        for missing in ("edge", "clearance", "diameter", "drill"):
            d = self.declaration()
            del d[missing]
            with self.subTest(field=missing):
                self.denied(self.original(json.dumps(d).encode()), "CLEARANCE_RULE_FIELD_MISSING", key=missing)
        duplicate = self.original().data.replace(b'"edge": 8.125', b'"edge": 8.125, "edge": 6')
        self.denied(self.original(duplicate), "CLEARANCE_RULE_FORMAT_UNVERIFIED")

    def test_finite_physical_values_and_contradiction_are_not_a_geometry_failure(self):
        for value, key in ((-1, "edge"), (-0.5, "clearance"), (True, "edge"), ("10", "drill"), (0, "drill"),
                           (0, "diameter"), (10**12+1, "diameter"), (1e-40, "clearance")):
            with self.subTest(value=value, key=key):
                self.denied(self.original({key: value}), "CLEARANCE_RULE_VALUE_UNVERIFIED", key=key)
        for limits in (dict(diameter=10, drill=10), dict(diameter=10, drill=11)):
            self.denied(self.original(limits), "CLEARANCE_RULE_VIA_CONTRADICTION", key="drill")
        self.denied(self.original(dict(edge=float("nan"))), "CLEARANCE_RULE_FORMAT_UNVERIFIED")
        allowed = self.original(dict(edge=0, clearance=0, diameter=10, drill=9.9999))
        self.assertEqual(read_rules(self.snapshot, supplied=allowed)[0].drill, Fraction(99999, 10000))
