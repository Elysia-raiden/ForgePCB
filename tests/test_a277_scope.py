"""Direct retained consumer evidence scope, using only A22 synthetic capture."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb.native_file_consumers import project
import test_a22_native_file_endpoints as fixture


class A277ScopeTests(TestCase):
    def setUp(self):
        case = fixture.NativeFileEndpointsTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.snapshot, self.fp = case.capture()
        self.identity = self.snapshot.matched_identity
        self.hashes = tuple((f.relative_path, f.sha256) for f in self.identity.files)
        inv = case.inventory()
        self.pin = (inv.location, inv.data)
        self.evidence = {
            "format": "forgepcb.native-files-consumer-evidence/1",
            "project_id": "测试::工程", "revision": "r1", "native_fingerprint": self.fp,
            "editor": "4.1.128", "frame": {"origin_nm": [2000000, 3000000],
                "x_basis": [-1, 0], "y_basis": [0, 1], "observed_face": "back"},
            "pin_inventory": {"source_id": "a277-own-pins", "sha256": sha256(inv.data).hexdigest()},
            "netlists": None, "assembly_intent": None,
        }

    def read(self, snapshot, identity, fp, evidence):
        raw = None if evidence is None else json.dumps(evidence, ensure_ascii=False).encode()
        return project(snapshot, native_fingerprint=fp, identity=identity,
                       identity_hashes=self.hashes, raw=raw, pin_inventory=self.pin)

    def assertScopeDenied(self, actual):
        expected = {"state": "UNVERIFIED", "reason": "consumer_evidence_scope_unverified"}
        self.assertEqual(actual, {"geometry": expected, "endpoints": expected})

    def test_synchronized_external_revision_rejected(self):
        declared = dict(self.evidence, revision="other")
        self.assertScopeDenied(self.read(self.snapshot, replace(self.identity, revision="other"), self.fp, declared))

    def test_synchronized_external_project_rejected(self):
        declared = dict(self.evidence, project_id="other::project")
        self.assertScopeDenied(self.read(self.snapshot, replace(self.identity, project_id="other::project"), self.fp, declared))

    def test_synchronized_external_fingerprint_rejected(self):
        other = "0" * 64
        self.assertScopeDenied(self.read(self.snapshot, self.identity, other, dict(self.evidence, native_fingerprint=other)))

    def test_missing_matched_identity_rejected(self):
        self.assertScopeDenied(self.read(replace(self.snapshot, matched_identity=None), self.identity, self.fp, self.evidence))

    def test_captured_fingerprint_disagreement_rejected(self):
        self.assertScopeDenied(self.read(replace(self.snapshot, observed_fingerprint="0" * 64), self.identity, self.fp, self.evidence))

    def test_scope_precedes_invalid_frame(self):
        self.assertScopeDenied(self.read(self.snapshot, replace(self.identity, revision="other"), self.fp,
                                         dict(self.evidence, revision="other", frame={"wrong": True})))

    def test_old_none_and_invalid_declaration_protected(self):
        reason = {"state": "UNVERIFIED", "reason": "independent_native_file_identity_unverified"}
        self.assertEqual(self.read(self.snapshot, None, self.fp, self.evidence), {"geometry": reason, "endpoints": reason})
        self.assertEqual(self.read(None, self.identity, self.fp, self.evidence), {"geometry": reason, "endpoints": reason})
        self.assertScopeDenied(self.read(self.snapshot, self.identity, self.fp, dict(self.evidence, revision="other")))
        old = self.read(self.snapshot, replace(self.identity, revision="other"), self.fp, None)
        self.assertEqual(old, self.read(self.snapshot, self.identity, self.fp, None))
        self.assertEqual(old["endpoints"]["native_endpoints"]["gaps"][0]["reason"], "independent_pin_inventory_missing")

    def test_equal_distinct_identity_and_restore(self):
        before = self.read(self.snapshot, self.identity, self.fp, self.evidence)
        self.assertEqual(before["endpoints"]["native_endpoints"]["state"], "READ")
        self.assertEqual(before, self.read(self.snapshot, replace(self.identity), self.fp, self.evidence))
        self.assertEqual(before, self.read(self.snapshot, replace(self.identity, files=tuple(reversed(self.identity.files))), self.fp, self.evidence))
