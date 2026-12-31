"""P167: field diagnostics require the independently selected same-cut rule declaration."""
import json
from hashlib import sha256
import unittest

import test_a25_geometry_stack_cli as existing
import test_a22_native_files_combined as combined


class ClearanceDeclarationScopeTests(unittest.TestCase):
    def test_scope_first_then_bound_field_diagnostics(self):
        scene = existing.A25GeometryAndCrossCliTests()
        scene.setUp()
        self.addCleanup(scene.doCleanups)
        pad = scene.pad
        scene.set_outline()
        file = pad.outline.with_name("p167-independent-rules.json")
        base = json.loads(pad.evidence.read_bytes())
        template = dict(format="forgepcb.native-files-clearance-rules/1", unit="mil",
                        native_layers={"T": 1, "B": 2}, source_id="p167-ordinary-rule",
                        project_id=base["project_id"], revision=base["revision"],
                        native_fingerprint=base["native_fingerprint"],
                        edge=0, clearance=2, diameter=24, drill=12)

        def inspect(update, missing, code, field, *, bad_digest=False):
            value = template | update
            for key in missing:
                del value[key]
            raw = combined._json(value)
            file.write_bytes(raw)
            held = dict(base, clearance_rules={"source_id": template["source_id"],
                         "sha256": "1" * 64 if bad_digest else sha256(raw).hexdigest()})
            pad.evidence.write_bytes(combined._json(held))
            before = (file.read_bytes(), file.stat().st_mtime_ns)
            status, result = pad.run_cli("--evidence", pad.evidence, "--board-outline", pad.outline,
                                        "--clearance-rules", file, "--require", "saved-clearance")
            lane, = result["strict"]["domains"]
            self.assertEqual(before, (file.read_bytes(), file.stat().st_mtime_ns))
            self.assertEqual((status, lane["state"], lane["rule_evidence"]["state"],
                              lane["clearance_check"]), (1, "UNVERIFIED", "UNVERIFIED",
                              {"state": "UNVERIFIED", "evaluated": False}))
            self.assertIsNone(lane["rule_evidence"].get("thresholds_mil"))
            self.assertIsNone(lane["rule_evidence"].get("source"))
            issue, = lane["issues"]
            self.assertEqual((issue["reason"], issue.get("native_object_id")), (code, field))
            self.assertEqual(issue["file"], "clearance_rules/p167-independent-rules.json")

        for update, missing, code, field in (
            ({"revision": "p167-previous"}, ("clearance",), "CLEARANCE_RULE_SCOPE_UNVERIFIED", "revision"),
            ({"source_id": "p167-unbound"}, ("drill",), "CLEARANCE_RULE_SCOPE_UNVERIFIED", "source_id"),
            ({}, ("project_id", "edge"), "CLEARANCE_RULE_SCOPE_UNVERIFIED", "project_id"),
            ({"native_fingerprint": "0" * 64}, ("diameter",), "CLEARANCE_RULE_SCOPE_UNVERIFIED", "native_fingerprint"),
            ({}, ("clearance",), "CLEARANCE_RULE_FIELD_MISSING", "clearance"),
            ({"edge": False}, (), "CLEARANCE_RULE_VALUE_UNVERIFIED", "edge"),
            ({"drill": "12"}, (), "CLEARANCE_RULE_VALUE_UNVERIFIED", "drill"),
            ({"drill": 24}, (), "CLEARANCE_RULE_VIA_CONTRADICTION", "drill"),
        ):
            with self.subTest(update=update, missing=missing):
                inspect(update, missing, code, field)
        inspect({}, ("clearance",), "CLEARANCE_RULE_DIGEST_UNVERIFIED", None, bad_digest=True)

        raw = combined._json(template)
        file.write_bytes(raw)
        pad.evidence.write_bytes(combined._json(dict(base, clearance_rules={"source_id": template["source_id"],
                                     "sha256": sha256(raw).hexdigest()})))
        status, result = pad.run_cli("--evidence", pad.evidence, "--board-outline", pad.outline,
                                    "--clearance-rules", file, "--require", "saved-clearance")
        lane, = result["strict"]["domains"]
        self.assertEqual((status, lane["state"], lane["clearance_check"]),
                         (0, "MATCH", {"state": "MATCH", "evaluated": True}))
        self.assertEqual(lane["rule_evidence"]["thresholds_mil"],
                         {"edge": "0", "clearance": "2", "diameter": "24", "drill": "12"})
