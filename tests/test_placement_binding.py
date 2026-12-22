"""Cross the saved-host and independently held identity boundary without a grant from JSON."""
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import project_host
from forgepcb import placement_binding as link
from forgepcb.pose_delta import InstanceLink
from forgepcb.project_host import ProjectHost
from test_event_inputs import bound, native_root
from test_native_poses import doc, record, rows


class PlacementBindingTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        profile = dict(pcbs={"board": {}}, sheets={"page": {}})
        (root / "demo.eprj3").write_text(json.dumps(dict(format="folder", name="test", profile=profile)),
                                       encoding="utf-8")
        (root / "one.esch2").write_bytes(doc("SCH_PAGE", "page").encode())
        self.board = root / "demo.epcb2"
        self.host = ProjectHost(root)
        _, self.data, ids = native_root()
        self.target = InstanceLink(ids["orig"], "orig", "board-a", ("i",))
        self.load()

    def load(self, **changes):
        top = dict(x=0, y=0, angle=0, attrs={"Unique ID": "orig"})
        records = rows(top=top | changes)
        records[6] = record("ATTR", "r", dict(parentId="board-a", key="Designator", value="R1"))
        self.board.write_bytes((doc("PCB", "board") + "".join(records)).encode())
        result = self.host.request(dict(op="observe"))
        self.scope = link.PlacementScope(result["observation_id"], result["fingerprint"], "board",
                                         self.data.expected, self.data.expected_physical_sha256,
                                         self.target, False, "native-top-xy-mil")

    def audit(self, scope=None, data=None):
        return link.compare(self.host, data or self.data, current=lambda: scope or self.scope)

    def withheld(self, reply):
        self.assertIn(reply["status"], ("UNVERIFIED", "STALE"))
        for key in ("object_id", "observation_id", "line", "differences"):
            self.assertNotIn(key, reply)

    def test_exact_object_and_pose_not_instance_or_stackup_approval(self):
        item = self.audit()
        self.assertEqual(item["status"], "MATCH")
        self.assertEqual(item["object_id"], "placement/" + self.target.object_id)
        self.assertFalse(item["engineering_approval"])
        self.assertEqual(item["differences"], ())
        partial = bound(self.data.history, replace(self.data.physical, stack=None))
        scope = replace(self.scope, physical_sha256=partial.expected_physical_sha256)
        self.assertEqual(self.audit(scope, partial)["status"], "MATCH")
        self.assertFalse(self.audit(scope, partial)["complete_snapshot"])
        self.withheld(self.audit(self.scope, partial))

    def test_exact_native_conversion_and_independent_lock(self):
        self.load(x=-1.5, angle=180, locked=True)
        result = self.audit()
        self.assertEqual(result["status"], "MISMATCH")
        self.assertEqual(result["differences"], ("x_nm", "angle_mdeg", "locked"))
        self.assertEqual(result["saved"]["x_nm"], -38100)
        self.assertEqual(result["expected"]["x_nm"], 0)
        self.assertEqual(result["line"], 11)
        for case in (dict(x=0.001), dict(angle=90), dict(layerId=2),
                     dict(attrs={"Unique ID": "fixed"}), dict(locked=0)):
            with self.subTest(case=case):
                self.load(**case)
                self.withheld(self.audit())

    def test_no_fallback_from_other_keys_or_old_observation(self):
        for key, value in (("document", "page"), ("fingerprint", "0" * 64),
                           ("physical_sha256", "0" * 64), ("locked", 0),
                           ("head", replace(self.data.expected, generation=True)),
                           ("head", replace(self.data.expected, project_id="other")),
                           ("frame", "view")):
            self.withheld(self.audit(replace(self.scope, **{key: value})))
        for change in (dict(object_id="R1"), dict(native_id="alias"),
                       dict(instance=("other",)), dict(component_key="board-b")):
            self.withheld(self.audit(replace(self.scope, target=replace(self.target, **change))))
        old = self.scope
        self.load()
        self.withheld(self.audit(old))
        self.withheld(link.compare(self.host, self.data, current=lambda: None))

    def test_revoke_or_change_at_delivery(self):
        for change in ("withdraw", "reobserve", "replace", "remove"):
            self.load()
            calls = []

            def current():
                calls.append(True)
                if len(calls) == 2:
                    if change == "withdraw":
                        return None
                    if change == "reobserve":
                        self.host.request(dict(op="observe"))
                    if change == "replace":
                        return replace(self.scope, locked=True)
                    if change == "remove":
                        self.board.unlink()
                return self.scope

            self.withheld(link.compare(self.host, self.data, current=current))
            self.assertEqual(len(calls), 2)

    def test_grant_and_observation_must_survive_last_inventory(self):
        for change in ("withdraw", "observe", "error", "unchanged"):
            with self.subTest(change=change):
                self.load()
                old = self.scope
                reads = 0
                still_current = True
                during = False
                native_inventory = project_host._inventory

                def current():
                    nonlocal reads
                    reads += 1
                    if during and change == "error":
                        raise OSError("scope unavailable")
                    return old if still_current else None

                def inventory(root):
                    nonlocal still_current, during
                    if reads >= 2 and not during:
                        during = True
                        if change == "withdraw":
                            still_current = False
                        elif change == "observe":
                            refreshed = self.host.request(dict(op="observe"))
                            self.assertEqual(refreshed["fingerprint"], old.fingerprint)
                            self.assertNotEqual(refreshed["observation_id"], old.observation_id)
                    return native_inventory(root)

                with patch.object(project_host, "_inventory", inventory):
                    answer = link.compare(self.host, self.data, current=current)
                self.assertTrue(during)
                if change == "unchanged":
                    self.assertEqual(answer["status"], "MATCH")
                else:
                    self.assertEqual(answer, {"status": "STALE"})
