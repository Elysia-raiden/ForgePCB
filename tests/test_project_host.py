"""Exercise a real session, reference export and the existing independent consumers."""
import json
from pathlib import Path
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

from forgepcb import project, project_host as host
import test_a22_native_files_combined as combined


class ProjectHostTests(TestCase):
    def setUp(self):
        self.case = c = combined.A22NativeFilesCombinedTests()
        c.setUp()
        self.addCleanup(c.doCleanups)
        c._external_netlists()
        self.sources = c.witness / "sources.json"
        self.roles = {k[2:].replace("-", "_"): p.name for k, p in zip(*[iter(c._arguments())]*2)}
        self.roles["bom"] = "unrelated-missing.csv"
        self.write_manifest()

    def write_manifest(self):
        self.sources.write_text(json.dumps(dict(format="forgepcb.host-sources/1", files=self.roles)),
                                encoding="utf8")

    def start(self):
        self.session = host.ProjectHost(self.case.native, sources=self.sources)
        self.first = self.session.request({"op": "observe"})
        self.assertEqual(self.first["status"], "OBSERVED")
        return self.first["observation_id"]

    def check(self, key, *domains):
        return self.session.request(dict(op="check", observation_id=key, required=list(domains)))

    def test_read_only_combined_and_withdrawal(self):
        c = self.case
        before = c._freeze()
        key = self.start()
        result = self.check(key, "dual-netlist", "saved-endpoints")
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["unconfigured_roles"], [])
        self.assertEqual(result["result"]["observed_fingerprint"], c._held_fingerprint())
        self.assertEqual(self.check(key, "assembly")["status"], "UNVERIFIED")
        self.assertEqual(before, c._freeze())
        c.netlists[1].unlink()
        self.assertNotEqual(self.check(key, "dual-netlist")["status"], "MATCH")

    def test_retire_after_change_even_if_bytes_restored(self):
        key = self.start()
        board = self.case.entries[1]
        original = board.read_bytes()
        board.write_bytes(original + b"\n")
        self.assertEqual(self.check(key, "dual-netlist"), {"status":"STALE"})
        board.write_bytes(original)
        self.assertEqual(self.check(key, "dual-netlist"), {"status":"STALE"})

    def test_unobserved_files_and_manifest_change(self):
        key = self.start()
        (self.case.native/"new.esch2").write_text("unexpected")
        self.assertEqual(self.check(key, "dual-netlist"), {"status":"STALE"})
        (self.case.native/"new.esch2").unlink()
        key = self.start()
        self.roles["pcb_netlist"] = "other.json"
        self.write_manifest()
        self.assertEqual(self.check(key, "dual-netlist"), {"status":"STALE"})

    def test_do_not_deliver_if_native_changes_during_check(self):
        key = self.start()
        inspect = host.strict.inspect
        def change(*args, **kw):
            result = inspect(*args, **kw)
            (self.case.native/"late.evar").write_bytes(b"")
            return result
        with patch.object(host.strict, "inspect", change):
            self.assertEqual(self.check(key, "dual-netlist"), {"status":"STALE"})

    def test_source_directory_must_still_match_at_delivery(self):
        original = self.sources.read_bytes()
        inspect = host.strict.inspect
        for change in ("withdraw", "remap", "unreadable", "reorder"):
            with self.subTest(change=change):
                self.sources.write_bytes(original)
                key = self.start()

                def after_check(*args, **kwargs):
                    result = inspect(*args, **kwargs)
                    self.assertEqual(result["strict"]["state"], "MATCH")
                    if change == "withdraw":
                        self.sources.unlink()
                    elif change == "unreadable":
                        self.sources.write_bytes(b"{")
                    else:
                        data = json.loads(original)
                        if change == "remap":
                            data["files"]["pcb_netlist"] = "different.json"
                        else:
                            data["files"] = dict(reversed(data["files"].items()))
                        self.sources.write_text(json.dumps(data), encoding="utf8")
                    return result

                with patch.object(host.strict, "inspect", after_check):
                    answer = self.check(key, "dual-netlist")
                self.sources.write_bytes(original)
                if change == "reorder":
                    self.assertEqual(answer["status"], "MATCH")
                    self.assertEqual(self.check(key, "dual-netlist")["status"], "MATCH")
                else:
                    self.assertEqual(answer, {"status": "STALE"})
                    self.assertEqual(self.check(key, "dual-netlist"), {"status": "STALE"})

    def test_missing_directory_retires_the_observation_before_check(self):
        key = self.start()
        self.sources.unlink()
        with patch.object(host.strict, "inspect", side_effect=AssertionError):
            self.assertEqual(self.check(key, "dual-netlist"), {"status": "STALE"})
        self.write_manifest()
        self.assertEqual(self.check(key, "dual-netlist"), {"status": "STALE"})
        self.assertEqual(self.check(self.start(), "dual-netlist")["status"], "MATCH")

    def test_delayed_check_rechecks_only_sources_actually_used(self):
        board_table = self.case.netlists[1]
        original = board_table.read_bytes()
        inspect = host.strict.inspect
        for change in ("remove", "replace", "unselected"):
            with self.subTest(change=change):
                board_table.write_bytes(original)
                key = self.start()

                def after_read(*args, **kwargs):
                    report = inspect(*args, **kwargs)
                    self.assertEqual(report["strict"]["state"], "MATCH")
                    if change == "unselected":
                        (self.case.witness / self.roles["bom"]).write_bytes(b"not selected")
                    else:
                        board_table.unlink()
                        if change == "replace":
                            board_table.write_bytes(original)
                    return report

                with patch.object(host.strict, "inspect", after_read):
                    result = self.check(key, "dual-netlist")
                if change == "unselected":
                    self.assertEqual(result["status"], "MATCH")
                else:
                    self.assertEqual(result, {"status": "STALE"})
                    board_table.write_bytes(original)
                    self.assertEqual(self.check(key, "dual-netlist"), {"status": "STALE"})

    def test_missing_final_check_cannot_deliver_accepted_result(self):
        key = self.start()
        inspect = host.strict.inspect

        def lose_verifier(*args, **kwargs):
            kwargs.pop("_keep_check", None)
            report = inspect(*args, **kwargs)
            self.assertEqual(report["strict"]["state"], "MATCH")
            return report

        with patch.object(host.strict, "inspect", lose_verifier):
            self.assertEqual(self.check(key, "dual-netlist"), {"status": "STALE"})
        self.assertEqual(self.check(key, "dual-netlist"), {"status": "STALE"})

    def test_late_parent_withdrawal_discards_joint_report(self):
        from test_a28_saved_residual_cli import A28SavedResidualCliTests

        case = A28SavedResidualCliTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.setup_cuts()
        roles = dict(identity=case.pin, parent_identity=case.historical_pin, evidence=case.scope,
                     residual_relation=case.relation, residual_intent=case.intent,
                     copper_terminals=case.anchors)
        manifest = case.pin.parent / "roles.json"
        manifest.write_text(json.dumps(dict(format="forgepcb.host-sources/1",
                                            files={k: p.name for k, p in roles.items()})),
                            encoding="utf8")
        self.session = host.ProjectHost(case.current.root, sources=manifest, parent_root=case.parent.root)
        key = self.session.request(dict(op="observe"))["observation_id"]
        domains = ("saved-copper-path", "saved-residual")
        self.assertEqual(self.check(key, *domains)["status"], "MATCH")
        inspect = host.strict.inspect

        for name in ("notes.txt", "added.esch2", "extra.epcb2", "late.evar", None):
            with self.subTest(added=name):
                key = self.session.request(dict(op="observe"))["observation_id"]
                self.assertEqual(self.check(key, *domains)["status"], "MATCH")
                added = case.parent.root / name if name else None

                def alter_predecessor(*args, **kwargs):
                    result = inspect(*args, **kwargs)
                    self.assertEqual(result["strict"]["state"], "MATCH")
                    if added is None:
                        case.parent.files.pcb.unlink()
                    else:
                        added.write_bytes(b"new file")
                    return result

                with patch.object(host.strict, "inspect", alter_predecessor):
                    reply = self.check(key, *domains)
                if added is not None:
                    added.unlink()
                if name == "notes.txt":
                    self.assertEqual(reply["status"], "MATCH")
                else:
                    self.assertEqual(reply, {"status": "STALE"})
                    self.assertEqual(self.check(key, "saved-copper-path"), {"status": "STALE"})

    def test_cold_stdio_session(self):
        with subprocess.Popen([sys.executable, "-B", "-m", "forgepcb", "host", "--root",
                               str(self.case.native), "--sources", str(self.sources), "--stdio"],
                              cwd=Path(__file__).resolve().parents[1],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            def send(obj):
                child.stdin.write(json.dumps(obj).encode()+b"\n")
                child.stdin.flush()
                return json.loads(child.stdout.readline())
            try:
                old = send({"op":"observe"})
                current = send({"op":"observe"})
                self.assertNotEqual(old["observation_id"], current["observation_id"])
                self.assertEqual(old["fingerprint"], current["fingerprint"])
                cmd = dict(op="check", observation_id=old["observation_id"], required=["dual-netlist"])
                self.assertEqual(send(cmd), {"status":"STALE"})
                cmd.update(observation_id=current["observation_id"])
                self.assertEqual(send(cmd)["status"], "MATCH")
                for extra in ({"root":"other"}, {"op":"export"}, {"op":"confirm"}):
                    self.assertEqual(send(cmd | extra)["status"], "ERROR")
                self.assertEqual(send({"op":"close"}), {"status":"CLOSED"})
                self.assertEqual(child.wait(timeout=15), 0)
                self.assertEqual(child.stderr.read(), b"")
            finally:
                if child.poll() is None:
                    child.kill()

    def test_cli_observe_export_and_reopen_without_replacing_existing_copy(self):
        c = self.case
        (c.native / "empty.evar").write_bytes(b"")
        (c.native / "notes.txt").write_text("private note")
        destination = c.root / "new folder"

        def run(root, *args, code=0):
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "forgepcb", "host", "--root", root, *args],
                cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=30)
            self.assertEqual((proc.returncode, proc.stderr), (code, b""), proc.stdout)
            return json.loads(proc.stdout)

        first = run(c.native)
        self.assertEqual(first["status"], "OBSERVED")
        self.assertFalse(first["engineering_approval"])
        export = ("--export-to", destination, "--expect", first["fingerprint"])
        self.assertEqual(run(c.native, *export)["status"], "COPIED")
        self.assertFalse((destination / "notes.txt").exists())
        self.assertEqual((destination / "empty.evar").read_bytes(), b"")
        self.assertEqual(run(destination)["fingerprint"], first["fingerprint"])
        self.assertEqual(run(c.native, *export, code=2)["status"], "ERROR")
        self.assertEqual(project.snapshot(destination), project.snapshot(c.native))

    def test_cli_logical_observation_requires_current_pin(self):
        import test_configuration_query
        c = test_configuration_query.ConfigurationQueryTests()
        c.setUp()
        self.addCleanup(c.doCleanups)
        saved = c._files()
        argv = [sys.executable, "-B", "-m", "forgepcb", "host",
                "--db", c.db, "--origin", c.origin, "--pin", c.initial["pin"]]
        root = Path(__file__).resolve().parents[1]
        observe = subprocess.run(argv, cwd=root, capture_output=True, timeout=30)
        self.assertEqual((observe.returncode, observe.stderr), (0, b""), observe.stdout)
        reply = json.loads(observe.stdout)
        self.assertEqual((reply["status"], reply["scope"]), ("OBSERVED", "logical_only"))
        self.assertFalse(reply["engineering_approval"])
        self.assertEqual(c._files(), saved)
        c._confirm(c.initial, "confirm-1")
        after = c._files()
        stale = subprocess.run(argv, cwd=root, capture_output=True, timeout=30)
        self.assertEqual((stale.returncode, stale.stderr), (2, b""), stale.stdout)
        self.assertEqual(json.loads(stale.stdout)["status"], "ERROR")
        self.assertEqual(c._files(), after)

    def test_export_roundtrip_including_empty_variant(self):
        c = self.case
        (c.native / "empty.evar").write_bytes(b"")
        (c.native / "notes.txt").write_text("not part of the project")
        self.start()
        target = c.root / "copy"
        fingerprint = self.first["fingerprint"]
        host.export_copy(c.native, target, fingerprint)
        self.assertEqual(project.snapshot(target), project.snapshot(c.native))
        self.assertFalse((target/"notes.txt").exists())
        with self.assertRaises(ValueError):
            host.export_copy(c.native, target, fingerprint)
        with self.assertRaises(ValueError):
            host.export_copy(c.native, c.native/"copy", fingerprint)
        (c.native/"empty.evar").write_bytes(b"modified")
        with self.assertRaises(ValueError):
            host.export_copy(c.native, c.root/"changed", fingerprint)
        self.assertFalse((c.root/"changed").exists())

    def test_untrusted_source_map_and_no_binding(self):
        self.roles["identity"] = "../identity.json"
        self.write_manifest()
        with self.assertRaises(ValueError):
            self.start()
        self.session = host.ProjectHost(self.case.native)
        key = self.session.request(dict(op="observe"))["observation_id"]
        r = self.check(key, "dual-netlist")
        self.assertNotEqual(r["status"], "MATCH")
        self.assertIn("identity", r["unconfigured_roles"])

    def test_logical_session_pins_do_not_follow_new_commits(self):
        import test_configuration_query
        case = test_configuration_query.ConfigurationQueryTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        logic = host.LogicalHost(case.db, case.origin, case.initial["pin"])
        snapshot = logic.request({"op": "observe"})
        self.assertEqual(snapshot["scope"], "logical_only")
        request = dict(op="query", observation_id=snapshot["observation_id"], target="port/console")
        self.assertEqual(json.loads(json.dumps(logic.request(request)["result"])), case._query("port/console", code=1))
        _, current = case._confirm(case.initial, "confirm-1")
        with self.assertRaises(ValueError):
            logic.request(request)
        self.assertEqual(logic.request(request), {"status":"STALE"})
        new = host.LogicalHost(case.db, case.origin, current["pin"])
        self.assertEqual(new.request(request), {"status":"STALE"})
        key = new.request({"op":"observe"})["observation_id"]
        self.assertEqual(json.loads(json.dumps(new.request(request | {"observation_id": key})["result"]["rows"])),
                         case._query("port/console", head=current)["rows"])

    def test_reference_view_does_not_invent_connections(self):
        key = self.start()
        reply = self.session.request(dict(op="references", observation_id=key, designator="β-417"))
        self.assertEqual(reply["status"], "REFERENCE_ONLY")
        self.assertFalse(reply["engineering_approval"])
        self.assertIsNone(reply["selected_library"])
        self.assertEqual(reply["connectivity"], "UNVERIFIED")
        self.assertIn("SCH_PAGE", {row["domain"] for row in reply["items"]})
        self.assertTrue(all(row["source"].startswith(row["file"]+":") for row in reply["items"]))
