"""I1a: one actual current-mode CLI delivery, not an authorization or a write."""
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import __main__ as entry, configuration_cli
from forgepcb.port_candidate_dependencies import _cut
from test_a51_configuration_confirmation_readback import Fixture


class CurrentPortDeliveryTests(TestCase):
    def fixture(self, *, confirmed=True):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        f = Fixture(self, Path(scratch.name))
        f.draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        if confirmed:
            f.confirm(f.draft, "mode-confirmed")
        return f

    def run_query(self, f, *extras, target="port/sensor", include_mode=True, sink=None):
        output = StringIO() if sink is None else sink
        args = ["config", "query", "--db", str(f.db), "--origin", str(f.anchor), "--pin", f.head["pin"],
                "--target", target]
        if include_mode:
            args += ["--mode", "run"]
        with redirect_stdout(output):
            code = entry.main(args + list(extras))
        if sink is not None:
            return code
        return code, json.loads(output.getvalue())

    def test_explicit_mode_delivers_only_current_complete_port_and_exact_pad_sources(self):
        f = self.fixture()
        before = f.disk()
        code, answer = self.run_query(f)
        self.assertEqual((code, answer["status"], answer["mode"], answer["pin"]),
                         (0, "OK", "run", f.head["pin"]))
        self.assertEqual(set(answer["rows"]), {"port/sensor", "mode/run"})
        assignment = answer["rows"]["port/sensor"]["assignment"]
        self.assertEqual(assignment["instance"], "I2C1")
        self.assertEqual(answer["rows"]["mode/run"], {"resource_state": "I2C1"})
        self.assertEqual(set(assignment["signals"]), {"SCL", "SDA"})
        self.assertEqual({p["locator"] for p in answer["sources"]},
                         {"/functions/I2C1/SCL", "/functions/I2C1/SDA",
                          *("/pads/" + row["pad"] for row in assignment["signals"].values())})
        prev, legacy = self.run_query(f, include_mode=False)
        self.assertEqual((prev, legacy["status"]), (0, "OK"))
        self.assertIn("comparison", legacy)
        self.assertEqual(f.disk(), before)

    def test_no_noncurrent_modes_wrong_targets_or_historical_receipts(self):
        f = self.fixture()
        before = f.disk()
        blocked = [
            self.run_query(f, "--mode", "reset"),
            self.run_query(f, "--mode", "no_such_mode"),
            self.run_query(f, target="port/not_present"),
        ]
        for code, reply in blocked:
            self.assertEqual((code, reply["status"]), (1, "UNKNOWN"))
            self.assertNotIn("rows", reply)
        for code, reply in [
            self.run_query(f, "--mode", "run!"), self.run_query(f, "--since-revision", f.head["revision"]),
            self.run_query(f, target="check/spice")]:
            self.assertEqual((code, reply["status"]), (2, "ERROR"))
            self.assertNotIn("rows", reply)
        self.assertEqual(f.disk(), before)
        f.rebound()
        before = f.disk()
        code, reply = self.run_query(f)
        self.assertEqual((code, reply["status"]), (1, "UNKNOWN"))
        self.assertNotIn("rows", reply)
        self.assertEqual(f.disk(), before)

    def test_read_side_does_not_guess_a_missing_source_or_signal(self):
        f = self.fixture()
        with f.service()._workspace() as workspace:
            state = workspace.recover(expected=f.head["pin"])
        cut = _cut(state)
        self.assertIsNotNone(configuration_cli._mode_port_projection(state, "port/sensor", "run", cut))

        stripped = dict(state)
        task = state["task"]
        lib = state["configuration"]["library"]
        stripped["task"] = replace(task, sources=tuple(
            (obj, text) for obj, text in task.sources if obj.reference != lib["reference"]))
        self.assertIsNone(configuration_cli._mode_port_projection(stripped, "port/sensor", "run", cut))

        incomplete = dict(state, configuration=deepcopy(state["configuration"]))
        incomplete["configuration"]["assignment"]["assignments"]["sensor"]["signals"].pop("SCL")
        with self.assertRaisesRegex(ValueError, "role-to-pad"):
            configuration_cli._mode_port_projection(incomplete, "port/sensor", "run", cut)

    def test_after_encoding_a_real_writer_wins_before_delivery(self):
        f = self.fixture()
        changed = deepcopy(f.draft)
        changed["locks"] = {"sensor": "I2C2"}
        pending, document = f.prepare(changed, "configuration-during-cli-encoding")
        old = f.head["pin"]
        serialize = json.dumps
        sent = []

        def dump(value, *a, **kw):
            text = serialize(value, *a, **kw)
            if type(value) is dict and value.get("scope") == "confirmed_port_mode_not_engineering_acceptance" and not sent:
                sent.append(f.submit(pending, document))
            return text

        with patch.object(configuration_cli.json, "dumps", dump):
            code, reply = self.run_query(f)
        self.assertEqual(len(sent), 1)
        self.assertEqual((code, reply["status"]), (1, "STALE"))
        self.assertNotIn("rows", reply)
        self.assertNotIn("pin", reply)
        self.assertNotEqual(f.head["pin"], old)
        code, current = self.run_query(f)
        self.assertEqual((code, current["rows"]["port/sensor"]["assignment"]["instance"]), (0, "I2C2"))

    def test_partial_output_does_not_append_an_error_reply_or_hold_the_writer(self):
        f = self.fixture()

        class Broken:
            writes = []
            def write(self, text):
                self.writes.append(text[:10])
                raise BrokenPipeError("synthetic partial output")
            def flush(self):
                raise AssertionError("do not retry a failed handoff")

        sink = Broken()
        before = f.disk()
        self.assertEqual(self.run_query(f, sink=sink), 2)
        self.assertEqual(sink.writes, ['{"status":'])
        self.assertEqual(f.disk(), before)
        new_draft = deepcopy(f.draft)
        new_draft["locks"] = {"sensor": "I2C2"}
        f.confirm(new_draft, "writer-after-output-failure")
        self.assertEqual(len(f.head["events"]), 2)
