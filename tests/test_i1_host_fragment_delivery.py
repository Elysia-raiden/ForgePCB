"""Deterministic stop points at real LogicalHost JSONL fragment encoding."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

from forgepcb import project_host
import test_p02c_fragment_pages as fixture


class FragmentDeliveryAdmissionTests(TestCase):
    def setUp(self):
        self.case = fixture.FragmentPageTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.target = self.case.targets[0]
        self.active = True
        self.samples = []

        def holder(*args):
            self.samples.append(args[3:])
            if self.active:
                return self.case.owner(*args)
            return None

        self.case.host._fragment_authorize = holder
        page = self.case.page(self.target)
        self.source_id, = page["source_ids"]

    def read_after_encoding(self, action):
        real = project_host.json.dumps
        reached = []

        def dumps(value, *a, **kw):
            encoded = real(value, *a, **kw)
            if type(value) is dict and value.get("status") == "AVAILABLE" and not reached:
                reached.append(len(encoded.encode("utf-8")))
                action()
            return encoded

        with patch.object(project_host.json, "dumps", dumps):
            result = self.case.read(self.target, self.source_id)
        self.assertEqual(len(reached), 1)
        return result

    def test_move_after_encoding_withholds_old_fragment(self):
        moved = []
        def advance():
            code = """
from dataclasses import replace
from pathlib import Path
import sys
from forgepcb.configuration_service import ConfigurationService
db, origin, pin = sys.argv[1:]
with ConfigurationService.open(Path(db), Path(origin), expected_pin=pin)._workspace(write=True) as writer:
    task = writer.recover(expected=pin)["task"]
    writer.replace_task(replace(task, generation=task.generation + 1), expected=pin)
"""
            completed = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code,
                                        str(self.case.db), str(self.case.origin), self.case.pin],
                                       cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=20)
            self.assertEqual((completed.returncode, completed.stdout, completed.stderr), (0, b"", b""))
            moved.append(self.case.host.service.show())

        result = self.read_after_encoding(advance)
        self.assertNotEqual(moved[0]["pin"], self.case.pin)
        self.assertEqual(result, {"status": "HOLD"})

    def test_revoke_after_encoding_at_same_pin_withholds_fragment(self):
        def revoke():
            self.active = False

        result = self.read_after_encoding(revoke)
        self.assertEqual(self.case.host.service.show()["pin"], self.case.pin)
        self.assertEqual(result, {"status": "HOLD"})


    def test_same_cut_frame_excludes_writer_through_flush_and_releases_on_failure(self):
        import json
        import sqlite3

        case = self.case
        msg = json.dumps(dict(op="read-fragment", observation_id=case.key, target=self.target,
                              source_id=self.source_id, first_line=2, last_line=2))
        prior = {p.name: p.read_bytes() for p in case.db.parent.iterdir() if p.is_file()}
        stages = []
        frames = []

        def competing_write():
            with case.host.service._workspace(write=True) as writer:
                writer._db.execute("PRAGMA busy_timeout=0")
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    writer.recover(expected=case.pin)

        class Sink:
            def write(self, encoded):
                competing_write()
                frames.append(encoded)
                stages.append("write")
            def flush(self):
                competing_write()
                stages.append("flush")
                raise OSError("controlled flush failure")

        with self.assertRaisesRegex(OSError, "controlled flush failure"):
            project_host.serve(case.host, [msg], Sink())
        self.assertEqual(stages, ["write", "flush"])
        self.assertEqual(len(frames), 1)
        self.assertEqual(json.loads(frames[0])["status"], "AVAILABLE")
        self.assertEqual(prior, {p.name: p.read_bytes() for p in case.db.parent.iterdir() if p.is_file()})
        with case.host.service._workspace(write=True) as writer:
            writer._db.execute("PRAGMA busy_timeout=0")
            task = writer.recover(expected=case.pin)["task"]
            writer.replace_task(replace(task, generation=task.generation + 1), expected=case.pin)
        self.assertNotEqual(case.host.service.show()["pin"], case.pin)
