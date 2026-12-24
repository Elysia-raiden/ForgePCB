"""One pinned, read-only draft from a pipe; confirm remains file-only."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

import test_checked_init as checked
from test_a10_configuration_seed import prepare_seed_fixture


class PreviewInputTests(unittest.TestCase):
    def setUp(self):
        self.f = checked.CheckedInitTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.pin = self.f.create()["pin"]
        self.before = self.f.unchanged()

    def tearDown(self):
        self.assertEqual(self.before, self.f.unchanged())

    def cli(self, action, *args, data=b"", code=0):
        result = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", "config", action,
             "--db", self.f.db, "--origin", self.f.origin, *args],
            input=data, capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=30)
        self.assertEqual(result.returncode, code, result.stderr[:300])
        return result.stdout

    def test_same_bytes_as_file_for_floor_conflict_and_valid_preview(self):
        for changes, code in [({"width": "DISABLED"}, 1), ({"opt": "DISABLED", "project": "MANUAL"}, 0)]:
            raw = json.dumps(self.f.settings | dict(checks=changes), ensure_ascii=False).encode()
            self.f.draft.write_bytes(raw)
            expected = self.cli("preview", "--draft", self.f.draft, "--pin", self.pin, code=code)
            actual = self.cli("preview", "--stdin-draft", "--pin", self.pin, data=raw, code=code)
            self.assertEqual(expected, actual)
            self.assertIs(json.loads(actual)["can_confirm"], not code)

    def test_seed_pipe_and_size_boundary(self):
        bundle, *_ = prepare_seed_fixture(self.f.root / "new")
        self.f.db = self.f.root / "new.db"
        self.f.origin = self.f.root / "new.anchor"
        pin = json.loads(self.cli("init", "--bundle", bundle))["pin"]
        self.before = self.f.unchanged()
        raw = self.cli("seed", "--draft-only", "--pin", pin)
        args = ("preview", "--stdin-draft", "--pin", pin)
        accepted = self.cli(*args, data=raw)
        self.assertTrue(json.loads(accepted)["can_confirm"])
        limit = raw.ljust(1024 * 1024)
        self.assertEqual(accepted, self.cli(*args, data=limit))
        self.assertEqual(json.loads(self.cli(*args, data=limit+b" ", code=2))["status"], "ERROR")

    def test_reject_non_object_duplicate_invalid_and_nonfinite(self):
        for data in (b"", b"[]", b"{}{}", b'{"x":{"key":1,"key":2}}', b'{"x":NaN}',
                     b'{"x":1e999}', bytes([255]), b'{"x":"'+bytes([255])+b'"}'):
            with self.subTest(data=data):
                error = self.cli("preview", "--stdin-draft", "--pin", self.pin, data=data, code=2)
                self.assertEqual(json.loads(error)["status"], "ERROR")

    def test_pinned_exclusive_and_never_a_confirm_input(self):
        raw = json.dumps(self.f.settings).encode()
        self.f.draft.write_bytes(raw)
        # Historical file previews without a pin still work.
        original = json.loads(self.cli("preview", "--draft", self.f.draft))
        for args in [(), ("--pin", "0"*64)]:
            msg = self.cli("preview", "--stdin-draft", *args, data=raw, code=2)
            self.assertEqual(json.loads(msg)["status"], "ERROR")
        both = ("--draft", self.f.draft, "--pin", self.pin, "--stdin-draft")
        self.assertEqual(self.cli("preview", *both, data=raw, code=2), b"")
        self.assertEqual(self.cli("confirm", *both, "--preview-digest", original["preview_digest"],
                                  "--actor", "trial", "--operation-id", "one", data=raw, code=2), b"")
        self.assertEqual(json.loads(self.cli("show"))["events"], [])
