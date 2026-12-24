"""A first-check binding is not a verification verdict or a new write grant."""
import json
from unittest import TestCase

import test_checked_init as fixture
from forgepcb.project import canonical


class FirstCheckBindingTests(TestCase):
    def setUp(self):
        self.f = fixture.CheckedInitTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def read_both(self, pin, expected):
        f = self.f
        before = f.unchanged()
        current = f.cli("config", "show", "--pin", pin)
        seen = f.cli("host", "--pin", pin)
        self.assertFalse(seen["engineering_approval"])
        for view in (current, seen["logical"]):
            if expected is None:
                self.assertNotIn("first_check_binding", view)
            else:
                self.assertEqual(view["first_check_binding"],
                                 dict(from_generation=1, to_generation=2, state=expected))
        self.assertEqual(f.unchanged(), before)
        return current

    def confirm(self, pin, *, refuse=False):
        f = self.f
        checks = {"width": "DISABLED"} if refuse else {"project": "MANUAL"}
        f.draft.write_text(canonical(f.settings | dict(checks=checks)), encoding="utf8")
        preview = f.cli("config", "preview", "--pin", pin, "--draft", f.draft, refused=refuse)
        self.assertEqual(preview["can_confirm"], not refuse)
        f.cli("config", "confirm", "--pin", pin, "--draft", f.draft, "--operation-id", "first",
              "--actor", "test", "--preview-digest", preview["preview_digest"], error=refuse)

    def test_explicit_binding_tracks_only_the_first_transition(self):
        f = self.f
        root = f.create()
        self.assertEqual(root["first_check_binding"]["state"], "BOUND")
        pin = root["pin"]
        self.confirm(pin, refuse=True)
        self.assertEqual(self.read_both(pin, "BOUND")["events"], [])
        self.confirm(pin)
        f.cli("host", "--pin", pin, error=True)
        f.cli("config", "show", "--pin", pin, error=True)
        next_pin = f.cli("config", "show")["pin"]
        applied = self.read_both(next_pin, "APPLIED")
        self.assertEqual(applied["verification_plan"]["gate"], "BLOCKED")
        task = json.loads(f.bundle.read_bytes())["task"]
        path = f.root / "task.json"
        path.write_text(canonical(task | dict(generation=3)), encoding="utf8")
        f.cli("config", "replace-task", "--pin", next_pin, "--task", path)
        later = self.read_both(f.cli("config", "show")["pin"], "HISTORICAL")
        self.assertEqual(later["generation"], 3)
        self.assertEqual(len(later["events"]), 1)

    def test_same_sources_and_confirmation_do_not_imply_binding(self):
        f = self.f
        start = f.cli("config", "init", "--bundle", f.bundle)
        self.assertNotIn("first_check_binding", start)
        self.read_both(start["pin"], None)
        self.confirm(start["pin"])
        final = self.read_both(f.cli("config", "show")["pin"], None)
        self.assertEqual(final["configuration_status"], "CONFIRMED_CURRENT")
