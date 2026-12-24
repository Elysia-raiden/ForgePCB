"""A real task change need not change either the logical revision or event checkpoint."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import logical_object_facts as facts
from forgepcb.original_index import OriginalGrant
from forgepcb.port_external_source import read_location
from forgepcb.project import digest
import test_a10_logical_object_facts as objects
import test_configuration_renewal as policies
import test_port_external_source as ports


class LogicalReadCutTests(TestCase):
    def fixture(self, kind=objects.FactsWorkspaceTests):
        f = kind()
        self.addCleanup(f.doCleanups)
        if kind is policies.RenewalTests:
            f.prepare()
        else:
            f.setUp()
        return f

    def advance(self, service, pin):
        with service._workspace(write=True) as writer:
            state = writer.recover(expected=pin)
            task = state["task"]
            writer.replace_task(replace(task, generation=task.generation + 1), expected=pin)
        after = service.show()
        self.assertNotEqual(after["pin"], pin)
        self.assertEqual(after["generation"], task.generation + 1)
        self.assertEqual(after["revision"], state["inputs"]["logical"].revision)
        self.assertEqual(after["event_checkpoint"], state["checkpoint"])

    def while_checking_anchor(self, service, pin, read):
        anchor = facts._anchor
        original = anchor(service.origin_path)

        def check(path):
            self.advance(service, pin)
            self.assertEqual(anchor(path), original)
            return anchor(path)

        with patch.object(facts, "_anchor", side_effect=check) as observed:
            value = read()
            observed.assert_called_once()
            return value

    def test_page_and_continuation_are_discarded(self):
        f = self.fixture()
        first = f.facts("circuit/test", limit=1)
        self.assertIsNotNone(first.next_page)
        late = self.while_checking_anchor(
            f.service, f.pin, lambda: f.facts("circuit/test", limit=1, page=first.next_page))
        self.assertEqual((late.status, late.cut, len(late.items), late.next_page), ("HOLD", None, 0, None))

    def test_proposed_settings_do_not_outlive_their_basis(self):
        f = self.fixture(policies.RenewalTests)
        self.assertEqual(f.compare()["status"], "PREVIEWED")
        late = self.while_checking_anchor(f.service, f.pin, f.compare)
        self.assertEqual(late["status"], "UNKNOWN")
        self.assertIsNone(late["comparison"])

    def test_external_port_location_uses_the_same_current_task(self):
        f = ports.Fixture(self)
        item = f.declare()
        owner = f.owner((item,), (item,))

        def read():
            return read_location(f.service, ports.TARGET, observe=owner)

        self.assertEqual(read()["state"], "LOCATED")
        late = self.while_checking_anchor(f.service, f.cut.pin, read)
        self.assertEqual((late["state"], late["location"]), ("UNKNOWN", None))

    def test_task_advance_in_final_fragment_callback(self):
        f = self.fixture()
        target = "circuit/test"
        source = f.source_a
        source_id = digest(["forgepcb.logical-fact-item/1", "source", target,
                            (source.reference, source.revision, source.sha256, "lines:2",
                             "exact_extraction_locator")])
        expected = facts.FactCut("demo", f.pin, "1", 1, "run", f.initial["event_checkpoint"])
        binding = facts.registered_original_binding(expected, source)

        def read(move):
            observations = []

            def owner(workspace, cut, selected, key):
                self.assertEqual((cut, selected, key), (expected, target, source_id))
                observations.append(cut.pin)
                if move and len(observations) == 2:
                    self.advance(f.service, f.pin)
                return facts.FragmentAccess(workspace, cut, selected, key, OriginalGrant(binding, 2, 2, 1, 100, True))

            result = facts.read_fragment(f.service, target, expected_pin=f.pin, source_id=source_id,
                                         first_line=2, last_line=2, authorize=owner)
            self.assertEqual(observations, [f.pin, f.pin])
            return result

        self.assertEqual(read(False).status, "AVAILABLE")
        late = read(True)
        self.assertEqual(late.status, "UNAVAILABLE")
        self.assertIsNone(late.location)
        self.assertIsNone(late.content)
