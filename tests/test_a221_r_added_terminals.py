"""Literal terminal inventory delta, independent of topology or authorization."""
from dataclasses import replace
import unittest

from forgepcb.residual_review import Intent, Junction, Piece, Readback, Scope, Terminal, diagnose


def _terminal(key, junction=None, active=True, role="functional", source=None):
    return Terminal(key, key if junction is None else junction, active, role,
                    "intent:" + key if source is None else source)


def _snapshot(revision, terminals, reverse=False):
    junctions = tuple(Junction(key, "L1", "contact:" + key) for key in ("A", "B", "C"))
    pieces = tuple(Piece(key, key, "n", "trace", a, b, True, "segment:" + key, (0, 20))
                   for key, a, b in (("AB", "A", "B"), ("BC", "B", "C")))
    intents = tuple(Intent(key, False, "functional", "document:" + key, (), ())
                    for key in ("AB", "BC"))
    if reverse:
        junctions, pieces, terminals, intents = (
            junctions[::-1], pieces[::-1], terminals[::-1], intents[::-1])
    return Readback("synthetic", revision, "boot", "fit", "readback:" + revision,
                    junctions, pieces, terminals, intents, True, True, ())


A, B, C = (_terminal(key) for key in ("A", "B", "C"))
D, E = (_terminal(key, "C") for key in ("D", "E"))


def _report(parent, current):
    scope = Scope("synthetic", "boot", parent.fingerprint, current.fingerprint, current.source_ref, 4096)
    return diagnose(scope, parent, current)


class AddedTerminalTests(unittest.TestCase):
    def assert_inventory(self, parent, current, *, added=(), removed=(), changed=(),
                         state="ACTIVE_PATH", coverage=True):
        result = _report(parent, current)
        self.assertIs(type(result["added_terminal_ids"]), tuple)
        self.assertEqual(result["added_terminal_ids"], added)
        self.assertEqual(result["removed_terminal_ids"], removed)
        self.assertEqual(result["changed_terminal_ids"], changed)
        self.assertEqual(result["coverage_complete"], coverage)
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["removed_object_ids"], ())
        self.assertEqual(tuple(x["piece_id"] for x in result["observations"]), ("AB", "BC"))
        self.assertEqual(result["observations"][1]["state"], state)
        self.assertEqual(result["observations"][1]["span_nm"], (0, 20))
        return result

    def test_original_removal_has_no_added_identity(self):
        self.assert_inventory(_snapshot("R1", (A, B, C)), _snapshot("R2", (A, B)),
                              removed=("C",), state="DEAD_SEGMENT")

    def test_new_terminal_names_at_same_existing_junction(self):
        before = _snapshot("R2", (A, B))
        reports = []
        for t in (D, E):
            with self.subTest(terminal_id=t.terminal_id):
                reports.append(self.assert_inventory(before, _snapshot("R3", (A, B, t)),
                                                     added=(t.terminal_id,)))
        for key in reports[0]:
            if key not in ("current_hash", "added_terminal_ids"):
                self.assertEqual(reports[0][key], reports[1][key])

    def test_sorted_multiple_and_reversed_input_order(self):
        expected = ("01", "1", "端")
        terms = (A, B, _terminal("1", "C"), _terminal("端", "C"), _terminal("01", "C"))
        before = _snapshot("R2", (A, B))
        current = _snapshot("RX", terms)
        result = self.assert_inventory(before, current, added=expected)
        self.assertEqual(result, self.assert_inventory(_snapshot("R2", (A, B), True),
                                                       _snapshot("RX", terms, True), added=expected))

    def test_same_id_changed_junction_or_role_is_not_added(self):
        before = _snapshot("R3", (A, B, D))
        for t in (_terminal("D", "B"), _terminal("D", "C", False, "monitor")):
            with self.subTest(terminal=t):
                self.assert_inventory(before, _snapshot("R4", (A, B, t)),
                                      changed=("D",), state="DEAD_SEGMENT")
        self.assert_inventory(before, _snapshot("R4", (A, B, replace(D, source_ref="independent:renewed"))))

    def test_mixed_add_remove_and_inverse(self):
        before, current = _snapshot("R1", (A, B, C)), _snapshot("R3", (A, B, D))
        self.assert_inventory(before, current, added=("D",), removed=("C",))
        self.assert_inventory(current, before, added=("C",), removed=("D",))
        self.assert_inventory(current, _snapshot("R2", (A, B)),
                              removed=("D",), state="DEAD_SEGMENT")

    def test_new_inactive_or_unknown_still_in_literal_inventory(self):
        before = _snapshot("R2", (A, B))
        self.assert_inventory(before, _snapshot("R3", (A, B, replace(D, active=False))),
                              added=("D",), state="DEAD_SEGMENT")
        self.assert_inventory(before, _snapshot("R3", (A, B, replace(D, active=None))),
                              added=("D",), state="AMBIGUOUS", coverage=False)


if __name__ == "__main__":
    unittest.main()
