"""Literal before/after terminal evidence; no new topology or write authorization."""
from dataclasses import replace
import unittest

from forgepcb.residual_review import Intent, Junction, Piece, Readback, Scope, Terminal, diagnose


def snapshot(rev):
    return Readback("synthetic-253", rev, "test", "fit", "R:" + rev,
                    tuple(Junction(k, "L1", rev + ":junction:" + k) for k in "ABC"),
                    (Piece("ab", "ab", "n", "trace", "A", "B", True, "seg:ab", (0, 10)),
                     Piece("bc", "bc", "n", "trace", "B", "C", True, "seg:bc", (0, 10))),
                    (Terminal("01", "A", True, "source", rev + ":term:01"),
                     Terminal("1", "A", True, "source", rev + ":term:1"),
                     Terminal("中/端", "C", True, "load", rev + ":term:中/端")),
                    tuple(Intent(k, False, "functional", "int:" + k) for k in ("ab", "bc")),
                    True, True)


def report(a, b):
    return diagnose(Scope(a.project_id, a.mode, a.fingerprint, b.fingerprint, b.source_ref), a, b)


def side(rev, term, point, layer, role, active):
    return dict(junction_id=point, layer=layer, role=role, active=active,
                terminal_source_ref=rev + ":term:" + term, junction_source_ref=rev + ":junction:" + point)


def row(term, before, after):
    return dict(terminal_id=term, before=before, after=after)


class TerminalDeltaTests(unittest.TestCase):
    def test_sources_and_reidentity_do_not_add_deltas(self):
        a, b = snapshot("p"), snapshot("c")
        self.assertNotIn("terminal_deltas", report(a, b))
        c = replace(b, terminals=(replace(b.terminals[0], terminal_id="new"), *b.terminals[1:]))
        r = report(a, c)
        self.assertNotIn("terminal_deltas", r)
        self.assertEqual(r["added_terminal_ids"], ("new",))
        self.assertEqual(r["removed_terminal_ids"], ("01",))

    def test_same_junction_layer_change_and_shared_terminals(self):
        a, b = snapshot("p"), snapshot("c")
        b = replace(b, junctions=tuple(replace(j, layer="L2") for j in b.junctions))
        result = report(a, b)
        expect = tuple(row(t, side("p", t, j, "L1", role, True),
                           side("c", t, j, "L2", role, True))
                       for t, j, role in (("01", "A", "source"), ("1", "A", "source"), ("中/端", "C", "load")))
        self.assertEqual(result.get("terminal_deltas"), expect)
        self.assertEqual(result["changed_terminal_ids"], ())
        self.assertEqual(result, report(a, replace(b, junctions=b.junctions[::-1],
                                                   terminals=b.terminals[::-1], pieces=b.pieces[::-1])))
        self.assertEqual(report(b, a).get("terminal_deltas"),
                         tuple(row(x["terminal_id"], x["after"], x["before"]) for x in expect))
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["release_authorized"])

    def test_literal_activity_transitions(self):
        for old, new in ((True, False), (True, None), (False, True),
                         (False, None), (None, True), (None, False)):
            with self.subTest(old=old, new=new):
                a, b = snapshot("p"), snapshot("c")
                a = replace(a, terminals=(*a.terminals[:2], replace(a.terminals[2], active=old)))
                b = replace(b, terminals=(*b.terminals[:2], replace(b.terminals[2], active=new)))
                result = report(a, b)
                expected = (row("中/端", side("p", "中/端", "C", "L1", "load", old),
                                side("c", "中/端", "C", "L1", "load", new)),)
                self.assertEqual(result.get("terminal_deltas"), expected)
                self.assertIs(result["terminal_deltas"][0]["before"]["active"], old)
                self.assertIs(result["terminal_deltas"][0]["after"]["active"], new)
                self.assertEqual(result["changed_terminal_ids"], ("中/端",))

    def test_junction_role_and_mixed_inventory(self):
        a, b = snapshot("p"), snapshot("c")
        b = replace(b, terminals=(replace(b.terminals[0], junction_id="B", role="sense"),
                                  Terminal("new", "A", True, "source", "fresh"),
                                  b.terminals[2]))
        result = report(a, b)
        self.assertEqual(result.get("terminal_deltas"),
                         (row("01", side("p", "01", "A", "L1", "source", True),
                              side("c", "01", "B", "L1", "sense", True)),))
        self.assertEqual(result["added_terminal_ids"], ("new",))
        self.assertEqual(result["removed_terminal_ids"], ("1",))
        self.assertEqual(result["changed_terminal_ids"], ("01",))
        self.assertEqual(report(b, snapshot("r")).get("terminal_deltas"),
                         (row("01", side("c", "01", "B", "L1", "sense", True),
                              side("r", "01", "A", "L1", "source", True)),))

    def test_original_scope_failure_keeps_priority(self):
        a, b = snapshot("p"), snapshot("c")
        b = replace(b, terminals=(replace(b.terminals[0], role="sense"), *b.terminals[1:]))
        invalid = Scope(a.project_id, a.mode, "old", b.fingerprint, b.source_ref)
        with self.assertRaisesRegex(ValueError, "^父版、工程、工况或新鲜原生读回不匹配$"):
            diagnose(invalid, a, b)


if __name__ == "__main__":
    unittest.main()
