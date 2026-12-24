"""Synthetic same-object straight-trace cut invariants (A243)."""
from dataclasses import replace
import unittest

from forgepcb.residual_review import (Intent, Junction, Overlap, Piece, Readback,
                                     Scope, Terminal, diagnose)


ERROR = "同一原生直线不能在不同长度位置重复接点"


def snapshot(rev, chain, active, *, reverse=False, gap=False, overlap=False):
    junctions = tuple(Junction(key, "L1", "retained:junction")
                      for key in sorted(set(chain) | set(active)))
    pieces = tuple(Piece(f"p{i:02d}", "whole", "n", "trace", a, b, True,
                         "retained:wire", (20 * i + (1 if gap and i == 1 else 0),
                                           20 * (i + 1)))
                   for i, (a, b) in enumerate(zip(chain, chain[1:])))
    terminals = tuple(Terminal(key, key, True, "functional", "intent:" + key)
                      for key in active)
    if reverse:
        junctions, pieces, terminals = junctions[::-1], pieces[::-1], terminals[::-1]
    return Readback("synth-243r", rev, "boot", "fit", "R:" + rev,
                    junctions, pieces, terminals,
                    (Intent("whole", False, "functional", "declaration:whole"),),
                    True, True,
                    (Overlap(("p00", "nonexistent"), "signed:old-overlap"),)
                    if overlap else ())


def report(parent, current):
    scope = Scope(parent.project_id, parent.mode, parent.fingerprint,
                  current.fingerprint, current.source_ref)
    return diagnose(scope, parent, current)


class StraightTraceCutTests(unittest.TestCase):
    def test_same_trace_cannot_revisit_junction(self):
        for rev, chain, active, reverse in (
                ("c", "ABA", "AB", False),
                ("b", "ABA", "AB", False),
                ("c", "ABCBD", "AD", False),
                ("c", "ABCBD", "AD", True),
                ("c", "ABCDA", "AD", False)):
            with self.subTest(rev=rev, chain=chain, reverse=reverse):
                with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                    snapshot(rev, chain, active, reverse=reverse)

    def test_old_first_errors_still_win(self):
        for kw, error in (
                ({"overlap": True}, "重合证据必须匹配当前分片"),
                ({"gap": True}, "原生直线应按有效接触连续切分")):
            with self.subTest(kw=kw):
                with self.assertRaisesRegex(ValueError, "^" + error + "$"):
                    snapshot("c", "ABA", "AB", **kw)

    def test_distinct_literal_and_positive_length_cuts_are_legal(self):
        for chain, active in (
                ("AB", "AB"),
                (("A", "01", "1", "尾"), ("A", "尾")),
                ("ABCDEFGHIJKLMN", "AN")):
            with self.subTest(chain=chain):
                parent = snapshot("b", chain, active)
                current = snapshot("c", chain, active)
                result = report(parent, current)
                self.assertTrue(result["coverage_complete"])
                self.assertEqual(tuple(r["state"] for r in result["observations"]),
                                 ("ACTIVE_PATH",) * (len(chain) - 1))
                self.assertFalse(result["write_authorized"])
                self.assertFalse(result["release_authorized"])

    def test_valid_chain_terminal_removal_keeps_partial_branch(self):
        parent = snapshot("b", "ABC", "ABC")
        current = snapshot("c", "ABC", "AB")
        result = report(parent, current)
        self.assertEqual(result, report(snapshot("b", "ABC", "ABC", reverse=True),
                                        snapshot("c", "ABC", "AB", reverse=True)))
        self.assertEqual(result["removed_terminal_ids"], ("C",))
        self.assertEqual(result["changed_terminal_ids"], ())
        self.assertEqual(result["added_terminal_ids"], ())
        self.assertEqual(tuple(row["state"] for row in result["observations"]),
                         ("ACTIVE_PATH", "PARTIAL_BRANCH"))
        self.assertEqual(result["observations"][1]["effective_contacts"],
                         (("B", "L1", "retained:junction"),))
        self.assertEqual(result["recheck"], ("endpoints", "non_target_copper",
                                             "clearance", "return_paths",
                                             "assembly", "constraints"))
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["release_authorized"])
