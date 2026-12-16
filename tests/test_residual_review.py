"""Y16 合成事实，不解析、修改或发布任何 PCB。"""
from dataclasses import replace
import json
import unittest

from forgepcb.residual_review import (Intent, Junction, Overlap, Piece, Readback, Scope,
                                     Terminal, diagnose)


def j(key, layer="L1"):
    return Junction(key, layer, "contact:" + key)


def wire(key, a, b, *, obj=None, span=(0, 20), net="n", connected=True):
    return Piece(key, obj or key, net, "trace", a, b, connected, "segment:" + key, span)


def special(key, a, b, kind, contact=True):
    return Piece(key, key, "n", kind, a, b, contact, "feature:" + key)


def term(key, active=True):
    return Terminal(key, key, active, "functional", "intent:" + key)


def intent(key, retain=False, **kw):
    return Intent(key, retain, kw.pop("role", "functional"), "document:" + key, **kw)


def readback(rev, *, js, pieces, terms, intents=None, **extra):
    if intents is None:
        intents = tuple(intent(key) for key in sorted({p.object_id for p in pieces}))
    return Readback("synthetic", rev, "boot", extra.pop("variant", "fit"), "readback:" + rev,
                    js, pieces, terms, intents, extra.pop("complete", True),
                    extra.pop("fill_verified", True), **extra)


def case(*, common_object=False):
    js = (j("A"), j("B"), j("C"))
    if common_object:
        pieces = (wire("AB", "A", "B", obj="whole"), wire("BC", "B", "C", obj="whole", span=(20, 45)))
    else:
        pieces = (wire("AB", "A", "B"), wire("BC", "B", "C"))
    before = readback("R1", js=js, pieces=pieces, terms=(term("A"), term("B"), term("C")))
    # C 的原生端点撤掉；该坐标仍有旧铜端头。
    return before, replace(before, revision="R2", source_ref="readback:R2", terminals=(term("A"), term("B")))


def report(before, after, *, walk_limit=4096):
    scope = Scope(before.project_id, before.mode, before.fingerprint, after.fingerprint, after.source_ref, walk_limit)
    return diagnose(scope, before, after)


def pieces(before, after, **kw):
    return {r["piece_id"]: r for r in report(before, after, **kw)["observations"]}


class ResidualTests(unittest.TestCase):
    def test_terminal_removal_leaves_live_core_and_dead_segment(self):
        a, b = case()
        diagnosis = report(a, b)
        rows = pieces(a, b)
        self.assertEqual(diagnosis["removed_terminal_ids"], ("C",))
        self.assertEqual(rows["AB"]["state"], "ACTIVE_PATH")
        self.assertEqual(rows["BC"]["state"], "DEAD_SEGMENT")
        self.assertTrue(rows["BC"]["parent_object_on_path"])
        self.assertEqual(rows["BC"]["effective_contacts"], (("B", "L1", "contact:B"),))
        self.assertEqual(rows["BC"]["length_nm"], 20)
        self.assertFalse(diagnosis["write_authorized"])
        self.assertFalse(diagnosis["release_authorized"])
        self.assertFalse(any(k in json.dumps(diagnosis) for k in ('"patch"', '"command"', '"delete"')))

    def test_t_midpoint_leaves_partial_object_observation_not_whole_action(self):
        a, b = case(common_object=True)
        rows = pieces(a, b)
        self.assertEqual(rows["AB"]["state"], "ACTIVE_PATH")
        self.assertEqual(rows["BC"]["state"], "PARTIAL_BRANCH")
        self.assertEqual(rows["BC"]["object_id"], rows["AB"]["object_id"])
        self.assertEqual(rows["BC"]["span_nm"], (20, 45))
        self.assertEqual(rows["BC"]["effective_contacts"][0][0], "B")

    def test_explicit_role_lock_and_return_are_never_cleanup(self):
        a, b = case()
        variants = (intent("BC", role="testpoint"), intent("BC", retain=True, role="tuning"),
                    intent("BC", locks=("pinout:J1",)), intent("BC", return_scope=("quiet-ground",)))
        for declared in variants:
            with self.subTest(intent=declared):
                rows = pieces(a, replace(b, intents=(intent("AB"), declared)))
                self.assertEqual(rows["BC"]["state"], "RETAINED")
                self.assertEqual(rows["BC"]["locks"], declared.locks)
                self.assertEqual(rows["BC"]["return_scope"], declared.return_scope)

    def test_path_supplying_a_retained_stub_is_preserved(self):
        a, b = case()
        tail = wire("CD", "C", "D")
        current = replace(b, junctions=(*b.junctions, j("D")), pieces=(*b.pieces, tail),
                          intents=(*b.intents, intent("CD", role="antenna")))
        rows = pieces(a, current)
        self.assertEqual(rows["BC"]["state"], "ACTIVE_PATH")
        self.assertEqual(rows["CD"]["state"], "RETAINED")

    def test_plate_via_isolated_plane_and_uncertain_contacts_stay_distinct(self):
        a, b = case()
        via = special("via", "E", "F", "via")
        plane = special("plane", "G", "H", "plane")
        via_unknown = special("via-unknown", "I", "K", "via", None)
        current = replace(b, junctions=(*b.junctions, j("E"), j("F", "L2"), j("G"), j("H"),
                                        j("I"), j("K", "L3")),
                          pieces=(*b.pieces, via, plane, via_unknown),
                          intents=(*b.intents, intent("via"), intent("plane"), intent("via-unknown")))
        rows = pieces(a, current)
        self.assertEqual(rows["via"]["state"], "VIA_REVIEW")
        self.assertEqual(rows["plane"]["state"], "PLANE_ISLAND")
        self.assertEqual(rows["via-unknown"]["state"], "AMBIGUOUS")
        self.assertEqual(pieces(a, replace(current, fill_verified=False))["plane"]["state"], "AMBIGUOUS")
        wrong_layer = replace(via, b="G")
        with self.assertRaises(ValueError):
            replace(current, pieces=(*b.pieces, wrong_layer))

    def test_unknown_role_propagates_and_cannot_trim_feeder(self):
        a, b = case()
        tail = wire("CD", "C", "D")
        current = replace(b, junctions=(*b.junctions, j("D")), pieces=(*b.pieces, tail))
        rows = pieces(a, current)
        self.assertEqual(rows["CD"]["state"], "AMBIGUOUS")
        self.assertEqual(rows["BC"]["state"], "AMBIGUOUS")

    def test_other_route_and_shared_loop_not_auto_assigned_to_dead_segment(self):
        a, b = case()
        end = wire("CB.rec", "C", "R")
        route_back = wire("RA.rec", "R", "A")
        current = replace(b, junctions=(*b.junctions, j("R")), pieces=(*b.pieces, end, route_back),
                          intents=(*b.intents, intent(end.object_id), intent(route_back.object_id)))
        rows = pieces(a, current)
        self.assertEqual(rows["BC"]["state"], "ACTIVE_PATH")
        self.assertEqual(rows["RA.rec"]["state"], "ACTIVE_PATH")

    def test_same_net_duplicate_coverage_requires_own_proof(self):
        a, b = case()
        duplicate = wire("dup", "A", "B")
        current = replace(b, pieces=(*b.pieces, duplicate), intents=(*b.intents, intent("dup")))
        self.assertEqual(pieces(a, current)["dup"]["state"], "ACTIVE_PATH")
        proved = replace(current, overlaps=(Overlap(("AB", "dup"), "geometry:exact-duplicate"),))
        rows = pieces(a, proved)
        self.assertEqual(rows["dup"]["state"], "OVERLAP_REVIEW")
        self.assertEqual(rows["dup"]["overlap_evidence"], (("AB", "geometry:exact-duplicate"),))

    def test_variant_change_and_budget_gaps_do_not_turn_into_cleanup(self):
        a, b = case()
        v = replace(b, variant="DNP", terminals=(term("A"), term("B"), term("C", False)))
        result = report(a, v, walk_limit=1)
        self.assertEqual(result["changed_terminal_ids"], ("C",))
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(pieces(a, v, walk_limit=1)["BC"]["state"], "AMBIGUOUS")

    def test_mixed_or_stale_readback_fails_closed_and_order_is_stable(self):
        a, b = case()
        for bad in (replace(b, project_id="other"), replace(b, revision=a.revision),
                    replace(b, mode="other"), replace(b, source_ref=a.source_ref)):
            with self.assertRaises(ValueError):
                report(a, bad)
        this = replace(b, junctions=b.junctions[::-1], terminals=b.terminals[::-1], pieces=b.pieces[::-1])
        self.assertEqual(report(a, b), report(a, this))
        scope = Scope(a.project_id, a.mode, a.fingerprint, b.fingerprint, b.source_ref)
        with self.assertRaises(ValueError):
            diagnose(scope, a, replace(b, complete=False))


if __name__ == "__main__":
    unittest.main()
