from dataclasses import asdict, replace
from hashlib import sha256
import json
import unittest

from forgepcb import context_budget as budget, context_overlap as overlap
from forgepcb.project import canonical
from forgepcb.source_checks import Source


SCOPE = budget.Scope("demo", "r1", "1" * 64, "window-A", "3" * 64)
TARGET = budget.Target("design", "local_model", "member", "local-test-engine", "v1")
PARSER = budget.Target("parser", "local_parser", "member", "local-test-parser", "v1")
API = budget.Target("api", "external_api", "recipient", "synthetic-api", "v1")
METER = overlap.Meter("test-meter", "v1", "whole JSON test wrapper")
ORIGINAL = Source("synth://not-a-public-location/手册 α", "v1",
                  sha256("合成手册：供电轨".encode()).hexdigest())


def fragment(key="rail", *, scope=SCOPE, text="电源轨 1.8 V", original=ORIGINAL, kind="fact",
             classification="internal", objects=("part",)):
    return budget.Fragment(key, scope, objects, kind, classification, original,
                           "合成原件:3", text, True, "complete")


class Archive:
    """Separate receipt capture, current policy provider and scoped retrieval."""
    def __init__(self):
        self.capture = {}
        self.permits = {}
        self.meter_calls = []
        self.opened = []
        self.after_load = lambda _: None

    def assess(self, key, order, *, scope=SCOPE, target=TARGET, purpose="select",
               fragments=None, artifact="manual-one", limit=5, cursor=None, meter=METER,
               cap=20000, objects=("part",), allowed_facts=None):
        pieces = (fragment(scope=scope),) if fragments is None else fragments
        facts = tuple(piece.fact_id for piece in pieces)
        classes = tuple(sorted({piece.classification for piece in pieces}))
        req = budget.Request(scope, target, objects, facts, (), True, 0)
        grant = budget.Grant(scope, target, objects, facts if allowed_facts is None else allowed_facts,
                             classes, cap, 0, 20000)

        def local_meter(actual, payload):
            self.meter_calls.append(actual)
            # Deterministic local stand-in, not a real model tokenizer. R10c
            # uses the independently labeled meter at capture, never in audit.
            return len(payload) + 2

        result = budget.assess(req, grant, pieces, token_count=local_meter,
                               limit=limit, cursor=cursor)
        capture = overlap.Capture(key, req, grant, pieces, result, purpose, limit, cursor, meter)
        evidence = tuple(overlap.Origin(p.fact_id, artifact, p.source) for p in pieces)
        self.capture[key] = capture
        self.permits[key] = overlap.Permit(key, capture.fingerprint(), order, f"auth-{key}",
                                           scope, target, purpose, objects, grant.facts, classes, evidence,
                                           overlap.Selection(facts, grant.objects, grant.facts, classes))
        return result

    def authority(self):
        return overlap.Authority("demo", "auditor", tuple(self.permits.values()))

    def load(self, permit):
        assert self.permits.get(permit.key) == permit
        self.opened.append(permit.key)
        c = self.capture.get(permit.key)
        self.after_load(permit.key)
        return c

    def audit(self, *keys, reader="auditor", project="demo", current=None):
        return overlap.compare(overlap.Query(project, reader, keys), current=current or self.authority,
                               load=self.load)

    def wire_bytes(self, key):
        return len(self.capture[key].assessment.payload.encode("utf-8"))

    def row_bytes(self, key, fact=None):
        rows = json.loads(self.capture[key].assessment.payload)["fragments"]
        row = rows[0] if fact is None else next(r for r in rows if r["id"] == fact)
        return len(canonical(row).encode("utf-8"))


class ContextOverlapTests(unittest.TestCase):
    def test_real_preflight_and_utf8_row_bytes_not_wire_saving_or_fees(self):
        a = Archive()
        old = a.assess("a", 1)
        same = a.assess("b", 2)
        edit = a.assess("c", 3, fragments=(fragment(text="电源轨 1.80 V，状态不同"),))
        self.assertTrue(old.admitted and same.admitted and edit.admitted)
        self.assertEqual(old.payload, same.payload)
        self.assertNotEqual(len(old.payload), a.wire_bytes("a"))
        meter_log = a.meter_calls.copy()
        before = dict(a.capture), dict(a.permits)
        report = a.audit("c", "b", "a")  # Controller, not caller, establishes order.
        self.assertEqual(report.status, "OBSERVED")
        self.assertEqual(report.transfer_and_charge, "NOT_VERIFIED")
        self.assertEqual(report.pages, tuple(overlap.Page(k, a.wire_bytes(k)) for k in "abc"))
        i, j, k = report.facts
        self.assertEqual(i, overlap.Fact("a", "rail", "FIRST_OBSERVED", a.row_bytes("a")))
        self.assertEqual(j, overlap.Fact("b", "rail", "REPEATED", a.row_bytes("b"), "a", (),
                                         0, a.row_bytes("b")))
        self.assertLess(j.repeated_row_bytes, report.pages[1].preflight_wire_bytes)
        self.assertEqual(k, overlap.Fact("c", "rail", "REREAD", a.row_bytes("c"), "b",
                                         ("row_changed",), a.row_bytes("c") - a.row_bytes("b")))
        self.assertEqual(report, a.audit("a", "b", "c"))
        self.assertEqual(a.meter_calls, meter_log)
        self.assertEqual((a.capture, a.permits), before)
        exported = canonical(asdict(report))
        for hidden in (ORIGINAL.reference, ORIGINAL.sha256, "合成原件", "电源轨", old.input_hash,
                       old.page_hash, "token", "saved"):
            self.assertNotIn(hidden, exported)

    def test_exactly_unchanged_wire_does_not_bind_source_target_or_purpose(self):
        for change, kwargs in (
                ("source_changed", {"artifact": "manual-two"}),
                ("target_changed", {"target": replace(TARGET, actor="other-recipient")}),
                ("purpose_changed", {"purpose": "evaluation-not-design"})):
            with self.subTest(change=change):
                a = Archive()
                self.assertEqual(a.assess("a", 1).payload, a.assess("b", 2, **kwargs).payload)
                row = a.audit("a", "b").facts[-1]
                self.assertEqual((row.disposition, row.reasons, row.repeated_row_bytes),
                                 ("REREAD", (change,), None))
        a = Archive()
        published = replace(ORIGINAL, revision="v2")
        a.assess("a", 1)
        a.assess("b", 2, fragments=(fragment(original=published),))
        self.assertEqual(a.audit("a", "b").facts[-1].reasons, ("source_changed", "row_changed"))
        # Same text, different fact ID: neither has an earlier observation.
        a.assess("c", 3, fragments=(fragment("return"),))
        self.assertEqual(a.audit("a", "c").facts[-1].disposition, "FIRST_OBSERVED")

    def test_page_boundaries_select_real_rows_not_omitted_refs_or_scope_grafts(self):
        a = Archive()
        parts = (fragment("rail"), fragment("return", text="同一原件另一事实"))
        first = a.assess("page1", 1, fragments=parts, limit=1)
        self.assertTrue(first.next_cursor)
        second = a.assess("page2", 2, fragments=parts, limit=1, cursor=first.next_cursor)
        a.assess("page1_again", 3, fragments=parts, limit=1)
        self.assertTrue(second.admitted)
        self.assertEqual([(r.evaluation, r.fact, r.disposition) for r in a.audit(
            "page1", "page2", "page1_again").facts],
            [("page1", "rail", "FIRST_OBSERVED"), ("page2", "return", "FIRST_OBSERVED"),
             ("page1_again", "rail", "REPEATED")])
        moved = replace(SCOPE, selector="window-B")
        moved_parts = tuple(replace(f, scope=moved) for f in parts)
        bad = a.assess("foreign_cursor", 4, fragments=moved_parts, scope=moved,
                       limit=1, cursor=first.next_cursor)
        self.assertFalse(bad.admitted)
        self.assertTrue(a.assess("new_window", 5, fragments=moved_parts, scope=moved, limit=1).admitted)
        self.assertEqual(a.row_bytes("page1"), a.row_bytes("new_window"))
        report = a.audit("page1", "foreign_cursor", "new_window")
        self.assertEqual(report.status, "INCOMPLETE")
        self.assertEqual([p.evaluation for p in report.pages], ["page1", "new_window"])
        self.assertEqual(report.facts[-1].reasons, ("scope_changed",))
        revised = replace(SCOPE, revision="r2")
        a.assess("new_revision", 6, fragments=(fragment(scope=revised),), scope=revised)
        self.assertEqual(a.audit("page1", "new_revision").facts[-1].reasons, ("version_changed",))
        a.assess("same_rev_different_snapshot", 7, scope=replace(SCOPE, fingerprint="2" * 64))
        self.assertEqual(a.audit("page1", "same_rev_different_snapshot").facts[-1].reasons,
                         ("version_changed",))

    def test_byte_identical_external_pages_cannot_cross_scope_or_project(self):
        a = Archive()
        remote = replace(TARGET, channel="external_model")
        left = a.assess("left", 1, target=remote, fragments=(fragment(classification="public"),))
        shifted = replace(SCOPE, selector="elsewhere")
        right = a.assess("right", 2, scope=shifted, target=remote,
                         fragments=(fragment(scope=shifted, classification="public"),))
        self.assertTrue(left.admitted and right.admitted)
        self.assertEqual(left.payload, right.payload)  # R10c excludes an external design's scope.
        ordinary = a.audit("left", "right")
        self.assertEqual(ordinary.facts[-1].reasons, ("scope_changed",))
        hidden = Archive()
        other = replace(SCOPE, project="other")
        hidden.assess("left", 1, scope=other, fragments=(fragment(scope=other, text="另一个工程"),))

        def combined():
            return replace(a.authority(), permits=(hidden.permits["left"], *a.authority().permits))

        self.assertEqual(ordinary, a.audit("left", "right", current=combined))
        self.assertEqual(hidden.opened, [])

    def test_meters_not_combined_and_unmetered_local_parser_has_own_wire_basis(self):
        a = Archive()
        base = a.assess("full", 1)
        alt = a.assess("wrapper", 2, meter=replace(METER, basis="body only suite"))
        unk = a.assess("no_meter_provenance", 3, meter=None)
        self.assertEqual(base.payload, alt.payload)
        self.assertEqual(base.input_tokens, unk.input_tokens)
        report = a.audit("full", "wrapper", "no_meter_provenance")
        self.assertEqual([r.reasons for r in report.facts], [(), ("meter_changed",), ("meter_unknown",)])
        for row in report.facts[1:]:
            self.assertEqual(row.disposition, "UNKNOWN")
            self.assertIsNone(row.comparable_row_delta)
            self.assertIsNone(row.repeated_row_bytes)
        # Exact repeat in an earlier compatible historical cohort can be identified.
        a.assess("cohort", 4)
        self.assertEqual(a.audit("full", "wrapper", "cohort").facts[-1].prior, "full")
        self.assertTrue(a.assess("parser_a", 5, target=PARSER, meter=None,
                                 fragments=(fragment(kind="document"),)).admitted)
        self.assertTrue(a.assess("parser_b", 6, target=PARSER, meter=None,
                                 fragments=(fragment(kind="document"),)).admitted)
        self.assertEqual(a.audit("parser_a", "parser_b").facts[-1].disposition, "REPEATED")
        self.assertEqual(a.meter_calls, [TARGET] * 4)

    def test_revoked_old_page_equals_no_evidence_and_never_opens_its_archive(self):
        a = Archive()
        a.assess("known", 1)
        a.assess("history", 2, fragments=(fragment(), fragment("private", text="私有信息")))
        a.assess("last", 3)
        self.assertEqual(len(a.audit("known", "history", "last").pages), 3)
        a.opened.clear()
        a.capture.pop("history")
        missing = a.audit("known", "history", "last")
        self.assertEqual(missing.status, "INCOMPLETE")
        self.assertEqual(missing.facts[-1].prior, "known")
        a.assess("history", 2, fragments=(fragment(), fragment("unapproved", text="私有扩大" * 70)))
        a.permits.pop("history")
        a.opened.clear()
        self.assertEqual(missing, a.audit("known", "history", "last"))
        self.assertEqual(a.opened, ["known", "last"])
        self.assertEqual(overlap.Report("UNAVAILABLE"), a.audit("history"))
        self.assertEqual(overlap.Report("UNAVAILABLE"), a.audit("known", reader="someone else"))
        self.assertEqual(overlap.Report("UNAVAILABLE"), a.audit("known", project="other"))
        self.assertEqual(a.opened, ["known", "last"])
        # Changes in unrequested archive pages and their policy do not enter output.
        a.assess("unasked", 100, fragments=(fragment("other"),))
        self.assertEqual(missing, a.audit("known", "history", "last"))

    def test_scope_narrowing_and_revocation_while_loading_latch(self):
        a = Archive()
        a.assess("first", 1)
        a.assess("later", 2, fragments=(fragment(), fragment("second", classification="private")))
        old = a.permits["later"]
        a.permits["later"] = replace(old, facts=("rail",), origins=old.origins[:1],
                                      classifications=("internal",), epoch="narrowed")
        narrowed = a.audit("first", "later")
        self.assertEqual(a.opened, ["first"])
        self.assertEqual(narrowed, overlap.Report("INCOMPLETE", (overlap.Page("first", a.wire_bytes("first")),),
                                                  (overlap.Fact("first", "rail", "FIRST_OBSERVED", a.row_bytes("first")),)))
        a.permits["later"] = old

        def revoke(key):
            if key == "later":
                a.permits["later"] = replace(old, epoch="reissued")
        a.after_load = revoke
        self.assertEqual(narrowed, a.audit("first", "later"))
        self.assertEqual(a.audit("first", "later").status, "OBSERVED")
        # Even an already verified page loses its place when a later authorized
        # archive read causes a mid-query withdrawal of the first one.
        a.after_load = lambda key: a.permits.pop("first", None) if key == "later" else None
        report = a.audit("first", "later")
        self.assertEqual([p.evaluation for p in report.pages], ["later"])
        self.assertTrue(all(row.prior is None for row in report.facts))

    def test_repacked_wrong_page_and_conflicting_order_are_not_proof(self):
        a = Archive()
        a.assess("empty", 1, cap=1)
        a.assess("actual", 2)
        a.assess("grafted", 3)
        good = a.capture["grafted"]
        a.capture["grafted"] = replace(good, assessment=replace(good.assessment, payload="{}"))
        a.permits["grafted"] = replace(a.permits["grafted"], pin=a.capture["grafted"].fingerprint())
        self.assertEqual(a.audit("grafted"), overlap.Report("UNAVAILABLE"))
        self.assertFalse(a.capture["empty"].assessment.admitted)
        self.assertEqual(a.audit("empty"), overlap.Report("UNAVAILABLE"))
        a.capture["grafted"] = good
        a.permits["grafted"] = replace(a.permits["grafted"], pin=good.fingerprint(), order=2)
        self.assertEqual(a.audit("actual", "grafted"), overlap.Report("UNAVAILABLE"))
        a.permits["grafted"] = replace(a.permits["grafted"], order=3)
        a.permits["actual"] = replace(a.permits["actual"], epoch="actual",
                                       origins=(overlap.Origin("rail", "manual-one", replace(ORIGINAL, revision="wrong")),))
        self.assertEqual([p.evaluation for p in a.audit("actual", "grafted").pages], ["grafted"])

    def test_api_has_no_per_row_id_for_multi_fact_query(self):
        a = Archive()
        pieces = (fragment(kind="query", classification="public"),
                  fragment("return", kind="query", classification="public"))
        result = a.assess("two", 1, target=API, meter=None, fragments=pieces)
        self.assertTrue(result.admitted)
        self.assertEqual(json.loads(result.payload)["fragments"], [{"text": pieces[0].text}] * 2)
        self.assertEqual(a.audit("two"), overlap.Report("UNAVAILABLE"))
        self.assertTrue(a.assess("one", 2, target=API, meter=None, fragments=pieces[:1]).admitted)
        self.assertTrue(a.assess("one_again", 3, target=API, meter=None, fragments=pieces[:1]).admitted)
        self.assertEqual(a.audit("one", "one_again").facts[-1].repeated_row_bytes, a.row_bytes("one"))


if __name__ == "__main__":
    unittest.main()
