import json
import unittest
from dataclasses import replace

from forgepcb.context_budget import (
    Fragment, Grant, Request, Review, Scope, Target, assess, reconcile,
)
from forgepcb.events import Binding, EventLog, Fact, Snapshot
from forgepcb.project import digest
from forgepcb.receipts import CheckResult, Finding
from forgepcb.source_checks import Source


SNAPSHOT = Snapshot("合成工程", "R1", "native", (Fact("rail", "fixture:rail", ()),))
SCOPE = Scope(SNAPSHOT.project_id, SNAPSHOT.revision, SNAPSHOT.fingerprint, "cold")
DESIGN = Target("design", "local_model", "designer", "simulated-design", "v1")
SOURCE = Source("fixture:manual", "1", digest("manual"))


def fact(i, **kwargs):
    fields = dict(fact_id=f"f{i}", scope=SCOPE, objects=("rail",), kind="check",
                  classification="internal", source=SOURCE, locator=f"page:{i+1}",
                  text="合成片段", current=True, coverage="complete", verdict="FAIL",
                  severity="important", margin=-i, unit="us")
    return Fragment(**(fields | kwargs))


def checked(facts, *, target=DESIGN, objects=("rail",)):
    keys = tuple(f.fact_id for f in facts)
    req = Request(SCOPE, target, objects, keys, keys, True, 3)
    auth = Grant(SCOPE, target, objects, keys, ("public", "internal", "private"),
                 max_bytes=8192, max_cost_micros=3, max_input_tokens=2000)
    return req, auth


def counter(target, payload):
    """测试替身：不是分词器，不用字节数冒充真实 token。"""
    assert target.version
    assert payload.startswith("{")
    return 143


class ContextBudgetTests(unittest.TestCase):
    def test_full_projection_does_not_hide_severity_unknown_or_omissions(self):
        rows = [fact(i) for i in range(4)]
        rows += [fact(4, verdict="PASS", coverage="partial"), fact(5, severity="blocking")]
        request, grant = checked(rows)
        first = assess(request, grant, rows, token_count=counter)
        self.assertTrue(first.admitted)
        packet = json.loads(first.payload)
        self.assertEqual(packet["coverage"], dict(
            incomplete=1, verdict="FAIL", totals=dict(blocking=1,important=5,suggestion=0),
            worst_margin_by_unit={"us": -5},
            critical_ref=dict(id="f5", locator="page:6", sha256=SOURCE.sha256),
            omitted=1, omitted_range=[6,6]))
        self.assertEqual(packet["fragments"][0]["id"], "f5")
        self.assertEqual(packet["fragments"][0]["source"]["sha256"], SOURCE.sha256)
        self.assertEqual(packet["fragments"][1]["verdict"], "UNKNOWN")
        next_page = assess(request, grant, reversed(rows), token_count=counter, cursor=first.next_cursor)
        self.assertEqual(json.loads(next_page.payload)["fragments"][0]["id"], "f0")
        self.assertIsNone(next_page.next_cursor)
        self.assertEqual(first, assess(request, grant, reversed(rows), token_count=counter))
        for edited in (replace(rows[0], text="变化"), replace(rows[0], margin=-999)):
            self.assertFalse(assess(request, grant, [edited, *rows[1:]], token_count=counter,
                                    cursor=first.next_cursor).admitted)
        tasks = [replace(f, kind="task", verdict="UNKNOWN", severity=None, margin=None) for f in rows[:5]]
        delayed = json.loads(assess(request, grant, [*tasks, rows[5]], token_count=counter).payload)
        self.assertNotIn("f5", [f["id"] for f in delayed["fragments"]])
        self.assertEqual(delayed["coverage"]["critical_ref"]["id"], "f5")
        self.assertEqual(delayed["coverage"]["worst_margin_by_unit"], {"us": -5})
        new_scope = replace(SCOPE, revision="R2")
        self.assertFalse(assess(replace(request, scope=new_scope), replace(grant, scope=new_scope),
                                [replace(f, scope=new_scope) for f in rows], token_count=counter,
                                cursor=first.next_cursor).admitted)

    def test_exact_identity_scope_source_and_cost_are_required(self):
        f = fact(0)
        req, grant = checked([f])
        for edited in (
            replace(req, available=False), replace(req, facts=("f1",)), replace(req, objects=("other",)),
            replace(req, target=replace(DESIGN, actor="anonymous")),
            replace(req, scope=replace(SCOPE, fingerprint=digest("changed"))),
            replace(req, cost_upper_micros=None), replace(req, cost_upper_micros=4),
            replace(req, cost_upper_micros=True),
        ):
            with self.subTest(edited=edited):
                self.assertFalse(assess(edited, grant, [f], token_count=counter).admitted)
        for altered in (replace(f, source=None), replace(f, locator=""), replace(f, current=None),
                        replace(f, current=False), replace(f, scope=replace(SCOPE, revision="R2")),
                        replace(f, objects=("rail","outside"))):
            with self.subTest(altered=altered):
                self.assertIsNone(assess(req, grant, [altered], token_count=counter).payload)
        self.assertFalse(assess(req, grant, [], token_count=counter).admitted)
        self.assertFalse(assess(req, grant, [f,f], token_count=counter).admitted)

    def test_byte_and_model_budget_differ_no_call_on_error(self):
        f = fact(0)
        req, grant = checked([f])
        page = assess(req, grant, [f], token_count=counter)
        length = len(page.payload.encode("utf-8"))
        self.assertGreater(length, len(page.payload))
        for altered in (replace(grant, max_bytes=length-1), replace(grant, max_bytes=None),
                        replace(grant, max_cost_micros=None), replace(grant, max_input_tokens=142)):
            with self.subTest(altered=altered):
                self.assertFalse(assess(req, altered, [f], token_count=counter).admitted)
        for tokenizer in (None, lambda *_: True, lambda *_: 0, lambda *_: 1/0):
            self.assertFalse(assess(req, grant, [f], token_count=tokenizer).admitted)
        self.assertTrue(assess(req, replace(grant,max_bytes=length,max_input_tokens=143), [f],
                               token_count=counter).admitted)

    def test_private_filters_do_not_build_an_external_payload(self):
        query = fact(0, kind="query", verdict="UNKNOWN", severity=None, margin=None, unit="",
                     classification="private", text="TEST-PRIVATE-INVENTORY")
        api = Target("api", "external_api", "api-user", "service", "v1")
        req, grant = checked([query], target=api)
        self.assertEqual(assess(req, grant, [query]).payload, None)
        public = replace(query, classification="public", text="TEST-PUBLIC-QUERY")
        external = assess(req, grant, [public])
        self.assertIn("TEST-PUBLIC-QUERY", external.payload)
        self.assertNotIn("合成工程", external.payload)
        self.assertFalse(assess(req, grant, [replace(public, kind="document")]).admitted)
        experience = replace(query, kind="experience")
        local = assess(*checked([experience]), [experience], token_count=counter)
        self.assertEqual(json.loads(local.payload)["fragments"][0]["authority"], "advisory")
        cloud = Target("design", "external_model", "engine-caller", "remote-design", "v1")
        self.assertFalse(assess(*checked([experience], target=cloud), [experience],
                                token_count=counter).admitted)
        parser = Target("parser", "local_parser", "script", "python", "3")
        datum = replace(query, kind="document")
        self.assertTrue(assess(*checked([datum], target=parser), [datum]).admitted)

    def test_blind_roles_do_not_see_expected_answer_or_substitute_target(self):
        policy = Target("document_review", "local_model", "document-agent", "extractor", "v1")
        original = fact(0, kind="document", verdict="UNKNOWN", severity=None, margin=None)
        req, grant = checked([original], target=policy)
        self.assertTrue(assess(req, grant, [original], token_count=counter).admitted)
        for edited in (replace(original, kind="native"), replace(original, kind="check"),
                       replace(original, coverage="partial"), replace(original, verdict="PASS")):
            self.assertIsNone(assess(req, grant, [edited], token_count=counter).payload)
        second = replace(original, fact_id="f1")
        self.assertFalse(assess(*checked([original, second], target=policy), [original, second],
                                token_count=counter, limit=1).admitted)
        denied = assess(replace(req, available=False), grant, [original], token_count=counter)
        self.assertIsNone(denied.payload)
        self.assertIsNone(denied.target)

    def test_same_source_reviewer_or_misread_cannot_override_mechanics(self):
        def call(role, kind, source):
            target = Target(role, "local_model", role+":agent", role, "v1")
            f = fact(0, kind=kind, source=source, verdict="UNKNOWN", severity=None, margin=None)
            approved = assess(*checked([f], target=target), [f], token_count=counter)
            return approved, Review(approved.input_hash, target.actor, target.engine, target.version,
                                    digest("assertion"), kind+":evidence")
        doc = call("document_review", "document", SOURCE)
        native_source = Source("fixture:netlist", "1", digest("netlist"))
        native = call("native_review", "native", native_source)
        log = EventLog(SNAPSHOT)
        binding = Binding(SNAPSHOT, "compare", "cold", "v1", ("rail",), 1)
        checked_result = CheckResult("R1", "compare", "cold", "COMPLETED", "PASS", ("mechanical:1",),
                                     input_hash=binding.dependency_digest)
        def receipt(result):
            return log.receive(binding, binding, result, applicable=True, cancelled=False)
        mechanical = receipt(checked_result)
        def discord(doc_call=doc, native_call=native, proof=mechanical):
            return reconcile(SCOPE, proposer=DESIGN, document=doc_call, native=native_call, mechanical=proof)
        self.assertEqual(discord()["verdict"], "PASS")
        self.assertEqual(discord()["review_inputs"], (doc[0].input_hash,native[0].input_hash))
        incomplete = receipt(replace(checked_result, gap="缺热复位条件"))
        self.assertEqual(discord(proof=incomplete)["verdict"], "UNKNOWN")
        self.assertEqual(discord(native_call=None)["verdict"], "UNKNOWN")
        self.assertEqual(discord(native_call=(native[0], replace(native[1], input_hash=digest("other"))))
                         ["verdict"], "UNKNOWN")
        self.assertEqual(discord(native_call=call("native_review","native",SOURCE))["review"], "missing_or_shared")
        self.assertEqual(discord(proof=receipt(replace(checked_result, revision="R0")))["verdict"], "UNKNOWN")
        self.assertEqual(discord(proof=checked_result)["verdict"], "UNKNOWN")
        other_snapshot = replace(SNAPSHOT, facts=(Fact("rail", "different", ()),))
        other_binding = replace(binding, snapshot=other_snapshot)
        other_result = replace(checked_result, input_hash=other_binding.dependency_digest)
        self.assertEqual(discord(proof=EventLog(other_snapshot).receive(
            other_binding, other_binding, other_result, applicable=True, cancelled=False))["verdict"], "UNKNOWN")
        conflict = (native[0], replace(native[1], assertion_digest=digest("different")))
        self.assertEqual(discord(native_call=conflict)["review"], "conflict")
        self.assertEqual(discord(native_call=conflict)["verdict"], "UNKNOWN")
        violation = Finding("MIN", ("rail",), "cold", "late", "blocking")
        failed = receipt(replace(checked_result, verdict="FAIL", findings=(violation,)))
        self.assertEqual(discord(proof=failed)["verdict"], "FAIL")
        incomplete_failure = receipt(replace(failed.result, gap="缺另一工作模式"))
        self.assertEqual(discord(proof=incomplete_failure)["verdict"], "FAIL")
        self.assertEqual(discord(proof=failed, doc_call=None)["verdict"], "FAIL")
        self.assertEqual(discord(proof=failed, native_call=conflict)["verdict"], "FAIL")
        shared = replace(doc[0].target, actor=native[1].actor, engine=native[1].engine)
        f = fact(0, kind="document", verdict="UNKNOWN", severity=None, margin=None)
        d0 = assess(*checked([f], target=shared), [f], token_count=counter)
        d1 = replace(doc[1], input_hash=d0.input_hash, actor=shared.actor, engine=shared.engine)
        self.assertEqual(discord(doc_call=(d0,d1))["verdict"], "UNKNOWN")
