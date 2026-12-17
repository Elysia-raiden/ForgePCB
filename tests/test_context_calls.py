"""仅合成小片段、内存事件和本地替身，不请求外部服务。"""
from dataclasses import asdict, replace
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from forgepcb.context_budget import Fragment, Grant, Request, Scope, Target
from forgepcb.context_calls import Call, Permit, Port, Reply, blind_review, dispatch, manifest
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.events import Binding, EngineeringEvent, EventLog, Fact, Snapshot
from forgepcb.project import digest
from forgepcb.receipts import CheckResult, Finding
from forgepcb.source_checks import Source


SNAP = Snapshot("private:project", "R1", "logical", (Fact("rail", "r1", ()),))
CURRENT = Binding(SNAP, "compare", "hidden:selector", "checker:1", ("rail",), 1)
SCOPE = Scope.for_binding(CURRENT)
DESIGN = Target("design", "local_model", "proposer", "designer", "v1")
DOC = Target("document_review", "local_model", "alice", "reader", "v2")
NET = Target("native_review", "local_model", "bob", "circuit", "v3")
API = Target("api", "external_api", "caller", "catalog", "v4")
CLOUD = Target("design", "external_model", "assistant", "worker", "v5")
PARSER = Target("parser", "local_parser", "tool", "parser", "v1")
POOL = Budget(SNAP.project_id, "test", 10, 50000, 1000, 30)


def fragment(kind="fact", name="a", **kw):
    source = Source("origin:" + kind, "v1", digest("fixture:" + kind))
    f = Fragment(name, SCOPE, ("rail",), kind, "internal", source, "line:" + name,
                 "synthetic:" + kind, True, "complete")
    return replace(f, **kw)


class Probe:
    def __init__(self, evidence="test:answer", assertion="same", cost=None, target=DESIGN):
        self.sent = []
        self.target = target
        self.reply = Reply("", evidence, digest(assertion), cost)

    def __call__(self, payload):
        self.sent.append(payload)
        key = digest([asdict(SCOPE), asdict(self.target), payload])
        return replace(self.reply, input_hash=key)


def call(op, target, probe, *rows):
    facts = tuple(f.fact_id for f in rows)
    req = Request(SCOPE, target, ("rail",), facts, facts, True, 3)
    grant = Grant(SCOPE, target, req.objects, facts, ("public", "internal", "private"), 8000, 3, 100)
    permit = Permit(grant, manifest(rows), (target.role + ":source",))
    return Call(op, req, permit, rows, Port(target, probe, lambda *_: 19))


def proof(log, *, fail=False, gap="", binding=CURRENT):
    findings = (Finding("minimum", ("rail",), "cold", "late", "blocking"),) if fail else ()
    raw = CheckResult("R1", binding.check_id, binding.scope, "COMPLETED", "FAIL" if fail else "PASS",
                      ("ref:mechanical",), findings, gap=gap, input_hash=binding.dependency_digest)
    return log.receive(binding, binding, raw, applicable=True, cancelled=False)


class ContextCallTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "ledger.db"
        self.log = EventLog(SNAP)
        self.ledger = Ledger.create(self.path, POOL)
        self.probe = Probe()

    def send(self, req):
        return dispatch(self.log, CURRENT, self.ledger, req)

    def test_no_send_for_denied_scope_private_or_meter_even_on_later_page(self):
        query = fragment("query", classification="public")
        api = call("query", API, self.probe, query)
        model = call("cloud", CLOUD, self.probe, fragment(classification="public"))
        secret = fragment("task", "b", text="DO_NOT_SEND", classification="private")
        bad = [
            call("cloud", CLOUD, self.probe, secret),
            call("query", API, self.probe, replace(query, classification="internal")),
            call("query", API, self.probe, replace(query, kind="task")),
            replace(model, request=replace(model.request, available=False)),
            replace(model, request=replace(model.request, cost_upper_micros=None)),
            replace(model, request=replace(model.request, cost_upper_micros=4)),
            replace(model, request=replace(model.request, objects=("other",))),
            replace(model, port=replace(model.port, target=replace(CLOUD, version="v6"))),
            replace(model, port=replace(model.port, target=DESIGN)),
            replace(model, port=replace(model.port, token_count=None)),
            replace(model, port=replace(model.port, token_count=lambda *_: 101)),
            replace(model, port=replace(model.port, token_count=lambda *_: 1/0)),
            replace(model, permit=replace(model.permit, grant=replace(model.permit.grant, max_bytes=5))),
            replace(api, fragments=(replace(query, text="CHANGED"),)),
            replace(api, fragments=(replace(query, source=replace(query.source, revision="v2")),)),
            replace(call("batch", CLOUD, self.probe, model.fragments[0], secret), limit=1),
        ]
        for item in bad:
            with self.subTest(item=item.operation):
                outcome = self.send(item)
                self.assertEqual(outcome.state, "DENIED")
                self.assertIsNone(outcome.page)
        self.assertEqual(self.probe.sent, [])
        self.assertEqual(self.ledger.audit()["rows"], [])

    def test_wire_minimum_and_no_body_in_audit(self):
        query = fragment("query", classification="public", text="public:query")
        api = call("query", API, self.probe, query)
        secret = fragment("fact", "outside", text="SECRET")
        self.probe.target = API
        result = self.send(replace(api, fragments=(secret, query)))
        self.assertEqual(result.state, "RETURNED")
        self.assertEqual(self.probe.sent, [result.page.payload])
        self.assertEqual(set(json.loads(self.probe.sent[0])), {"role", "fragments"})
        for field in ("SECRET", "private:project", "hidden:selector", "internal", "verdict"):
            self.assertNotIn(field, self.probe.sent[0])
        self.assertEqual(json.loads(self.probe.sent[0])["fragments"], [{"text": "public:query"}])
        self.probe.target = PARSER
        self.assertEqual(self.send(call("p", PARSER, self.probe, fragment("document"))).state, "RETURNED")
        self.assertEqual(self.send(call("x", PARSER, self.probe, query)).state, "DENIED")
        self.assertEqual(len(self.probe.sent), 2)
        self.assertIsNone(self.ledger.audit()["rows"][0]["input_tokens"])
        for field in ("SECRET", "public:query", "private:project", "synthetic:document"):
            self.assertNotIn(field, json.dumps(self.ledger.audit()))

    def test_page_two_blocker_visible_and_cursor_bound_to_current_policy(self):
        tasks = [fragment("task", str(i)) for i in range(5)]
        blocker = fragment("check", "z", severity="blocking", verdict="FAIL", margin=-3, unit="ns")
        first = call("page1", DESIGN, self.probe, *tasks, blocker)
        page = self.send(first).page
        wire = json.loads(self.probe.sent[0])
        summary = wire["coverage"]
        self.assertEqual(summary["totals"]["blocking"], 1)
        self.assertEqual(summary["omitted_range"], [6, 6])
        self.assertEqual(summary["worst_margin_by_unit"], {"ns": -3})
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertEqual(wire["page"]["total"], 6)
        self.assertEqual(wire["page"]["omitted_totals"]["blocking"], 1)
        self.assertEqual(wire["page"]["next_severe"], dict(id="z", page=2, locator="line:z",
                         severity="blocking", sha256=blocker.source.sha256))
        self.assertNotIn("synthetic:check", page.payload)
        more = replace(first, operation="page2", cursor=page.next_cursor)
        changed = call("changed", DESIGN, self.probe, *tasks, replace(blocker, classification="private"))
        for item in (replace(more, limit=1), replace(changed, cursor=page.next_cursor),
                     replace(more, request=replace(more.request, available=False))):
            self.assertEqual(self.send(item).state, "DENIED")
        self.assertEqual(len(self.probe.sent), 1)
        self.ledger = Ledger(self.path, POOL, expected=self.ledger.audit()["checkpoint"])
        second = self.send(replace(more, fragments=tuple(reversed(more.fragments)))).page
        self.assertIsNone(second.next_cursor)
        self.assertEqual(json.loads(second.payload)["fragments"][0]["id"], "z")
        self.assertEqual(second.page_hash, page.page_hash)
        self.assertNotEqual(second.input_hash, page.input_hash)
        self.assertEqual([r["input_hash"] for r in self.ledger.audit()["rows"]],
                         [page.input_hash, second.input_hash])
        self.assertEqual(self.ledger.audit()["bytes"], sum(len(s.encode()) for s in self.probe.sent))

    def test_generation_gap_and_replayed_head(self):
        item = call("first", DESIGN, self.probe, fragment())
        future = replace(CURRENT, generation=2)
        self.assertEqual(dispatch(self.log, future, self.ledger, item).state, "DENIED")
        changed = replace(SNAP, revision="R2", facts=(Fact("rail", "r2", ()),))
        event = EngineeringEvent("change", "op", 1, "cause", SNAP, changed)
        with self.assertRaises(ValueError):
            self.log.append(replace(event, sequence=2))
        self.assertEqual(self.send(item).state, "DENIED")
        log = EventLog(SNAP)
        log.append(event)
        self.log = EventLog.loads(log.dumps(), expected=log.checkpoint)
        self.assertEqual(self.send(item).state, "DENIED")
        self.assertEqual(self.probe.sent, [])

    def test_budget_recovery_unknown_cost_timeout_replay_and_tamper(self):
        budget = replace(POOL, max_cost_micros=6)
        path = self.path.with_name("limited.db")
        self.ledger = Ledger.create(path, budget)
        item = call("q", DESIGN, self.probe, fragment())
        self.assertEqual(self.send(item).state, "RETURNED")
        checkpoint = self.ledger.audit()["checkpoint"]
        self.ledger = Ledger(path, budget, expected=checkpoint)
        self.assertEqual(self.send(item).state, "DENIED")

        def fail(payload):
            self.probe(payload)
            raise TimeoutError("no retry")

        self.assertEqual(self.send(call("r", DESIGN, fail, fragment())).state, "UNCERTAIN")
        self.ledger = Ledger(path, budget)
        self.assertEqual(self.send(replace(item, operation="s")).state, "DENIED")
        audit = self.ledger.audit()
        self.assertEqual((audit["calls"], audit["held_micros"], audit["cost_micros"]), (2, 6, None))
        self.assertEqual(len(self.probe.sent), 2)
        with self.assertRaises(ValueError):
            Ledger(path, budget, expected=checkpoint)
        with self.assertRaises(ValueError):
            Ledger(path, POOL)
        with self.assertRaises(FileExistsError):
            Ledger.create(path, budget)
        db = sqlite3.connect(path)
        with db:
            db.execute("DELETE FROM calls")
        db.close()
        with self.assertRaises(ValueError):
            Ledger(path, budget)
        self.assertEqual(self.send(item).state, "DENIED")
        self.assertEqual(len(self.probe.sent), 2)

    def test_limits_independent_and_known_overrun_blocks_reuse(self):
        item = call("q", DESIGN, self.probe, fragment())
        for i, budget in enumerate((replace(POOL, max_input_tokens=18), replace(POOL, max_bytes=8),
                                    replace(POOL, max_cost_micros=2))):
            ledger = Ledger.create(self.path.with_name(str(i)), budget)
            self.assertEqual(dispatch(self.log, CURRENT, ledger, item).state, "DENIED")
        self.assertEqual(self.probe.sent, [])
        self.probe.reply = replace(self.probe.reply, cost_micros=1)
        self.assertEqual(self.send(item).state, "RETURNED")
        self.assertEqual(self.ledger.audit()["held_micros"], 1)
        self.probe.reply = replace(self.probe.reply, cost_micros=4)
        self.assertEqual(self.send(replace(item, operation="r")).state, "UNCERTAIN")
        self.assertEqual(self.ledger.audit()["cost_micros"], 5)
        self.assertEqual(self.send(replace(item, operation="s")).state, "DENIED")
        self.assertEqual(len(self.probe.sent), 2)

    def test_process_contention_and_crash_after_reservation(self):
        path = self.path.with_name("shared.db")
        budget = replace(POOL, max_cost_micros=3)
        ledger = Ledger.create(path, budget)
        code = """
import os, sys
sys.path.insert(0, "tests")
from test_context_calls import *
def send(payload):
    print("send", flush=True)
    os._exit(17)
ledger = Ledger(sys.argv[1], replace(POOL, max_cost_micros=3))
print("ready", flush=True)
input()
print(dispatch(EventLog(SNAP), CURRENT, ledger, call(sys.argv[2], DESIGN, send, fragment())).state)
"""
        children = [subprocess.Popen([sys.executable, "-c", code, str(path), str(i)],
                                     cwd=Path(__file__).resolve().parents[1],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                    for i in range(2)]
        for child in children:
            self.assertEqual(child.stdout.readline(), "ready\n")
        for child in children:
            child.stdin.write("\n")
            child.stdin.flush()
        output = [child.communicate(timeout=15)[0] for child in children]
        self.assertCountEqual(output, ["send\n", "DENIED\n"])
        self.assertCountEqual([c.returncode for c in children], [17, 0])
        self.assertEqual(ledger.audit()["rows"][0]["state"], "RESERVED")
        self.assertIsNone(ledger.audit()["cost_micros"])
        self.ledger = Ledger(path, budget)
        self.assertEqual(self.send(call("again", DESIGN, self.probe, fragment())).state, "DENIED")
        self.assertEqual(self.probe.sent, [])


class BlindReviewTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "blind.db"
        self.log = EventLog(SNAP)
        self.ledger = Ledger.create(self.path, POOL)
        self.d, self.n = Probe("doc:ref", target=DOC), Probe("net:ref", target=NET)
        self.doc = call("d", DOC, self.d, fragment("document", unit="hidden:expectation"))
        self.net = call("n", NET, self.n, fragment("native"))
        self.ok = proof(self.log)

    def run_pair(self, **kw):
        args = dict(proposer=DESIGN, document=self.doc, native=self.net, mechanical=self.ok)
        return blind_review(self.log, CURRENT, self.ledger, **(args | kw))

    def test_blind_minimal_wire_and_signed_mechanics(self):
        decoy = fragment("check", "answer", text="expected:answer")
        result = self.run_pair(document=replace(self.doc, fragments=self.doc.fragments + (decoy,)))
        self.assertEqual((result["verdict"], result["review"]), ("PASS", "agree"))
        self.assertEqual(result["review_evidence"], ("doc:ref", "net:ref"))
        self.assertEqual(result["mechanical_evidence"], ("ref:mechanical",))
        self.assertEqual(result["review_inputs"], tuple(r["input_hash"] for r in self.ledger.audit()["rows"]))
        self.assertEqual(len(set(result["review_inputs"])), 2)
        for probe, own, other in ((self.d, "document", "native"), (self.n, "native", "document")):
            self.assertEqual(len(probe.sent), 1)
            self.assertIn("synthetic:" + own, probe.sent[0])
            for value in (other, "expected:answer", "hidden:", "verdict", "project", "severity", "proposer"):
                self.assertNotIn(value, probe.sent[0])

    def test_same_source_or_identity_missing_and_no_fallback(self):
        source = self.doc.fragments[0].source
        net = self.net.fragments[0]
        for origin in (source, replace(source, reference="other"), replace(source, sha256=digest("copy"))):
            other = call("n", NET, self.n, replace(net, source=origin))
            self.assertEqual(self.run_pair(native=other)["status"], "shared")
        for target in (replace(NET, actor=DOC.actor), replace(NET, engine=DOC.engine),
                       replace(NET, actor=DESIGN.actor), replace(NET, engine=DESIGN.engine)):
            self.assertEqual(self.run_pair(native=call("n", target, self.n, net))["status"], "shared")
        shared = replace(self.net.permit, lineage=self.doc.permit.lineage + ("converted",))
        self.assertEqual(self.run_pair(native=replace(self.net, permit=shared))["status"], "shared")
        self.assertEqual(self.run_pair(document=None)["status"], "missing")
        for item in (replace(self.net, port=replace(self.net.port, target=replace(NET, version="wrong"))),
                     replace(self.net, request=replace(self.net.request, available=False)),
                     replace(self.net, fragments=(replace(net, locator="altered"),)),
                     call("n", NET, self.n, replace(net, coverage="partial")),
                     call("n", NET, self.n, fragment("document"))):
            self.assertEqual(self.run_pair(native=item)["verdict"], "UNKNOWN")
        self.assertEqual(dispatch(self.log, CURRENT, self.ledger, self.doc).state, "DENIED")
        self.assertEqual((self.d.sent, self.n.sent), ([], []))
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_receipt_cannot_substitute_another_version_or_reuse_the_same_evidence(self):
        self.n.target = replace(NET, version="other")
        result = self.run_pair()
        self.assertEqual((result["status"], result["verdict"]), ("uncertain", "UNKNOWN"))
        self.assertEqual(result["review_evidence"], ("doc:ref",))
        self.n.target = NET
        self.n.reply = replace(self.n.reply, evidence_ref="doc:ref")
        result = self.run_pair(document=replace(self.doc, operation="d2"),
                               native=replace(self.net, operation="n2"))
        self.assertEqual((result["review"], result["verdict"]), ("missing_or_shared", "UNKNOWN"))

    def test_batch_is_atomic_even_when_second_reservation_fails(self):
        self.assertEqual(self.run_pair(native=replace(self.net, operation="d"))["status"], "denied")
        self.assertEqual(self.ledger.audit()["calls"], 0)
        self.ledger = Ledger.create(self.path.with_name("small"), replace(POOL, max_cost_micros=5))
        self.assertEqual(self.run_pair()["status"], "denied")
        self.assertEqual(self.ledger.audit()["calls"], 0)
        self.ledger = Ledger.create(self.path.with_name("calls"), replace(POOL, max_calls=1))
        self.assertEqual(self.run_pair()["status"], "denied")
        self.assertEqual((self.d.sent, self.n.sent), ([], []))

    def test_counterexample_precedes_missing_conflict_and_agreement(self):
        fail = proof(self.log, fail=True, gap="uncovered")
        self.assertEqual(self.run_pair(native=None, mechanical=fail)["verdict"], "FAIL")
        self.assertEqual(self.run_pair(mechanical=fail)["verdict"], "FAIL")
        self.n.reply = replace(self.n.reply, assertion_digest=digest("contradiction"))
        for i, (receipt, expected) in enumerate(((fail, "FAIL"), (self.ok, "UNKNOWN"))):
            result = self.run_pair(document=replace(self.doc, operation=f"d{i}"),
                                   native=replace(self.net, operation=f"n{i}"), mechanical=receipt)
            self.assertEqual((result["review"], result["verdict"]), ("conflict", expected))

    def test_unbound_stale_incomplete_and_pre_replay_decisions_never_pass(self):
        wrong = proof(self.log, binding=replace(CURRENT, generation=2))
        for i, item in enumerate((None, wrong, replace(self.ok), proof(self.log, gap="missing"))):
            result = self.run_pair(document=replace(self.doc, operation=f"d{i}"),
                                   native=replace(self.net, operation=f"n{i}"), mechanical=item)
            self.assertEqual((result["review"], result["verdict"]), ("agree", "UNKNOWN"))
        self.log = EventLog.loads(self.log.dumps(), expected=self.log.checkpoint)
        self.assertEqual(self.run_pair()["verdict"], "UNKNOWN")
