"""Y02/Y05：只用合成私库、R04a 小快照与本地计量替身，无外部调用或实物。"""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from forgepcb import boundary as b, context_budget as budget, knowledge as k
from forgepcb.events import EngineeringEvent, EventLog, Fact, Snapshot
from forgepcb.knowledge_store import Archive, Current
from forgepcb.source_checks import Source


CTX = k.Context("demo", "1", "scope-secret", "run", "p2", "D-A", "FIT")
PUBLIC = Source("manual", "v1", "a" * 64)
SECRET = Source("private-vendor", "q1", "b" * 64)
TIP = k.Record("tip", "rail", CTX, PUBLIC, "p1", k.Fact("experience", "try:guard"), False)
NO = k.Record("no", "rail", CTX, SECRET, "secret-7",
              k.Decision("rejected", "曾断反馈", "维持原拓扑", "补回反馈再审"))
YES = replace(NO, id="yes", value=k.Decision("retained", "供电", "单工况", "负载更新"))
PART = k.Record("part", "rail", CTX, SECRET, "secret-9",
                k.Material(3, 11, k.Quote("CNY", 10, 40, 5, ((5, 11), (10, 8))),
                           (("secret-alt", "核实脚序"),)))
ROWS = (TIP, NO, YES, PART)
DEMAND = (b.Demand("module-A", "D-A", 1), b.Demand("module-B", "D-A", 1, loss=1))
FEES = b.Fees("CNY", "20", 4, 3, 0, 1)


def limits(count=2, limit=100):
    return b.Boundary("demo", "1", tuple(
        b.Fact("economic", key, value, "confirmed", "fixture", "tester", ("run",), "order", "now")
        for key, value in (("quantity", count), ("currency", "CNY"), ("hard_limit", limit))))


def snap(rev="1", value="v1", deps=()):
    return Snapshot("demo", rev, "logical",
                    (Fact("process", value, deps), Fact("package", "v1", ("process",)),
                     Fact("rail", "v1", ("package",)), Fact("title", "unchanged", ())))


def event(log, after):
    n = len(log.events)
    return EngineeringEvent(f"e{n+1}", f"op{n+1}", n+1, "change-secret",
                            log.head(after.snapshot_kind), after,
                            log.events[-1].event_id if n else None)


def archive(rows=ROWS, log=None):
    store = Archive()
    log = log or EventLog(snap())
    for row in rows:
        store = store.add(row, log=log, domain="logical", roots=("rail",))
    return store


def trusted(store, rows=ROWS, *, log=None, context=CTX):
    evidence = {r.fingerprint: k.Evidence(r.source, r.locator, 10, 50, False) for r in rows}
    log = log or EventLog(snap())
    grants = (k.Access("tester", context, tuple(evidence), 12, 50),) if evidence else ()
    return Current(store.checkpoint, log, log.checkpoint, "logical", "tester", 20, evidence, grants)


def read(store, current, context=CTX, channel="local"):
    return store.lookup(context, ("rail",), current=current, channel=channel)


def estimate(store, current, boundary=None, *, contexts=None, demand=DEMAND, fees=FEES):
    return store.estimate(boundary or limits(), "run", demand, fees, current=current,
                          contexts=contexts or {"D-A": (CTX, "rail")})


class HistoryTests(unittest.TestCase):
    def test_cold_reload_in_fresh_process_with_denial_and_advisory_only(self):
        store = archive()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "knowledge")
            pin = store.save(path)
            self.assertEqual(pin, store.checkpoint)
            self.assertNotIn("tester", path.read_text(encoding="utf8"))
            with self.assertRaises(FileExistsError):
                store.save(path)
            code = """
import json, sys
from dataclasses import replace
from test_knowledge_store import Archive, trusted, read, estimate
store = Archive.load(sys.argv[1], expected=sys.argv[2])
current = trusted(store)
print(json.dumps([read(store, current), read(store, replace(current, grants=())),
                  estimate(store, current)]))
"""
            child = subprocess.run([sys.executable, "-B", "-c",
                                    "import sys; sys.path.insert(0, 'tests')\n" + code, str(path), pin],
                                   check=True, capture_output=True, text=True)
            full, denied, cost = json.loads(child.stdout)
            self.assertEqual(full, json.loads(json.dumps(read(store, trusted(store)))))
            self.assertEqual(denied["reminders"], [])
            self.assertEqual(len(denied["items"]), 1)
            no, yes = full["reminders"]
            self.assertEqual((no["state"], no["reason"], no["reconsider_if"], no["action"]),
                             ("rejected", "曾断反馈", "补回反馈再审", "REEVALUATE"))
            self.assertEqual(yes["action"], "RETAIN_REASON")
            tip = next(r for r in full["items"] if r["kind"] == "experience")
            for row in (tip, no, yes):
                self.assertEqual(row["authority"], "advisory")
            self.assertEqual(cost["status"], "COMPARABLE")
            self.assertEqual(cost["procurement"], 55)
            with self.assertRaises(ValueError):
                k.Fact("rule", "upgrade")

    def test_snapshot_rollback_tamper_and_replay(self):
        old = archive()
        new = old.withdraw_quote(PART.fingerprint, reason="撤单")
        with self.assertRaises(ValueError):
            read(old, trusted(new))
        with self.assertRaises(ValueError):
            new.add(PART, log=EventLog(snap()), domain="logical", roots=("rail",))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "knowledge")
            pin = new.save(path)
            with self.assertRaises(ValueError):
                Archive.load(path, expected=old.checkpoint)
            path.write_bytes(path.read_bytes().replace(b"true", b"false"))
            with self.assertRaises(ValueError):
                Archive.load(path, expected=pin)

    def test_r04a_transitive_aba_and_reevaluation(self):
        log = EventLog(snap())
        store = archive(log=log)
        first = event(log, snap("2", "v2"))
        log.append(first)
        self.assertIsNone(log.append(first))
        log.append(event(log, snap("3", "v1")))
        log = EventLog.loads(log.dumps(), expected=log.checkpoint)
        ctx = replace(CTX, revision="3")
        now = trusted(store, log=log, context=ctx)
        report = read(store, now, ctx)
        self.assertFalse(report["items"])
        self.assertEqual(len(report["filtered"]), 2)
        for row in report["filtered"]:
            self.assertEqual(row["reason"], "dependency_changed")
            self.assertEqual([e["event_id"] for e in row["events"]], ["e1", "e2"])
            self.assertEqual(row["events"][0]["affected"], ("rail",))
            self.assertIn("source", row)
            self.assertNotIn("quote", row)
        for row in report["reminders"]:
            self.assertEqual((row["action"], row["trigger"]), ("REEVALUATE", "dependency_changed"))
            self.assertEqual(row["events"][0]["cause"], "change-secret")
        self.assertEqual(read(store, now, ctx, "external"), {"items": ()})
        with self.assertRaises(ValueError):
            read(store, now)  # 不可通过旧版查询绕开当前事件头

    def test_event_gap_fork_unknown_dependencies_and_cross_domain(self):
        store = archive()
        branch = EventLog(snap(value="other"))
        report = read(store, trusted(store, log=branch))
        self.assertFalse(report["items"])
        self.assertEqual(report["filtered"][0]["reason"], "missing_ancestor")
        log = EventLog(snap())
        last = trusted(store, log=log)
        log.append(event(log, snap("2", deps=None)))
        with self.assertRaises(ValueError):
            read(store, last)
        ctx = replace(CTX, revision="2")
        now = trusted(store, context=ctx, log=log)
        self.assertEqual(read(store, now, ctx)["filtered"][0]["reason"], "full_recheck")
        with self.assertRaises(ValueError):
            log.append(replace(event(log, snap("3")), sequence=3))
        with self.assertRaises(ValueError):
            read(store, now, ctx)
        native = Snapshot("demo", "n1", "native", (Fact("trace", "1", ()),))
        log = EventLog(snap(), native)
        store = archive(log=log)
        log.append(event(log, replace(native, revision="n2", facts=(Fact("trace", "2", ()),))))
        report = read(store, trusted(store, log=log))
        self.assertFalse(report["items"])
        self.assertEqual(report["reminders"][1]["trigger"], "other_domain_changed")

    def test_exact_context_source_and_validity(self):
        store = archive()
        for key, value in (("model", "D-B"), ("assembly", "DNP"), ("scenario", "sleep"),
                           ("process", "p1")):
            ctx = replace(CTX, **{key: value})
            report = read(store, trusted(store, context=ctx), ctx)
            self.assertFalse(report["items"])
            self.assertEqual(report["reminders"][1]["changed"], (key,))
            self.assertEqual(report["reminders"][1]["action"], "REEVALUATE")
        now = trusted(store)
        for changes in (dict(source=replace(SECRET, revision="q2")),
                        dict(source=replace(SECRET, sha256="e" * 64)),
                        dict(locator="other"), dict(expires_at=20), dict(withdrawn=True)):
            proof = replace(now.evidence[PART.fingerprint], **changes)
            stale = replace(now, evidence=now.evidence | {PART.fingerprint: proof})
            self.assertIsNone(estimate(store, stale)["procurement"])
            self.assertNotIn("secret-alt", repr(read(store, stale)))

    def test_private_sentinels_absent_at_observable_boundary(self):
        store = archive()
        now = trusted(store)
        public = archive((TIP,))
        baseline = read(public, trusted(public, (TIP,)))
        for denied in (replace(now, grants=()), replace(now, principal="other"),
                       replace(now, grants=(replace(now.grants[0], expires_at=20),)),
                       replace(now, grants=(replace(now.grants[0], record_hashes=(TIP.fingerprint,)),))):
            self.assertEqual(read(store, denied), baseline)
            self.assertEqual(estimate(store, denied), estimate(public, trusted(public, (TIP,))))
        packet = read(store, now, channel="external")
        self.assertEqual(packet, read(public, trusted(public, (TIP,)), channel="external"))
        self.assertNotIn("scope-secret", repr(packet))
        observed = []
        target = budget.Target("design", "external_model", "tester", "test-double", "1")
        scope = budget.Scope("demo", "1", snap().fingerprint, "run")
        ids = (TIP.fingerprint,)
        req = budget.Request(scope, target, ("rail",), ids, ids, True, 3)
        grant = budget.Grant(scope, target, ("rail",), ids, ("public",), 4096, 3, 1000)
        fragments = tuple(budget.Fragment(
            item["fingerprint"], scope, (item["subject"],), item["kind"], "public",
            Source(**item["source"]), item["locator"], item["ref"], True, "complete")
                          for item in packet["items"])

        def counter(target, payload):
            observed.append(payload)
            return 100

        result = budget.assess(req, grant, fragments, token_count=counter)
        self.assertTrue(result.admitted)
        self.assertEqual(observed, [result.payload])
        self.assertEqual(json.loads(result.payload)["fragments"][0]["authority"], "advisory")
        for secret in ("secret", "曾断反馈", SECRET.reference, SECRET.sha256, PART.fingerprint):
            self.assertNotIn(secret, repr(observed))
        denied = budget.assess(replace(req, facts=(PART.fingerprint,)), grant,
                               fragments, token_count=counter)
        self.assertIsNone(denied.payload)
        self.assertEqual(len(observed), 1)


class ProcurementTests(unittest.TestCase):
    def test_one_inventory_pool_moq_tiers_loss_and_hard_limit_match_r00(self):
        quote = b.Quote("CNY", "10", 5, ((5, 11), (10, 8)))
        for qty, stock, limit, buy, spend, verdict in (
                (2, 3, 63, 5, 55, "COMPARABLE"), (2, 3, 62, 5, 55, "REJECT"),
                (3, 7, 8, 0, 0, "COMPARABLE"), (6, 3, 88, 10, 80, "COMPARABLE"),
                (2, None, 100, None, None, "UNKNOWN")):
            row = replace(PART, value=replace(PART.value, stock=stock))
            store = archive((row,))
            scope = limits(qty, limit)
            result = estimate(store, trusted(store, (row,)), scope)
            self.assertEqual(result, b.estimate(scope, "run", DEMAND, {"D-A": stock},
                                                {"D-A": quote}, FEES))
            self.assertEqual(len(result["items"]), 1)
            self.assertEqual((result["items"][0]["buy"], result["procurement"], result["status"]),
                             (buy, spend, verdict))

    def test_withdrawal_supersession_expiry_and_missing_price_never_fall_back(self):
        updated = replace(PART, id="next", value=replace(PART.value, stock=4))
        rows = (PART, updated)
        active = archive(rows)
        store = active.withdraw_quote(updated.fingerprint, reason="报价撤回")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "withdrawn")
            pin = store.save(path)
            store = Archive.load(path, expected=pin)
        now = trusted(store, rows)
        report = read(store, now)
        self.assertEqual(report["filtered"][0]["reason"], "superseded")
        self.assertEqual(report["items"][0]["issues"], ("quote_withdrawn",))
        self.assertEqual(report["items"][0]["withdrawal"], "报价撤回")
        self.assertNotIn("tiers", repr(report))
        missing = replace(updated, value=replace(updated.value, quote=None))
        no_quote = archive((PART, missing))
        for db, view in ((store, now), (active, replace(trusted(active, rows), now=40)),
                         (no_quote, trusted(no_quote, (PART, missing)))):
            self.assertEqual(estimate(db, view),
                             b.estimate(limits(), "run", DEMAND, {"D-A": 4}, {}, FEES))
        # 新版整条失效、或仅能读旧版时，不能从旧版恢复库存或报价。
        proof = replace(now.evidence[updated.fingerprint], withdrawn=True)
        for view in (replace(now, evidence=now.evidence | {updated.fingerprint: proof}),
                     trusted(store, (PART,))):
            self.assertEqual(estimate(store, view), b.estimate(limits(), "run", DEMAND, {}, {}, FEES))

    def test_relabelled_withdrawn_price_needs_new_source(self):
        store = archive((PART,)).withdraw_quote(PART.fingerprint, reason="private-withdrawal")
        for source in (SECRET, replace(SECRET, revision="q2", sha256="f" * 64)):
            row = replace(PART, source=source, id="relabelled", value=replace(PART.value, stock=4))
            db = store.add(row, log=EventLog(snap()), domain="logical", roots=("rail",))
            now = trusted(db, (row,))
            self.assertNotIn("private-withdrawal", repr(read(db, now)))
            self.assertEqual(estimate(db, now)["procurement"], None if source == SECRET else 55)

    def test_multiple_models_and_partial_grant(self):
        ctx = replace(CTX, model="D-B")
        extra = replace(PART, context=ctx, id="extra")
        rows = (PART, extra)
        store = archive(rows)
        demand = DEMAND + (b.Demand("module-A", "D-B", 2),)
        contexts = {"D-A": (CTX, "rail"), "D-B": (ctx, "rail")}
        partial = trusted(store, rows)
        full = replace(partial, grants=partial.grants + trusted(store, rows, context=ctx).grants)
        quote = b.Quote("CNY", "10", 5, ((5, 11), (10, 8)))
        for view, models in ((partial, ("D-A",)), (full, ("D-A", "D-B"))):
            result = estimate(store, view, demand=demand, contexts=contexts)
            self.assertEqual(result, b.estimate(limits(), "run", demand, dict.fromkeys(models, 3),
                                                 dict.fromkeys(models, quote), FEES))
        with self.assertRaises(ValueError):
            estimate(store, full, contexts={"D-A": (ctx, "rail")})
