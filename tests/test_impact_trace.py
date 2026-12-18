"""复查解释终端使用真实 events/EventLog；不签发权限、回执或写调用。"""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import random
import unittest

from forgepcb import events, impact_trace


PROJECT = "验收项目"


def snap(rev, rows, *, domain="logical", project=PROJECT):
    return events.Snapshot(project, rev, domain, tuple(events.Fact(k, value, deps)
                                                       for k, (value, deps) in rows.items()))


def commit(before, after):
    event = events.EngineeringEvent("提交-α", "操作-1", 1, "需求-3", before, after)
    log = events.EventLog(before)
    truth = log.append(event)
    payload = log.events[0].dumps()
    trusted = sha256(payload.encode("utf-8")).hexdigest()
    return events.EngineeringEvent.loads(payload, expected=trusted), trusted, truth


def run(committed, targets, visible, *, limit=40, edge_limit=40, sources=None):
    event, trusted, _ = committed
    return impact_trace.explain(event, event.before, event.after, trusted_event_sha256=trusted,
                                targets=tuple(targets), visible_ids=tuple(visible),
                                limit=limit, edge_limit=edge_limit,
                                sources=None if sources is None else tuple(sources))


def payload(report):
    return json.dumps(asdict(report), ensure_ascii=False, sort_keys=True)


def row(report, key):
    return next(r for r in report.rows if r.object_id == key)


def delta_fixture():
    old = {"local-pin": ("p1", ()), "shared-rule": ("r", ("local-pin", "cycle-a")),
           "cycle-a": ("a", ("shared-rule", "cycle-b")), "cycle-b": ("b", ("cycle-a",)),
           "net-remote": ("n", ("cycle-b",)), "consumer": ("c", ("net-remote",)),
           "other-consumer": ("c2", ("shared-rule",)), "separate": ("s", ())}
    new = old | {"local-pin": ("p2", ())}
    return old, new


class ImpactTraceTests(unittest.TestCase):
    def test_commit_witness_crosses_window_and_reports_existing_impact_totals(self):
        old, new = delta_fixture()
        committed = commit(snap("前版", old), snap("新版", new))
        _, _, delta = committed
        self.assertEqual(delta, events.impact(committed[0].before, committed[0].after))
        targets = ("local-pin", "consumer", "other-consumer", "separate", "not-present")
        result = run(committed, targets, old.keys() | {"not-present"})
        self.assertFalse(result.full_recheck)
        self.assertEqual(result.affected, len(set(targets) & set(delta.observe_ids)))
        self.assertEqual(result.requested, 5)
        self.assertEqual(result.omitted_targets, 0)
        self.assertEqual(row(result, "local-pin").outcome, "changed")
        self.assertEqual(row(result, "separate").outcome, "not_affected")
        self.assertEqual(row(result, "not-present").outcome, "not_in_event")
        path = row(result, "consumer").witness
        self.assertEqual(path.source_id, "local-pin")
        self.assertEqual(path.temporal_support, "both")
        self.assertEqual([e.consumer_id for e in path.edges],
                         ["shared-rule", "cycle-a", "cycle-b", "net-remote", "consumer"])
        for e in path.edges:
            self.assertEqual(e.evidence, (impact_trace.Locator("before", "前版", e.consumer_id),
                                          impact_trace.Locator("after", "新版", e.consumer_id)))
        self.assertEqual(len(row(result, "other-consumer").witness.edges), 2)

    def test_redacted_graph_returns_no_false_edge_or_inferable_hidden_count(self):
        a = {"src": ("v1",()), "禁-ID-甲": ("禁引用-甲",("src",)),
             "target": ("t",("禁-ID-甲",)), "other": ("n",())}
        b = {"src": ("v1",()), "禁-ID-乙": ("禁引用-乙",("src",)),
             "禁-ID-丙": ("禁引用-丙",("禁-ID-乙",)), "target": ("t",("禁-ID-丙",)),
             **{f"禁止网{i}": ("unused",()) for i in range(100)}}
        strings = []
        for base in a, b:
            c = commit(snap("r0", base), snap("r1", base | {"src": ("v2",())}))
            observation = run(c, ("target",), ("src", "target"))
            self.assertEqual(observation.affected, 1)
            entry, = observation.rows
            self.assertEqual((entry.outcome, entry.basis, entry.witness),
                             ("dependency_recheck", "no_disclosable_witness", None))
            txt = payload(observation)
            self.assertNotIn("禁", txt)
            self.assertNotIn("src", txt)
            strings.append(txt)
        self.assertEqual(*strings)

    def test_before_only_and_mixed_use_real_edges_even_with_alternate_coherent_path(self):
        old = {"R": ("old",()), "X": ("x",("R",)), "Y": ("y",()),
               "hold-old": ("o",("X",)), "L1": ("l1",("R",)), "L2": ("l2",("L1",)),
               "L3": ("l3",("L2",)), "T": ("t",("Y", "L3")),
               "A": ("a",()), "hold-new": ("n",("A",))}
        new = old | {"R": ("new",()), "X": ("x",()), "Y": ("y",("X",)), "A": ("a",("R",))}
        committed = commit(snap("旧",old), snap("新",new))
        result = run(committed, ("T","hold-old","hold-new"), old, sources=("R",))
        mixing = row(result,"T").witness
        self.assertEqual(mixing.temporal_support, "merged_only")
        self.assertEqual([(e.source_id,e.consumer_id,tuple(p.side for p in e.evidence))
                          for e in mixing.edges],
                         [("R","X",("before",)),("X","Y",("after",)),("Y","T",("before","after"))])
        self.assertEqual(row(result,"hold-old").witness.temporal_support, "before_only")
        self.assertEqual(row(result,"hold-new").witness.temporal_support, "after_only")
        # 同一个目标确有另一条在两版中都成立的、可公开的较长路；不能把整个
        # 目标标成「只可能跨版」，也不能把实际返回的跨版见证标成同时成立。
        alternate = run(committed, ("T",), old.keys() - {"X","Y"}, sources=("R",))
        self.assertEqual(alternate.rows[0].witness.temporal_support, "both")
        self.assertEqual([e.consumer_id for e in alternate.rows[0].witness.edges], ["L1","L2","L3","T"])
        self.assertEqual(alternate.affected, result.affected - 2)
        for observed in (result,alternate):
            for target in observed.rows:
                for edge in target.witness.edges:
                    for where in edge.evidence:
                        ver = committed[0].before if where.side == "before" else committed[0].after
                        self.assertIn(edge.source_id, ver.index()[edge.consumer_id].depends_on)
                        self.assertEqual((where.revision,where.object_id),(ver.revision,edge.consumer_id))

    def test_deletion_reports_old_location_not_fabricated_new_fact(self):
        old = {"删": ("D",()), "使用者": ("P",("删",)), "二级": ("Q",("使用者",))}
        new = {"使用者": ("P",()),"二级": ("Q",("使用者",))}
        c = commit(snap("r4", old), snap("r5", new))
        tr = run(c, old, old, sources=("删",))
        deleted = row(tr,"删")
        self.assertEqual((deleted.presence,deleted.outcome),("deleted","changed"))
        self.assertEqual(deleted.locations,(impact_trace.Locator("before","r4","删"),))
        witness = row(tr,"二级").witness
        self.assertEqual(witness.temporal_support, "before_only")
        self.assertEqual(witness.edges[0].evidence,(impact_trace.Locator("before","r4","使用者"),))

    def test_gap_is_not_no_dependency_nor_replaced_by_incomplete_edge_path(self):
        for dependencies, expected in ((None,"unknown_dependencies"),
                                        (("禁-丢失对象",),"missing_dependency_fact")):
            before = {"changed": ("v1",()),"gap": ("proof",dependencies), "none": ("n",())}
            after = before | {"changed": ("v2",())}
            c = commit(snap("前",before),snap("后",after))
            full = run(c, ("none","changed"), before)
            self.assertTrue(full.full_recheck)
            self.assertEqual(full.affected,2)
            self.assertEqual(row(full,"none").outcome,"full_recheck")
            self.assertIsNone(row(full,"none").witness)
            self.assertEqual(full.visible_gap, impact_trace.GapWitness(
                expected, impact_trace.Locator("before","前","gap")))
            opaque = run(c, ("none","changed"), ("none","changed"))
            self.assertIsNone(opaque.visible_gap)
            self.assertTrue(opaque.full_recheck)
            self.assertNotIn("gap", [item.object_id for item in opaque.rows])
            self.assertNotIn("禁",payload(opaque))
            self.assertNotIn("禁",payload(full))

    def test_limits_whole_paths_and_stable_order_under_permutations_and_big_unrelated_graph(self):
        old,new = delta_fixture()
        # 改变多路径的输入顺序，不改变实际依赖。单个小响应不随着无关网络增大。
        connections = {"m": ("m",("local-pin",)), "n": ("n",("local-pin",)),
                       "window-far": ("f",("n","m")), "target-tail": ("t",("window-far",))}
        old.update(connections)
        new.update(connections)
        targets = ("window-far","target-tail","separate")
        first = run(commit(snap("a",old),snap("b",new)),targets,old,limit=2,edge_limit=3)
        self.assertEqual(first.affected,2)
        self.assertEqual(first.omitted_targets,1)
        self.assertEqual([r.object_id for r in first.rows],["target-tail","window-far"])
        self.assertEqual(len(first.rows[0].witness.edges),3)
        self.assertEqual(first.rows[0].witness.edges[0].consumer_id,"m")
        self.assertEqual(first.rows[1].basis,"witness_budget_exceeded")
        self.assertIsNone(first.rows[1].witness)
        self.assertTrue(first.witness_truncated)

        rng = random.Random(43)
        def reordered(base):
            noise = {f"big-independent-{i}": ("x",(f"big-independent-{i-1}",) if i else ())
                     for i in range(3_000)}
            items = [(k,(v,tuple(reversed(deps)))) for k,(v,deps) in (base|noise).items()]
            rng.shuffle(items)
            return dict(items)
        a,b = reordered(old), reordered(new)
        replay = commit(snap("a",a),snap("b",b))
        large = run(replay, reversed(targets), reversed(list(a)),limit=2,edge_limit=3)
        self.assertEqual(large,first)
        self.assertNotIn("big-independent", payload(large))
        empty = run(replay,targets,a,limit=0,edge_limit=0)
        self.assertEqual((empty.omitted_targets,empty.affected,empty.rows),(3,2,()))
        cut = run(replay, targets, a, edge_limit=0)
        self.assertTrue(cut.witness_truncated)
        self.assertTrue(all(t.witness is None for t in cut.rows))

    def test_integrity_and_projection_scope_are_caller_supplied_not_event_permissions(self):
        old,new = delta_fixture()
        event,pin,_ = commit(snap("r1",old),snap("r2",new))
        base = dict(trusted_event_sha256=pin, targets=("consumer",), visible_ids=("consumer",),
                    limit=1,edge_limit=0)
        cases = (
            (event,event.before,snap("r2",new | {"local-pin": ("v3",())}),base),
            (event,event.before,snap("r2",new,domain="native"),base),
            (event,snap("r1",old,project="另一工程"),event.after,base),
            (replace(event,operation_id="不同操作"),event.before,event.after,base),
            (event,event.before,event.after,base | {"trusted_event_sha256": "0"*64}),
            (event,event.before,event.after,base | {"targets": ("other-consumer",)}),
            (event,event.before,event.after,base | {"sources": ("local-pin",)}),
            (event,event.before,event.after,base | {"limit": True}),
            (event,event.before,event.after,base | {"edge_limit": -1}),
        )
        for e,a,b,args in cases:
            with self.subTest(args=args), self.assertRaises(ValueError):
                impact_trace.explain(e,a,b,**args)
        c = impact_trace.explain(event,event.before,event.after,**base)
        self.assertEqual(c.affected,1)
        self.assertEqual(c.rows[0].outcome,"dependency_recheck")
        self.assertEqual(c.rows[0].basis,"no_disclosable_witness")
        self.assertFalse(any(x in payload(c) for x in ("permit","authorized","whitelist","local-pin")))
