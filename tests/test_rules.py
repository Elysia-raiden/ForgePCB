from dataclasses import replace
from unittest import TestCase
import json

from forgepcb.events import EngineeringEvent, Fact, Snapshot
from forgepcb.receipts import CheckResult, Finding
from forgepcb.rules import (ExceptionGrant, Fragment, Interval, Rule, Selector, Subject, View,
                            committed, precheck, stage_full)


def view(revision="r1", *, domain="native", mode="boot", subjects=None, inputs=()):
    if subjects is None:
        subjects = (Subject("trace", "signal", ("J.01", "U.3"), (
            Fragment("a", "inner", "top", 30), Fragment("b", "boundary", "top", 70)), 100),)
    facts = tuple(Fact(s.object_id, "observed:" + s.object_id, ()) for s in subjects)
    return View(Snapshot("board", revision, domain, facts + inputs), mode, subjects)


def rule(rule_id="fab", *, interval=Interval(100, None), **kwargs):
    return Rule(rule_id, kwargs.pop("version", "1"), "source:" + rule_id,
                kwargs.pop("selector", Selector(roles=("signal",))),
                kwargs.pop("modes", ("boot",)), kwargs.pop("domain", "native"),
                kwargs.pop("metric", "width"), kwargs.pop("unit", "nm"), interval,
                kwargs.pop("validator", "verify-width"), kwargs.pop("validator_version", "v1"),
                **kwargs)


def grant(grant_id="waiver", **kwargs):
    return ExceptionGrant(grant_id, kwargs.pop("source", "approved:1"), "fab", "1", "r1", "boot",
                          "trace", "inner", "top", kwargs.pop("max_length_nm", 30),
                          Interval(90, None), **kwargs)


def receipt(row, *, rev="r1", verdict="PASS"):
    findings = (Finding(row["rule_id"], (row["object_id"],), row["mode"], "width", "blocking"),)
    return CheckResult(rev, row["check_id"], row["scope"], "COMPLETED", verdict,
                       evidence=("native:readback",) if verdict in ("PASS", "FAIL") else (),
                       findings=findings if verdict == "FAIL" else (),
                       input_hash=row["input_hash"])


class RuleTests(TestCase):
    def test_closed_integer_intersection_and_soft_goal_do_not_hide_conflict(self):
        physical = view()
        fab = rule(require_both=True)
        overlap = rule("signal-integrity", interval=Interval(None, 100))
        soft = rule("visual", interval=Interval(500, 600), hard=False)
        good = precheck(physical, (fab, overlap, soft))
        self.assertEqual(good["status"], "COMPILED")
        self.assertEqual([(r["lower"], r["upper"]) for r in good["intersections"]], [(100, 100)] * 2)
        tighter = replace(overlap, interval=Interval(None, 99))
        bad = precheck(physical, (soft, tighter, fab))
        self.assertEqual(bad["status"], "FAIL")
        self.assertEqual(bad["issues"][0]["lower_sources"][0]["source"], "source:fab")
        self.assertEqual(bad["issues"][0]["upper_sources"][0]["source"], "source:signal-integrity")
        self.assertEqual(bad, precheck(physical, (tighter, fab, soft)))
        self.assertEqual({r["fragment_id"] for r in bad["issues"]}, {"a", "b"})
        self.assertEqual(precheck(physical, (fab,))["issues"][0]["reason"], "incomplete_interval")
        json.dumps(bad, allow_nan=False)

    def test_missing_layer_distinct_from_known_nonmatch_and_location(self):
        top = rule(selector=Selector(objects=("trace",), endpoints=("J.01",), layers=("top",)))
        known = view()
        subject, = known.subjects
        for layer, status, applicability, evidence in (
                (None, "UNKNOWN", "UNDETERMINED", "layer"),
                ("bottom", "FAIL", "NOT_APPLICABLE", "no_match")):
            fragments = tuple(replace(p, layer=layer) for p in subject.fragments)
            candidate = replace(known, subjects=(replace(subject, fragments=fragments),))
            result = precheck(candidate, (top,))
            self.assertEqual(result["status"], status)
            row = result["activations"][0]
            self.assertEqual(row["applicability"], applicability)
            self.assertEqual(row["object_id"], "trace")
            self.assertEqual(row["source"], "source:fab")
            self.assertEqual(row["missing"], ["layer"] if layer is None else [])
            if layer is not None:
                self.assertEqual(result["issues"][0]["reason"], evidence)
        self.assertEqual(precheck(known, (top,))["status"], "COMPILED")
        result = precheck(known, (replace(top, selector=replace(top.selector, objects=("trace", "other"))),))
        self.assertEqual({i["object_id"] for i in result["issues"]}, {"other"})

    def test_region_length_limits_exact_and_do_not_drop_outside_constraints(self):
        physical = view()
        fab = rule()
        independent = rule("other", interval=Interval(95, None))
        modified = precheck(physical, (fab, independent), exceptions=(grant(),))
        self.assertEqual(modified["status"], "COMPILED")
        self.assertEqual([(r["fragment_id"], r["lower"]) for r in modified["intersections"]],
                         [("a", 95), ("b", 100)])
        self.assertEqual(modified["exceptions"][0]["length_nm"], 30)
        past_revision = replace(physical, facts=replace(physical.facts, revision="r2"))
        expired = precheck(past_revision, (fab,), exceptions=(grant(),))
        self.assertEqual(expired["exceptions"][0]["reason"], "stale_or_outside_mode")
        self.assertEqual([r["lower"] for r in expired["intersections"]], [100, 100])
        for exceptions, reason in (((grant(max_length_nm=29),), "exception_length_exceeded"),
                                   ((grant(), grant("second")), "overlapping_exceptions")):
            result = precheck(physical, (fab,), exceptions=exceptions)
            self.assertEqual(result["status"], "FAIL")
            self.assertIn(reason, {i["reason"] for i in result["issues"]})

    def test_cumulative_exception_and_partial_geometry(self):
        physical = view()
        subject, = physical.subjects
        pieces = (Fragment("a1", "inner", "top", 20), Fragment("a2", "inner", "top", 10),
                  Fragment("b", "boundary", "top", 70))
        candidate = replace(physical, subjects=(replace(subject, fragments=pieces),))
        report = precheck(candidate, (rule(),), exceptions=(grant(max_length_nm=25),))
        self.assertEqual(report["exceptions"][0]["length_nm"], 30)
        self.assertEqual(report["issues"][0]["reason"], "exception_length_exceeded")
        cut = replace(physical, subjects=(replace(subject, fragments=pieces[:2]),))
        report = precheck(cut, (rule(),))
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("segment_length_mismatch", {i["reason"] for i in report["issues"]})
        maybe_inner = replace(candidate, subjects=(replace(subject, fragments=(
            *pieces[:2], replace(pieces[-1], region=None))),))
        report = precheck(maybe_inner, (rule(),), exceptions=(grant(),))
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["exceptions"][0]["reason"], "exception_coverage_unknown")
        self.assertEqual([x["lower"] for x in report["intersections"]], [100, 100, 100])

    def test_typed_rules_and_sources_do_not_silently_override(self):
        with self.assertRaises(ValueError):
            Interval(True, None)
        with self.assertRaises(ValueError):
            Interval(1.5, 4)
        with self.assertRaises(ValueError):
            rule(unit="um")
        with self.assertRaises(ValueError):
            precheck(view(), (rule(), rule(unit="mV", rule_id="bad")))
        with self.assertRaises(ValueError):
            precheck(view(), (rule(), rule(version="2")))
        with self.assertRaises(ValueError):
            precheck(view(), (rule(),), exceptions=(replace(grant(), rule_version="2"),))
        with self.assertRaises(ValueError):
            precheck(view(), (rule(),), exceptions=(replace(grant(), interval=Interval(None, 600)),))

    def test_y06_activation_stackup_routing_pour_removal_and_mode(self):
        interface = Subject("port", "interface", ("J.01",), (Fragment("one"),))
        logic = view(domain="logical", subjects=(interface,))
        nominal = rule("planned", metric="impedance", unit="count", domain="logical",
                       selector=Selector(roles=("interface",)), required_inputs=("stackup",),
                       require_match=False)
        route = rule("routed", selector=Selector(roles=("signal",), layers=("top",)),
                     required_inputs=("poured",), require_match=False)
        rules = nominal, route
        start = precheck(logic, rules)
        want = next(r for r in start["activations"] if r["rule_id"] == nominal.rule_id)
        self.assertEqual((want["applicability"], want["execution"], want["missing"]),
                         ("APPLICABLE", "WAITING", ["input:stackup"]))
        stacked = view("r2", domain="logical", subjects=(interface,), inputs=(Fact("stackup", "s1", ()),))
        planning = committed(EngineeringEvent("stack", "set", 1, "user", logic.facts, stacked.facts),
                             logic, stacked, rules)
        self.assertEqual([(r["rule_id"], r["execution"]) for r in planning["reconsider"]],
                         [("planned", "READY")])
        before = view("r3")
        self.assertEqual(precheck(before, rules)["status"], "UNKNOWN")
        after = view("r4", inputs=(Fact("poured", "c1", ()),))
        running = committed(EngineeringEvent("pour", "fill", 2, "routes", before.facts, after.facts),
                            before, after, rules)
        self.assertEqual({r["execution"] for r in running["reconsider"]}, {"READY"})
        deleted = view("r5", subjects=(), inputs=(Fact("poured", "c2", ()),))
        removed = committed(EngineeringEvent("delete", "remove", 3, "edits", after.facts, deleted.facts),
                            after, deleted, rules)
        self.assertEqual({(r["rule_id"], r["object_id"]) for r in removed["withdrawn"]}, {("routed", "trace")})
        sleeping = view("r6", mode="sleep", inputs=(Fact("poured", "c1", ()), Fact("mode", "sleep", ())))
        changed = committed(EngineeringEvent("mode", "switch", 3, "user", after.facts, sleeping.facts),
                              after, sleeping, rules)
        self.assertTrue(changed["withdrawn"])
        self.assertEqual(stage_full(sleeping, rules)["gate"], "NOT_REQUESTED")

    def test_y07_stage_rebuild_detects_omitted_action_and_ignores_irrelevant_jobs(self):
        old, now = view(), view("r2", inputs=(Fact("poured", "c1", ()),))
        wants = (rule(), rule("after-pour", required_inputs=("poured",)))
        rows = stage_full(now, wants)["activations"]
        valid = tuple(receipt(row, rev="r2") for row in rows)
        incomplete = valid[:-1]  # 故意漏发一个检查，并跳过增量入口
        self.assertEqual(stage_full(now, wants, receipts=incomplete)["gaps"][0]["reason"], "missing_receipt")
        old_receipt = receipt(rows[-1], rev="r1")
        self.assertEqual(stage_full(now, wants, receipts=incomplete + (old_receipt,))["gaps"][0]["reason"],
                         "stale_receipt")
        stale_input = replace(valid[-1], input_hash="outdated")
        self.assertEqual(stage_full(now, wants, receipts=incomplete + (stale_input,))["gate"], "BLOCKED")
        for verdict in ("UNKNOWN", "FAIL"):
            report = stage_full(now, wants, receipts=incomplete + (receipt(rows[-1], rev="r2",
                                                                           verdict=verdict),))
            self.assertEqual(report["gate"], "BLOCKED")
            self.assertEqual(report["gaps"][0]["reason"], "receipt_" + verdict.lower())
        duplicate = stage_full(now, wants, receipts=valid + (valid[-1],))
        self.assertEqual(duplicate["gaps"][0]["reason"], "ambiguous_receipt")
        unrelated = CheckResult("r1", "unrelated", "x", "NOT_REQUESTED", "NOT_REQUESTED")
        self.assertEqual(stage_full(now, wants, receipts=valid + (unrelated, old_receipt))["gate"], "READY")
        self.assertEqual(stage_full(old, wants)["gate"], "BLOCKED")

    def test_dependency_fallback_scope_and_exact_event_identity(self):
        prior = view(inputs=(Fact("profile", "d1", ()), Fact("mark", "k1", ())))
        later = view("r2", inputs=(Fact("profile", "d2", ()), Fact("mark", "k1", ())))
        event = EngineeringEvent("change", "op", 1, "profile", prior.facts, later.facts)
        checked = rule(required_inputs=("profile",))
        unaffected = rule("other", required_inputs=("mark",))
        report = committed(event, prior, later, (checked, unaffected))
        self.assertEqual({r["rule_id"] for r in report["reconsider"]}, {"fab"})
        self.assertEqual(precheck(later, (checked, unaffected))["activations"], report["activations"])
        unproven = view("r3", inputs=(Fact("profile", "d2", None), Fact("mark", "k1", ())))
        report = committed(EngineeringEvent("next", "op2", 2, "profile", later.facts, unproven.facts),
                           later, unproven, (checked, unaffected))
        self.assertTrue(report["full_recheck"])
        self.assertEqual({r["rule_id"] for r in report["reconsider"]}, {"other", "fab"})
        self.assertEqual(report["status"], "UNKNOWN")
        with self.assertRaises(ValueError):
            committed(event, prior, unproven, (checked,))

    def test_missing_inputs_do_not_make_an_intersection_complete_or_contradictory(self):
        lower = rule(require_both=True)
        upper = rule("independent", interval=Interval(None, 101), required_inputs=("stackup",))
        result = precheck(view(), (lower, upper))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["issues"], [])
        self.assertFalse(stage_full(view(), (lower, upper))["gate"] == "READY")

    def test_validator_or_rules_revision_change_stales_same_snapshot_receipt(self):
        physical = view()
        original = rule()
        ready_rows = stage_full(physical, (original,))["activations"]
        verified = tuple(receipt(row) for row in ready_rows)
        changed_sets = ((replace(original, validator_version="v2"),),
                        (replace(original, version="2"),),
                        (replace(original, selector=Selector(objects=("trace",))),))
        for changed_rules in changed_sets:
            result = stage_full(physical, changed_rules, receipts=verified)
            self.assertEqual(result["gate"], "BLOCKED")
            self.assertEqual({g["reason"] for g in result["gaps"]}, {"stale_receipt"})
