"""X01/X03 independent synthetic manuals, original lock sources, and actual solver."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import pin_review_delta, resource_conflicts, resource_recheck as recheck, resources, source_checks
from test_resource_conflicts import authentic_locks, inputs, reverse_keys


# Independent expected pin and mux records; none are computed from the library.
_PADS = (("01", ("fixed",)), ("1", ("sense_spare",)), ("20", ("PB3", "PB6")),
         ("2", ("uartR",)), ("3", ("i2cC",)), ("4", ("uart2T",)), ("5", ("uart2R",)),
         ("6", ("i2c2D",)), ("7", ("i2c2C",)), ("8", ("debug",)))
_ROLES = (
    ("UART1", "TX", "20", "PB6", 1, "out"), ("UART1", "RX", "2", "uartR", 1, "in"),
    ("UART2", "TX", "4", "uart2T", 2, "out"), ("UART2", "RX", "5", "uart2R", 2, "in"),
    ("UART_FIXED", "TX", "01", "fixed", 2, "out"), ("UART_FIXED", "RX", "5", "uart2R", 2, "in"),
    ("I2C1", "SDA", "20", "PB3", 1, "od"), ("I2C1", "SCL", "3", "i2cC", 1, "od"),
    ("I2C2", "SDA", "6", "i2c2D", 2, "od"), ("I2C2", "SCL", "7", "i2c2C", 2, "od"),
    ("DEBUG", "SWDIO", "8", "debug", 0, "turnaround"),
)
_ORIGINALS = {
    "r1": b"public synthetic manual A: pads and functions, photo and independent transcription",
    "r2": b"public synthetic manual B: pads and functions, photo and independent transcription",
}


def bundle(revision, *, scope=None, declared=_ROLES, complete=True, actual=None):
    scope = scope or f"machine-input-{revision}"
    raw = _ORIGINALS[revision]
    src = source_checks.Source(f"https://example.invalid/manual-{revision}", revision,
                               sha256(raw).hexdigest())
    _, library = inputs()
    library["pads"]["1"] = ["sense_spare"]
    library["source"] = dict(url=src.reference, revision=src.revision, sha256=src.sha256,
                             pinout="public:pad-and-function-table")
    if actual is not None:
        actual(library)
    pins = source_checks.LibraryAssertion(src, revision, scope, "independent-pin-edition", "public:pad-and-function-table",
                                          (f"independent-pin-transcript-{revision}",),
                                          "synthetic", "toy", _PADS, (), True)
    functions = source_checks.LibraryAssertion(src, revision, scope, "independent-mux-edition",
                                               "public:pad-and-function-table",
                                               (f"independent-mux-transcript-{revision}",),
                                               "synthetic", "toy", _PADS, declared, complete)
    return pin_review_delta.LibraryVersion(
        revision, scope, library,
        source_checks.LibraryPinoutReview(raw, pins, pins.fingerprint, "import-v1",
                                           (f"separate-library-import-{revision}",), False),
        source_checks.LibraryReview(raw, functions, functions.fingerprint, "import-v1",
                                    (f"separate-library-import-{revision}",), False))


def auth(spec, locks, allowed, before, after):
    return recheck.Authority(recheck.lock_digest(spec, locks, allowed), recheck.library_digest(before),
                             recheck.library_digest(after))


class ResourceRecheckTests(TestCase):
    def setUp(self):
        self.spec, _ = inputs()
        self.locks = authentic_locks(self.spec)
        self.choices = (resource_conflicts.AllowedChange(self.locks[0], "UART2"),)
        self.before = bundle("r1")
        self.after = bundle("r2")

    def compare(self, *, before=None, after=None, locks=None, allowed=None, budget=24, authority=None):
        before = self.before if before is None else before
        after = self.after if after is None else after
        locks = self.locks if locks is None else locks
        allowed = self.choices if allowed is None else allowed
        authority = auth(self.spec, locks, allowed, before, after) if authority is None else authority
        return recheck.recheck(self.spec, before, after, locks=locks, allowed=allowed,
                               authority=authority, budget=budget)

    def test_two_versions_actual_explain_and_analyze_keep_two_original_locks(self):
        saved = deepcopy((self.spec, self.before, self.after))
        with (patch.object(pin_review_delta, "explain", wraps=pin_review_delta.explain) as verify,
              patch.object(resource_conflicts, "analyze", wraps=resource_conflicts.analyze) as analyze,
              patch.object(resources, "solve", wraps=resources.solve) as solve):
            result = self.compare()
        verify.assert_called_once()
        self.assertEqual(analyze.call_count, 2)
        self.assertEqual(solve.call_count, 4)
        self.assertEqual((self.spec, self.before, self.after), saved)
        for side, case, call in zip(("before", "after"), (self.before, self.after), analyze.call_args_list):
            self.assertEqual(call.args[1], case.library)
            self.assertEqual(call.kwargs["locks"], self.locks)
            report = result[side]
            self.assertEqual((report["revision"], report["scope"], report["status"], report["reason"]),
                             (case.revision, case.scope, "FAIL", "independently_supported_locked_pad_contention"))
            row, = report["conflicts"]
            self.assertEqual(row["pad"], "20")
            self.assertEqual([(r["port"], r["role"], r["gpio"]) for r in row["sides"]],
                             [("console", "TX", "PB6"), ("sensor", "SDA", "PB3")])
            self.assertEqual({s["lock_evidence"]["source"]["sha256"] for s in row["sides"]}, {"1" * 64, "2" * 64})
            option, = report["alternatives"]
            self.assertEqual((option["status"], option["report"]["assignments"]["console"]["instance"],
                              option["report"]["assignments"]["sensor"]["instance"]), ("PASS", "UART2", "I2C1"))
            self.assertEqual(report["unverified_conflicts"], 0)
            self.assertNotIn(_ORIGINALS[case.revision].decode(), json.dumps(report))
        self.assertEqual(result["library_delta"]["pinout"]["observed_changes"], ())
        self.assertEqual(result["library_delta"]["functions"]["observed_changes"], ())
        self.assertEqual(result["budget"]["completed_attempts"], 12)
        self.assertEqual(result["budget"]["accounted_attempt_budget"], 12)

    def test_unchanged_pads_changed_unrelated_mux_preserve_only_confirmed_conflict(self):
        changed = bundle("r2", actual=lambda lib: lib["functions"]["UART2"]["TX"].__setitem__(1, 3))
        with patch.object(resource_conflicts, "analyze", wraps=resource_conflicts.analyze) as analyze:
            result = self.compare(after=changed)
        self.assertEqual(analyze.call_args_list[1].kwargs["allowed"], ())
        self.assertEqual(result["library_delta"]["pinout"]["observed_changes"], ())
        self.assertEqual(result["library_delta"]["functions"]["current"]["verdict"], "FAIL")
        after = result["after"]
        self.assertEqual((after["status"], after["conflicts"][0]["pad"], after["alternatives_status"]),
                         ("FAIL", "20", "UNKNOWN"))
        self.assertEqual(after["alternatives"], ())
        self.assertEqual(result["before"]["alternatives"][0]["status"], "PASS")

    def test_unapproved_sda_scl_swap_is_not_rehabilitated_by_same_pads_or_solver(self):
        def swap(lib):
            mux = lib["functions"]["I2C1"]
            mux["SDA"], mux["SCL"] = mux["SCL"], mux["SDA"]

        changed = bundle("r2", actual=swap)
        result = self.compare(after=changed)
        new = result["after"]
        self.assertEqual(result["before"]["status"], "FAIL")
        self.assertEqual((new["status"], new["reason"], new["solver_observation"]["status"]),
                         ("UNKNOWN", "locked_collision_evidence_incomplete", "FAIL"))
        self.assertEqual((new["conflicts"], new["unverified_conflicts"], new["alternatives"]), ((), 1, ()))
        compared = result["library_delta"]["functions"]["observed_changes"]
        self.assertEqual({x["field"] for x in compared}, {"mux:I2C1.SDA", "mux:I2C1.SCL"})
        self.assertEqual(result["library_delta"]["pinout"]["observed_changes"], ())

        separate_review = tuple(r for r in _ROLES if r[0] != "I2C1") + (
            ("I2C1", "SCL", "20", "PB3", 1, "od"), ("I2C1", "SDA", "3", "i2cC", 1, "od"))
        trusted = self.compare(after=bundle("r2", actual=swap, declared=separate_review))["after"]
        self.assertEqual(trusted["status"], "FAIL")
        sensor, = [s for s in trusted["conflicts"][0]["sides"] if s["port"] == "sensor"]
        self.assertEqual((sensor["role"], sensor["net"]), ("SCL", "CLOCK"))

    def test_withdrawn_missing_and_wrong_scope_function_proof_do_not_inherit_pass(self):
        variants = (
            (replace(self.after, functions=None), "independent_assertion_missing"),
            (replace(self.after, functions=replace(self.after.functions, withdrawn=True)),
             "independent_source_withdrawn"),
            (replace(self.after, scope="other-candidate-scope"), "review_scope_mismatch"),
            (replace(self.after, functions=self.before.functions), "review_revision_mismatch"),
        )
        for after, reason in variants:
            with self.subTest(reason=reason), patch.object(
                    resource_conflicts, "analyze", wraps=resource_conflicts.analyze) as actual:
                result = self.compare(after=after)
                actual.assert_called_once()   # missing current proof neither spends nor poisons before
                self.assertEqual(result["before"]["conflicts"][0]["pad"], "20")
                self.assertEqual((result["after"]["status"], result["after"]["solver_observation"],
                                  result["after"]["alternatives"]), ("UNKNOWN", None, ()))
                self.assertIn(reason, result["after"]["evidence"]["functions"]["binding_gaps"])

    def test_partial_review_preserves_pair_only_with_both_role_assertions(self):
        locked_roles = (("UART1", "TX", "20", "PB6", 1, "out"),
                        ("I2C1", "SDA", "20", "PB3", 1, "od"))
        for fields, state in ((locked_roles, "FAIL"), (locked_roles[:1], "UNKNOWN")):
            with self.subTest(roles=len(fields)):
                after = bundle("r2", declared=fields, complete=False)
                result = self.compare(after=after)["after"]
                self.assertEqual(result["evidence"]["functions"]["verdict"], "UNKNOWN")
                self.assertEqual(result["status"], state)
                self.assertEqual((result["alternatives_status"], result["alternatives"]), ("UNKNOWN", ()))
                self.assertEqual(len(result["conflicts"]), 1 if state == "FAIL" else 0)

    def test_physical_aliases_and_exact_zero_prefixed_pad_identity_in_real_alternative(self):
        def change(lib):
            lib["functions"]["UART2"]["TX"] = ["sense_spare", 2, "out"]

        expected = tuple(r for r in _ROLES if r[:2] != ("UART2", "TX")) + (
            ("UART2", "TX", "1", "sense_spare", 2, "out"),)
        after = bundle("r2", actual=change, declared=expected)
        result = self.compare(after=after)
        self.assertIn("01", self.spec["fixed"])
        self.assertNotIn("1", self.spec["fixed"])
        contenders = result["after"]["conflicts"][0]["sides"]
        self.assertEqual({c["gpio"] for c in contenders}, {"PB3", "PB6"})
        chosen = result["after"]["alternatives"][0]["report"]["assignments"]["console"]["signals"]["TX"]
        self.assertEqual((result["after"]["alternatives"][0]["status"], chosen["pad"]), ("PASS", "1"))
        self.assertEqual(result["library_delta"]["pinout"]["observed_changes"], ())

    def test_one_shared_budget_does_not_backfill_returned_attempt_counts(self):
        # Exactly two forced instances; the successful alternative also takes two visits.
        self.spec["ports"].pop("debug")
        self.spec["modes"] = {"run": ["console", "sensor"]}
        self.locks = authentic_locks(self.spec)
        self.choices = (resource_conflicts.AllowedChange(self.locks[0], "UART2"),)
        actual = resources.solve
        observed = []

        def traced(spec, lib, budget):
            observed.append((lib["source"]["revision"], budget))
            return actual(spec, lib, budget=budget)

        with patch.object(resources, "solve", side_effect=traced):
            bounded = self.compare(budget=3)
        self.assertEqual(observed, [("r1", 3), ("r1", 1)])
        self.assertEqual((bounded["before"]["status"], bounded["after"]["status"],
                          bounded["after"]["reason"]), ("FAIL", "UNKNOWN", "not_evaluated_budget"))
        self.assertEqual(bounded["before"]["conflicts"][0]["pad"], "20")
        self.assertEqual(bounded["before"]["alternatives"][0]["reason"], "search_budget")
        self.assertEqual(bounded["budget"], dict(limit=3, completed_attempts=2, accounted_attempt_budget=3,
                                                exhausted=True))
        both = self.compare(budget=4, allowed=())
        self.assertEqual((both["before"]["status"], both["after"]["status"]), ("FAIL", "FAIL"))
        self.assertEqual(both["budget"]["completed_attempts"], 4)
        self.assertEqual(both["budget"]["accounted_attempt_budget"], 4)
        self.assertFalse(both["budget"]["exhausted"])

    def test_compatible_direct_assignment_does_not_run_alternatives_and_loses_pass_without_proof(self):
        self.spec["ports"]["sensor"]["instances"] = ["I2C2"]
        self.locks = authentic_locks(self.spec, sensor="I2C2")
        self.choices = (resource_conflicts.AllowedChange(self.locks[0], "UART2"),)
        with patch.object(resources, "solve", wraps=resources.solve) as solve:
            result = self.compare()
        self.assertEqual(solve.call_count, 2)
        self.assertEqual([result[s]["status"] for s in ("before", "after")], ["PASS", "PASS"])
        self.assertEqual(result["after"]["alternatives"], ())
        self.assertEqual(self.compare(after=replace(self.after, functions=None))["after"]["status"], "UNKNOWN")

    def test_reordered_keys_and_lock_options_are_semantically_identical(self):
        second = resource_conflicts.AllowedChange(self.locks[1], "I2C2")
        allowed = (*self.choices, second)
        authority = auth(self.spec, self.locks, allowed, self.before, self.after)
        first = self.compare(allowed=allowed, budget=30, authority=authority)
        result = recheck.recheck(reverse_keys(self.spec),
                                 replace(self.before, library=reverse_keys(self.before.library)),
                                 replace(self.after, library=reverse_keys(self.after.library)),
                                 locks=self.locks[::-1], allowed=allowed[::-1], authority=authority, budget=30)
        self.assertEqual(first, result)

    def test_exact_anchors_refuse_unapproved_scope_or_choice_without_losing_valid_side(self):
        bound = auth(self.spec, self.locks, self.choices, self.before, self.after)
        unbound = bundle("r2", scope="not-authorized-scope")
        with patch.object(resource_conflicts, "analyze", wraps=resource_conflicts.analyze) as calls:
            result = self.compare(after=unbound, authority=bound)
        calls.assert_called_once()
        self.assertEqual(result["after"]["reason"], "library_scope_unverified")
        self.assertIsNone(result["library_delta"])
        self.assertEqual(result["before"]["status"], "FAIL")

        changed = (resource_conflicts.AllowedChange(self.locks[0], "UART_FIXED"),)
        with patch.object(pin_review_delta, "explain") as read:
            result = self.compare(allowed=changed, authority=bound)
        read.assert_not_called()
        self.assertEqual(result["before"]["reason"], "lock_scope_unverified")
        self.assertEqual(result["budget"]["completed_attempts"], 0)

    def test_unaccepted_library_identity_never_changes_either_projected_report(self):
        authority = auth(self.spec, self.locks, self.choices, self.before, self.after)
        both = self.compare(authority=authority)
        for denied, verified in (("before", "after"), ("after", "before")):
            original = getattr(self, denied)
            kept = getattr(self, verified)
            # If the other side is rejected, the only accepted side receives
            # the full allowance, even when it was originally evaluated second.
            expected = resource_conflicts.analyze(self.spec, kept.library, locks=self.locks,
                                                  allowed=self.choices, budget=24)
            outputs = []
            for label, hide in (("hidden-name-one", False), ("hidden-name-two", True)):
                with self.subTest(denied=denied, label=label):
                    changed = deepcopy(original.library)
                    changed["source"]["revision"] = label
                    if hide:
                        changed["functions"]["I2C1"]["SDA"][0] = "unknown-native-pad"
                    untrusted = replace(original, revision=label + "-revision", scope=label + "-scope",
                                        library=changed)
                    with (patch.object(pin_review_delta, "explain", wraps=pin_review_delta.explain) as confirm,
                          patch.object(resource_conflicts, "analyze", wraps=resource_conflicts.analyze) as solve):
                        report = self.compare(authority=authority, **{denied: untrusted})
                    confirm.assert_called_once_with(kept, kept)
                    solve.assert_called_once()
                    self.assertEqual(solve.call_args.args[1], kept.library)
                    self.assertEqual(solve.call_args.kwargs["locks"], self.locks)
                    self.assertIsNone(report["library_delta"])
                    self.assertEqual(report[denied], dict(
                        status="UNKNOWN", reason="library_scope_unverified", solver_observation=None,
                        conflicts=(), alternatives=(), alternatives_status="UNKNOWN", evidence=None))
                    self.assertEqual(report[verified]["revision"], kept.revision)
                    self.assertEqual(report[verified]["scope"], kept.scope)
                    self.assertEqual(report[verified]["conflicts"], both[verified]["conflicts"])
                    self.assertEqual(report[verified]["alternatives"], expected["alternatives"])
                    self.assertEqual(report["budget"], expected["budget"])
                    self.assertNotIn(label, json.dumps(report))
                    outputs.append(report)
            self.assertEqual(len(outputs), 2)
            self.assertEqual(outputs[0], outputs[1])

    def test_neither_scope_accepted_spends_nothing_or_echoes_any_identity(self):
        authority = auth(self.spec, self.locks, self.choices, self.before, self.after)
        reports = []
        for change in ("hidden-a", "hidden-b"):
            before = replace(self.before, revision=change + "-prev", scope=change + "-old")
            after = replace(self.after, revision=change + "-new", scope=change + "-other")
            with (patch.object(pin_review_delta, "explain", wraps=pin_review_delta.explain) as confirm,
                  patch.object(resources, "solve", wraps=resources.solve) as solve):
                report = self.compare(before=before, after=after, budget=0, authority=authority)
            confirm.assert_not_called()
            solve.assert_not_called()
            self.assertEqual(report["before"], report["after"])
            self.assertEqual(report["before"]["reason"], "library_scope_unverified")
            self.assertNotIn("revision", report["before"])
            self.assertNotIn("scope", report["before"])
            self.assertNotIn(change, json.dumps(report))
            self.assertIsNone(report["library_delta"])
            self.assertEqual(report["budget"], dict(limit=0, completed_attempts=0, accounted_attempt_budget=0,
                                                     exhausted=False))
            reports.append(report)
        self.assertEqual(reports[0], reports[1])

    def test_budget_exhaustion_is_not_scope_rejection_and_retains_accepted_identity(self):
        authority = auth(self.spec, self.locks, self.choices, self.before, self.after)
        for denied, verified in (("before", "after"), ("after", "before")):
            kept = getattr(self, verified)
            untrusted = replace(getattr(self, denied), scope="untrusted-budget-neighbor")
            with patch.object(resources, "solve", wraps=resources.solve) as solve:
                report = self.compare(budget=0, authority=authority, **{denied: untrusted})
            solve.assert_not_called()
            self.assertEqual((report[verified]["reason"], report[verified]["revision"], report[verified]["scope"]),
                             ("not_evaluated_budget", kept.revision, kept.scope))
            self.assertEqual(report[denied]["reason"], "library_scope_unverified")
            self.assertNotIn("scope", report[denied])
            self.assertEqual(report["budget"], dict(limit=0, completed_attempts=0, accounted_attempt_budget=0,
                                                     exhausted=True))
