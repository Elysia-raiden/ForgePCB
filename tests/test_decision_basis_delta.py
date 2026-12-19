"""Public synthetic manuals, current grants, and independent archived decision."""
from copy import deepcopy
from dataclasses import asdict, replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import decision_basis_delta as delta, decision_revisit, knowledge, resource_recheck, resources
from forgepcb.source_checks import Source
from test_resource_conflicts import authentic_locks, inputs, reverse_keys
from test_resource_recheck import _ROLES, bundle


CONTEXT = knowledge.Context("project-A", "r2", "machine-lock-review", "run", "P2", "synthetic", "FIT")
PRIOR = replace(CONTEXT, revision="r1")
CANDIDATE = delta.Candidate("candidate-A", "incarnation-5")
READER = "reader-A"
TIME = 40
SUBJECT = "registered decision slot"
PAD20 = delta.Contention("20", (("console", "UART1", "TX"), ("sensor", "I2C1", "SDA")))


def compatible(*, scope=CONTEXT.scope):
    def fix(lib):
        lib["functions"]["I2C1"]["SDA"] = ["i2c2D", 1, "od"]

    expected = tuple(row for row in _ROLES if row[:2] != ("I2C1", "SDA")) + (
        ("I2C1", "SDA", "6", "i2c2D", 1, "od"),)
    return bundle("r2", scope=scope, actual=fix, declared=expected)


def renamed_alias():
    def rename(lib):
        lib["pads"]["20"] = ["PB6", "PB3alternate"]
        lib["functions"]["I2C1"]["SDA"][0] = "PB3alternate"

    expected = tuple(row if row[:2] != ("I2C1", "SDA") else
                     ("I2C1", "SDA", "20", "PB3alternate", 1, "od") for row in _ROLES)
    observed = bundle("r2", scope=CONTEXT.scope, actual=rename)
    assertion = replace(observed.pinout.assertion, pads=tuple(
        (pad, aliases) if pad != "20" else (pad, ("PB3alternate", "PB6"))
        for pad, aliases in observed.pinout.assertion.pads))
    functions = replace(observed.functions.assertion, pads=assertion.pads, functions=expected)
    return replace(observed, pinout=replace(observed.pinout, assertion=assertion, reviewed_hash=assertion.fingerprint),
                   functions=replace(observed.functions, assertion=functions, reviewed_hash=functions.fingerprint))


class DecisionBasisDeltaTests(TestCase):
    def setUp(self):
        self.spec, _ = inputs()
        self.locks = authentic_locks(self.spec)
        self.old = bundle("r1", scope=PRIOR.scope)
        self.new = compatible()
        self.record = knowledge.Record(
            "old-private-choice", SUBJECT, PRIOR,
            Source("independent private archive", "notebook-r1", "c" * 64), "private location 38",
            knowledge.Decision("rejected", "archive prose is not parsed", "retention prose", "revisit prose"), True)
        self.historical_basis = delta.HistoricalBasis(self.authorization(self.old, PRIOR), SUBJECT,
                                                      self.record.fingerprint, PAD20)
        self.history = delta.History(decision_revisit.RecordAt(self.record.fingerprint, self.record),
                                     knowledge.Evidence(self.record.source, self.record.locator, 30, 80, False),
                                     self.old)
        self.history_access = knowledge.Access(READER, CONTEXT, (self.record.fingerprint,), 36, 50)
        self.current_access = self.authorization(self.new, CONTEXT)

    def authorization(self, library, context, **kw):
        return delta.ResourceAccess(**(dict(candidate=CANDIDATE, context=context, principal=READER, granted_at=35,
                                            expires_at=50, lock_sha256=resource_recheck.lock_digest(self.spec,
                                                                                                    self.locks),
                                            library_sha256=resource_recheck.library_digest(library)) | kw))

    def review(self, **kw):
        return delta.review(**(dict(candidate=CANDIDATE, context=CONTEXT, principal=READER, now=TIME,
                                    spec=self.spec, locks=self.locks, current=self.new,
                                    current_access=self.current_access, budget=24, history=self.history,
                                    historical_basis=self.historical_basis, history_access=self.history_access) | kw))

    def test_actual_authorized_archived_rejection_can_be_revisited_after_verified_change(self):
        original = deepcopy((self.spec, self.old, self.new, self.history))
        with (patch.object(decision_revisit, "revisit", wraps=decision_revisit.revisit) as history,
              patch.object(resource_recheck, "recheck", wraps=resource_recheck.recheck) as scan,
              patch.object(resources, "solve", wraps=resources.solve) as solve):
            result = self.review()
        self.assertEqual(result, delta.Report(delta.Current("ASSIGNMENT_FOUND"), "PRIOR_CONTENTION_CLEARED"))
        history.assert_called_once()
        self.assertEqual(history.call_args.kwargs["records"], (self.history.record,))
        self.assertEqual([(c.args[1].revision, c.args[2].revision) for c in scan.call_args_list],
                         [("r2", "r2"), ("r1", "r1")])
        self.assertEqual([c.args[1]["source"]["revision"] for c in solve.call_args_list],
                         ["r2", "r2", "r1", "r1"])
        for call in scan.call_args_list:
            self.assertEqual(call.kwargs["locks"], self.locks)
            self.assertNotIn("allowed", call.kwargs)
        self.assertEqual(original, (self.spec, self.old, self.new, self.history))
        self.assertEqual(set(asdict(result)), {"current", "revision_reason"})
        for private in (self.record.id, self.record.fingerprint, self.record.locator, self.record.source.reference,
                        self.record.value.reason, self.current_access.library_sha256):
            self.assertNotIn(private, json.dumps(asdict(result)))

    def test_same_physical_conflict_persists_with_or_without_independently_reviewed_alias_rename(self):
        for new in (bundle("r2", scope=CONTEXT.scope), renamed_alias()):
            with self.subTest(new=new.library["pads"]["20"]):
                result = self.review(current=new, current_access=self.authorization(new, CONTEXT))
                self.assertEqual(result, delta.Report(delta.Current("CONFLICT_CONFIRMED", (PAD20,)),
                                                      "PRIOR_CONTENTION_PERSISTS"))
                self.assertNotIn("PB3alternate", json.dumps(asdict(result)))

    def test_different_confirmed_current_contention_never_implies_release(self):
        def swap(lib):
            row = lib["functions"]["I2C1"]
            row["SDA"], row["SCL"] = row["SCL"], row["SDA"]

        expected = tuple(row for row in _ROLES if row[0] != "I2C1") + (
            ("I2C1", "SCL", "20", "PB3", 1, "od"), ("I2C1", "SDA", "3", "i2cC", 1, "od"))
        new = bundle("r2", scope=CONTEXT.scope, actual=swap, declared=expected)
        found = self.review(current=new, current_access=self.authorization(new, CONTEXT))
        current = delta.Contention("20", (("console", "UART1", "TX"), ("sensor", "I2C1", "SCL")))
        self.assertEqual(found, delta.Report(delta.Current("CONFLICT_CONFIRMED", (current,)),
                                             "DIFFERENT_CURRENT_CONTENTION"))

    def test_denied_and_absent_history_cannot_change_current_positive_or_hard_negative(self):
        conflict = bundle("r2", scope=CONTEXT.scope)
        redacted = replace(self.record, id="hidden extra record", locator="hidden other location",
                           context=replace(PRIOR, revision="hidden historical revision"),
                           value=knowledge.Decision("retained", "other private prose", "r", "c"))
        changed_body = replace(self.history, record=decision_revisit.RecordAt(redacted.fingerprint, redacted),
                               library=replace(self.old, scope="hidden historical resource scope"))
        original_fingerprint = knowledge.Record.fingerprint.fget

        def no_read(record):
            self.assertNotIn(id(record), (id(self.record), id(redacted)))
            return original_fingerprint(record)

        for new, status in ((self.new, "ASSIGNMENT_FOUND"), (conflict, "CONFLICT_CONFIRMED")):
            authority = self.authorization(new, CONTEXT)
            settings = dict(current=new, current_access=authority)
            empty = self.review(**settings, history=None)
            self.assertEqual(empty.current.status, status)
            self.assertIsNone(empty.revision_reason)
            cases = (None, replace(self.history_access, record_hashes=("0" * 64,)),
                     replace(self.history_access, expires_at=TIME),
                     replace(self.history_access, principal="other reader"),
                     replace(self.history_access, context=PRIOR))
            with (patch.object(knowledge.Record, "fingerprint", property(no_read)),
                  patch.object(decision_revisit, "revisit", wraps=decision_revisit.revisit) as reminders):
                for token in cases:
                    self.assertEqual(self.review(**settings, history_access=token), empty)
                    self.assertEqual(self.review(**settings, history=changed_body, history_access=token), empty)
                reminders.assert_not_called()
            expired_proof = replace(self.history.proof, expires_at=TIME)
            withdrawn_proof = replace(self.history.proof, withdrawn=True)
            for proof in (None, expired_proof, withdrawn_proof):
                self.assertEqual(self.review(**settings, history=replace(self.history, proof=proof)), empty)

    def test_mismatched_current_outer_scope_revision_hash_or_candidate_never_enters_readers(self):
        expected = delta.Report(delta.Current("UNKNOWN"))
        for settings in (
            dict(current=replace(self.new, scope="hidden scope")),
            dict(current=replace(self.new, revision="hidden version")),
            dict(current=renamed_alias()),
            dict(current_access=replace(self.current_access, expires_at=TIME)),
            dict(candidate=replace(CANDIDATE, incarnation="new incarnation")),
            dict(context=replace(CONTEXT, project="other project")),
            dict(context=replace(CONTEXT, scenario="reset")),
            dict(spec={**self.spec, "supply_mv": 3301}),
            dict(locks=(replace(self.locks[0], locator="independent other lock"), self.locks[1])),
        ):
            with (self.subTest(input=tuple(settings)), patch.object(
                    resource_recheck, "recheck", wraps=resource_recheck.recheck) as actual,
                  patch.object(decision_revisit, "revisit", wraps=decision_revisit.revisit) as reader):
                self.assertEqual(self.review(**settings), expected)
                actual.assert_not_called()
                reader.assert_not_called()
        # Even an explicitly pinned scenario cannot be represented by this
        # two-lock result if both locked ports are not actually active there.
        reset = replace(CONTEXT, scenario="reset")
        self.assertEqual(self.review(context=reset, current_access=self.authorization(self.new, reset)), expected)
        different_model = replace(CONTEXT, model="synthetic-other-suffix")
        self.assertEqual(self.review(context=different_model, current_access=self.authorization(
            self.new, different_model)), expected)

    def test_old_record_or_reason_not_proven_cannot_turn_current_assignment_into_a_historical_release(self):
        no_history = self.review(history=None)
        cases = (
            dict(historical_basis=replace(self.historical_basis, subject="lookalike")),
            dict(historical_basis=replace(self.historical_basis, resources=replace(
                self.historical_basis.resources, candidate=replace(CANDIDATE, incarnation="earlier reuse")))),
            dict(historical_basis=replace(self.historical_basis, resources=replace(
                self.historical_basis.resources, context=replace(PRIOR, scenario="reset")))),
            dict(historical_basis=replace(self.historical_basis, resources=replace(
                self.historical_basis.resources, context=replace(PRIOR, project="different project")))),
            dict(history=replace(self.history, record=replace(self.history.record, record=replace(
                self.record, value=replace(self.record.value, reason="unregistered altered decision"))))),
        )
        for case in cases:
            self.assertEqual(self.review(**case), no_history)
        unknown_basis = (
            dict(historical_basis=replace(self.historical_basis, contention=replace(PAD20, pad="01"))),
            dict(historical_basis=replace(self.historical_basis, resources=replace(
                self.historical_basis.resources, lock_sha256="e" * 64))),
            dict(history=replace(self.history, library=None)),
            dict(history=replace(self.history, library=replace(self.old, functions=None))),
        )
        for case in unknown_basis:
            self.assertEqual(self.review(**case), delta.Report(no_history.current, "HISTORICAL_CONTENTION_UNVERIFIED"))

    def test_private_other_record_does_not_substitute_and_retained_is_not_a_rejection(self):
        unrelated = replace(self.record, id="other private record")
        unknown = self.review(history=None)
        access = replace(self.history_access, record_hashes=(self.record.fingerprint, unrelated.fingerprint))
        case = replace(self.history, record=decision_revisit.RecordAt(unrelated.fingerprint, unrelated),
                       proof=knowledge.Evidence(unrelated.source, unrelated.locator, 30, 80, False))
        with patch.object(decision_revisit, "revisit", wraps=decision_revisit.revisit) as reader:
            self.assertEqual(self.review(history=case, history_access=access), unknown)
            reader.assert_not_called()
        retained = replace(self.record, value=replace(self.record.value, state="retained"))
        exact = replace(self.history, record=decision_revisit.RecordAt(retained.fingerprint, retained))
        basis = replace(self.historical_basis, decision_sha256=retained.fingerprint)
        self.assertEqual(self.review(history=exact, historical_basis=basis, history_access=replace(
            self.history_access, record_hashes=(retained.fingerprint,))), unknown)

    def test_current_incomplete_function_proof_does_not_claim_clearance_and_keeps_proven_conflicts(self):
        for functions in (None, replace(self.new.functions, withdrawn=True)):
            current = replace(self.new, functions=functions)
            result = self.review(current=current, current_access=self.authorization(current, CONTEXT))
            self.assertEqual(result, delta.Report(delta.Current("UNKNOWN"), "CURRENT_ASSIGNMENT_UNVERIFIED"))
        partial = bundle("r2", scope=CONTEXT.scope, complete=False,
                         declared=(("UART1", "TX", "20", "PB6", 1, "out"), ("I2C1", "SDA", "20", "PB3", 1, "od")))
        result = self.review(current=partial, current_access=self.authorization(partial, CONTEXT))
        self.assertEqual(result, delta.Report(delta.Current("CONFLICT_CONFIRMED", (PAD20,)),
                                              "PRIOR_CONTENTION_PERSISTS"))

    def test_only_remaining_real_search_budget_may_be_spent_without_poisoning_current(self):
        current = bundle("r2", scope=CONTEXT.scope)
        with patch.object(resource_recheck, "recheck", wraps=resource_recheck.recheck) as actual:
            result = self.review(current=current, current_access=self.authorization(current, CONTEXT), budget=3)
        actual.assert_called_once()
        self.assertEqual(result, delta.Report(delta.Current("CONFLICT_CONFIRMED", (PAD20,)),
                                              "HISTORICAL_CONTENTION_UNVERIFIED"))
        self.assertEqual(self.review(budget=0).current, delta.Current("UNKNOWN"))
        self.assertEqual(self.review(budget=24, spec=reverse_keys(self.spec), locks=self.locks[::-1],
                                     current=replace(self.new, library=reverse_keys(self.new.library)),
                                     history=replace(self.history, library=replace(
                                         self.old, library=reverse_keys(self.old.library)))), self.review())
