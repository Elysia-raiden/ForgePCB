"""Fixed-cut RC originals, explicit verifier validity, and genuine Linux negatives."""
from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
import sqlite3
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_current_receipts as current, circuit_spice, rule_inputs
from forgepcb.configuration_verification import dispatch_inputs
from forgepcb.context_ledger import Ledger
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult
from forgepcb.transactions import Workspace

import test_circuit_finding_issuer as real
import test_circuit_issue_scope as fixture


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice required")
class CurrentCircuitReceiptTests(TestCase):
    def start(self):
        instance = real.CircuitFindingIssuerTests()
        self.addCleanup(instance.doCleanups)
        instance.setUp()
        self.real = instance
        self.root = fixture.CASES[0]

    def target(self, pin, case=None):
        state = self.real.workspace.recover(expected=pin)
        case = self.root if case is None else case
        report, rules, _ = dispatch_inputs(state)
        self.assertEqual(report["status"], "PLANNED")
        compiled = rule_inputs.precheck(state["inputs"]["logical"], rules)
        row, = (x for x in compiled["activations"] if x["object_id"] == case)
        return current.ReceiptTarget(
            "logical", row["check_id"], row["validator_version"], row["scope"], compiled["mode"],
            state["task"].generation, row["input_hash"], (case,))

    def read(self, pin, *, target=None, control=None, writer=None, **validity):
        f = self.real
        target = self.target(pin) if target is None else target
        before = {p: p.read_bytes() for p in (f.db, f.ledger_file, f.authority, *f.artifacts.iterdir(), *f.indexes.iterdir())}
        audit = f.ledger.audit()
        ledger = Ledger.__new__(Ledger)
        ledger.budget, ledger._uri = f.ledger.budget, f.ledger_file.as_uri() + "?mode=ro"
        with (closing(sqlite3.connect(f.db.as_uri() + "?mode=ro", uri=True)) as sql,
              patch.object(circuit_spice, "execute", side_effect=AssertionError("reader attempted solve")) as solve,
              patch.object(Ledger, "_reserve", side_effect=AssertionError("reader attempted reserve")) as reserve,
              patch.object(Ledger, "_finish", side_effect=AssertionError("reader attempted settlement")) as finish):
            answer = current.read_current_rc(
                Workspace(sql, f.workspace.origin), ledger, f.artifacts, f.indexes,
                control_path=f.authority if control is None else control,
                expected_origin=f.workspace.origin, expected_pin=pin, target=target, **validity)
            for absent in (solve, reserve, finish):
                absent.assert_not_called()
        if writer is None:
            self.assertEqual({p: p.read_bytes() for p in before}, before)
        else:
            self.assertNotEqual(f.db.read_bytes(), before.pop(f.db))
            self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.assertEqual(f.ledger.audit(), audit)
        self.assertEqual((answer["verdict"], answer["authorizes_dispatch"], answer["authorizes_engineering_release"]),
                         ("UNKNOWN", False, False))
        return answer

    def validity(self, observed, *, now=10, domain="fixture-independent-time",
                 record_changes=None, document_changes=None):
        # Fixture verifier's independent tick convention, never inferred from
        # run elapsed time, archive timestamps, or the issuer's counter.
        cut = observed.cut
        contents = dict(format=current.VALIDITY_FORMAT, origin=cut.origin, workspace_pin=cut.workspace_pin,
                        control_epoch=cut.control_epoch, index_sha256=cut.index_sha256, clock_domain=domain,
                        records=[dict(record_id=observed.record_id, accepted_at=4, valid_from=10,
                                      expires_at=20, no_expiry=False) | (record_changes or {})])
        contents.update(document_changes or {})
        data = canonical(contents).encode()
        exact = sha256(data).hexdigest()
        file = self.real.control / (exact + ".independent-validity-fixture.json")
        file.write_bytes(data)
        return dict(validity_file=file, expected_validity_sha256=exact,
                    clock=current.VerifierClock(domain, now))

    def test_exact_original_scope_requires_external_validity_and_expiry_is_exclusive(self):
        self.start()
        f = self.real
        run = f.scoped_run("exact-raw-failure", f.pin, self.root)
        self.assertEqual(run["state"], "ACCEPTED", run)
        f.publish(f.pin)
        first = self.read(f.pin)
        self.assertEqual((first["state"], first["validity"], first["current_receipts"]),
                         ("HOLD", "UNASSERTED", ()), first)
        raw, = first["observed"]
        path = f.artifacts / (digest(run["job_id"]) + ".json")
        artifact = json.loads(path.read_bytes())
        self.assertEqual(type(raw.result), CheckResult)
        self.assertEqual((raw.job_id, raw.result.verdict, raw.acceptance_order), (run["job_id"], "FAIL", 1))
        self.assertEqual(canonical(asdict(raw.result)), canonical(artifact["queue_receipt"]))
        self.assertNotEqual(raw.result.scope, artifact["evidence"]["solver"]["receipt"]["scope"])
        self.assertNotEqual(raw.result.input_hash, artifact["evidence"]["solver"]["receipt"]["input_hash"])
        self.assertEqual((raw.response_sha256, raw.evidence_sha256, raw.queue_generation),
                         (digest(artifact["queue_receipt"]), sha256(path.read_bytes()).hexdigest(),
                          artifact["evidence"]["claim"]["generation"]))
        self.assertEqual(raw.cut.ledger_checkpoint, f.ledger.audit()["checkpoint"])
        self.assertTrue(raw.result.findings)
        self.assertEqual(self.read(f.pin, control=f.control / "missing.sqlite")["observed"], ())
        other = self.target(f.pin, fixture.CASES[1])
        self.assertEqual(self.read(f.pin, target=other)["reason"], "rc_current_original_unavailable")
        for wrong in (replace(raw.target, mode="wrong"), replace(raw.target, domain="native"),
                      replace(raw.target, task_generation=raw.target.task_generation + 1),
                      replace(raw.target, version="wrong"), replace(raw.target, input_hash="0" * 64)):
            self.assertEqual(self.read(f.pin, target=wrong)["reason"], "rc_target_mismatch")

        for tick, expected in ((9, "rc_validity_not_yet_effective"), (20, "rc_validity_expired"), (21, "rc_validity_expired")):
            invalid = self.read(f.pin, **self.validity(raw, now=tick))
            self.assertEqual((invalid["state"], invalid["reason"], invalid["current_receipts"]), ("HOLD", expected, ()))
        mismatch = "rc_validity_authority_mismatch"
        for kwargs, reason in (
            (self.validity(raw) | {"expected_validity_sha256": None}, "rc_validity_unasserted"),
            (self.validity(raw) | {"expected_validity_sha256": "0" * 64}, mismatch),
            (self.validity(raw) | {"clock": current.VerifierClock("other-time-domain", 10)}, mismatch),
            (self.validity(raw, document_changes={"control_epoch": raw.cut.control_epoch + 1}), mismatch),
            (self.validity(raw, document_changes={"index_sha256": "0" * 64}), mismatch),
            (self.validity(raw, record_changes={"record_id": "0" * 64}), "rc_validity_records_unmatched"),
            (self.validity(raw, record_changes={"expires_at": None}), mismatch),
            (self.validity(raw, record_changes={"accepted_at": 11}), mismatch),
        ):
            result = self.read(f.pin, **kwargs)
            self.assertEqual((result["state"], result["reason"], result["current_receipts"]), ("HOLD", reason, ()))
        for options in (self.validity(raw), self.validity(raw, now=500, record_changes={
                "expires_at": None, "no_expiry": True})):
            result = self.read(f.pin, **options)
            self.assertEqual((result["state"], result["validity"], result["current_receipts"], result["evaluated_at"]),
                             ("VERIFIED_CURRENT", "ASSERTED", (raw,), options["clock"]), result)
        old_cut_grant = self.validity(raw)
        other_run = f.scoped_run("exact-other-scope-same-probe", f.pin, fixture.CASES[1])
        self.assertEqual(other_run["state"], "ACCEPTED", other_run)
        f.publish(f.pin)
        newer_cut = self.read(f.pin, **old_cut_grant)
        self.assertEqual((newer_cut["state"], newer_cut["reason"], newer_cut["current_receipts"]),
                         ("HOLD", "rc_validity_authority_mismatch", ()))
        same, = newer_cut["observed"]
        different, = self.read(f.pin, target=other)["observed"]
        self.assertEqual((same.record_id, same.result, same.acceptance_order),
                         (raw.record_id, raw.result, raw.acceptance_order))
        self.assertNotEqual(same.cut.index_sha256, raw.cut.index_sha256)
        self.assertNotEqual(different.record_id, raw.record_id)
        self.assertEqual((same.result.findings[0].rule, same.result.findings[0].cause),
                         (different.result.findings[0].rule, different.result.findings[0].cause))
        path.rename(path.with_suffix(".missing"))
        self.assertEqual(self.read(f.pin)["observed"], ())

    def test_cut_authority_origin_must_match_even_when_control_row_and_pin_do(self):
        self.start()
        f = self.real
        f.scoped_run("a04-current-origin", f.pin, self.root)
        f.publish(f.pin)
        sample, = self.read(f.pin)["observed"]
        grant = self.validity(sample)
        self.assertEqual(self.read(f.pin, **grant)["state"], "VERIFIED_CURRENT")
        try:
            with closing(sqlite3.connect(f.authority)) as db, db:
                origin, wire = db.execute("SELECT origin, witness FROM control").fetchone()
                self.assertEqual(origin, f.workspace.origin)
                doc = json.loads(wire)
                self.assertNotEqual(doc["origin"], "0" * 64)
                db.execute("UPDATE control SET witness=?", (canonical(doc | {"origin": "0" * 64}),))
            result = self.read(f.pin, **grant)
            self.assertEqual((result["state"], result["reason"], result["observed"], result["current_receipts"]),
                             ("HOLD", "rc_history_cut_mismatch", (), ()))
        finally:
            with closing(sqlite3.connect(f.authority)) as db, db:
                db.execute("UPDATE control SET witness=?", (wire,))
        self.assertEqual(self.read(f.pin, **grant)["state"], "VERIFIED_CURRENT")

    def test_validity_hardlinked_to_control_or_index_is_not_an_independent_role(self):
        self.start()
        f = self.real
        f.scoped_run("a04-current-hardlink", f.pin, self.root)
        replica = f.publish(f.pin)
        sample, = self.read(f.pin)["observed"]
        grant = self.validity(sample)
        for source in (f.authority, replica):
            with self.subTest(source=source.name):
                alias = f.root / (source.name + ".validity-alias")
                os.link(source, alias)
                self.assertTrue(alias.samefile(source))
                result = self.read(f.pin, **(grant | {"validity_file": alias}))
                self.assertEqual((result["state"], result["reason"], result["current_receipts"]),
                                 ("HOLD", "rc_validity_path_alias", ()))
        self.assertEqual(self.read(f.pin, **grant)["state"], "VERIFIED_CURRENT")

    def test_validity_symlink_is_refused_even_for_exact_original_bytes(self):
        self.start()
        f = self.real
        f.scoped_run("a04-current-symlink", f.pin, self.root)
        f.publish(f.pin)
        sample, = self.read(f.pin)["observed"]
        grant = self.validity(sample)
        alias = f.root / "validity-symbolic-alias"
        try:
            alias.symlink_to(grant["validity_file"])
        except OSError:
            if os.name != "nt":
                raise
            self.skipTest("Windows file symlink creation unavailable")
        self.assertEqual(alias.read_bytes(), grant["validity_file"].read_bytes())
        result = self.read(f.pin, **(grant | {"validity_file": alias}))
        self.assertEqual((result["state"], result["reason"], result["current_receipts"]),
                         ("HOLD", "rc_validity_path_alias", ()))
        self.assertEqual(self.read(f.pin, **grant)["state"], "VERIFIED_CURRENT")

    def test_real_required_input_root_passes_and_wrong_root_lists_hold(self):
        real_rule = fixture.Rule

        def explicit_stackup(*args, **kwargs):
            rule = real_rule(*args, **kwargs)
            if rule.validator == "circuit.early_sim":
                return replace(rule, required_inputs=("stackup",))
            return rule

        # Register a real independent catalog before Workspace confirmation.
        with patch.object(fixture, "Rule", side_effect=explicit_stackup):
            self.start()
        f = self.real
        base = self.target(f.pin)
        expected = (self.root, "stackup")
        actual, = (job.request.binding.roots for job in f.fixture.runner.service.jobs
                   if job.request.binding.scope == base.scope)
        self.assertEqual(actual, expected)
        target = replace(base, roots=expected)
        state = f.workspace.recover(expected=f.pin)
        with self.subTest(boundary="exact admission target"):
            self.assertTrue(current._match_target(state, target))

        run = f.scoped_run("real-approved-stackup-root", f.pin, self.root)
        self.assertEqual(run["state"], "ACCEPTED", run)
        original_file = f.artifacts / (digest(run["job_id"]) + ".json")
        original = json.loads(original_file.read_bytes())
        self.assertIn("stackup", original["evidence"]["claim"]["facts"])
        f.publish(f.pin)
        answer = self.read(f.pin, target=target)
        self.assertEqual((answer["state"], answer["validity"]), ("HOLD", "UNASSERTED"), answer)
        original, = answer["observed"]
        self.assertEqual((original.job_id, original.target.roots, original.result.verdict),
                         (run["job_id"], expected, "FAIL"))
        permitted = self.read(f.pin, target=target, **self.validity(original))
        self.assertEqual((permitted["state"], permitted["current_receipts"]), ("VERIFIED_CURRENT", (original,)))

        for outcome, roots in (
            ("omitted", (self.root,)), ("wrong", (self.root, "declared-wrong-root")),
            ("extra", (*expected, "title")), ("permuted", expected[::-1]), ("duplicated", (*expected, "stackup")),
        ):
            with self.subTest(roots=outcome):
                mismatch = self.read(f.pin, target=replace(target, roots=roots), **self.validity(original))
                self.assertEqual((mismatch["state"], mismatch["reason"], mismatch["observed"],
                                  mismatch["current_receipts"]), ("HOLD", "rc_target_mismatch", (), ()))
        self.assertEqual(f.ledger.audit()["calls"], 1)

    def test_real_accepted_unknown_with_original_is_not_discarded_or_promoted(self):
        with patch.object(fixture, "LIMIT_MV", 20):
            self.start()
        f = self.real
        run = f.scoped_run("exact-raw-unknown", f.pin, self.root)
        self.assertEqual(run["state"], "ACCEPTED", run)
        f.publish(f.pin)
        observed, = self.read(f.pin)["observed"]
        actual = observed.result
        self.assertEqual((actual.verdict, actual.gap, actual.findings),
                         ("UNKNOWN", "case_failed_without_rule_violation", ()))
        permitted = self.read(f.pin, **self.validity(observed))
        self.assertEqual((permitted["state"], permitted["current_receipts"][0].result), ("VERIFIED_CURRENT", actual))

    def test_real_late_and_older_accepted_receipt_never_become_current(self):
        self.start()
        f = self.real
        accepted = f.scoped_run("fixed-old-pass-or-fail", f.pin, self.root)
        self.assertEqual(accepted["state"], "ACCEPTED", accepted)
        f.publish(f.pin)
        before, = self.read(f.pin)["observed"]
        intermediate, _ = f.repair("rc-provisional", 2, prior=f.pin)
        newer = {}
        execute = circuit_spice.execute

        def real_late(*args, **kwargs):
            answer = execute(*args, **kwargs)
            self.assertEqual(answer["receipt"].verdict, "PASS")
            newer["pin"], _ = f.repair("rc-newer", 1, prior=intermediate)
            return answer

        with patch.object(circuit_spice, "execute", side_effect=real_late):
            late = f.scoped_run("rc-actual-late", intermediate, self.root)
        self.assertEqual(late["state"], "stale_binding", late)
        f.publish(newer["pin"])
        read = self.read(newer["pin"], **self.validity(before))
        self.assertEqual((read["state"], read["reason"], read["observed"], read["current_receipts"]),
                         ("HOLD", "rc_current_original_unavailable", (), ()))
        fresh = f.scoped_run("rc-real-current-pass", newer["pin"], self.root)
        self.assertEqual(fresh["state"], "ACCEPTED", fresh)
        f.publish(newer["pin"])
        observed, = self.read(newer["pin"])["observed"]
        allowed = self.read(newer["pin"], **self.validity(observed))
        proof, = allowed["current_receipts"]
        self.assertEqual((allowed["state"], proof.job_id, proof.result.verdict, proof.acceptance_order),
                         ("VERIFIED_CURRENT", fresh["job_id"], "PASS", 3))
        self.assertNotIn(proof.job_id, (accepted["job_id"], late["job_id"]))

    def test_current_workspace_cut_moves_after_original_read(self):
        self.start()
        f = self.real
        run = f.scoped_run("cut-race-real-original", f.pin, self.root)
        self.assertEqual(run["state"], "ACCEPTED", run)
        f.publish(f.pin)
        old, = self.read(f.pin)["observed"]
        moved = {}
        observations = current._observations

        def read_then_real_move(*args, **kwargs):
            result = observations(*args, **kwargs)
            moved["pin"], _ = f.repair("rc-cut-moved", 1, prior=f.pin)
            return result

        with patch.object(current, "_observations", side_effect=read_then_real_move):
            result = self.read(f.pin, writer=moved, **self.validity(old))
        self.assertEqual((result["state"], result["reason"], result["observed"], result["current_receipts"]),
                         ("HOLD", "rc_history_cut_moved", (), ()), result)
        self.assertNotEqual(moved["pin"], f.pin)
