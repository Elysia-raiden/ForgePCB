"""B06：用真实 B01/B03 和原求解器进行公开合成取舍，不访问 EDA。"""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary as b, boundary_questions as bq, configuration_compare as cc, resource_conflicts as rc, resources
from forgepcb.project import digest
from forgepcb.source_checks import Source
from test_resource_conflicts import authentic_locks, inputs, reverse_keys


_PROJECT = "controller-prototype"
_REVISION = "reviewed-v6"


def fact(group, key, value, *, state="confirmed", modes=("run", "reset")):
    return b.Fact(group, key, value, state, "synthetic:controller-authority", "owner", modes,
                  "design-change", "before-comparison")


def limits(*more):
    return b.Boundary(_PROJECT, _REVISION, (
        fact("protection", "exposure:J1", "internal"),
        fact("mechanical", "envelope:place-X", "confirmed fit"),
        *more,
    ))


def requests(mode):
    scope = b.ActionScope(_PROJECT, _REVISION, mode)
    return (bq.ActionRequest("port-J1", b.ReviewInterface(scope, "J1")),
            bq.ActionRequest("footprint", b.ComparePackage(
                scope, "place-X", b.ProcessCandidate("ordinary", "synthetic:known-footprint", (), ()))))


def authority(spec, lib, *, actions=None, cases=()):
    ref = lib["source"]
    return cc.ComparisonAuthority(_PROJECT, _REVISION, digest(lib),
                                  Source(ref["url"], ref["revision"], ref["sha256"]),
                                  deepcopy(spec), digest(spec), authentic_locks(
                                      spec, sensor=spec["ports"]["sensor"]["instances"][0]),
                                  (*requests("run"), *requests("reset")) if actions is None else actions, cases)


def register(spec, trusted, *, extra=()):
    # Test-only independent evidence issuer. B06 receives these records; it cannot make or replace them.
    signature = digest(spec)
    locks = tuple(rc.PortLock(lock.port, lock.instance, signature, lock.source, lock.locator)
                  for lock in trusted.user_locks)
    return cc.CaseEvidence(signature, locks, extra)


def compare(specs, lib, trusted, *, budget=100, policy=None):
    return cc.compare(limits() if policy is None else policy, lib, specs, authority=trusted, budget=budget)


def modes(result):
    return {row["mode"]: row for row in result["boundary_by_mode"]}


class ConfigurationCompareTests(TestCase):
    def setUp(self):
        self.spec, self.library = inputs()
        self.spec["ports"]["sensor"]["instances"] = ["I2C2"]
        self.trusted = authority(self.spec, self.library)

    def test_user_model_and_mixed_same_facts_use_real_b01_and_b03_without_selection(self):
        proposals = (cc.Candidate("my-configuration", "USER", self.spec),
                     cc.Candidate("model-proposal", "MODEL", reverse_keys(self.spec)),
                     cc.Candidate("joint-option", "MIXED", deepcopy(self.spec)))
        reference, library_before = deepcopy(self.spec), deepcopy(self.library)
        with (patch.object(rc, "analyze", wraps=rc.analyze) as conflict,
              patch.object(resources, "solve", wraps=resources.solve) as solve,
              patch.object(bq, "project", wraps=bq.project) as project,
              patch.object(b, "preflight", wraps=b.preflight) as preflight):
            result = compare(proposals, self.library, self.trusted)
        self.assertEqual((conflict.call_count, solve.call_count, project.call_count, preflight.call_count),
                         (3, 3, 6, 12))
        rows = result["candidates"]
        self.assertEqual([row["candidate_id"] for row in rows], [p.candidate_id for p in proposals])
        no_label = lambda row: {k: v for k, v in row.items() if k not in ("candidate_id", "author")}
        self.assertTrue(all(no_label(r) == no_label(rows[0]) for r in rows))
        self.assertEqual(rows[0]["status"], "FEASIBLE_IN_SCOPE")
        self.assertFalse(result["authorizes_execution"])
        self.assertFalse(result["authorizes_lock_change"])
        self.assertEqual((self.spec, self.library), (reference, library_before))
        self.assertEqual({m: report["status"] for m, report in modes(rows[0]).items()},
                         {"run": "COMPARABLE", "reset": "COMPARABLE"})
        observed = rows[0]["resource"]["analysis"]["baseline"]
        self.assertEqual(observed["assignments"]["sensor"]["instance"], "I2C2")
        self.assertEqual(observed["modes"]["reset"]["sensor"], "high_z_required")
        self.assertEqual(observed["modes"]["run"]["sensor"], "I2C2")
        self.assertEqual(observed["firmware"]["status"], "UNKNOWN")

    def test_lock_change_cannot_become_a_compare_candidate_even_if_label_or_binding_is_present(self):
        changed_instance = deepcopy(self.spec)
        changed_instance["ports"]["console"]["instances"] = ["UART2"]
        changed_peer = deepcopy(self.spec)
        changed_peer["ports"]["console"]["signals"]["TX"] = "different_peer_net"
        changed_mode = deepcopy(self.spec)
        changed_mode["modes"]["reset"].append("console")
        loosened = deepcopy(self.spec)
        del loosened["fixed"]["01"]
        bad = (changed_instance, changed_peer, changed_mode, loosened)
        auth = replace(self.trusted, cases=tuple(register(item, self.trusted) for item in bad))
        proposed = tuple(cc.Candidate(str(n), "USER", item) for n, item in enumerate(bad))
        with patch.object(rc, "analyze", wraps=rc.analyze) as dispatch:
            evaluated = compare(proposed, self.library, auth)
        dispatch.assert_not_called()
        rows = evaluated["candidates"]
        self.assertEqual({row["status"] for row in rows}, {"BLOCKED"})
        self.assertEqual([row["resource"]["lock_changes"][0]["reason"] for row in rows],
                         ["locked_instance_changed", "locked_interface_changed", "locked_modes_changed",
                          "fixed_pad_changed"])
        self.assertEqual(auth.user_locks, self.trusted.user_locks)

    def test_distinct_proposal_cannot_rewrap_reference_lock_or_swap_library_sources(self):
        variant = deepcopy(self.spec)
        variant["port_priority"] = ["debug", "console", "sensor"]
        proposal = (cc.Candidate("variant", "MODEL", variant),)
        registered = register(variant, self.trusted)
        counterfeit = replace(registered, locks=(replace(registered.locks[0], locator="unrelated-proof"),
                                                 registered.locks[1]))
        wrong_library = deepcopy(self.library)
        wrong_library["source"]["revision"] = "not-approved"
        with patch.object(resources, "solve", wraps=resources.solve) as solve:
            missing = compare(proposal, self.library, self.trusted)["candidates"][0]
            wrong_binding = compare(proposal, self.library, replace(self.trusted, cases=(counterfeit,)))["candidates"][0]
            changed_library = compare(proposal, wrong_library, replace(self.trusted, cases=(registered,)))
            solve.assert_not_called()
        self.assertEqual(missing["resource"]["reason"], "candidate_lock_binding_unverified")
        self.assertEqual(wrong_binding["resource"]["reason"], "candidate_lock_binding_unverified")
        self.assertEqual(changed_library["candidates"][0]["resource"]["reason"], "library_source_unverified")
        self.assertFalse(changed_library["library_binding_verified"])
        self.assertTrue(all(row["status"] == "COMPARABLE" for row in missing["boundary_by_mode"]))
        genuine = compare(proposal, self.library, replace(self.trusted, cases=(registered,)))["candidates"][0]
        self.assertEqual(genuine["status"], "FEASIBLE_IN_SCOPE")
        self.assertEqual(genuine["resource"]["analysis"]["baseline"]["execution"]["port_priority"],
                         ["debug", "console", "sensor"])

    def test_locked_pad_contending_in_disjoint_modes_is_not_automatically_reused(self):
        spec, library = inputs()
        spec["modes"] = {"run": ["console", "debug"], "reset": ["sensor", "debug"]}
        # Existing solver makes one allocation, not independently proven temporal sharing.
        result, = compare((cc.Candidate("separate-mode-request", "MIXED", spec),),
                          library, authority(spec, library))["candidates"]
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["resource"]["reason"], "locked_pad_contention")
        proof, = result["resource"]["analysis"]["conflicts"]
        self.assertEqual(proof["pad"], "20")
        self.assertEqual({part["port"] for part in proof["sides"]}, {"sensor", "console"})
        self.assertEqual(result["resource"]["analysis"]["alternatives"], ())
        self.assertEqual({m: row["status"] for m, row in modes(result).items()},
                         {"run": "COMPARABLE", "reset": "COMPARABLE"})

    def test_same_resource_can_continue_by_action_but_distinct_mode_needs_boundary_answers(self):
        policy = b.Boundary(_PROJECT, _REVISION, (
            fact("protection", "exposure:J1", "internal", modes=("run",)),
            fact("protection", "exposure:J1", "external", modes=("reset",)),
            fact("mechanical", "envelope:place-X", "confirmed fit"),
        ))
        result, = compare((cc.Candidate("fixture", "USER", self.spec),), self.library, self.trusted,
                          policy=policy)["candidates"]
        self.assertEqual(result["resource"]["status"], "PASS")
        self.assertEqual(result["status"], "PENDING_CONFIRMATION")
        check = modes(result)
        self.assertEqual(check["run"]["explanation"]["can_continue"], ("footprint", "port-J1"))
        self.assertEqual(check["run"]["explanation"]["questions"], ())
        self.assertEqual(check["reset"]["explanation"]["can_continue"], ("footprint",))
        self.assertEqual({question["dependency"] for question in check["reset"]["explanation"]["questions"]},
                         {("protection", "responsibility:J1:external"), ("electrical", "grounding:J1:external"),
                          ("electrical", "signal:J1:external")})

    def test_scope_without_common_boundary_or_solver_budget_stays_unknown(self):
        variant = deepcopy(self.spec)
        variant["modes"]["maintenance"] = ["debug"]
        auth = replace(self.trusted, cases=(register(variant, self.trusted),))
        evaluated, = compare((cc.Candidate("mode-proposal", "MODEL", variant),), self.library,
                             auth)["candidates"]
        self.assertEqual(evaluated["resource"]["status"], "PASS")
        self.assertEqual(evaluated["status"], "UNKNOWN")
        self.assertEqual(modes(evaluated)["maintenance"]["reason"], "required_boundary_actions_missing")
        self.assertIsNone(modes(evaluated)["maintenance"]["explanation"])
        no_budget, = compare((cc.Candidate("no-budget", "USER", self.spec),), self.library,
                             self.trusted, budget=0)["candidates"]
        self.assertEqual(no_budget["status"], "UNKNOWN")
        self.assertEqual(no_budget["resource"]["reason"], "search_budget")
        self.assertEqual({row["status"] for row in no_budget["boundary_by_mode"]}, {"COMPARABLE"})

    def test_authorized_extra_boundary_proof_is_not_lost_if_solver_exhausted(self):
        scope = b.ActionScope(_PROJECT, _REVISION, "run")
        drill = b.ProcessDrill("D1", b.DrillSpan.THROUGH, True, True, False)
        # This normalized evidence is supplied by the trusted controller, not by the candidate.
        extra = bq.ActionRequest("via-test", b.ComparePackage(
            scope, "place-X", b.ProcessCandidate("dense", "synthetic:distinct-package", (drill,), ())))
        verify = replace(self.trusted, cases=(register(self.spec, self.trusted, extra=(extra,)),))
        reject = limits(fact("manufacturing", "process:via_in_pad", "forbidden"))
        candidate = (cc.Candidate("zero-attempts", "MODEL", self.spec),)
        report, = compare(candidate, self.library, verify, budget=0, policy=reject)["candidates"]
        self.assertEqual(report["resource"]["status"], "UNKNOWN")
        self.assertEqual(report["status"], "BLOCKED")
        self.assertEqual(modes(report)["run"]["status"], "REJECT")
        self.assertEqual(modes(report)["run"]["explanation"]["can_continue"], ("footprint", "port-J1"))
        denied = next(a for a in modes(report)["run"]["explanation"]["actions"] if a["action_id"] == "via-test")
        self.assertEqual(denied["blockers"][0]["dependency"], ("manufacturing", "process:via_in_pad"))

    def test_cross_version_boundary_or_forged_reference_never_uses_another_authority(self):
        proposal = (cc.Candidate("candidate", "MODEL", self.spec),)
        bad_scope = replace(limits(), revision="different")
        with patch.object(rc, "analyze", wraps=rc.analyze) as analyze:
            with self.assertRaises(ValueError):
                compare(proposal, self.library, self.trusted, policy=bad_scope)
            reference = deepcopy(self.trusted.reference_requirements)
            reference["ports"]["console"]["instances"] = ["UART2"]
            with self.assertRaisesRegex(ValueError, "参考需求"):
                compare(proposal, self.library, replace(self.trusted, reference_requirements=reference))
            wrong_action = bq.ActionRequest("wrong-revision", b.ReviewInterface(
                b.ActionScope(_PROJECT, "different", "run"), "J1"))
            cases = (register(self.spec, self.trusted, extra=(wrong_action,)),)
            with self.assertRaisesRegex(ValueError, "版本工况"):
                compare(proposal, self.library, replace(self.trusted, cases=cases))
            analyze.assert_not_called()
