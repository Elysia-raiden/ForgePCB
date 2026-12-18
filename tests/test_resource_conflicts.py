"""公开合成 pinmux 库；实际 resources.solve 是分配结果的唯一来源。"""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import resource_conflicts as conflicts, resources
from forgepcb.project import digest
from forgepcb.source_checks import Source


def inputs():
    lib = dict(device="synthetic", package="toy", supply_mv=[3000, 3600],
               source=dict(url="https://example.invalid/pinout", revision="1",
                           pinout="loc:table", sha256="0" * 64),
               pads={"01": ["fixed"], "20": ["PB6", "PB3"], "2": ["uartR"], "3": ["i2cC"],
                     "4": ["uart2T"], "5": ["uart2R"], "6": ["i2c2D"], "7": ["i2c2C"], "8": ["debug"]},
               functions={
                   "UART1": {"TX": ["PB6", 1, "out"], "RX": ["uartR", 1, "in"]},
                   "UART2": {"TX": ["uart2T", 2, "out"], "RX": ["uart2R", 2, "in"]},
                   "UART_FIXED": {"TX": ["fixed", 2, "out"], "RX": ["uart2R", 2, "in"]},
                   "I2C1": {"SDA": ["PB3", 1, "od"], "SCL": ["i2cC", 1, "od"]},
                   "I2C2": {"SDA": ["i2c2D", 2, "od"], "SCL": ["i2c2C", 2, "od"]},
                   "DEBUG": {"SWDIO": ["debug", 0, "turnaround"]},
               })
    spec = dict(device="synthetic", package="toy", supply_mv=3300, fixed={"01": "STRAP"},
                ports=dict(
                    console=dict(instances=["UART1"], signals={"TX": "UTX", "RX": "URX"},
                                 peer={"TX": "in", "RX": "out"}),
                    sensor=dict(instances=["I2C1"], signals={"SDA": "DATA", "SCL": "CLOCK"},
                                peer={"SDA": "od", "SCL": "od"}),
                    debug=dict(instances=["DEBUG"], signals={"SWDIO": "DEBUG"}, peer={"SWDIO": "turnaround"}),
                ),
                modes={"reset": ["debug"], "run": ["console", "sensor", "debug"]},
                pullups={"DATA": 4700, "CLOCK": 4700})
    return spec, lib


def authentic_locks(spec, console="UART1", sensor="I2C1"):
    return (
        conflicts.PortLock("console", console, digest(spec),
                           Source("board-lock", "board-v4", "1" * 64), "serial/uart"),
        conflicts.PortLock("sensor", sensor, digest(spec),
                           Source("module-lock", "module-v2", "2" * 64), "peripheral/i2c"),
    )


def reverse_keys(obj):
    return ({key: reverse_keys(child) for key, child in reversed(tuple(obj.items()))}
            if type(obj) is dict else obj)


class ResourceConflictTests(TestCase):
    def setUp(self):
        self.spec, self.lib = inputs()
        self.uart, self.sensor = authentic_locks(self.spec)

    def analyze(self, **kwargs):
        return conflicts.analyze(self.spec, self.lib, **(dict(locks=(self.uart, self.sensor)) | kwargs))

    def test_two_real_forced_instances_share_a_physical_pad_with_independent_locations(self):
        baseline = resources.solve(self.spec, self.lib)
        result = self.analyze()
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["baseline"], baseline)
        (row,) = result["conflicts"]
        self.assertEqual(row["pad"], "20")
        self.assertIn(row["solver_witness"], baseline["rejected"])
        a, b = row["sides"]
        self.assertEqual((a["port"], a["instance"], a["role"], a["gpio"], a["net"]),
                         ("console", "UART1", "TX", "PB6", "UTX"))
        self.assertEqual((b["port"], b["instance"], b["role"], b["gpio"], b["net"]),
                         ("sensor", "I2C1", "SDA", "PB3", "DATA"))
        for side, origin, revision, locator, function in (
                (a, "1", "board-v4", "serial/uart", "/functions/UART1/TX"),
                (b, "2", "module-v2", "peripheral/i2c", "/functions/I2C1/SDA")):
            self.assertEqual(side["lock_evidence"]["locator"], locator)
            self.assertEqual(side["lock_evidence"]["source"]["sha256"], origin * 64)
            self.assertEqual(side["lock_evidence"]["source"]["revision"], revision)
            self.assertEqual(side["pin_evidence"], {
                "source": self.lib["source"], "library_sha256": baseline["library"],
                "mux_locator": function, "pad_locator": "/pads/20",
            })
        self.assertEqual(result["alternatives_status"], "NOT_REQUESTED")

    def test_dictionary_order_and_evidence_order_do_not_change_result(self):
        options = (conflicts.AllowedChange(self.uart, "UART2"), conflicts.AllowedChange(self.sensor, "I2C2"))
        before = self.analyze(allowed=options)
        after = conflicts.analyze(reverse_keys(self.spec), reverse_keys(self.lib),
                                  locks=(self.sensor, self.uart), allowed=options[::-1])
        self.assertEqual(before, after)

    def test_hypothetical_adjustments_are_only_single_explicit_changes_via_the_real_solver(self):
        original, library_copy = deepcopy(self.spec), deepcopy(self.lib)
        movable = (conflicts.AllowedChange(self.uart, "UART_FIXED"), conflicts.AllowedChange(self.uart, "UART2"))
        with patch.object(resources, "solve", wraps=resources.solve) as runs:
            result = self.analyze(allowed=movable, budget=12)
            self.assertEqual(runs.call_count, 3)
        self.assertEqual((self.spec, self.lib), (original, library_copy))
        for call in runs.call_args_list[1:]:
            spec = call.args[0]
            self.assertEqual({key: spec[key] for key in spec if key != "ports"},
                             {key: original[key] for key in original if key != "ports"})
            self.assertEqual(spec["ports"]["sensor"], original["ports"]["sensor"])
            self.assertEqual(spec["ports"]["debug"], original["ports"]["debug"])
            self.assertEqual({k:v for k,v in spec["ports"]["console"].items() if k != "instances"},
                             {k:v for k,v in original["ports"]["console"].items() if k != "instances"})
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["alternatives_status"], "COMPLETE")
        good, no = result["alternatives"]
        self.assertEqual((good["status"], good["proposed"], no["status"], no["proposed"]),
                         ("PASS", "UART2", "FAIL", "UART_FIXED"))
        good_assign = good["report"]["assignments"]
        self.assertEqual({name: row["instance"] for name, row in good_assign.items()},
                         {"console": "UART2", "debug": "DEBUG", "sensor": "I2C1"})
        self.assertEqual(good["report"]["requirements"], good["requirements"])
        self.assertIn("01", {row["resource"] for row in no["report"]["rejected"]})
        allowed_i2c = self.analyze(allowed=(conflicts.AllowedChange(self.sensor, "I2C2"),))
        (candidate,) = allowed_i2c["alternatives"]
        self.assertEqual(candidate["report"]["assignments"]["console"]["instance"], "UART1")
        self.assertEqual(candidate["report"]["assignments"]["sensor"]["instance"], "I2C2")

    def test_no_conflict_uses_native_assignment_and_does_not_run_what_ifs(self):
        self.spec["ports"]["sensor"]["instances"] = ["I2C2"]
        uart, i2c = authentic_locks(self.spec, sensor="I2C2")
        allowed = conflicts.AllowedChange(uart, "UART2")
        with patch.object(resources, "solve", wraps=resources.solve) as runs:
            result = self.analyze(locks=(uart, i2c), allowed=(allowed,))
            self.assertEqual(runs.call_count, 1)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["conflicts"], ())
        self.assertEqual(result["alternatives"], ())
        self.assertEqual(result["baseline"]["firmware"]["status"], "UNKNOWN")

    def test_missing_copied_or_conflicting_source_does_not_assert_a_dual_lock(self):
        lineages = ((self.uart,), (self.uart, replace(self.sensor, source=self.uart.source)),
                    (self.uart, replace(self.sensor, source=Source("same-bytes", "r5", "1"*64))),
                    (self.uart, replace(self.sensor, requirements_sha256="3"*64)),
                    (self.uart, replace(self.sensor, instance="I2C2")))
        for locks, reason in zip(lineages, ("missing_lock_evidence", "lock_sources_not_independent",
                                          "lock_sources_not_independent", "lock_binding_mismatch",
                                          "lock_binding_mismatch")):
            with self.subTest(reason=reason):
                with patch.object(resources, "solve", wraps=resources.solve) as runs:
                    result = self.analyze(locks=locks)
                    runs.assert_not_called()
                self.assertEqual((result["status"], result["reason"], result["conflicts"]), ("UNKNOWN", reason, ()))
        with self.assertRaisesRegex(ValueError, "未绑定"):
            self.analyze(allowed=(conflicts.AllowedChange(replace(self.uart, locator="elsewhere"), "UART2"),))

    def test_exhausted_baseline_or_candidate_is_unknown_never_no_solution(self):
        candidate = conflicts.AllowedChange(self.sensor, "I2C2")
        for budget in (0, 2):
            with self.subTest(budget=budget):
                result = self.analyze(budget=budget, allowed=(candidate,))
                self.assertEqual((result["status"], result["reason"], result["baseline"], result["conflicts"]),
                                 ("UNKNOWN", "search_budget", None, ()))
        later = self.analyze(budget=4, allowed=(candidate,))
        self.assertEqual((later["status"], later["alternatives_status"]), ("FAIL", "UNKNOWN"))
        self.assertEqual(later["alternatives"][0]["reason"], "search_budget")
        self.assertTrue(later["budget"]["exhausted"])
        self.assertEqual(later["budget"]["completed_attempts"], 3)
        complete = self.analyze(budget=6, allowed=(candidate,))
        self.assertEqual(complete["alternatives"][0]["status"], "PASS")
        self.assertEqual(complete["budget"]["completed_attempts"], 6)

    def test_first_trial_exhaustion_consumes_remainder_and_never_calls_second_trial(self):
        del self.spec["ports"]["debug"]
        self.spec["modes"] = {"run": ["console", "sensor"]}
        self.uart, self.sensor = authentic_locks(self.spec)
        candidates = (conflicts.AllowedChange(self.uart, "UART2"), conflicts.AllowedChange(self.sensor, "I2C2"))
        real_solve = resources.solve
        trace = []

        def observe_calls(spec, lib, *, budget):
            try:
                observed = real_solve(spec, lib, budget=budget)
            except RuntimeError:
                trace.append((budget, None, "BUDGET"))
                raise
            trace.append((budget, observed["attempts"], observed["status"]))
            return observed

        with patch.object(resources, "solve", side_effect=observe_calls):
            result = self.analyze(allowed=candidates, budget=3)
        self.assertEqual(trace, [(3, 2, "FAIL"), (1, None, "BUDGET")])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["conflicts"][0]["pad"], "20")
        self.assertEqual(result["alternatives_status"], "UNKNOWN")
        first, second = result["alternatives"]
        self.assertEqual((first["port"], first["status"], first["reason"]), ("console", "UNKNOWN", "search_budget"))
        self.assertEqual((second["port"], second["status"], second["reason"]),
                         ("sensor", "UNKNOWN", "not_evaluated_budget"))
        self.assertNotIn("report", first)
        self.assertNotIn("report", second)
        self.assertEqual(result["budget"], {
            "limit": 3, "completed_attempts": 2, "accounted_attempt_budget": 3, "exhausted": True})

    def test_fixed_pad_rejection_does_not_authorize_invented_second_side_or_alternative(self):
        self.spec["fixed"]["20"] = "hard_reservation"
        self.uart, self.sensor = authentic_locks(self.spec)
        proposal = conflicts.AllowedChange(self.uart, "UART2")
        with patch.object(resources, "solve", wraps=resources.solve) as runs:
            report = self.analyze(allowed=(proposal,))
            self.assertEqual(runs.call_count, 1)
        self.assertEqual((report["status"], report["reason"], report["alternatives"]),
                         ("UNKNOWN", "dual_lock_conflict_not_observed", ()))
        self.assertEqual(report["conflicts"], ())
        self.assertIn("hard_reservation", {row["first"] for row in report["baseline"]["rejected"]})
        self.assertEqual(self.spec["fixed"]["20"], "hard_reservation")

    def test_unseen_or_unrelated_rejection_is_not_labeled_a_dual_lock(self):
        self.spec["ports"]["console"]["peer"]["TX"] = "out"
        self.uart, self.sensor = authentic_locks(self.spec)
        result = self.analyze()
        self.assertEqual((result["status"], result["baseline"]["status"], result["conflicts"]),
                         ("UNKNOWN", "FAIL", ()))
        self.assertEqual(result["reason"], "dual_lock_conflict_not_observed")
        self.assertIn("double_drive", {row["code"] for row in result["baseline"]["rejected"]})
        self.spec["ports"]["console"]["peer"]["TX"] = "in"
        self.uart, self.sensor = authentic_locks(self.spec)
        result = self.analyze(allowed=(conflicts.AllowedChange(self.uart, "UNREGISTERED"),))
        self.assertEqual(result["alternatives_status"], "UNKNOWN")
        self.assertEqual(result["alternatives"][0]["reason"], "instance_not_in_library")
