"""Real resource/lock entry points, independently declared synthetic windows."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import sys
from unittest import TestCase

from forgepcb import mode_lock_matrix as matrix, resource_conflicts, resources
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from test_resource_conflicts import authentic_locks, inputs, reverse_keys


POINT = matrix.Subject("isolated-board", "native-r7", "accepted-input-draft", "pinmux")
SOURCE = Source("local:reviewed-transition-chart", "r3", "9" * 64)


def declaration(name, phase, modes, relation="COEXIST", *, subject=POINT, source=SOURCE, withdrawn=False):
    return matrix.Declaration(subject, matrix.Window(name, phase, modes), relation, source, withdrawn)


def locks_for(spec):
    pinned = authentic_locks(spec)
    extra = tuple(resource_conflicts.PortLock(
        port, spec["ports"][port]["instances"][0], digest(spec),
        Source("local:lock-" + port, "r2", value * 64), "local:verified-connector")
        for port, value in (("debug", "3"), ("service_uart", "4"), ("spare", "5")) if port in spec["ports"])
    return pinned + extra


def authority(spec, lib, locks, declarations, *, budget=20, subject=POINT, incomplete=()):
    return matrix.Authority(
        subject, digest(spec), digest(lib),
        tuple(matrix.WindowGrant(row.window, row.fingerprint) for row in declarations)
        + tuple(matrix.WindowGrant(row, None) for row in incomplete),
        tuple(matrix.LockGrant(lock.port, matrix.lock_fingerprint(subject, lock)) for lock in locks), budget)


def by_name(result):
    return {row["window_id"]: row for row in result["rows"]}


@contextmanager
def solver_calls():
    """Observe real calls without substituting or patching the solver."""
    previous = sys.getprofile()
    seen = []

    def observe(frame, event, arg):
        if event == "call" and frame.f_code is resources.solve.__code__:
            seen.append((tuple(sorted(frame.f_locals["spec"]["ports"])), frame.f_locals["budget"]))

    try:
        sys.setprofile(observe)
        yield seen
    finally:
        sys.setprofile(previous)


class ModeLockMatrixTests(TestCase):
    def setUp(self):
        self.spec, self.lib = inputs()
        self.spec["modes"] = {"run": ["console"], "startup": ["sensor"], "maintenance": ["debug"]}
        self.original = locks_for(self.spec)
        self.run = declaration("run-alone", "STEADY", ("run",))
        self.boot = declaration("boot-alone", "STEADY", ("startup",))
        self.maint = declaration("maintenance-alone", "STEADY", ("maintenance",))
        self.overlap = declaration("run-boot-overlap", "TRANSITION", ("run", "startup"))
        self.exclusive = declaration("run-boot-exclusive", "STEADY", ("run", "startup"), "EXCLUSIVE")

    def read(self, rows, *, supplied=None, scope=None, spec=None, lib=None, locks=None, budget=20):
        spec = self.spec if spec is None else spec
        lib = self.lib if lib is None else lib
        locks = self.original if locks is None else locks
        scope = authority(spec, lib, locks, rows, budget=budget) if scope is None else scope
        trusted_originals = deepcopy((spec, lib, locks, rows, supplied))
        result = matrix.analyze(POINT, spec, lib, locks=locks,
                                declarations=rows if supplied is None else supplied, authority=scope)
        self.assertEqual((spec, lib, locks, rows, supplied), trusted_originals)
        self.assertFalse(result["authorizes_write"])
        self.assertEqual(result["firmware"], "UNKNOWN")
        self.assertEqual(set(result["unverified_capabilities"]),
                         {"clock", "dma", "controller_alias_equivalence", "transition_timing"})
        return result

    def test_exclusive_steady_modes_never_enter_the_solver_as_one_configuration(self):
        # Weak control: even though both ports are never simultaneously
        # enabled in steady operation, solving the entire old-format spec
        # together hits the real pad. This is not evidence of a reachable clash.
        baseline = resources.solve(self.spec, self.lib)
        self.assertEqual(baseline["status"], "FAIL")
        self.assertEqual({r["resource"] for r in baseline["rejected"] if r["code"] == "pad"}, {"20"})
        raw = resource_conflicts.analyze(self.spec, self.lib, locks=self.original[:2])
        self.assertEqual(raw["conflicts"][0]["pad"], "20")

        steady = self.read((self.run, self.boot, self.maint, self.exclusive))
        self.assertEqual(steady["status"], "FEASIBLE_IN_SCOPE")
        observed = by_name(steady)
        self.assertEqual([observed[row.window.window_id]["status"] for row in (self.run, self.boot, self.maint)],
                         ["FEASIBLE_IN_SCOPE"] * 3)
        self.assertEqual((observed["run-boot-exclusive"]["status"], observed["run-boot-exclusive"]["conflicts"]),
                         ("NOT_COEXISTING", ()))
        self.assertEqual(steady["budget"], dict(limit=20, completed_attempts=3, accounted_attempt_budget=3,
                                                exhausted=False))

        # Adding one authorized transition with overlap, not modifying wiring
        # or assuming that steady exclusivity guarantees transition timing.
        combined = self.read((self.run, self.boot, self.maint, self.exclusive, self.overlap))
        self.assertEqual(combined["status"], "CONFLICT")
        observed = by_name(combined)
        self.assertEqual(observed["run-boot-exclusive"], by_name(steady)["run-boot-exclusive"])
        self.assertEqual(observed["run-boot-overlap"]["conflicts"],
                         (dict(resource="pad", pad="20", ports=("console", "sensor")),))
        self.assertEqual(combined["budget"]["completed_attempts"], 5)

    def test_unknown_relationship_is_not_exclusivity_a_possible_collision_or_budget_spend(self):
        unclear = replace(self.overlap, relation="UNKNOWN")
        result = self.read((self.run, unclear))
        check = by_name(result)[unclear.window.window_id]
        self.assertEqual((check["status"], check["reason"], check["conflicts"]),
                         ("UNKNOWN", "coexistence_unverified", ()))
        self.assertEqual((result["status"], result["budget"]["completed_attempts"]), ("UNKNOWN", 1))
        pair = declaration("boot-maintenance", "TRANSITION", ("startup", "maintenance"))
        never_attested = matrix.Window("unattested-triple", "TRANSITION", ("run", "startup", "maintenance"))
        expected = authority(self.spec, self.lib, self.original, (pair, self.overlap), incomplete=(never_attested,))
        two = self.read((pair, self.overlap), scope=expected)
        states = by_name(two)
        self.assertEqual(states[pair.window.window_id]["status"], "FEASIBLE_IN_SCOPE")
        self.assertEqual(states[self.overlap.window.window_id]["status"], "CONFLICT")
        self.assertEqual(states[never_attested.window_id]["status"], "UNKNOWN")
        self.assertEqual(two["budget"]["completed_attempts"], 4)

    def test_same_exact_controller_instance_conflicts_but_a_port_common_to_both_modes_is_not_duplicated(self):
        spec = deepcopy(self.spec)
        spec["ports"]["service_uart"] = dict(
            instances=["UART1"], signals={"TX": "serviceTX", "RX": "serviceRX"}, peer={"TX": "in", "RX": "out"})
        spec["modes"]["maintenance"].append("service_uart")
        spec["modes"]["startup"].append("console")
        solo_shared = declaration("shared-port", "TRANSITION", ("run", "startup"))
        same = declaration("controller-collision", "TRANSITION", ("run", "maintenance"))
        # Here the same original console can be declared active by both modes.
        # Remove the independent startup sensor from this one control so only
        # genuine overlap with maintenance can combine two UART1 consumers.
        spec["modes"]["startup"].remove("sensor")
        spec["modes"]["sensor_idle"] = ["sensor"]
        result = self.read((solo_shared, same), spec=spec, locks=locks_for(spec))
        observations = by_name(result)
        self.assertEqual(observations[solo_shared.window.window_id]["status"], "FEASIBLE_IN_SCOPE")
        found = observations[same.window.window_id]
        self.assertEqual(found["status"], "CONFLICT")
        self.assertEqual({(r["resource"], r.get("pad"), r.get("instance")) for r in found["conflicts"]},
                         {("pad", "20", None), ("pad", "2", None), ("controller_instance", None, "UART1")})
        self.assertTrue(all(r["ports"] == ("console", "service_uart") for r in found["conflicts"]))

    def test_small_shared_budget_does_not_erase_the_first_proven_conflict_or_reissue_allowance(self):
        first = declaration("a-conflict", "TRANSITION", ("run", "startup"))
        next_one = declaration("b-solo", "STEADY", ("maintenance",))
        last = declaration("c-solo", "STEADY", ("run",))
        two = self.read((last, first, next_one), budget=2)
        checked = by_name(two)
        self.assertEqual(checked["a-conflict"]["status"], "CONFLICT")
        self.assertEqual(checked["b-solo"]["reason"], "not_evaluated_budget")
        self.assertEqual(checked["c-solo"]["reason"], "not_evaluated_budget")
        self.assertEqual(two["budget"], dict(limit=2, completed_attempts=2, accounted_attempt_budget=2,
                                             exhausted=True))
        half = self.read((first, next_one), budget=1)
        self.assertEqual(half["budget"], dict(limit=1, completed_attempts=0, accounted_attempt_budget=1,
                                              exhausted=True))
        self.assertEqual(by_name(half)["a-conflict"]["reason"], "search_budget")
        self.assertEqual(by_name(half)["b-solo"]["reason"], "not_evaluated_budget")
        self.assertEqual(half["status"], "UNKNOWN")

    def test_current_proof_omission_never_turns_a_witness_or_excluded_scope_into_permission(self):
        triple = declaration("authorized-triple", "TRANSITION", ("run", "startup", "maintenance"))
        trusted = authority(self.spec, self.lib, self.original[:2], (triple, self.maint))
        actual = self.read((triple, self.maint), scope=trusted)
        known = by_name(actual)["authorized-triple"]
        self.assertEqual((actual["status"], known["status"], known["gaps"]),
                         ("CONFLICT", "CONFLICT", ("active_port_coverage_unverified",)))
        self.assertEqual(known["conflicts"], (dict(resource="pad", pad="20", ports=("console", "sensor")),))
        missing = by_name(actual)["maintenance-alone"]
        self.assertEqual((missing["status"], missing["reason"]), ("UNKNOWN", "active_port_coverage_unverified"))
        self.assertNotIn("debug", repr(actual))

        revoked = replace(trusted, ports=(trusted.ports[0], replace(trusted.ports[1], lock_sha256=None)))
        result = self.read((triple, self.maint), scope=revoked)
        self.assertEqual(by_name(result)["authorized-triple"]["status"], "UNKNOWN")
        self.assertNotIn("sensor", repr(result))
        self.assertNotIn("20", repr(result["rows"]))
        # A permissive offered one-off replacement cannot take the place of
        # the original reviewed immutable physical lock.
        borrowed = replace(self.original[1], source=self.original[0].source)
        still_absent = self.read((triple, self.maint), scope=trusted, locks=(self.original[0], borrowed))
        self.assertEqual(by_name(still_absent)["authorized-triple"]["status"], "UNKNOWN")
        # Even two independently pinned rows cannot convert one shared
        # source into the required two independent lock assertions.
        scope = authority(self.spec, self.lib, (self.original[0], borrowed), (self.overlap,))
        same_source = self.read((self.overlap,), scope=scope, locks=(self.original[0], borrowed))
        no_witness = by_name(same_source)[self.overlap.window.window_id]
        self.assertEqual((no_witness["status"], no_witness["conflicts"], no_witness["gaps"]),
                         ("UNKNOWN", (), ("lock_source_independence_unverified",)))

    def test_withdrawn_and_unbound_declarations_do_not_export_unapproved_metadata(self):
        old = authority(self.spec, self.lib, self.original, (self.overlap, self.run))
        private = declaration("private-window", "TRANSITION", ("run", "maintenance"), source=Source(
            "protected-locator", "unknown-revision", "b" * 64))
        false_exclusive = replace(self.overlap, relation="EXCLUSIVE")
        withdrawn = replace(self.overlap, withdrawn=True)
        revoked = authority(self.spec, self.lib, self.original, (withdrawn, self.run))
        observed = self.read((self.overlap, self.run), supplied=(withdrawn, self.run, private), scope=revoked)
        self.assertEqual(by_name(observed)[self.overlap.window.window_id]["reason"], "coexistence_unverified")
        for offered in (false_exclusive, replace(self.overlap, subject=replace(POINT, revision="hidden-revision")),
                        replace(self.overlap, source=private.source), withdrawn):
            check = self.read((self.overlap, self.run), supplied=(offered, self.run, private), scope=old)
            self.assertEqual(check, observed)
        self.assertNotIn("protected-locator", repr(observed))
        self.assertNotIn("hidden-revision", repr(observed))
        self.assertNotIn("private-window", repr(observed))
        granted = self.read((self.overlap, self.run), supplied=(false_exclusive, private, self.overlap, self.run),
                            scope=old)
        self.assertEqual(by_name(granted)[self.overlap.window.window_id]["status"], "CONFLICT")

    def test_actual_fixed_pad_and_direction_witnesses_and_redacted_details(self):
        spec = deepcopy(self.spec)
        spec["fixed"]["20"] = "hidden_fixed_net"
        spec["ports"]["sensor"]["peer"]["SDA"] = "out"
        window = declaration("active-shared-test", "STEADY", ("startup",))
        result = self.read((window,), spec=spec, locks=locks_for(spec))
        self.assertEqual(by_name(result)[window.window.window_id]["status"], "CONFLICT")
        self.assertEqual(by_name(result)[window.window.window_id]["conflicts"],
                         (dict(resource="fixed_pad", pad="20"),
                          dict(resource="declared_electrical_mode", reason="direction")))
        self.assertNotIn("hidden_fixed_net", repr(result))
        self.assertNotIn("peripheral/i2c", repr(result))

    def test_reorder_unchanged_cross_version_or_library_reference_not_accepted(self):
        rows = (self.overlap, self.run, self.boot)
        grant = authority(self.spec, self.lib, self.original, rows)
        control = self.read(rows, scope=grant)
        reordered = self.read(rows[::-1], scope=replace(grant, windows=grant.windows[::-1], ports=grant.ports[::-1]),
                              spec=reverse_keys(self.spec), lib=reverse_keys(self.lib), locks=self.original[::-1])
        self.assertEqual(canonical(reordered), canonical(control))
        self.assertEqual(matrix.analyze(replace(POINT, revision="unshared-rev"), self.spec, self.lib,
                         locks=self.original, declarations=rows, authority=grant)["reason"], "subject_unverified")
        altered = deepcopy(self.lib)
        altered["source"]["revision"] = "not-authorized"
        before = self.read(rows, lib=altered, scope=grant)
        self.assertEqual((before["status"], before["reason"], before["rows"]),
                         ("UNKNOWN", "resource_basis_unverified", ()))
        self.assertEqual(before["budget"]["completed_attempts"], 0)
        self.assertNotIn("not-authorized", repr(before))

    def test_pinned_exclusivity_cannot_invent_a_current_mode(self):
        bad_label = "unmapped_private_endpoint"
        bad = replace(self.exclusive, window=replace(self.exclusive.window, modes=("run", bad_label)))
        extended = replace(self.exclusive, window=replace(
            self.exclusive.window, modes=(*self.exclusive.window.modes, bad_label)))
        self.assertNotIn(bad_label, self.spec["modes"])
        for budget in (0, 20):
            with self.subTest(budget=budget), solver_calls() as visited:
                legal = self.read((self.exclusive,), budget=budget)
                refused = self.read((bad,), budget=budget)
                self.assertEqual(self.read((extended,), budget=budget), refused)
                reverse = replace(bad, window=replace(bad.window, modes=bad.window.modes[::-1]))
                self.assertEqual(self.read((reverse,), budget=budget), refused)
            self.assertEqual(visited, [])
            self.assertEqual(legal["rows"][0]["status"], "NOT_COEXISTING")
            self.assertEqual(refused["budget"], legal["budget"])
            self.assertEqual((refused["status"], refused["rows"][0]["status"], refused["rows"][0]["reason"]),
                             ("UNKNOWN", "UNKNOWN", "active_modes_unverified"))
            self.assertNotIn(bad_label, repr(refused))
            self.assertEqual(refused["rows"][0]["modes"], ())

    def test_invalid_window_does_not_spend_budget_or_hide_an_independent_conflict(self):
        broken = declaration("a-missing", "STEADY", ("run", "unshared_endpoint"), "EXCLUSIVE")
        known = declaration("b-valid-overlap", "TRANSITION", ("run", "startup"))
        other = replace(broken, relation="COEXIST")
        old = replace(known, subject=replace(POINT, revision="obsolete-revision"))
        private = declaration("private-other-window", "TRANSITION", ("startup", "never_granted"))
        both = authority(self.spec, self.lib, self.original, (broken, known), budget=2)
        with solver_calls() as actual:
            control = self.read((known,), budget=2)
        self.assertEqual(actual, [(("console", "sensor"), 2)])
        # Repeated genuine evidence is idempotent, and competing unpinned
        # evidence cannot replace it or change a sibling's adjudication.
        offers = (private, old, other, broken, known, broken, known)
        for order in (offers, offers[::-1]):
            with solver_calls() as visited:
                outcome = self.read((broken, known), scope=both, supplied=order)
            self.assertEqual(visited, actual)
            self.assertEqual(outcome["budget"], control["budget"])
            self.assertEqual(by_name(outcome)[known.window.window_id], control["rows"][0])
            self.assertEqual(by_name(outcome)[broken.window.window_id]["status"], "UNKNOWN")
            self.assertEqual(outcome["status"], "CONFLICT")
            self.assertNotIn("unshared_endpoint", repr(outcome))
            self.assertNotIn("never_granted", repr(outcome))
            self.assertNotIn("obsolete-revision", repr(outcome))
        with solver_calls() as visited:
            stale_only = self.read((broken, known), scope=both, supplied=(broken, old, other))
        self.assertEqual(visited, [])
        self.assertEqual(by_name(stale_only)[known.window.window_id]["reason"], "coexistence_unverified")
        self.assertEqual(stale_only["budget"]["accounted_attempt_budget"], 0)

    def test_existing_mode_names_do_not_establish_exclusivity_if_roles_or_ports_are_unbound(self):
        wrong_role = deepcopy(self.spec)
        del wrong_role["ports"]["sensor"]["peer"]["SCL"]
        unresolved_member = deepcopy(self.spec)
        unresolved_member["modes"]["startup"].append("unregistered_participant")
        denied_lock = authority(self.spec, self.lib, self.original[:1], (self.exclusive,))
        with solver_calls() as checked:
            role_unknown = self.read((self.exclusive,), spec=wrong_role, locks=locks_for(wrong_role))
            member_unknown = self.read((self.exclusive,), spec=unresolved_member, locks=locks_for(unresolved_member))
            lock_unknown = self.read((self.exclusive,), scope=denied_lock)
        self.assertEqual(checked, [])
        self.assertEqual(role_unknown["rows"][0]["reason"], "active_port_coverage_unverified")
        self.assertEqual(member_unknown["rows"][0]["reason"], "active_modes_unverified")
        self.assertEqual(lock_unknown["rows"][0]["reason"], "active_port_coverage_unverified")
        for result in (role_unknown, member_unknown, lock_unknown):
            self.assertEqual((result["status"], result["budget"]["accounted_attempt_budget"]), ("UNKNOWN", 0))
            self.assertNotIn("unregistered_participant", repr(result))

        # The unsupported shared-net declaration prevents the legacy
        # combined solve, but does not invalidate a reviewed exclusive
        # window whose two endpoint contracts each validate on their own.
        time_shared = deepcopy(self.spec)
        time_shared["ports"]["sensor"]["signals"]["SDA"] = "UTX"
        del time_shared["pullups"]["DATA"]
        time_shared["pullups"]["UTX"] = 4700
        with self.assertRaises(ValueError):
            resources.solve(time_shared, self.lib)
        with solver_calls() as checked:
            valid = self.read((self.exclusive,), spec=time_shared, locks=locks_for(time_shared))
        self.assertEqual(checked, [])
        self.assertEqual(valid["rows"][0]["status"], "NOT_COEXISTING")

    def test_roles_require_explicit_supported_values_before_either_window_can_use_them(self):
        for value in (None, True, 1, {"private": "unreadable role"}, ["od"], "", "OUT", "od ",
                      "unsupported_peer_value"):
            with self.subTest(kind=type(value).__name__, value=value):
                invalid = deepcopy(self.spec)
                invalid["ports"]["sensor"]["peer"]["SDA"] = value
                locks = locks_for(invalid)
                with solver_calls() as calls:
                    blocked = self.read((self.exclusive, self.boot), spec=invalid, locks=locks, budget=20)
                self.assertEqual(calls, [])
                self.assertEqual(blocked["budget"], dict(limit=20, completed_attempts=0,
                                                         accounted_attempt_budget=0, exhausted=False))
                for row in blocked["rows"]:
                    self.assertEqual((row["status"], row["reason"], row["conflicts"]),
                                     ("UNKNOWN", "active_port_coverage_unverified", ()))
                self.assertNotIn("unreadable role", repr(blocked))
                self.assertNotIn("unsupported_peer_value", repr(blocked))

        with solver_calls() as calls:
            legal = self.read((self.exclusive,), budget=0)
        self.assertEqual(calls, [])
        self.assertEqual(legal["rows"][0]["status"], "NOT_COEXISTING")

        declared = deepcopy(self.spec)
        declared["ports"]["sensor"]["peer"]["SDA"] = "out"  # legal value, incompatible with real open drain
        with solver_calls() as calls:
            actual = self.read((self.boot, self.maint), spec=declared, locks=locks_for(declared))
        self.assertEqual(calls, [(("sensor",), 20), (("debug",), 19)])
        rows = by_name(actual)
        self.assertEqual(rows[self.boot.window.window_id]["conflicts"],
                         (dict(resource="declared_electrical_mode", reason="direction"),))
        self.assertEqual(rows[self.maint.window.window_id]["status"], "FEASIBLE_IN_SCOPE")

    def test_bad_active_peer_does_not_shadow_two_real_locked_ports_or_consume_their_attempts(self):
        full = declaration("fully-declared-overlap", "TRANSITION", ("startup", "run", "maintenance"))
        spec = deepcopy(self.spec)
        spec["port_priority"] = ["debug", "console", "sensor"]
        valid = deepcopy(spec)
        spec["ports"]["debug"]["peer"]["SWDIO"] = None
        locks = locks_for(spec)
        for granted in (locks[:2], locks):
            grant = authority(spec, self.lib, granted, (full, self.maint), budget=3)
            with solver_calls() as visited:
                result = self.read((full, self.maint), scope=grant, spec=spec, locks=locks)
            self.assertEqual(visited, [(("console", "sensor"), 3)])
            self.assertEqual(result["budget"], dict(limit=3, completed_attempts=2,
                                                    accounted_attempt_budget=2, exhausted=False))
            rows = by_name(result)
            active = rows[full.window.window_id]
            self.assertEqual((active["status"], active["conflicts"], active["gaps"]), (
                "CONFLICT", (dict(resource="pad", pad="20", ports=("console", "sensor")),),
                ("active_port_coverage_unverified",)))
            self.assertEqual((rows[self.maint.window.window_id]["status"],
                              rows[self.maint.window.window_id]["reason"]),
                             ("UNKNOWN", "active_port_coverage_unverified"))
            self.assertNotIn("debug", repr(result))
        with solver_calls() as visited:
            normal = self.read((full,), spec=valid, locks=locks_for(valid), budget=3)
        self.assertEqual(visited, [(("console", "debug", "sensor"), 3)])
        self.assertEqual(normal["rows"][0]["conflicts"], active["conflicts"])

        # Other genuine electrical evidence in the same window is likewise
        # still evaluated, even when one endpoint can never be a candidate.
        denied_sensor = deepcopy(self.spec)
        denied_sensor["ports"]["sensor"]["peer"]["SDA"] = None
        denied_sensor["ports"]["console"]["peer"]["TX"] = "out"
        with solver_calls() as visited:
            supported_issue = self.read((self.overlap,), spec=denied_sensor, locks=locks_for(denied_sensor), budget=2)
        self.assertEqual(visited, [(("console",), 2)])
        self.assertEqual(supported_issue["rows"][0]["conflicts"],
                         (dict(resource="declared_electrical_mode", reason="double_drive"),))
        self.assertEqual(supported_issue["rows"][0]["gaps"], ("active_port_coverage_unverified",))

    def test_disjoint_missing_bonding_does_not_erase_real_pinned_overlap(self):
        library = deepcopy(self.lib)
        library["source"].update(revision="public-partial-package-r2", sha256="7" * 64)
        library["functions"]["DEBUG"]["SWDIO"][0] = "unbonded_fixture_alias"
        current, missing = resources.inspect_capabilities(library)
        self.assertTrue(missing)
        normal = resources.capabilities(self.lib)
        self.assertEqual((current["UART1"], current["I2C1"]), (normal["UART1"], normal["I2C1"]))
        self.assertEqual((current["UART1"]["TX"]["pad"], current["I2C1"]["SDA"]["pad"]), ("20", "20"))
        with self.assertRaises(ValueError):
            resources.solve(self.spec, library)

        grants = (self.overlap, self.maint, self.run, self.exclusive)
        with solver_calls() as visited:
            result = self.read(grants, lib=library, budget=2)
            reversed_result = self.read(grants[::-1], spec=reverse_keys(self.spec),
                                        lib=reverse_keys(library), locks=self.original[::-1], budget=2)
        self.assertEqual(visited, [])
        self.assertEqual(canonical(result), canonical(reversed_result))
        self.assertEqual(result["budget"], dict(limit=2, completed_attempts=0, accounted_attempt_budget=0,
                                                exhausted=False))
        observed = by_name(result)
        clash = observed[self.overlap.window.window_id]
        self.assertEqual((result["status"], clash["status"], clash["reason"], clash["gaps"], clash["conflicts"]),
                         ("CONFLICT", "CONFLICT", "resource_library_incomplete", ("resource_library_incomplete",),
                          (dict(resource="pad", pad="20", ports=("console", "sensor")),)))
        self.assertEqual(observed[self.maint.window.window_id]["status"], "UNKNOWN")
        self.assertEqual(observed[self.run.window.window_id]["status"], "UNKNOWN")
        self.assertEqual(observed[self.exclusive.window.window_id]["status"], "NOT_COEXISTING")
        self.assertNotIn("unbonded_fixture_alias", repr(result))
        self.assertNotIn("DEBUG", repr(result))

        # The same lock and familiar role names are not proof of missing or
        # contradictory physical membership in a required mux group.
        for alias in ("fixture_missing_sensor_bond", library["functions"]["I2C1"]["SCL"][0]):
            broken = deepcopy(library)
            broken["functions"]["I2C1"]["SDA"][0] = alias
            with solver_calls() as visited:
                rejected = self.read((self.overlap, self.exclusive), lib=broken)
            self.assertEqual(visited, [])
            self.assertTrue(all(r["status"] == "UNKNOWN" and not r["conflicts"] for r in rejected["rows"]))

        allowed = authority(self.spec, library, self.original[:1], (self.overlap,))
        result = self.read((self.overlap,), lib=library, scope=allowed)
        self.assertEqual((result["status"], result["rows"][0]["conflicts"]), ("UNKNOWN", ()))
        self.assertNotIn("sensor", repr(result))
        copied = (self.original[0], replace(self.original[1], source=self.original[0].source))
        with solver_calls() as visited:
            not_independent = self.read((self.overlap,), lib=library, locks=copied)
        self.assertEqual((visited, not_independent["status"], not_independent["rows"][0]["conflicts"]),
                         ([], "UNKNOWN", ()))
        stale = authority(self.spec, self.lib, self.original, (self.overlap,))
        self.assertEqual(self.read((self.overlap,), lib=library, scope=stale)["rows"], ())

    def test_unsupported_third_endpoint_changes_neither_exact_pad_nor_search_allowance(self):
        spec = deepcopy(self.spec)
        spec["modes"]["startup"].append("debug")
        spec["ports"]["debug"]["signals"]["SWDIO"] = "URX"
        self.assertEqual(spec["ports"]["console"]["signals"]["RX"], spec["ports"]["debug"]["signals"]["SWDIO"])
        current = locks_for(spec)
        with self.assertRaises(ValueError):
            resources.solve(spec, self.lib)

        # Separate real narrow solver control, with its own genuine inputs
        # and locks, confirms the witness; the matrix doesn't reissue them.
        pair = deepcopy(spec)
        del pair["ports"]["debug"], pair["modes"]["maintenance"]
        pair["modes"]["startup"].remove("debug")
        proof = resource_conflicts.analyze(pair, self.lib, locks=locks_for(pair))
        self.assertEqual(proof["status"], "FAIL")
        self.assertEqual([c["pad"] for c in proof["conflicts"]], ["20"])

        first = replace(self.overlap, window=replace(self.overlap.window, window_id="a-overlap"))
        solo = replace(self.run, window=replace(self.run.window, window_id="b-run"))
        with solver_calls() as visited:
            result = self.read((solo, first), spec=spec, locks=current, budget=1)
        self.assertEqual(visited, [(("console",), 1)])
        narrow, alone = result["rows"]
        self.assertEqual((narrow["status"], narrow["reason"], narrow["gaps"], narrow["conflicts"]),
                         ("CONFLICT", "combination_outside_resource_contract",
                          ("combination_outside_resource_contract",),
                          (dict(resource="pad", pad="20", ports=("console", "sensor")),)))
        self.assertEqual(alone["status"], "FEASIBLE_IN_SCOPE")
        self.assertEqual(result["budget"]["completed_attempts"], 1)
        self.assertNotIn("debug", repr(result))
        self.assertNotIn("URX", repr(result))

        # If just the observed intersection moves to another real pad, the
        # broken union is still unverified; absence of a hit is not a pass.
        no_overlap = deepcopy(self.lib)
        no_overlap["functions"]["I2C1"]["SDA"][0] = no_overlap["functions"]["I2C2"]["SDA"][0]
        two = authority(spec, no_overlap, current, (first,))
        with solver_calls() as visited:
            unknown = self.read((first,), spec=spec, lib=no_overlap, locks=current, scope=two)
        self.assertEqual(visited, [])
        self.assertEqual(unknown["status"], "UNKNOWN")
        # The only remaining potential pair shares a real physical pad, but
        # make it the unsupported duplicate-net pair itself; no unrelated
        # third role can substitute for an independently supported pair.
        shares_net = deepcopy(spec)
        shares_net["ports"]["sensor"]["signals"]["SDA"] = "URX"
        shares_net["ports"]["debug"]["signals"]["SWDIO"] = "UTX"
        del shares_net["pullups"]["DATA"]
        shares_net["pullups"]["URX"] = 4700
        with solver_calls() as visited:
            unsupported = self.read((first,), spec=shares_net, locks=locks_for(shares_net))
        self.assertEqual(visited, [])
        self.assertEqual((unsupported["status"], unsupported["rows"][0]["conflicts"]), ("UNKNOWN", ()))

    @staticmethod
    def current_library(library):
        # Independent synthetic source registry, not the matrix's observation.
        raw = canonical([library["pads"], library["functions"]]).encode()
        library["source"].update(revision="fresh-original", sha256=sha256(raw).hexdigest())
        return library

    def test_fatal_disjoint_record_leaves_only_independently_locked_native_pad_facts(self):
        good = self.current_library(deepcopy(self.lib))
        old = authority(self.spec, good, self.original, (self.overlap,))
        hits = (dict(resource="pad", pad="20", ports=("console", "sensor")),)
        for offset, bad in ((1, 16), (2, "undocumented_drive")):
            with self.subTest(offset=offset):
                partial = deepcopy(good)
                partial["functions"]["DEBUG"]["SWDIO"][offset] = bad
                self.current_library(partial)
                self.assertNotEqual(partial["source"]["sha256"], good["source"]["sha256"])
                with self.assertRaises(ValueError):
                    resources.inspect_capabilities(partial)
                with self.assertRaises(ValueError):
                    resources.solve(self.spec, partial)
                check = authority(self.spec, partial, self.original[:2], (self.overlap,))
                # Observe the real native reader; after the full attempt only
                # current authorized locked groups may be read separately.
                seen = []
                previous = sys.getprofile()

                def observe(frame, event, arg):
                    if event == "call" and frame.f_code is resources.inspect_capabilities.__code__:
                        seen.append(tuple(sorted(frame.f_locals["lib"]["functions"])))

                try:
                    sys.setprofile(observe)
                    actual = self.read((self.overlap,), lib=partial, scope=check)
                finally:
                    sys.setprofile(previous)
                self.assertEqual(seen, [tuple(sorted(partial["functions"])), ("I2C1",), ("UART1",)])
                with solver_calls() as visited:
                    reversed_order = self.read((self.overlap,), lib=reverse_keys(partial), scope=check,
                                               locks=self.original[::-1])
                    refused_old = self.read((self.overlap,), lib=partial, scope=old)
                    other_side = self.read((self.overlap,), lib=partial, scope=replace(check, ports=check.ports[:1]))
                self.assertEqual(visited, [])
                self.assertEqual(actual, reversed_order)
                self.assertEqual(refused_old["rows"], ())
                self.assertEqual((other_side["status"], other_side["rows"][0]["conflicts"]), ("UNKNOWN", ()))
                row = actual["rows"][0]
                self.assertEqual((actual["status"], row["conflicts"], row["proof_scope"], row["reason"]),
                                 ("CONFLICT", hits, "LOCKED_PHYSICAL_ONLY", "resource_library_incomplete"))
                self.assertEqual(actual["budget"]["accounted_attempt_budget"], 0)
                for label in ("DEBUG", "undocumented_drive", "fresh-original"):
                    self.assertNotIn(label, repr(actual))

                relevant = deepcopy(good)
                relevant["functions"]["UART1"]["TX"][offset] = bad
                bad_pad_map = deepcopy(partial)
                bad_pad_map["pads"]["8"].append("PB6")  # The alias now has two actual pad owners.
                # Excluding an unrelated AF row does not excuse an invalid
                # relevant group or ambiguity in the complete pad/alias map.
                for changed in (relevant, bad_pad_map):
                    self.current_library(changed)
                    with self.assertRaises(ValueError):
                        resources.capabilities(changed)
                    with solver_calls() as visited:
                        unknown = self.read((self.overlap,), lib=changed)
                    self.assertEqual(visited, [])
                    self.assertEqual((unknown["status"], unknown["rows"][0]["conflicts"]), ("UNKNOWN", ()))

    def test_fatal_library_physical_claim_is_not_electrical_feasibility(self):
        incomplete = deepcopy(self.lib)
        incomplete["functions"]["DEBUG"]["SWDIO"][1] = 16
        self.current_library(incomplete)
        for case, port, obligation in (("direction", "console", "UTX"), ("missing_pullup", "sensor", "DATA")):
            with self.subTest(case=case):
                changed = deepcopy(self.spec)
                if case == "direction":
                    changed["ports"][port]["peer"]["TX"] = "od"
                else:
                    del changed["pullups"][obligation]
                # Independent single-port electrical check on the unchanged
                # native group of the complete control library.
                local = deepcopy(changed)
                local["ports"] = {port: local["ports"][port]}
                local["modes"] = {"declared": [port]}
                nets = set(local["ports"][port]["signals"].values())
                local["pullups"] = {k: v for k, v in local["pullups"].items() if k in nets}
                actual = resources.solve(local, self.lib)
                self.assertEqual((actual["status"], [(r["code"], r["resource"]) for r in actual["rejected"]]),
                                 ("FAIL", [(case, obligation)]))
                with solver_calls() as visited:
                    output = self.read((self.overlap,), spec=changed, lib=incomplete, locks=locks_for(changed))
                self.assertEqual(visited, [])
                row = output["rows"][0]
                self.assertEqual((output["status"], row["proof_scope"], row["reason"], row["conflicts"]),
                                 ("CONFLICT", "LOCKED_PHYSICAL_ONLY", "resource_library_incomplete",
                                  (dict(resource="pad", pad="20", ports=("console", "sensor")),)))
