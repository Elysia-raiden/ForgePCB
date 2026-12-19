"""Synthetic independent logical/native facts around a labelled A--B--C and tee."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import native_fact_audit, net_endpoint_delta, terminal_residue as residue
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PadEnd, PhysicalReadback, Trace
from forgepcb.events import Snapshot
from forgepcb.identity import Component, Pin, Snapshot as Logical
from forgepcb.identity_history import History, Revision
from forgepcb.source_checks import Source

if __package__:
    from . import test_net_endpoint_delta as logical_fixture
else:
    import test_net_endpoint_delta as logical_fixture


PROJECT = logical_fixture.PROJECT
BOARD = "reviewed-board-id"
OLD, TARGET = "original-net", "target-net"
CPIN = ("logic-C", "1")
CZERO = ("logic-C", "01")
HIDDEN = ("outside-authorization", "010")
KIND = "removed_terminal_still_listed"
SEGMENTS = ("AB", "BC", "tee", "test")
OLD_LINK = residue.NetLink(OLD, "native-red", "reviewed-red")
NEW_LINK = residue.NetLink(TARGET, "native-blue", "reviewed-blue")


def _bytes(value):
    return sha256(value).hexdigest()


def _source(label, revision):
    return Source("/private-synthetic-transport/" + label, revision, _bytes(label.encode()))


def _by_uid(logical_pins, display_c="C3"):
    return [
        logical_fixture.part("logic-A", "A1", {"1": OLD}),
        logical_fixture.part("logic-B", "B2", {"1": OLD, "2": TARGET}),
        logical_fixture.part("logic-C", display_c, dict(logical_pins)),
    ]


def _netdoc(pins, *, display_c="C3", reverse=False, label=OLD, extra=()):
    rows = _by_uid(pins, display_c) + list(extra)
    for row in rows:
        for entry in row["pinInfoMap"].values():
            if entry["net"] == OLD:
                entry["net"] = label
        if reverse:
            row["pinInfoMap"] = dict(reversed(tuple(row["pinInfoMap"].items())))
    return logical_fixture.double(logical_fixture.native(rows[::-1] if reverse else rows))


NAMED = {"01": OLD, "1": OLD}
DELETED = {"01": OLD}


class TerminalResidueTests(unittest.TestCase):
    def setUp(self):
        self.scope = residue.Scope(PROJECT, BOARD, (CPIN, CZERO), SEGMENTS)
        names = {"native-red": "board red", "native-blue": "board blue"}
        self.names = names
        self.component_names = {"A": ("native-A", "A1"), "B": ("native-B", "B2"), "C": ("native-C", "C3"),
                                "D": ("native-D", "D4"), "H": ("native-hidden", "H5")}
        logical = self._observed_logic()
        self.root = History.bootstrap(Revision("pre", 1, None, logical))

    def _observed_logic(self, c_net="native-red", include_pin=True):
        pins = {"A": {"1": Pin("native-red")},
                "B": {"1": Pin("native-red"), "2": Pin("native-blue")},
                "C": {"01": Pin("native-red")} | ({"1": Pin(c_net)} if include_pin else {}),
                "D": {"1": Pin("native-red")}, "H": {"010": Pin("native-red")}}
        rows = tuple(Component(("sheet",), uid, "page", ref, "package", pins[key])
                     for key, (uid, ref) in self.component_names.items())
        return Logical(PROJECT, {"page": "scheme"}, self.names, rows)

    def _make_capture(self, version, logical_export, *, bc="old", peer_bc=None, copper_prefix=None,
                      external_export=None, native_c_net="native-red", native_pin=True, hidden=False,
                      rekey=False, bad_reference=False):
        if version == "pre":
            history = self.root
        else:
            history, report = self.root.advance(Revision(version, 2, self.root.head,
                                                          self._observed_logic(native_c_net, native_pin)))
            self.assertTrue(report["recorded"])
        raw_ids = {b["native_id"]: b["persistent_id"] for b in history.bindings(history.head)}
        end = {k: PadEnd(raw_ids[v[0]], "010" if k == "H" else "1") for k, v in self.component_names.items()}
        c_zero = PadEnd(end["C"].component_id, "01")
        copper_prefix = copper_prefix if copper_prefix is not None else "trace/" + version + "/"
        points = {"AB": ((0, 0), (10, 0)), "BC": ((10, 0), (20, 0)),
                  "tee": ((10, 0), (10, 5)), "test": ((30, 0), (20, 0))}
        layer = "copper-top"

        def trace(key, terminals, net="native-red"):
            return Trace(copper_prefix + key, net, layer, 1_000, points[key], terminals, ())

        def inventory(bc_shape, reverse):
            if bc_shape == "no-inventory":
                return None
            if bc_shape == "empty-inventory":
                return ()
            rows = [trace("AB", (end["B"], end["A"])),
                    trace("tee", (end["B"], end["D"])),
                    trace("test", ()),  # intentional test extension, not dead copper evidence
                    ]
            if hidden:
                rows[0] = trace("AB", (end["A"], end["B"], end["H"]))
            if bc_shape == "old":
                rows.append(trace("BC", (end["B"], end["C"])))
            elif bc_shape == "current":
                rows.append(trace("BC", (end["C"],), native_c_net))
            elif bc_shape == "known_empty":
                rows.append(trace("BC", ()))
            elif bc_shape == "tee":
                rows.append(trace("BC", (end["B"], end["D"])))
            elif bc_shape == "other_pin":
                rows.append(trace("BC", (end["B"], c_zero)))
            elif bc_shape == "unknown":
                rows.append(trace("BC", None))
            elif bc_shape != "absent":
                raise AssertionError(bc_shape)
            return tuple(reversed(rows) if reverse else rows)

        parent = None if version == "pre" else "8" * 64
        ours = PhysicalReadback(history.head, _source(version + "/captured", version), parent,
                                None, (), inventory(bc, rekey))
        peer = PhysicalReadback(history.head, _source(version + "/independent", version), parent,
                                None, (), inventory(bc if peer_bc is None else peer_bc, not rekey))
        observed_pin = ours.fingerprint()
        reference = NativeReadback(history, history.head, peer, peer.fingerprint()).snapshot()
        if bad_reference:
            key = "copper/" + copper_prefix + "BC"
            reference = Snapshot(reference.project_id, reference.revision, reference.snapshot_kind,
                                 tuple(f for f in reference.facts if f.object_id != key))
        # Explicit independent fixture values; never use a netlist response or
        # a trace's inferred neighbours to nominate logical/pad/segment links.
        pads = (residue.PadLink(CPIN, end["C"], "phys-C-pad-1"),
                residue.PadLink(CZERO, c_zero, "phys-C-pad-01"))
        segments = tuple(residue.SegmentLink(segment, copper_prefix + segment,
                                             bc != "empty-inventory" and (bc != "absent" or segment != "BC"))
                         for segment in SEGMENTS)
        if external_export is None:
            fp = _bytes(("frozen-native-project-bytes-" + version).encode())
            payload = logical_fixture.seal(logical_export, fp)
        else:
            payload, fp = external_export
        pin = residue.VersionPin(PROJECT, BOARD, version, fp, _bytes(payload), observed_pin,
                                 reference.fingerprint, pads, segments, (OLD_LINK, NEW_LINK))
        return residue.Capture(payload, NativeReadback(history, history.head, ours, observed_pin), reference, peer), pin

    def _check(self, before, after, **kwargs):
        result = residue.compare(before[0], after[0], scope=kwargs.get("scope", self.scope),
                                 before_pin=before[1], after_pin=after[1])
        self.assertFalse(result["write_authorized"])
        self.assertIn("Y16_coverage", result["not_covered"])
        data = json.dumps(result)
        self.assertNotIn("/private-synthetic", data)
        self.assertNotIn("trace/", data)
        self.assertNotIn("outside-authorization", data)
        return result

    def test_actual_export_two_native_audits_and_deleted_exact_pin_only_flags_bc(self):
        with TemporaryDirectory() as folder:
            base = Path(folder)
            reader = logical_fixture.NetEndpointDeltaTests()
            older, new = _netdoc(NAMED), _netdoc(DELETED, reverse=True, display_c="U200")
            a, f0, _ = reader.actual_export(base, "pre", older)
            b, f1, _ = reader.actual_export(base, "post", new)
            files = {p: p.read_bytes() for p in base.rglob("*") if p.is_file()}
            before = self._make_capture("pre", older, external_export=(a.read_bytes(), f0))
            after = self._make_capture("post", new, rekey=True, external_export=(b.read_bytes(), f1))
            starts = tuple(pair[0].observed.history.dumps() for pair in (before, after))
            with patch.object(net_endpoint_delta, "compare", wraps=net_endpoint_delta.compare) as logical, patch.object(
                    native_fact_audit, "audit", wraps=native_fact_audit.audit) as physical:
                outcome = self._check(before, after)
            self.assertEqual(logical.call_count, 1)
            self.assertEqual([call.args[0] for call in physical.call_args_list], [before[0].observed, after[0].observed])
            self.assertEqual([call.kwargs["scope"] for call in physical.call_args_list], [("endpoints", "copper")] * 2)
            self.assertEqual(tuple(pair[0].observed.history.dumps() for pair in (before, after)), starts)
            self.assertEqual({p: p.read_bytes() for p in base.rglob("*") if p.is_file()}, files)
        self.assertEqual(outcome["status"], "REVIEW")
        clue, = outcome["clues"]
        self.assertEqual((clue["code"], clue["segment"], (clue["object_id"], clue["pin"])), (KIND, "BC", CPIN))
        self.assertEqual((clue["evidence"]["before"], clue["evidence"]["after"]), ("pre", "post"))
        self.assertEqual(outcome["gaps"], [])

    def test_removed_copper_or_reused_tee_test_and_literal_01_are_not_cleanup_claims(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        for shape in ("absent", "tee", "other_pin", "known_empty", "empty-inventory"):
            with self.subTest(shape=shape):
                after = self._make_capture("post", _netdoc(DELETED), bc=shape, native_pin=False)
                result = self._check(before, after)
                self.assertEqual((result["status"], result["clues"], result["gaps"]), ("NO_CLUE", [], []))

    def test_migration_exact_old_net_vs_actually_rerouted_and_pure_rename(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        migrated = _netdoc({"01": OLD, "1": TARGET}, reverse=True)
        report = self._check(before, self._make_capture("post", migrated))
        one, = report["clues"]
        self.assertEqual((one["code"], one["segment"]), ("migrated_terminal_still_listed", "BC"))
        rerouted = self._make_capture("post", migrated, bc="current", native_c_net="native-blue")
        self.assertEqual(self._check(before, rerouted)["status"], "NO_CLUE")
        renamed = self._make_capture("post", _netdoc(NAMED, label="only display renamed", reverse=True))
        renamed = renamed[0], replace(renamed[1], nets=(replace(OLD_LINK, label="only display renamed"), NEW_LINK))
        self.assertEqual(self._check(before, renamed)["status"], "NO_CLUE")
        cleared = self._make_capture("post", _netdoc({"01": OLD, "1": ""}))
        self.assertEqual(self._check(before, cleared)["clues"][0]["code"], "disconnected_terminal_still_listed")

    def test_semantic_migration_with_same_export_partition_even_when_the_label_stays(self):
        self.names = self.names | {"native-green": "independent current green network"}
        before = self._make_capture("pre", _netdoc(NAMED))
        for display in (OLD, "new-display"):
            with self.subTest(display=display):
                doc = _netdoc(NAMED, label=display, reverse=True)
                retained = replace(OLD_LINK, label="aka-still-red-in-current")
                target = residue.NetLink(display, "native-green", "reviewed-green")
                after, pin = self._make_capture("post", doc)
                pin = replace(pin, nets=(retained, NEW_LINK, target))
                logical = net_endpoint_delta.compare(
                    before[0].export, after.export, project_id=PROJECT,
                    before_fingerprint=before[1].project_fingerprint, after_fingerprint=pin.project_fingerprint)
                self.assertEqual(logical["partition_status"], "MATCH")
                self.assertEqual(logical["delta"]["migrated_pins"], [])
                got = self._check(before, (after, pin))
                self.assertEqual((got["status"], got["gaps"]), ("REVIEW", []))
                clue, = got["clues"]
                self.assertEqual((clue["object_id"], clue["pin"], clue["segment"]), (*CPIN, "BC"))
                self.assertEqual(clue["code"], "migrated_terminal_still_listed")
                rerouted, rerouted_pin = self._make_capture("post", doc, bc="current", native_c_net="native-green")
                cleared = self._check(before, (rerouted, replace(rerouted_pin, nets=pin.nets)))
                self.assertEqual(cleared["status"], "NO_CLUE")
                revoked = self._check(before, (after, replace(pin, nets=(retained, NEW_LINK))))
                self.assertEqual((revoked["status"], revoked["clues"]), ("UNKNOWN", []))

    def test_only_confirmed_former_net_supports_residue_not_a_third_net_or_phantom_target(self):
        self.names = self.names | {"native-green": "independent current green network"}
        before = self._make_capture("pre", _netdoc(NAMED))
        retained = replace(OLD_LINK, label="aka-still-red-in-current")
        target = residue.NetLink(OLD, "native-green", "reviewed-green")
        after, pin = self._make_capture("post", _netdoc(NAMED), bc="current", native_c_net="native-blue")
        got = self._check(before, (after, replace(pin, nets=(retained, NEW_LINK, target))))
        self.assertEqual((got["status"], got["clues"]), ("UNKNOWN", []))
        self.assertEqual(got["gaps"], [dict(code="current_copper_not_on_proved_former_net",
                                            object_id=CPIN[0], pin=CPIN[1], segment="BC")])
        stale, stale_pin = self._make_capture("post", _netdoc(NAMED))
        false_target = replace(target, native_net="nonexistent-native-net")
        got = self._check(before, (stale, replace(stale_pin, nets=(retained, NEW_LINK, false_target))))
        self.assertEqual((got["status"], got["clues"]), ("UNKNOWN", []))
        self.assertEqual(got["gaps"][0]["code"], "current_network_binding_unproved")

        # The native audit's copper/endpoint witnesses can still agree
        # when an independently pinned snapshot omitted the target NET fact.
        snap = stale.reference
        no_net_fact = Snapshot(snap.project_id, snap.revision, snap.snapshot_kind,
                               tuple(f for f in snap.facts if f.object_id != "net/native-green"))
        omit = self._check(before, (replace(stale, reference=no_net_fact),
                                    replace(stale_pin, nets=(retained, NEW_LINK, target),
                                            reference_snapshot_sha256=no_net_fact.fingerprint)))
        self.assertEqual((omit["status"], omit["clues"]), ("UNKNOWN", []))
        self.assertEqual(omit["gaps"][0]["code"], "current_network_binding_unproved")

    def test_migration_without_current_reviewed_semantic_net_held(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        current, pin = self._make_capture("post", _netdoc({"01": OLD, "1": TARGET}))
        report = self._check(before, (current, replace(pin, nets=(OLD_LINK,))))
        self.assertEqual((report["status"], report["clues"]), ("UNKNOWN", []))
        self.assertTrue(any(g["code"] == "current_network_binding_unproved" for g in report["gaps"]))

    def test_unknown_native_membership_or_unadmitted_reference_does_not_make_absence(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        for opts in (dict(bc="unknown"), dict(bc="no-inventory"), dict(peer_bc="absent"),
                     dict(peer_bc="other_pin"), dict(bad_reference=True)):
            with self.subTest(opts=opts):
                after = self._make_capture("post", _netdoc(DELETED), **opts)
                result = self._check(before, after)
                self.assertEqual((result["status"], result["clues"]), ("UNKNOWN", []))

    def test_native_capture_with_deleted_own_endpoint_is_refused_by_real_fact_gate(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        after, pin = self._make_capture("post", _netdoc(DELETED), bc="absent", native_pin=False)
        old_trace = next(row for row in before[0].observed.physical.traces
                         if row.copper_id == before[1].segments[1].copper_id)
        invalid = replace(after.observed.physical,
                          traces=(*after.observed.physical.traces, replace(old_trace, copper_id=pin.segments[1].copper_id)))
        invalid_receipt = invalid.fingerprint()
        stale = replace(after, observed=replace(after.observed,
                                                physical=invalid, expected_physical_sha256=invalid_receipt))
        with self.assertRaisesRegex(ValueError, "线铜端点"):
            stale.observed.snapshot()
        result = self._check(before, (stale, replace(pin, observed_physical_sha256=invalid_receipt)))
        self.assertEqual(result["clues"], [])
        self.assertEqual(result["gaps"], [{"code": "native_terminal_evidence_unavailable", "side": "after"}])

    def test_wrong_pad_cross_board_map_or_export_and_reference_replay(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        after, pin = self._make_capture("post", _netdoc(DELETED))
        changed = replace(pin.pads[0], pad_key="another-physical-pad")
        wrong_terminal = replace(pin.pads[0], terminal=pin.pads[1].terminal)
        tests = (
            (after, replace(pin, board_id="different-board")),
            (after, replace(pin, pads=(changed, pin.pads[1]))),
            (after, replace(pin, pads=(wrong_terminal, pin.pads[1]))),
            (after, replace(pin, segments=tuple(row for row in pin.segments if row.segment != "BC"))),
            (after, replace(pin, reference_snapshot_sha256="5" * 64)),
            (replace(after, reference=before[0].reference), pin),
            (replace(after, reference_physical=after.observed.physical), pin),
            (replace(after, reference_physical=None), pin),
            (replace(after, export=before[0].export), pin),
        )
        for current in tests:
            with self.subTest(pin=current[1]):
                got = self._check(before, current)
                self.assertEqual((got["status"], got["clues"]), ("UNKNOWN", []))
        # Neither hashing a re-sealed old export nor forcing the same edition
        # gives a new valid logical/native pairing.
        wrong = logical_fixture.seal(_netdoc(DELETED), before[1].project_fingerprint)
        got = self._check(before, (replace(after, export=wrong), replace(pin, export_sha256=_bytes(wrong))))
        self.assertEqual(got["gaps"], [{"code": "dual_net_evidence_unavailable"}])

    def test_scope_does_not_publish_or_count_unapproved_terminal_or_segment(self):
        hidden = logical_fixture.part(HIDDEN[0], "Secret-R88", {HIDDEN[1]: OLD})
        before = self._make_capture("pre", _netdoc(NAMED))
        secure = self._make_capture("post", _netdoc(DELETED))
        with_hidden_before = self._make_capture("pre", _netdoc(NAMED, extra=(hidden,)), hidden=True)
        with_hidden_after = self._make_capture("post", _netdoc(DELETED), hidden=True)
        self.assertEqual(self._check(before, secure), self._check(with_hidden_before, with_hidden_after))

        def narrow(item):
            current, pin = item
            return current, replace(pin, pads=(pin.pads[1],),
                                    segments=tuple(v for v in pin.segments if v.segment == "AB"))

        scope = replace(self.scope, terminals=(CZERO,), segments=("AB",))
        report = self._check(narrow(with_hidden_before), narrow(with_hidden_after), scope=scope)
        self.assertEqual((report["status"], report["clues"], report["gaps"]), ("NO_CLUE", [], []))
        with patch.object(net_endpoint_delta, "compare", wraps=net_endpoint_delta.compare) as read:
            report = self._check(before, secure, scope=None)
        self.assertFalse(read.called)
        self.assertEqual(report["gaps"], [{"code": "current_authorized_board_projection_required"}])
        report = self._check(before, secure, scope=scope)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["clues"], [])

    def test_known_residue_different_from_unavailable_neighbor_in_same_audited_capture(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        main, pin = self._make_capture("post", _netdoc(DELETED))
        taken = main.observed.physical
        tee = pin.segments[2].copper_id
        ours = replace(taken, traces=tuple(replace(row, terminals=None) if row.copper_id == tee else row
                                          for row in taken.traces))
        updated = replace(main, observed=replace(main.observed, physical=ours, expected_physical_sha256=ours.fingerprint()))
        report = self._check(before, (updated, replace(pin, observed_physical_sha256=ours.fingerprint())))
        self.assertEqual(report["status"], "REVIEW")
        self.assertEqual([clue["segment"] for clue in report["clues"]], ["BC"])
        self.assertEqual([gap["segment"] for gap in report["gaps"]], ["tee"])

    def test_unrecognized_old_key_and_refuted_retirement_are_not_bc_cleared(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        after, pin = self._make_capture("post", _netdoc(DELETED))
        for link in (replace(pin.segments[1], copper_id=before[1].segments[1].copper_id),
                     replace(pin.segments[1], present=False)):
            with self.subTest(link=link):
                held = pin.segments[:1] + (link,) + pin.segments[2:]
                report = self._check(before, (after, replace(pin, segments=held)))
                self.assertEqual((report["status"], report["clues"]), ("UNKNOWN", []))
                self.assertEqual(report["gaps"][0]["segment"], "BC")

    def test_same_position_different_unreviewed_copper_key_is_not_inferred_bridge(self):
        before = self._make_capture("pre", _netdoc(NAMED))
        after, pin = self._make_capture("post", _netdoc(DELETED), copper_prefix="new-keys/")
        # Simulate the documented reviewed segment link being unavailable,
        # not merely an actual per-version capture whose ID was rekeyed.
        pin = replace(pin, segments=tuple(pair for pair in pin.segments if pair.segment != "BC"))
        result = self._check(before, (after, pin))
        self.assertEqual((result["status"], result["clues"]), ("UNKNOWN", []))


if __name__ == "__main__":
    unittest.main()
