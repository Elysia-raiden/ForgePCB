"""Independent declared intent over the shared public A28 captured fragments."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import board, native_file_residual_intent as intent
from forgepcb.native_file_expected_terminals import TerminalSource
import a28_residual_fixture as common
import test_pcb_preflight as fixture


# Explicit written expectations, never generated from the reader or PCB.
_EXPECTED = (
    ("uid-01", "01", "local:uid-01", "e6", "GND", "OTHER"),
    ("uid-1", "1", "local:uid-1", "e6", "GND", "OTHER"),
    ("uid-1", "007", "local:uid-1", "e8", "B", "RESERVED"),
    ("uid-b", "01", "local:uid-b", "e6", "B", "TESTPOINT"),
    ("uid-b", "1", "local:uid-b", "e8", "A", "ACTIVE"),
    ("uid-b", "2", "local:uid-b", "e9", "GND", "OTHER"),
    ("uid-d", "1", "local:uid-d", "e6", "A", "ACTIVE"),
    ("uid-d", "02", "local:uid-d", "e8", "A", "ACTIVE"),
)
_FIELDS = ("uid", "pin", "owner_id", "local_pad_id", "pcb_pad_net", "purpose")
_C = dict(zip(_FIELDS[:4], _EXPECTED[-1][:4], strict=True))
_LINE = dict(object_id="track:1", retain=False, purpose="ROUTE", reason="ordinary synthetic trace")


class A28ResidualIntentTests(unittest.TestCase):
    def setUp(self):
        self.scene = common.ResidualFixture(self)

    def captures(self, *, first=True, retired=True, middle=False, **kwargs):
        p = self.scene.make("r4", library_first=first, middle=middle)
        c = self.scene.make("r5", retired=retired, library_first=not first, middle=middle,
                            metadata_revision=not retired, **kwargs)
        return p, c, p.capture(), c.capture()

    @staticmethod
    def declaration(parent, current, *, retired=True):
        def rows(current_rows):
            roster = _EXPECTED[:-1] if current_rows and retired else _EXPECTED
            return [dict(zip(_FIELDS, values, strict=True), reason="retained purpose for synthetic roster")
                    for values in roster]
        return dict(format=intent.INTENT_FORMAT, scope="PCB_TERMINALS", source_id="held-bare-context",
                    project_id=common.PROJECT, mode=common.MODE, variant=common.VARIANT,
                    parent_revision=parent.matched_identity.revision, parent_fingerprint=parent.observed_fingerprint,
                    current_revision=current.matched_identity.revision, current_fingerprint=current.observed_fingerprint,
                    parent=dict(pcb_document_id="p-b", terminals=rows(False), line_intents=[dict(_LINE)]),
                    current=dict(pcb_document_id="p-b", terminals=rows(True), line_intents=[dict(_LINE)]),
                    retirements=[dict(_C, kind="REMOVED", reason="original C retired in this revision")] if retired else [])

    @staticmethod
    def supplied(parent, current, *, raw=None, declared=None, **scope):
        data = declared or A28ResidualIntentTests.declaration(parent, current)
        content = raw if raw is not None else json.dumps(data).encode()
        return replace(intent.PinnedResidualIntent(
            data["source_id"], "held/termination.json", content, sha256(content).hexdigest(), common.PROJECT,
            common.MODE, common.VARIANT, parent.matched_identity.revision, parent.observed_fingerprint,
            current.matched_identity.revision, current.observed_fingerprint), **scope)

    def refused(self, parent, current, supplied, code, *, state="UNVERIFIED", competing=()):
        result, report = intent.read_terminal_change(parent, current, supplied=supplied, competing_sources=competing)
        self.assertIsNone(result, report)
        self.assertEqual(report["state"], state, report)
        self.assertIn(code, [i["code"] for i in report["issues"]], report)
        return report

    @staticmethod
    def target(rows, kind, name):
        return next(body for head, body in rows if head["type"] == kind and board.normalized(head["id"]) == name)

    def test_actual_parent_c_current_physical_deletion_and_independent_intent_join(self):
        for first, middle in ((True, False), (False, True)):
            with self.subTest(first=first, middle=middle):
                pf, cf, p, c = self.captures(first=first, middle=middle)
                held = self.supplied(p, c)
                before = pf.files.pcb.read_bytes(), cf.files.pcb.read_bytes()
                with patch.object(Path, "open", side_effect=AssertionError("unexpected original reopen")):
                    got, report = intent.read_terminal_change(p, c, supplied=held)
                self.assertEqual(report["state"], "BOUND", report)
                self.assertEqual((len(got.parent), len(got.current), len(got.retired)), (8, 7, 1))
                self.assertEqual(got.source.sha256, held.expected_sha256)
                retired, = got.retired
                self.assertEqual(retired.terminal.pad_net_source.object_id, common.C)
                self.assertEqual(retired.terminal.pad_net_source.line, fixture.location(pf.files.pcb, common.PCB, common.C))
                self.assertEqual(retired.terminal.pad_source.line,
                                 fixture.location(pf.files.pcb, fixture.edge.PACKAGES[3], "e8"))
                self.assertEqual(retired.terminal.uid_sources[0].object_id, "local:uid-d:saved-id")
                self.assertEqual(retired.terminal.expected_pointer, "/parent/terminals/7")
                self.assertEqual(got.retirement.source_ref, "held/termination.json#/retirements/0")
                self.assertEqual([row["kind"] for row in report["changes"]], ["RETIRED"])
                self.assertEqual({p.purpose for p in got.protected}, {"RESERVED", "TESTPOINT"})
                self.assertTrue(all(row.effective_retain is False for row in got.lines))
                self.assertEqual(got.lines[-1].source.line, fixture.location(cf.files.pcb, common.PCB, "track:1"))
                self.assertEqual((pf.files.pcb.read_bytes(), cf.files.pcb.read_bytes()), before)

    def test_presence_and_omitted_declaration_are_not_retirement(self):
        _, _, p, c = self.captures(retired=False)
        raw = self.declaration(p, c, retired=False)
        bound, report = intent.read_terminal_change(p, c, supplied=self.supplied(p, c, declared=raw))
        self.assertEqual((report["state"], bound.retired), ("BOUND", ()))
        raw["current"]["terminals"].pop()
        omitted = self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_TERMINAL_SAVED_BUT_UNDECLARED",
                               state="MISMATCH")
        witness, = omitted["issues"]
        self.assertEqual(witness["location"]["object_id"], common.C)
        raw["current"]["terminals"] = self.declaration(p, c, retired=False)["current"]["terminals"]
        raw["retirements"] = [dict(_C, kind="REMOVED", reason="does not match the actual cut")]
        self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_RETIREMENT_TERMINAL_STILL_PRESENT",
                     state="MISMATCH")

    def test_pad_without_assignment_and_no_independent_retirement_do_not_pass(self):
        _, _, p, c = self.captures(restore_raw_pad=True)
        self.refused(p, c, self.supplied(p, c), "RESIDUAL_TERMINAL_SAVED_COVERAGE_UNVERIFIED")
        raw = self.declaration(p, c)
        raw["current"]["terminals"][0]["pcb_pad_net"] = "A"  # another exact saved PAD contradicts this literal
        partial = self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_TERMINAL_NET_MEMBERSHIP_MISMATCH",
                               state="MISMATCH")
        self.assertIn("RESIDUAL_TERMINAL_SAVED_COVERAGE_UNVERIFIED", {x["code"] for x in partial["issues"]})
        self.assertFalse(partial["changes"])
        _, _, p, c = self.captures()
        raw = self.declaration(p, c)
        raw["retirements"] = []
        result = self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_ABSENT_WITHOUT_RETIREMENT_INTENT")
        self.assertEqual(result["changes"][0]["kind"], "ABSENT_WITHOUT_RETIREMENT_INTENT")

    def test_present_disabled_unfitted_testpoint_and_unknown_are_not_physical_retirement(self):
        _, _, p, c = self.captures(retired=False)
        for purpose, active in (("DISABLED", False), ("UNFITTED", False), ("TESTPOINT", True), ("UNKNOWN", None)):
            with self.subTest(purpose=purpose):
                raw = self.declaration(p, c, retired=False)
                raw["current"]["terminals"][-1]["purpose"] = purpose
                got, report = intent.read_terminal_change(p, c, supplied=self.supplied(p, c, declared=raw))
                self.assertEqual((report["state"], got.retired), ("BOUND", ()))
                found, = [row for row in got.current if row.terminal.pad_net_source.object_id == common.C]
                self.assertIs(found.active, active)
                self.assertEqual(found.protects, purpose in ("TESTPOINT", "UNKNOWN"))
                self.assertEqual(report["changes"][0]["kind"], "PRESENT_WITH_CHANGED_INTENT_OR_NET")
        _, _, p, c = self.captures()
        for purpose, code in (("DISABLED", "RESIDUAL_RETIREMENT_PRIOR_INTENT_OR_LOCK_UNVERIFIED"),
                              ("UNFITTED", "RESIDUAL_RETIREMENT_PRIOR_INTENT_OR_LOCK_UNVERIFIED"),
                              ("UNKNOWN", "RESIDUAL_RETIREMENT_PRIOR_INTENT_OR_LOCK_UNVERIFIED"),
                              ("TESTPOINT", "RESIDUAL_RETIREMENT_PROTECTED_TERMINAL"),
                              ("RESERVED", "RESIDUAL_RETIREMENT_PROTECTED_TERMINAL")):
            with self.subTest(purpose=purpose):
                raw = self.declaration(p, c)
                raw["parent"]["terminals"][-1]["purpose"] = purpose
                self.refused(p, c, self.supplied(p, c, declared=raw), code)

    def test_same_display_ref_or_physical_owner_local_replacement_does_not_prove_retirement(self):
        _, current, p, _ = self.captures(retired=False)

        def owner(rows):
            self.target(rows, "ATTR", "local:uid-d:saved-id")["value"] = "uid-d-replacement"

        fixture.edit(current.files.pcb, "PCB", common.PCB, owner)
        c = self.scene.repin(current.root, current.files, "r5").capture()
        raw = self.declaration(p, c, retired=False)
        for row in raw["current"]["terminals"][-2:]:
            row["uid"] = "uid-d-replacement"  # independently asserted replacement, same owner/footprint/display ref
        raw["retirements"] = [dict(_C, kind="REMOVED", reason="older terminal identity not current")]
        result = self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_REPLACED_OR_REPINNED")
        self.assertIn("REPLACED_OR_REPINNED", {row["kind"] for row in result["changes"]})

    def test_wrong_pin_net_scope_and_source_refuse_without_default_or_path_read(self):
        _, _, p, c = self.captures()
        raw = self.declaration(p, c)
        raw["current"]["terminals"][3]["pin"] = "001"
        self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_TERMINAL_SAVED_BUT_UNDECLARED",
                     state="MISMATCH")
        raw = self.declaration(p, c)
        raw["current"]["terminals"][3]["pcb_pad_net"] = "A"
        self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_TERMINAL_NET_MEMBERSHIP_MISMATCH",
                     state="MISMATCH")
        good = self.supplied(p, c)
        with patch.object(intent, "_saved_evidence", side_effect=AssertionError("read not admitted")):
            self.refused(p, c, None, "INDEPENDENT_RESIDUAL_INTENT_MISSING")
            self.refused(p, c, replace(good, expected_sha256="0" * 64), "RESIDUAL_INTENT_DIGEST_UNVERIFIED")
            for scope in ({"variant": "unfitted"}, {"mode": "other"}, {"parent_revision": "not-r4"},
                          {"current_fingerprint": p.observed_fingerprint}):
                wanted = "RESIDUAL_INTENT_DECLARED_SCOPE_UNVERIFIED" if set(scope) & {"variant", "mode"} else (
                    "RESIDUAL_INTENT_RELATION_CUT_UNVERIFIED")
                self.refused(p, c, replace(good, **scope), wanted)
            self.refused(p, p, good, "RESIDUAL_INTENT_RELATION_CUT_UNVERIFIED")
            self.refused(p, c, replace(good, locator="./PCB/GENERATED.EPCB2"), "RESIDUAL_INTENT_SOURCE_NOT_DISTINCT")
            self.refused(p, c, good, "RESIDUAL_INTENT_SOURCE_NOT_DISTINCT",
                         competing=(TerminalSource(good.source_id, None, "2" * 64),))
            self.refused(p, c, self.supplied(p, c, declared=dict(self.declaration(p, c), complete=True)),
                         "RESIDUAL_INTENT_FORMAT_UNVERIFIED")
        raw = self.declaration(p, c)
        raw["current"]["terminals"].append(dict(raw["current"]["terminals"][4]))
        self.refused(p, c, self.supplied(p, c, declared=raw), "RESIDUAL_TERMINAL_ROSTER_FORMAT_UNVERIFIED")

    def test_saved_owner_lock_beats_independent_active_removal(self):
        parent, _, _, c = self.captures()
        fixture.edit(parent.files.pcb, "PCB", common.PCB, lambda rows:
                     self.target(rows, "COMPONENT", "local:uid-d").update(locked=True))
        p = self.scene.repin(parent.root, parent.files, "r4").capture()
        self.refused(p, c, self.supplied(p, c), "RESIDUAL_RETIREMENT_PROTECTED_TERMINAL")

    def test_only_exact_live_line_with_positive_nonretention_and_raw_unlock_can_qualify(self):
        for raw_lock in (True, None):
            with self.subTest(raw_lock=raw_lock):
                _, current, p, _ = self.captures()
                def trace(rows):
                    body = self.target(rows, "LINE", "track:1")
                    if raw_lock is None:
                        body.pop("locked")
                    else:
                        body["locked"] = raw_lock
                fixture.edit(current.files.pcb, "PCB", common.PCB, trace)
                c = self.scene.repin(current.root, current.files, "r5").capture()
                got, report = intent.read_terminal_change(p, c, supplied=self.supplied(p, c))
                line, = [x for x in got.lines if x.cut == "current"]
                self.assertIs(line.locked, raw_lock)
                self.assertIs(line.effective_retain, raw_lock)
                self.assertEqual(report["state"], "BOUND")
                if raw_lock is None:
                    self.assertEqual(report["current"]["line_issues"][0]["code"], "RESIDUAL_LINE_RETENTION_UNVERIFIED")

        _, _, p, c = self.captures()
        raw = self.declaration(p, c)
        raw["current"]["line_intents"] = [
            dict(_LINE, object_id="p-b"), dict(_LINE, purpose="RESERVED"),
            dict(_LINE, retain=None, purpose="UNKNOWN"), dict(_LINE, object_id="track:0")]
        got, report = intent.read_terminal_change(p, c, supplied=self.supplied(p, c, declared=raw))
        self.assertEqual(report["state"], "BOUND")
        self.assertEqual({x.object_id for x in got.lines if x.cut == "current"}, {"track:0"})
        self.assertEqual({x["code"] for x in report["current"]["line_issues"]},
                         {"RESIDUAL_LINE_INTENT_AMBIGUOUS", "RESIDUAL_LINE_INTENT_SOURCE_UNVERIFIED"})
