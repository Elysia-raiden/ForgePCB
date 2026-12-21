"""Real A28 retained sources through the ordinary reader and the user CLI."""

from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

import a28_residual_fixture as fixture
import test_a28_saved_residual_cli as a28
import test_pcb_preflight as preflight

from forgepcb import native_file_strict, native_files


_ORDER = ("saved-copper-path", "saved-residual")
_DECLARED = dict(uid="uid-01", pin="01", owner_id="local:uid-01", local_pad_id="e6")
_ADDED = dict(uid="absent-uid", pin="007", owner_id="absent-owner", local_pad_id="absent-local")
_PAD_NET = '["PAD_NET","local:uid-01","01","e6"]'
_INTENT_PATH = "residual_intent/held-intent.json"


class A129ResidualRelatedTests(TestCase):
    def setUp(self):
        self.case = a28.A28SavedResidualCliTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def ordinary(self, *, residual=True):
        c = self.case
        return native_files.inspect_retained(
            c.current.files, identity_path=c.pin, evidence_path=c.scope, saved_copper_path=True,
            saved_residual=residual, parent_files=c.parent.files, parent_identity_path=c.historical_pin,
            residual_relation_path=c.relation, residual_intent_path=c.intent, copper_terminals_path=c.anchors,
        )

    def test_four_declared_conflicts_keep_the_original_evidence_and_copper_path(self):
        def net(row):
            row[0]["pcb_pad_net"] = "wrong"

        def uid(row):
            row[0]["uid"] = "wrong"

        def added(row):
            row.append(dict(_ADDED, pcb_pad_net="A", purpose="OTHER", reason="independent synthetic negative"))

        net_reason = "RESIDUAL_TERMINAL_NET_MEMBERSHIP_MISMATCH"
        cases = (
            ("current", net, net_reason, _DECLARED, 0, True),
            ("current", uid, "RESIDUAL_TERMINAL_IDENTITY_MISMATCH", dict(_DECLARED, uid="wrong"), 0, True),
            ("current", added, "RESIDUAL_TERMINAL_DECLARED_BUT_NOT_SAVED", _ADDED, 7, False),
            ("parent", net, net_reason, _DECLARED, 0, True),
        )
        for cut, change, reason, expected, index, saved in cases:
            with self.subTest(cut=cut, reason=reason):
                self.case.setup_cuts(modify=lambda raw: change(raw[cut]["terminals"]))
                board = getattr(self.case, cut).files.pcb
                line = preflight.location(board, fixture.PCB, _PAD_NET) if saved else None
                where = dict(path=_INTENT_PATH, json_pointer=f"/{cut}/terminals/{index}")
                report = self.ordinary()
                consumers = report.record()["consumers"]
                raw = consumers["saved_residual"]
                ordinary, = raw["issues"]
                self.assertEqual((raw["terminal_intent"]["state"], ordinary["code"], ordinary["cut"],
                                  ordinary["expected_location"], ordinary["location"]["line"], ordinary["related"],
                                  consumers["saved_copper_path"]["copper_path"]["state"]),
                                 ("MISMATCH", reason, cut, where, line, expected, "CONNECTED"))

                summaries = []
                for domains in (_ORDER, _ORDER[::-1], _ORDER[1:]):
                    with self.subTest(required=domains):
                        code, body, scopes = self.case.cold(domains)
                        lane = scopes["saved-residual"]
                        issue, = lane["issues"]
                        self.assertEqual((code, body["strict"]["state"], lane["state"], lane["custody"]["state"],
                                          lane["terminal_intent"]["state"], lane["residual"]),
                                         (1, "MISMATCH", "MISMATCH", "BOUND", "MISMATCH",
                                          {"state": "UNKNOWN", "evaluated": False}))
                        self.assertEqual((issue["reason"], issue["cut"], issue["related"],
                                          issue["expected_location"], issue["file"], issue.get("line")),
                                         (reason, cut, [expected], where,
                                          "pcb/generated.epcb2" if saved else _INTENT_PATH, line))
                        if saved:
                            self.assertEqual(issue["native_object_id"], _PAD_NET)
                        else:
                            self.assertNotIn("line", issue)
                            self.assertNotIn("native_object_id", issue)
                        if "saved-copper-path" in domains:
                            copper = scopes["saved-copper-path"]
                            self.assertEqual((copper["state"], copper["copper_path"]["state"]), ("MATCH", "CONNECTED"))
                        self.assertEqual(body["strict"]["summary"]["first"], dict(domain="saved-residual", **issue))
                        summaries.append(body["strict"]["summary"]["first"])
                if summaries:
                    self.assertEqual(summaries, [summaries[0]] * 3)
                with self.subTest(entry="record"):
                    direct = native_file_strict.record(report, required=_ORDER)
                    self.assertEqual(direct["strict"]["domains"][1]["issues"][0]["related"], (expected,))
                    self.assertEqual(raw["issues"][0]["related"], expected)

    def test_missing_declaration_remains_a_conflict_without_related(self):
        self.case.setup_cuts(retired=False, modify=lambda raw: raw["current"]["terminals"].pop(0))
        code, body, scopes = self.case.cold(_ORDER[::-1])
        issue = body["strict"]["summary"]["first"]
        self.assertEqual((code, issue["reason"], issue["cut"], issue["native_object_id"],
                          issue["expected_location"], scopes["saved-copper-path"]["state"]),
                         (1, "RESIDUAL_TERMINAL_SAVED_BUT_UNDECLARED", "current", _PAD_NET,
                          dict(path=_INTENT_PATH, json_pointer="/current/terminals"), "MATCH"))
        self.assertNotIn("related", issue)

    def test_existing_related_sequence_and_restored_original_behave_as_before(self):
        self.case.setup_cuts(restore_pad=True)
        ordinary = self.ordinary().record()["consumers"]["saved_residual"]
        original, = ordinary["issues"]
        self.assertEqual(original["code"], "RESIDUAL_TERMINAL_SAVED_COVERAGE_UNVERIFIED")
        code, body, scopes = self.case.cold(_ORDER)
        lane = scopes["saved-residual"]
        self.assertEqual((code, body["strict"]["state"], lane["state"], scopes["saved-copper-path"]["state"]),
                         (1, "UNVERIFIED", "UNVERIFIED", "MATCH"))
        self.assertEqual(lane["issues"][0]["related"], list(original["related"])[:4])

        self.case.setup_cuts()
        c = self.case
        fixed_intent, fixed_scope = c.intent.read_bytes(), c.scope.read_bytes()
        raw = json.loads(fixed_intent)
        raw["current"]["terminals"][0]["pcb_pad_net"] = "wrong"
        c.write(c.intent, raw)
        evidence = json.loads(fixed_scope)
        evidence["residual_intent"]["sha256"] = sha256(c.intent.read_bytes()).hexdigest()
        c.write(c.scope, evidence)

        with patch.object(native_files, "_selected_bytes", wraps=native_files._selected_bytes) as reads:
            selected = native_file_strict.inspect(
                c.current.files, required=_ORDER[:1], identity_path=c.pin, evidence_path=c.scope,
                parent_files=c.parent.files, parent_identity_path=c.historical_pin,
                residual_relation_path=c.relation, residual_intent_path=c.intent, copper_terminals_path=c.anchors)
        blocked = {p.name for p in (c.historical_pin, c.relation, c.intent)}
        self.assertFalse(blocked & {call.args[1] for call in reads.call_args_list})
        self.assertEqual((selected["strict"]["state"], selected["strict"]["required"]), ("MATCH", _ORDER[:1]))
        cold_code, _, _ = c.cold(_ORDER[:1])
        self.assertEqual(cold_code, 0)

        c.intent.write_bytes(fixed_intent)
        c.scope.write_bytes(fixed_scope)
        code, body, scopes = c.cold(_ORDER)
        lane = scopes["saved-residual"]
        self.assertEqual((code, body["strict"]["state"], lane["state"], lane["residual"]["state"],
                          lane["residual"]["write_authorized"], lane["residual"]["release_authorized"]),
                         (0, "MATCH", "MATCH", "REVIEW_ONLY", False, False))
        self.assertEqual(lane["issues"], [])

    def test_stale_parent_still_withholds_residual_without_hiding_current_copper(self):
        self.case.setup_cuts()
        c = self.case
        relation = json.loads(c.relation.read_bytes())
        relation["parent"]["revision"] = "older-than-retained-before"
        c.write(c.relation, relation)
        evidence = json.loads(c.scope.read_bytes())
        evidence["residual_relation"]["sha256"] = sha256(c.relation.read_bytes()).hexdigest()
        c.write(c.scope, evidence)
        code, body, scopes = c.cold(_ORDER)
        lane = scopes["saved-residual"]
        issue, = lane["issues"]
        self.assertEqual(body["strict"]["summary"]["first"]["reason"], "VIA_BARREL_PLATING_AND_INTERFACE_UNVERIFIED")
        self.assertEqual((code, lane["state"], lane["residual"], issue["reason"], issue["input"],
                          scopes["saved-copper-path"]["state"]),
                         (1, "UNVERIFIED", {"state": "UNKNOWN", "evaluated": False},
                          "residual_parent_revision_unverified", "parent_identity", "MATCH"))
        self.assertNotIn("related", issue)
