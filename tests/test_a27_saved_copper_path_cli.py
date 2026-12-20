"""Explicit same-capture bare copper path through the real offline entry."""
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import board, native_file_strict, native_files
from forgepcb.__main__ import main
import test_a22_native_files_combined as common
import test_a26_clearance_cli as clearance
import test_pcb_preflight as preflight


_PAIR = (dict(uid="uid-b", owner_id="local:uid-b", pin="1", local_pad_id="e8"),
         dict(uid="uid-d", owner_id="local:uid-d", pin="1", local_pad_id="e6"))


class A27SavedCopperPathCliTests(TestCase):
    def setUp(self):
        self.legacy = clearance.A26ClearanceCliTests()
        self.legacy.setUp()
        self.addCleanup(self.legacy.doCleanups)
        self.scene = self.legacy.case
        self.pad = self.scene.pad
        self.files = native_files.NativeFileSet(self.pad.entry, (self.pad.page,), self.pad.pcb)
        self.terminal = self.pad.outline.with_name("independent-copper-terminals.json")
        self.fixture()

    def fixture(self, *, end=360, layer=2, unsupported=False, saved_label="A"):
        def set_rows(rows):
            rows[:] = [(head, body) for head, body in rows if not head["id"].endswith(":saved-id")]
            for head, body in rows:
                if head["id"] == "track:0":
                    body.update(layerId=layer, netName=saved_label, startX=60, startY=160, endX=end, endY=160)
                if head["id"] == "track:1":
                    if unsupported:
                        body["layerIdReplacements"] = {"1": 2}
                    else:
                        body.pop("layerIdReplacements", None)
            rows.extend(preflight.record("ATTR", f"{owner}:saved-id",
                        dict(parentId=owner, key="Unique ID", value=uid))
                        for uid in preflight.edge.UIDS for owner in ("local:" + uid,))

        preflight.edit(self.pad.pcb, "PCB", "p-b", set_rows)
        self.pad.bind_identity()
        self.scene._rules()
        self.declaration()

    def declaration(self, *, pair=_PAIR, older=False):
        # Deliberately authored held criteria, never copied from any readback
        # projection: only two terminal IDs, no implied path or result.
        held = json.loads(self.pad.evidence.read_bytes())
        declared = dict(format="forgepcb.native-files-expected-terminal-pair/1", source_id="held-fixture-terminal-pair",
                        project_id=held["project_id"], revision="fixture-an-earlier-revision" if older else held["revision"],
                        native_fingerprint=held["native_fingerprint"], pcb_document_id="p-b",
                        intent="CONNECT", terminals=pair)
        self.terminal.write_bytes(common._json(declared))
        held["copper_terminals"] = common.A22NativeFilesCombinedTests._ref(self.terminal, declared["source_id"])
        self.pad.evidence.write_bytes(common._json(held))

    def cold(self, domains, *extra, terminals=True):
        flags = tuple(part for name in domains for part in ("--require", name))
        selection = ("--copper-terminals", self.terminal) if terminals else ()
        before = self.terminal.read_bytes(), self.terminal.stat().st_mtime_ns
        code, body = self.pad.run_cli("--evidence", self.pad.evidence, *flags, *selection, *extra)
        self.assertEqual((self.terminal.read_bytes(), self.terminal.stat().st_mtime_ns), before)
        return code, body, {row["domain"]: row for row in body["strict"]["domains"]}

    def test_real_same_saved_route_has_witness_for_each_edge_without_outline_or_rules(self):
        code, body, scoped = self.cold(("saved-copper-path",))
        result = scoped["saved-copper-path"]
        self.assertEqual((code, body["identity_state"], result["state"], result["copper_path"]["state"]),
                         (0, "MATCH", "MATCH", "CONNECTED"), result)
        expected = {board.normalized(json.dumps(("PAD_NET", row["owner_id"], row["pin"], row["local_pad_id"])))
                    for row in _PAIR}
        proof = result["terminal_evidence"]
        self.assertEqual((proof["state"], proof["source"]["sha256"]),
                         ("BOUND", sha256(self.terminal.read_bytes()).hexdigest()))
        self.assertEqual({row["pad_net_source"]["object_id"] for row in proof["terminals"]}, expected)
        witness = result["copper_path"]["witness"]
        self.assertGreaterEqual(len(witness), 2)
        all_origins = set()
        for edge in witness:
            self.assertEqual((edge["native_layer"], edge["relation"], len(edge["sources"])), (2, "OVERLAP", 2))
            for at in edge["sources"]:
                self.assertEqual((at["path"], at["line"]),
                    ("pcb/generated.epcb2", preflight.location(self.pad.pcb, at["document"], at["object_id"])))
                all_origins.add(at["object_id"])
        self.assertTrue((expected | {"track:0"}) <= all_origins)
        self.assertIn("clearance", result["outside_scope"])
        self.assertNotIn("clearance_check", result)

    def test_real_tangent_gap_other_face_and_unknown_alternate_have_distinct_proofs(self):
        for end, layer, unsupported, expected in ((340, 2, False, "UNKNOWN"), (339, 2, False, "DISCONNECTED"),
                                                   (360, 1, False, "DISCONNECTED"), (339, 2, True, "UNKNOWN")):
            with self.subTest(end=end, layer=layer, unsupported=unsupported):
                self.fixture(end=end, layer=layer, unsupported=unsupported)
                code, _, scoped = self.cold(("saved-copper-path",))
                result = scoped["saved-copper-path"]
                self.assertEqual((code, result["state"], result["terminal_evidence"]["state"],
                                  result["copper_path"]["state"]),
                                 (1, "MISMATCH" if expected == "DISCONNECTED" else "UNVERIFIED",
                                  "BOUND", expected), result)
                self.assertNotIn("witness", result["copper_path"])
                if expected == "DISCONNECTED":
                    self.assertTrue(result["coverage"]["complete"])
                    self.assertIn("EXPECTED_SAVED_COPPER_PATH_DISCONNECTED", {i["reason"] for i in result["issues"]})
                if unsupported:
                    self.assertFalse(result["coverage"]["complete"])
                if end == 340:
                    edges = result["possible_contacts"]["items"]
                    self.assertTrue(any(row["relation"] == "TANGENT" and row["native_layer"] == 2
                                        and any(at["object_id"] == "track:0" for at in row["sources"])
                                        for row in edges))

    def test_unequal_saved_labels_do_not_erase_actual_route_or_contact_evidence(self):
        self.fixture(saved_label="B")
        code, _, scoped = self.cold(("saved-copper-path",))
        result = scoped["saved-copper-path"]
        self.assertEqual((code, result["state"], result["copper_path"]["state"]), (0, "MATCH", "CONNECTED"))
        contacts = result["incompatible_contacts"]
        self.assertGreaterEqual(contacts["total"], 2)
        self.assertEqual(contacts["omitted"], contacts["total"] - len(contacts["items"]))
        self.assertTrue(any(row["relation"] == "OVERLAP" and set(row["saved_net_labels"]) == {"A", "B"}
                            and any(at["object_id"] == "track:0" for at in row["sources"])
                            for row in contacts["items"]))

    def test_same_saved_route_does_not_transfer_to_different_literal_pin(self):
        other = _PAIR[0] | {"pin": "01", "local_pad_id": "e6"}
        self.declaration(pair=(other, _PAIR[1]))
        code, _, scoped = self.cold(("saved-copper-path",))
        result = scoped["saved-copper-path"]
        self.assertEqual((code, result["terminal_evidence"]["state"]), (1, "BOUND"), result)
        self.assertNotEqual(result["copper_path"]["state"], "CONNECTED")
        self.assertEqual({row["pin"] for row in result["terminal_evidence"]["terminals"]}, {"01", "1"})
        self.assertNotIn("witness", result["copper_path"])

    def test_terminal_option_is_read_only_for_explicit_path_and_does_not_borrow_other_roles(self):
        args = ("native-files", "inspect", "--entry", self.pad.entry, "--page", self.pad.page,
                "--pcb", self.pad.pcb, "--identity", self.pad.identity, "--evidence", self.pad.evidence,
                "--copper-terminals", self.terminal)
        unrelated = ("--board-outline", self.pad.outline, "--clearance-rules", self.scene.rule)
        for flags, expected_reads in (((), 0), (("--require", "embedded-pads"), 0),
                                     (("--require", "saved-copper-path"), 2)):
            with self.subTest(flags=flags):
                stdout, stderr = StringIO(), StringIO()
                with (patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as observed,
                      patch.object(native_files, "_selected_bytes", wraps=native_files._selected_bytes) as read,
                      redirect_stdout(stdout), redirect_stderr(stderr)):
                    call_args = (*args, *(unrelated if flags != ("--require", "embedded-pads") else ()), *flags)
                    code = main(list(map(str, call_args)))
                self.assertEqual((code, stderr.getvalue()), (0, ""))
                self.assertEqual(sum(c.args[0] / c.args[1] == self.terminal for c in read.call_args_list), expected_reads)
                touched = {call.args[0] for call in observed.call_args_list}
                self.assertEqual(self.terminal in touched, bool(expected_reads))
                self.assertFalse({self.pad.outline, self.scene.rule} & touched)
                if not flags:
                    self.assertNotIn("strict", json.loads(stdout.getvalue()))

    def test_stale_or_aliased_terminal_source_does_not_revoke_independent_pads(self):
        order = ("saved-copper-path", "embedded-pads")
        self.declaration(older=True)
        code, _, scoped = self.cold(order)
        lane = scoped["saved-copper-path"]
        self.assertEqual((code, lane["terminal_evidence"]["state"], lane["copper_path"]["evaluated"],
                          scoped["embedded-pads"]["state"]), (1, "UNVERIFIED", False, "MATCH"))
        issue, = lane["issues"]
        self.assertEqual((issue["input"], issue["next_step"]),
                         ("copper_terminals", "select_independently_retained_same_cut_copper_terminals"))
        self.declaration()
        code, _, scoped = self.cold(order, "--copper-terminals", self.pad.evidence, terminals=False)
        self.assertEqual((code, scoped["saved-copper-path"]["terminal_evidence"]["state"],
                          scoped["embedded-pads"]["state"]), (1, "UNVERIFIED", "MATCH"))
        self.assertIn("optional_consumer_source_alias", {i["reason"] for i in scoped["saved-copper-path"]["issues"]})

    def test_stale_or_bad_common_evidence_points_to_shared_source_in_either_order(self):
        native_terminals = self.terminal.read_bytes()
        evidence = json.loads(self.pad.evidence.read_bytes())
        self.assertEqual(evidence["copper_terminals"]["sha256"], sha256(native_terminals).hexdigest())
        order = ("saved-copper-path", "embedded-pads")
        for content in (common._json(evidence | {"revision": "another-held-cut"}), b"not a JSON record"):
            self.pad.evidence.write_bytes(content)
            first = []
            for selected in (order, order[::-1]):
                code, body, scoped = self.cold(selected)
                lane = scoped["saved-copper-path"]
                self.assertEqual((code, lane["state"], lane["terminal_evidence"]["state"],
                                  lane["copper_path"]["evaluated"], scoped["embedded-pads"]["state"]),
                                 (1, "UNVERIFIED", "UNVERIFIED", False, "MATCH"))
                issue, = lane["issues"]
                self.assertEqual((issue["reason"], issue["input"], issue["next_step"]),
                                 ("copper_terminal_evidence_scope_unverified", "evidence", "select_same_cut_evidence"))
                first.append(body["strict"]["summary"]["first"])
            self.assertEqual(*first)
        self.assertEqual(self.terminal.read_bytes(), native_terminals)

    def test_unavailable_named_evidence_does_not_open_the_dedicated_source(self):
        with patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as observed:
            report = native_file_strict.inspect(self.files, required=("saved-copper-path", "embedded-pads"),
                identity_path=self.pad.identity, evidence_path=self.pad.evidence.with_name("missing-shared.json"),
                copper_terminals_path=self.terminal)
        self.assertNotIn(self.terminal, {call.args[0] for call in observed.call_args_list})
        lane, pads = report["strict"]["domains"]
        issue, = lane["issues"]
        self.assertEqual((lane["state"], pads["state"], issue["reason"], issue["input"], issue["next_step"]),
                         ("UNVERIFIED", "MATCH", "explicit_consumer_evidence_unavailable", "evidence", "select_same_cut_evidence"))

    def test_selected_outline_keeps_its_proof_when_terminal_role_aliases_it(self):
        order = ("saved-copper-path", "board-frame")
        for aliases_path in (True, False):
            with self.subTest(aliases_path=aliases_path):
                if aliases_path:
                    source, reason = self.pad.outline, "optional_consumer_source_alias"
                else:
                    scope = json.loads(self.pad.evidence.read_bytes())
                    scope["board_outline"]["source_id"] = scope["copper_terminals"]["source_id"]
                    self.pad.evidence.write_bytes(common._json(scope))
                    source, reason = self.terminal, "EXPECTED_TERMINALS_SOURCE_NOT_DISTINCT"
                code, _, scoped = self.cold(order, "--board-outline", self.pad.outline,
                                            "--copper-terminals", source, terminals=False)
                self.assertEqual((code, scoped["board-frame"]["state"],
                                  scoped["saved-copper-path"]["copper_path"]["state"]), (1, "MATCH", "UNKNOWN"))
                self.assertIn(reason, {row["reason"] for row in scoped["saved-copper-path"]["issues"]})

    def test_rule_conflict_is_still_verified_with_independent_path_unknown_in_both_orders(self):
        self.legacy.update_threshold(edge=250, clearance=200)
        order = ("saved-clearance", "saved-copper-path")
        both = []
        for selected in (order, order[::-1]):
            code, body, scoped = self.cold(selected, "--board-outline", self.pad.outline,
                                         "--clearance-rules", self.scene.rule, terminals=False)
            self.assertEqual((code, scoped["saved-clearance"]["state"],
                              scoped["saved-copper-path"]["copper_path"]["state"]), (1, "MISMATCH", "UNKNOWN"))
            both.append(body["strict"]["summary"]["first"])
        self.assertEqual(*both)
        self.assertEqual(both[0]["domain"], "saved-clearance")

    def test_terminal_file_resaved_during_read_retires_path_and_other_cut_summaries(self):
        original = native_files._selected_bytes
        reads = []

        def replace(root, name, stamp, *, limit):
            raw = original(root, name, stamp, limit=limit)
            if root / name == self.terminal:
                reads.append(raw)
                if len(reads) == 1:
                    new = self.terminal.with_name("fresh-terminal-save.json")
                    new.write_bytes(raw + b"\n")
                    new.replace(self.terminal)
            return raw

        with patch.object(native_files, "_selected_bytes", side_effect=replace):
            held = native_file_strict.inspect(self.files, required=("saved-copper-path", "embedded-pads"),
                identity_path=self.pad.identity, evidence_path=self.pad.evidence, copper_terminals_path=self.terminal)
        self.assertTrue(reads)
        self.assertEqual((held["state"], held["strict"]["state"]), ("HOLD", "UNVERIFIED"))
        scopes = {item["domain"]: item for item in held["strict"]["domains"]}
        gap = scopes["saved-copper-path"]["issues"][0]
        self.assertEqual((gap["reason"], gap["input"]), ("consumer_input_drifted", "copper_terminals"))
        self.assertEqual(scopes["saved-copper-path"]["copper_path"], {"state": "UNKNOWN", "evaluated": False})
        self.assertEqual(scopes["embedded-pads"]["state"], "UNVERIFIED")

    def test_native_resave_in_the_same_capture_retracts_current_path(self):
        original = native_files._selected_bytes
        reads = []

        def replace(root, name, stamp, *, limit):
            path = root / name
            if path == self.pad.pcb:
                reads.append(path)
                if len(reads) == 2:
                    path.write_bytes(path.read_bytes() + b"\n")
            return original(root, name, stamp, limit=limit)

        with patch.object(native_files, "_selected_bytes", side_effect=replace):
            held = native_file_strict.inspect(self.files, required=("saved-copper-path", "embedded-pads"),
                identity_path=self.pad.identity, evidence_path=self.pad.evidence, copper_terminals_path=self.terminal)
        self.assertEqual((len(reads), held["state"], held["strict"]["state"]), (2, "HOLD", "UNVERIFIED"))
        lane = held["strict"]["domains"][0]
        self.assertEqual(lane["issues"][0]["reason"], "file_set_drifted")
        self.assertEqual(lane["copper_path"], {"state": "UNKNOWN", "evaluated": False})

    def test_unsupported_saved_via_cannot_erase_its_drill_at_the_path_contact(self):
        def set_existing_via(rows):
            [via] = [body for head, body in rows if head["type"] == "VIA" and head["id"] == "via:0"]
            via.update(centerX=345, centerY=160, holeDiameter=20, viaDiameter=24)

        def make_only_its_conductor_unsupported(rows):
            [via] = [body for head, body in rows if head["type"] == "VIA" and head["id"] == "via:0"]
            self.assertNotIn("layerIdReplacements", via)
            via["layerIdReplacements"] = {"1": 2}

        for edit in (set_existing_via, make_only_its_conductor_unsupported):
            with self.subTest(override=edit is make_only_its_conductor_unsupported):
                preflight.edit(self.pad.pcb, "PCB", "p-b", edit)
                self.pad.bind_identity()
                self.scene._rules()
                self.declaration()
                code, _, scoped = self.cold(("saved-copper-path",))
                lane = scoped["saved-copper-path"]
                self.assertEqual((code, lane["state"], lane["copper_path"]["state"]),
                                 (1, "UNVERIFIED", "UNKNOWN"), lane)
                self.assertNotIn("witness", lane["copper_path"])
                if edit is set_existing_via:
                    self.assertEqual((lane["terminal_evidence"]["state"], lane["copper_path"]["evaluated"]),
                                     ("BOUND", True), lane)
                elif lane["terminal_evidence"]["state"] == "UNVERIFIED":
                    # Today's corroborating endpoint reader may conservatively
                    # withhold at the unsupported source before path analysis.
                    self.assertFalse(lane["copper_path"]["evaluated"])
                    self.assertIn("SAVED_TERMINAL_UNVERIFIED",
                                  {issue["reason"] for issue in lane["issues"]})
