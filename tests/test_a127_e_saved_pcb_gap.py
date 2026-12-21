"""Locate only the original saved-board gaps in the saved PCB/table comparison."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_file_endpoints as endpoint, native_files
from test_a22_native_files_combined import _json
import test_a41_native_file_pcb_net_diagnostic as embedded
from test_jlc_adapter import PCB_ID


class A127ESavedPcbGapTests(TestCase):
    def setUp(self):
        self.scene = embedded.A41SavedPCBNetDiagnosticTests()
        self.addCleanup(self.scene.doCleanups)
        self.scene.setUp()
        fixture = self.scene.fixture
        self.files = native_files.NativeFileSet(fixture.entries[0], tuple(fixture.entries[2:]), fixture.entries[1])
        self.table = fixture.netlists[1]
        self.original = self.files.pcb.read_bytes()

    def bind(self, data):
        """Retain a new synthetic cut before inspecting, never from a report."""
        fixture = self.scene.fixture
        self.files.pcb.write_bytes(data)
        identity = json.loads(fixture.identity.read_bytes())
        identity["revision"] = "a127-e-cut-" + sha256(data).hexdigest()[:16]
        saved, = (row for row in identity["files"] if row["role"] == "PCB")
        saved["sha256"] = sha256(data).hexdigest()
        fixture.held = identity["files"]
        fixture.identity.write_bytes(_json(identity))
        self.scene.evidence.update(revision=identity["revision"], native_fingerprint=fixture._held_fingerprint())
        self.scene.save_evidence()

    def variant(self, kind, reverse=False, move=False):
        rows = self.original.splitlines(keepends=True)
        def raw_key(row):
            head = json.loads(row.split(b"||", 1)[0])
            return tuple(json.loads(head["id"])) if head["type"] == "PAD_NET" else None
        a, = (i for i, row in enumerate(rows) if raw_key(row) == ("PAD_NET", PCB_ID, "01", "e7"))
        b, = (i for i, row in enumerate(rows) if raw_key(row) == ("PAD_NET", PCB_ID, "1", "e8"))
        self.assertEqual(b, a + 1)
        source = rows[a]
        marker, target = {
            "literal": (br'\"e7\"', br'\"\"'),
            "duplicate": (br'\"01\"', br'\"1\"'),
            "other-net": (b'"$3"', b'"$a127e-other-net"'),
        }[kind]
        self.assertEqual(source.count(marker), 1)
        rows[a] = source.replace(marker, target)
        if reverse:
            rows[a], rows[b] = rows[b], rows[a]
        if move:
            rows[a:a] = [b"\r\n"]
            a, b = a + 1, b + 1
        self.bind(b"".join(rows))
        return (b if kind == "duplicate" or reverse else a) + 1

    def inputs(self):
        fixture = self.scene.fixture
        identity = native_files.decode_identity(fixture.identity.read_bytes())
        report, snapshot = native_files._inspect(self.files, expected=identity)
        self.assertEqual((report.state, report.identity_state), ("OBSERVED", "MATCH"))
        declared = self.scene.evidence["netlists"]["pcb"]
        source = endpoint.PinnedNetlist("PCB", declared["source_id"], f"pcb_netlist/{self.table.name}",
                                       self.table.read_bytes(), declared["sha256"], identity.revision,
                                       fixture._held_fingerprint())
        return snapshot, source

    def retained_lane(self, *, table=True):
        fixture = self.scene.fixture
        report = native_files.inspect_retained(
            self.files, identity_path=fixture.identity, evidence_path=fixture.evidence,
            pcb_netlist_path=self.table if table else None, saved_pcb_nets=True)
        return report.consumers["saved_pcb_nets"]

    def test_real_reader_locators_follow_current_lines_in_both_orders(self):
        fixture = self.scene.fixture
        for kind, reason in (("literal", "saved_endpoint_literal_unverified"),
                             ("duplicate", "duplicate_saved_endpoint_key")):
            for reverse, move in ((False, False), (True, False), (False, True)):
                with self.subTest(kind=kind, reverse=reverse, move=move):
                    line = self.variant(kind, reverse=reverse, move=move)
                    before = fixture._freeze()
                    snapshot, source = self.inputs()
                    actual = endpoint.read_saved_pcb_endpoints(snapshot)
                    issue = actual["issues"][0]
                    self.assertEqual((issue["reason"], issue["line"]), (reason, line))
                    self.assertEqual(actual["state"], "UNVERIFIED")
                    expected = dict(state="UNVERIFIED", reason=reason, file=self.files.pcb.name, line=line)
                    self.assertEqual(endpoint.compare_saved_pcb_nets(snapshot, source), expected)
                    self.assertEqual(self.retained_lane(), expected)
                    self.assertEqual(fixture._freeze(), before)

    def test_table_failures_do_not_inherit_any_saved_locator(self):
        self.variant("literal")
        snapshot, source = self.inputs()
        state = "UNVERIFIED"
        stale = "pcb_netlist_source_or_cut_unverified"
        for other in (None, replace(source, revision="previous-cut"),
                      replace(source, native_fingerprint="0" * 64),
                      replace(source, expected_sha256="0" * 64)):
            self.assertEqual(endpoint.compare_saved_pcb_nets(snapshot, other), dict(state=state, reason=stale))
        self.assertEqual(self.retained_lane(table=False), dict(state=state, reason="pcb_netlist_input_unverified"))
        outside = json.loads(self.table.read_bytes())
        outside["projectId"] = "unrelated"
        self.table.write_bytes(_json(outside))
        self.scene.evidence["netlists"]["pcb"]["sha256"] = sha256(self.table.read_bytes()).hexdigest()
        self.scene.save_evidence()
        self.assertEqual(self.retained_lane(), dict(state=state, reason="netlist_project_unverified"))

    def test_unlocated_or_unrelated_gap_remains_reason_only(self):
        # Defensive boundary only. The production reader itself is tested
        # with real saved bytes above; missing or malformed location is not
        # manufactured here as if the reader had reported it in production.
        line = self.variant("literal")
        snapshot, source = self.inputs()
        saved = endpoint.read_saved_pcb_endpoints(snapshot)
        first, = saved["issues"]
        for fields in ({"line": None}, {"line": 0}, {"line": -1}, {"line": True}, {"line": "22"},
                       {"file": None}, {"file": "another.epcb2"}, {"file": str(self.files.pcb)},
                       {"reason": "saved_endpoint_native_record_unverified", "line": line}):
            with self.subTest(fields=fields):
                gap = dict(first, **fields)
                with patch.object(endpoint, "read_saved_pcb_endpoints", return_value=dict(saved, issues=(gap,))):
                    self.assertEqual(endpoint.compare_saved_pcb_nets(snapshot, source),
                                     dict(state="UNVERIFIED", reason=gap["reason"]))

    def test_real_match_and_real_net_disagreement_keep_existing_two_sources(self):
        self.assertEqual(self.retained_lane()["state"], "MATCH")
        line = self.variant("other-net")
        joined = self.retained_lane()
        self.assertEqual(joined["state"], "MISMATCH")
        self.assertNotIn("file", joined)
        self.assertNotIn("line", joined)
        finding, = joined["issues"]
        self.assertEqual(finding["saved_source"]["line"], line)
        self.assertEqual(finding["saved_source"]["path"], self.files.pcb.name)
        self.assertEqual(finding["comparison"]["input"]["location"], "/components/board-instance/pinInfoMap/01/net")
        self.assertEqual(finding["comparison"]["input"]["raw"]["net"], "$3")
        self.assertEqual(finding["comparison"]["saved"]["raw"]["net"], "$a127e-other-net")
