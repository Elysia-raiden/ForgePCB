"""Independently authored pair conditions over the existing public pad fragment."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import board, native_file_expected_terminals as pair, native_file_pads
import test_a24_native_file_pads as published_pads
import test_pcb_preflight as native_fixture


# Authored fixture requirements; not obtained from either projection or a
# computed path. The published mixed case has different net labels here.
A = dict(uid="uid-b", pin="01", owner_id="local:uid-b", local_pad_id="e6")
B = dict(uid="uid-b", pin="1", owner_id="local:uid-b", local_pad_id="e8")
SAME_NET_OTHER_OWNER = dict(uid="uid-d", pin="02", owner_id="local:uid-d", local_pad_id="e8")


class A27ExpectedTerminalTests(TestCase):
    def setUp(self):
        self.scene = published_pads.CapturedPadTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)

    def capture(self, *, first=True, edit=None, footprint=False):
        root, files = self.scene.make_files(library_first=first)
        if edit is not None:
            native_fixture.edit(files.pcb, "FOOTPRINT" if footprint else "PCB",
                                native_fixture.BOTTOM if footprint else "p-b", edit)
        snapshot, _ = self.scene.capture(root, files)
        return files, snapshot

    @staticmethod
    def declaration(snapshot, terminals=(A, B), **fields):
        return dict(format=pair.TERMINALS_FORMAT, source_id="held-circuit-intention",
                    project_id=snapshot.matched_identity.project_id, revision=snapshot.matched_identity.revision,
                    native_fingerprint=snapshot.observed_fingerprint, pcb_document_id=snapshot.pcb.document_id,
                    intent="CONNECT", terminals=terminals) | fields

    def retained(self, snapshot, terminals=(A, B), *, raw=None, **scope):
        declaration = self.declaration(snapshot, terminals)
        body = raw if raw is not None else json.dumps(declaration).encode("utf-8")
        return replace(pair.PinnedExpectedTerminalPair(
            declaration["source_id"], "expected-pair.json", body, sha256(body).hexdigest(),
            declaration["project_id"], declaration["revision"], declaration["native_fingerprint"],
            declaration["pcb_document_id"]), **scope)

    def unverified(self, snapshot, held, code, *, competing=()):
        bound, report = pair.read_expected_pair(snapshot, supplied=held, competing_sources=competing)
        self.assertIsNone(bound, report)
        self.assertEqual(report["state"], "UNVERIFIED", report)
        self.assertIn(code, {item["code"] for item in report["issues"]}, report)
        return report

    @staticmethod
    def find_link(rows, terminal):
        want = ["PAD_NET", terminal["owner_id"], terminal["pin"], terminal["local_pad_id"]]
        return next(i for i, (head, _) in enumerate(rows) if head["type"] == "PAD_NET" and json.loads(head["id"]) == want)

    def test_explicit_distinct_literal_pins_keep_both_saved_sources_in_both_document_orders(self):
        for first in (True, False):
            with self.subTest(first=first):
                files, snapshot = self.capture(first=first)
                original = files.pcb.read_bytes()
                supplied = self.retained(snapshot)
                with patch.object(Path, "open", side_effect=AssertionError("unexpected filesystem open")):
                    got, report = pair.read_expected_pair(snapshot, supplied=supplied)
                self.assertEqual(report["state"], "BOUND", report)
                self.assertEqual(report["issues"], ())
                self.assertEqual(report["source"], dict(source_id="held-circuit-intention", locator="expected-pair.json",
                    sha256=supplied.expected_sha256, project_id="a24-authored-pads", revision="retained-v1",
                    native_fingerprint=snapshot.observed_fingerprint, pcb_document_id="p-b"))
                self.assertEqual(tuple((x.uid, x.pin, x.owner_id, x.local_pad_id, x.pcb_pad_net) for x in got),
                                 (("uid-b", "01", "local:uid-b", "e6", "B"),
                                  ("uid-b", "1", "local:uid-b", "e8", "A")))
                for index, endpoint in enumerate(got):
                    self.assertEqual(endpoint.expected_pointer, f"/terminals/{index}")
                    self.assertEqual(report["terminals"][index]["expected_pointer"], endpoint.expected_pointer)
                    key = board.normalized(json.dumps(["PAD_NET", endpoint.owner_id, endpoint.pin, endpoint.local_pad_id]))
                    uid_source, = endpoint.uid_sources
                    for loc, kind, doc, obj in ((endpoint.component_source, "COMPONENT", "p-b", endpoint.owner_id),
                                                (uid_source, "ATTR", "p-b", "local:uid-b:saved-id"),
                                                (endpoint.pad_net_source, "PAD_NET", "p-b", key),
                                                (endpoint.pad_source, "PAD", native_fixture.BOTTOM, endpoint.local_pad_id)):
                        self.assertEqual((loc.path, loc.line, loc.document, loc.kind, loc.object_id),
                                         (snapshot.pcb.relative_path, native_fixture.location(files.pcb, doc, obj),
                                          doc, kind, obj))
                self.assertEqual(files.pcb.read_bytes(), original)

    def test_formal_net_membership_is_optional_corroboration_not_identity_or_path(self):
        def clear_link(rows):
            index = self.find_link(rows, A)
            head, body = rows[index]
            rows[index] = head, body | {"padNet": ""}

        _, snapshot = self.capture(edit=clear_link)
        found, raw = pair.read_expected_pair(snapshot, supplied=self.retained(snapshot, (A | {"pcb_pad_net": ""}, B)))
        self.assertEqual(raw["state"], "BOUND", raw)
        self.assertEqual(found[0].pcb_pad_net, "")
        self.assertEqual(found[1].pcb_pad_net, "A")
        report = self.unverified(snapshot, self.retained(snapshot, (A | {"pcb_pad_net": "B"}, B)),
                                 "EXPECTED_TERMINAL_NET_MEMBERSHIP_MISMATCH")
        issue, = report["issues"]
        self.assertEqual(issue["location"]["kind"], "PAD_NET")
        self.assertEqual(issue["expected_location"]["json_pointer"], "/terminals/0")
        self.assertEqual([row["pin"] for row in report["terminals"]], ["1"])

    def test_missing_repeated_or_same_physical_declared_endpoint_refuses_without_read(self):
        _, snapshot = self.capture()
        with patch.object(pair, "read_saved_pcb_endpoints", side_effect=AssertionError("read not admitted")):
            for terminals, code in (((A,), "EXPECTED_TERMINALS_PAIR_REQUIRED"),
                                    ((A, A), "EXPECTED_TERMINALS_NOT_DISTINCT"),
                                    ((A, B | {"local_pad_id": "e6"}), "EXPECTED_TERMINALS_NOT_DISTINCT"),
                                    ((A, B | {"uid": "unrelated", "pin": "01"}), "EXPECTED_TERMINALS_NOT_DISTINCT"),
                                    ((A, B | {"pin": 1}), "EXPECTED_TERMINAL_LITERAL_UNVERIFIED"),
                                    ((A, B | {"source": "same board"}), "EXPECTED_TERMINAL_LITERAL_UNVERIFIED")):
                with self.subTest(terminals=terminals):
                    self.unverified(snapshot, self.retained(snapshot, terminals), code)
        self.unverified(snapshot, self.retained(snapshot, (A, B | {"pin": "１"})), "SAVED_TERMINAL_UNVERIFIED")

    def test_competing_sources_old_cut_and_missing_admission_never_read_saved_evidence(self):
        _, snapshot = self.capture()
        held = self.retained(snapshot)
        rival = pair.TerminalSource("other-kind", "other-kind.json", "3" * 64)
        with (patch.object(pair, "read_saved_pcb_endpoints", side_effect=AssertionError("read not admitted")),
              patch.object(native_file_pads, "inspect", side_effect=AssertionError("embedded read not admitted"))):
            self.unverified(snapshot, None, "INDEPENDENT_EXPECTED_TERMINALS_MISSING")
            self.unverified(replace(snapshot, matched_identity=None), held, "INDEPENDENT_NATIVE_IDENTITY_REQUIRED")
            changed_capture = replace(snapshot, pcb=replace(snapshot.pcb, data=snapshot.pcb.data + b"\n"))
            self.unverified(changed_capture, held, "EXPECTED_TERMINALS_NATIVE_CUT_UNVERIFIED")
            for stale in (replace(held, project_id="unrelated-project"), replace(held, revision="stale-v0"),
                          replace(held, native_fingerprint="8" * 64), replace(held, pcb_document_id="other-board")):
                self.unverified(snapshot, stale, "EXPECTED_TERMINALS_CUT_UNVERIFIED")
            for reassigned in (replace(held, locator="./" + snapshot.pcb.relative_path.upper()),
                               replace(held, expected_sha256=snapshot.entry.sha256)):
                self.unverified(snapshot, reassigned, "EXPECTED_TERMINALS_SOURCE_NOT_DISTINCT")
            for alias in (replace(rival, source_id=held.source_id, locator=None),
                          replace(rival, locator="./EXPECTED-PAIR.JSON"),
                          replace(rival, sha256=held.expected_sha256, locator=None)):
                self.unverified(snapshot, held, "EXPECTED_TERMINALS_SOURCE_NOT_DISTINCT", competing=(alias,))
            self.unverified(snapshot, replace(held, expected_sha256="0" * 64),
                            "EXPECTED_TERMINALS_DIGEST_UNVERIFIED")
            for name in ("source_id", "revision", "pcb_document_id"):
                raw = json.dumps(self.declaration(snapshot, **{name: "unrelated"})).encode()
                self.unverified(snapshot, self.retained(snapshot, raw=raw), "EXPECTED_TERMINALS_DECLARED_SCOPE_UNVERIFIED")
            bad = held.data.replace(b'"intent": "CONNECT"', b'"intent": "CONNECT", "intent": "CONNECT"')
            self.assertNotEqual(bad, held.data)
            self.unverified(snapshot, self.retained(snapshot, raw=bad), "EXPECTED_TERMINALS_FORMAT_UNVERIFIED")

    def test_real_new_cut_does_not_reuse_previous_pair_even_if_endpoints_are_unchanged(self):
        _, before = self.capture()
        held = self.retained(before)

        def remove_unrelated(rows):
            rows.pop(self.find_link(rows, SAME_NET_OTHER_OWNER))

        _, current = self.capture(edit=remove_unrelated)
        self.assertNotEqual(before.observed_fingerprint, current.observed_fingerprint)
        self.unverified(current, held, "EXPECTED_TERMINALS_CUT_UNVERIFIED")
        found, report = pair.read_expected_pair(current, supplied=self.retained(current, (B, A)))
        self.assertEqual(report["state"], "BOUND", report)
        self.assertEqual(tuple(row.pin for row in found), ("1", "01"))

    def test_same_display_ref_replacement_owner_with_new_uid_is_not_identity(self):
        def replace_uid(rows):
            index = next(i for i, (head, body) in enumerate(rows)
                         if head["type"] == "ATTR" and body["parentId"] == A["owner_id"] and body["key"] == "Unique ID")
            head, body = rows[index]
            rows[index] = head, body | {"value": "replacement-uid-same-display-ref"}

        _, snapshot = self.capture(edit=replace_uid)
        board_view = native_file_pads.inspect(snapshot)
        self.assertEqual({item["designator"] for item in board_view["assignments"]["items"]
                          if item["owner_id"] == A["owner_id"]}, {"Z2"})
        report = self.unverified(snapshot, self.retained(snapshot),
                                 "EXPECTED_TERMINAL_SAVED_IDENTITY_MISMATCH")
        self.assertEqual(report["terminals"], ())
        self.assertEqual([issue["expected_location"]["json_pointer"] for issue in report["issues"]],
                         ["/terminals/0", "/terminals/1"])

    def test_one_live_pad_is_not_pair_and_duplicate_has_no_winner(self):
        for order in (True, False):
            def remove(rows):
                rows.pop(self.find_link(rows, A))

            def duplicate(rows):
                index = self.find_link(rows, A)
                head, body = rows[index]
                copied = dict(head, id=json.dumps(["PAD_NET", A["owner_id"], "01", "e8"])), dict(body)
                rows.insert(index if order else index + 1, copied)

            with self.subTest(order=order):
                _, partial = self.capture(first=order, edit=remove)
                report = self.unverified(partial, self.retained(partial), "SAVED_TERMINAL_UNVERIFIED")
                self.assertEqual([item["pin"] for item in report["terminals"]], ["1"])
                _, ambiguous = self.capture(first=order, edit=duplicate)
                got = self.unverified(ambiguous, self.retained(ambiguous), "SAVED_TERMINAL_AMBIGUOUS")
                self.assertEqual(got["terminals"], ())

    def test_missing_physical_embedded_pad_and_same_net_other_owner_do_not_substitute(self):
        def remove_pad(rows):
            i = next(i for i, (head, _) in enumerate(rows) if head["type"] == "PAD" and head["id"] == "e6")
            rows.pop(i)

        _, snapshot = self.capture(edit=remove_pad, footprint=True)
        got = self.unverified(snapshot, self.retained(snapshot), "SAVED_TERMINAL_UNVERIFIED")
        self.assertFalse(any(row["pin"] == "01" for row in got["terminals"]))

        _, original = self.capture()
        found, report = pair.read_expected_pair(original, supplied=self.retained(original, (A, SAME_NET_OTHER_OWNER)))
        self.assertEqual((report["state"], tuple(row.pcb_pad_net for row in found)), ("BOUND", ("B", "B")))
        self.assertEqual(tuple(row.uid for row in found), ("uid-b", "uid-d"))
        held = self.retained(original, (A, SAME_NET_OTHER_OWNER | {"uid": "uid-b"}))
        report = self.unverified(original, held, "EXPECTED_TERMINAL_SAVED_IDENTITY_MISMATCH")
        self.assertEqual([row["uid"] for row in report["terminals"]], ["uid-b"])
