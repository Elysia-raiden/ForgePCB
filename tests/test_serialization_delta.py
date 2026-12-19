"""Authorized original row sequences and actual StaticJLC business projections."""
from dataclasses import asdict, replace
import json
import unittest
from unittest.mock import patch

from forgepcb import adapters, board_delta, jlc_adapter, original_index, serialization_delta as audit, source_locator

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


P = audit.Document("SCH_PAGE", "p")
Q = audit.Document("SCH_PAGE", "q")
BOARD = audit.Document("PCB", "board-id")
ONE = audit.Scope(native.PROJECT, (P,))
BOTH = audit.Scope(native.PROJECT, (P, Q))
FULL = audit.Scope(native.PROJECT, (BOARD, P))


def text(key, value, ticket=1, **kwargs):
    return native.row("TEXT", key, dict(x=12, y=-25, value=value) | kwargs, ticket)


def note(document, key, *, present=True, stable=None, generation="one", tombstone=None):
    return audit.ObjectPin(document, stable or "reviewed-" + key, key, "TEXT", generation, present, tombstone)


def component():
    return audit.ObjectPin(P, "reviewed-controller", native.SCH_ID, "COMPONENT",
                           "original-gen", True, logical_uid=native.UID)


class SerializationDeltaTests(unittest.TestCase):
    def anchors(self, version, *, scope=ONE, pages=None, objects=(), files=None, inventory=False):
        """Pin authored originals and independent fixture inventory, not candidate results."""
        originals = list(native.files() if files is None else files)
        if pages is not None:
            profile = {"pcbs": {"board-id": {}}, "sheets": {doc.uid: {} for doc in pages}}
            entry = jlc_adapter.artifact(native.encode({"format": "folder", "name": "excluded display",
                                                        "profile": profile}).encode(), location="synth:/entry")
            originals = [entry, originals[1]]
            for doc, content in pages.items():
                originals.append(jlc_adapter.artifact(content, location="synth:/saved:" + doc.uid))
        docs = {BOARD: originals[1], P: originals[2]}
        if len(originals) > 3:
            docs[Q] = originals[3]
        entries = {part.location: source_locator.Entry(part.location, original_index.OriginalBinding(
            native.PROJECT, version, "independent-artifact:" + str(index), part.sha256))
            for index, part in enumerate(originals)}
        index = native.expected_pins(version) if inventory is True else inventory or None
        binding = native.bind(tuple(originals), version, pins=index)
        each = tuple(entries.values())
        manifest = source_locator.Manifest(native.PROJECT, version, each)
        grants = {entry.binding.artifact_id: original_index.OriginalGrant(entry.binding, 1, 500, 500, 64000)
                  for entry in each}
        source = board_delta.SourceReview(binding, "independent survey", each, manifest, grants)
        inv_access = (source_locator.Entry(index.location, original_index.OriginalBinding(
            native.PROJECT, version, "independent-pins", index.sha256)) if index is not None else None)
        frame = audit.VersionPin(source, tuple(audit.DocumentPin(doc, entries[docs[doc].location])
                                               for doc in scope.documents), objects, index, inv_access)
        observed = native.observe(tuple(originals), revision=version, binding=binding, pins=index)
        self.assertIn(observed.status, ("READ", "UNKNOWN"))
        return observed, frame

    @staticmethod
    def page(doc, *rows, encoding="utf-8"):
        return (native.doc(doc.kind, doc.uid) + "".join(rows)).encode(encoding)

    def check(self, a, b, scope=ONE, *, transition=None):
        access = audit.Grant(scope, a[1], b[1])
        got = audit.compare(a[0], b[0], scope, authorize=(lambda _: access) if transition is None else transition)
        self.assertFalse(got.authorizes_write)
        summary = json.dumps(asdict(got), ensure_ascii=False)
        for forbidden in ("synth:/", "independent-artifact:", "independent-pins", "excluded display",
                          "PRIVATE-TEXT", "独立可信 引脚清单"):
            self.assertNotIn(forbidden, summary)
        return got

    def test_one_real_text_added_and_saved_order_moved_several_other_rows(self):
        old = self.page(P, text("note-a", "left"), text("note-b", "right"), text("note-c", "bottom"),
                        encoding="utf-16")
        new = self.page(P, text("note-c", "bottom"), text("note-b", "right"),
                        text("added", "PRIVATE-TEXT"), text("note-a", "left"), encoding="utf-16")
        fixed = tuple(note(P, key) for key in ("note-a", "note-b", "note-c"))
        previous = self.anchors("s1", pages={P: old}, objects=(*fixed, note(P, "added", present=False)))
        current = self.anchors("s2", pages={P: new}, objects=(*fixed, note(P, "added")))
        result = self.check(previous, current)
        self.assertEqual(result.status, "CHANGED")
        doc, = result.documents
        self.assertEqual((doc.raw_bytes, doc.row_order, doc.business, doc.gaps), ("CHANGED", "CHANGED", "CHANGED", ()))
        self.assertEqual(doc.rows, (audit.RawRow(None, 4, ("ADDED",)), audit.RawRow(2, 5, ("REORDERED",)),
                                    audit.RawRow(4, 2, ("REORDERED",))))
        by_key = {row.object_id: row for row in doc.objects}
        self.assertEqual((by_key["reviewed-added"].status, by_key["reviewed-added"].fields),
                         ("ADDED", ("value", "x", "y")))
        self.assertTrue(all(by_key["reviewed-" + key].status == "UNCHANGED" for key in ("note-a", "note-b", "note-c")))
        self.assertEqual(previous[0].related[-1].raw, old)
        self.assertEqual(current[0].related[-1].raw, new)

    def test_plain_insert_shifts_physical_lines_but_not_relative_order(self):
        old = self.page(P, text("same", "stable"))
        after = self.page(P, text("new", "added"), text("same", "stable"))
        first = self.anchors("v1", pages={P: old}, objects=(note(P, "same"), note(P, "new", present=False)))
        second = self.anchors("v2", pages={P: after}, objects=(note(P, "new"), note(P, "same")))
        doc, = self.check(first, second).documents
        self.assertEqual(doc.row_order, "UNCHANGED")
        self.assertEqual(doc.rows, (audit.RawRow(None, 2, ("ADDED",)),))
        stable = next(obj for obj in doc.objects if obj.object_id == "reviewed-same")
        self.assertEqual((stable.before_line, stable.after_line, stable.status), (2, 3, "UNCHANGED"))

    def test_tombstone_then_same_key_rebuild_does_not_inherit_old_generation_in_reversed_order(self):
        previous = self.anchors("before", pages={P: self.page(P, text("kept", "same", ticket=2))},
                                objects=(note(P, "kept"),))
        # The greater live ticket is physically before both the tombstone
        # and the old value; file order cannot win the original replay.
        rebuild = self.page(P, text("kept", "same", ticket=4), native.row("TEXT", "kept", None, 3),
                            text("kept", "same", ticket=2))
        first_new = note(P, "kept", generation="after-explicit-rebuild", tombstone=(3, "a"))
        after = self.anchors("after", pages={P: rebuild}, objects=(first_new,))
        doc, = self.check(previous, after).documents
        one, = doc.objects
        self.assertEqual((one.status, one.before_line, one.after_line, one.fields),
                         ("REBUILT", 2, 2, ()))
        stale_pin = replace(after[1], objects=(note(P, "kept"),))
        falsely_same = replace(after[1], objects=(replace(first_new, generation="one"),))
        for wrong in (stale_pin, falsely_same):
            out, = self.check(previous, (after[0], wrong)).documents
            self.assertEqual((out.objects[0].status, out.raw_bytes), ("UNKNOWN", "CHANGED"))

    def reviewed_rebuild(self, *, was_present=True, reversed_rows=False, opaque=False):
        key = "save-witness"
        deleted = native.row("TEXT", key, None, 10 if was_present else 12)
        old_row = text(key, "same display", ticket=7) if was_present else deleted
        new_row = text(key, "same display", ticket=14 if was_present else 18,
                       **({"unknown_extension": True} if opaque else {}))
        adjacent = self.page(Q, text(key, "unrelated on another page", ticket=30))
        earlier = self.anchors(
            "before", scope=BOTH, pages={P: self.page(P, old_row), Q: adjacent},
            objects=(note(P, key, present=was_present, tombstone=None if was_present else (12, "a")),
                     note(Q, key)))
        records = (new_row, deleted) if reversed_rows else (deleted, new_row)
        later = self.anchors(
            "after", scope=BOTH, pages={P: self.page(P, *records), Q: adjacent},
            objects=(note(P, key, generation="reviewed-new", tombstone=(10 if was_present else 12, "a")),
                     note(Q, key)))
        return earlier, later

    def test_reviewed_rebuild_is_a_business_change_not_a_coverage_gap(self):
        for was_present in (True, False):
            for reversed_rows in (False, True):
                with self.subTest(was_present=was_present, reversed_rows=reversed_rows):
                    old, new = self.reviewed_rebuild(was_present=was_present, reversed_rows=reversed_rows)
                    report = self.check(old, new, scope=BOTH)
                    p, q = report.documents
                    rebuilt, = p.objects
                    self.assertEqual((rebuilt.status, rebuilt.reason, rebuilt.before_line, rebuilt.after_line),
                                     ("REBUILT", "different_reviewed_generation", 2 if was_present else None,
                                      2 if reversed_rows else 3))
                    self.assertEqual((q.document, q.business, q.raw_bytes, q.rows, q.gaps),
                                     (Q, "UNCHANGED", "UNCHANGED", (), ()))
                    self.assertEqual((report.status, p.business, p.gaps, p.raw_bytes),
                                     ("CHANGED", "CHANGED", (), "CHANGED"))

    def test_reviewed_rebuild_does_not_cover_opaque_fields_or_unknown_generation(self):
        old, new = self.reviewed_rebuild(opaque=True)
        report = self.check(old, new, scope=BOTH)
        p, q = report.documents
        self.assertEqual((report.status, p.business, p.gaps, q.business),
                         ("UNKNOWN", "UNKNOWN", ("outside_supported_business_fields",), "UNCHANGED"))
        self.assertEqual((p.objects[0].status, p.objects[0].reason),
                         ("REBUILT", "different_reviewed_generation"))

        old, new = self.reviewed_rebuild()
        current = replace(new[1], objects=(replace(new[1].objects[0], generation="one"), new[1].objects[1]))
        report = self.check(old, (new[0], current), scope=BOTH)
        p, q = report.documents
        self.assertEqual((report.status, p.business, p.objects[0].status, p.objects[0].reason, q.business),
                         ("UNKNOWN", "UNKNOWN", "UNKNOWN", "generation_continuity_unverified", "UNCHANGED"))

    def test_reviewed_component_rebuild_does_not_replace_a_missing_actual_endpoint(self):
        fixture = native.JLCAdapterTests
        entry, pcb, page = fixture._life_case()
        inventory = fixture._attested_generation(revision="last")
        first = self.anchors("first", scope=FULL, files=native.files(ref="J8"),
                             objects=(component(),), inventory=True)
        current_object = replace(component(), generation="new-generation", tombstone=(90, "a"),
                                 logical_uid="new-owner")
        pad_row = native.row("PAD_NET", ["PAD_NET", native.PCB_ID, "01", "e7"], {"padNet": "$3"}, 13).encode()
        self.assertEqual(pcb.raw.count(pad_row), 1)
        missing = replace(pcb, raw=pcb.raw.replace(pad_row, b"", 1))
        for source, coverage in ((pcb, "outside_supported_business_fields"),
                                 (missing, "business_projection_unverified")):
            with self.subTest(coverage=coverage):
                files = (entry, source, page)
                actual = native.observe(files, jlc_adapter.LOGICAL, revision="last", pins=inventory)
                if source is missing:
                    self.assertEqual(actual.status, "UNKNOWN")
                    self.assertIn("schematic_generation_binding_mismatch", {gap.reason for gap in actual.gaps})
                else:
                    self.assertEqual(actual.status, "READ")
                current = self.anchors("last", scope=FULL, files=files, objects=(current_object,), inventory=inventory)
                result = self.check(first, current, scope=FULL)
                _, sheet = result.documents
                rebuilt, = sheet.objects
                self.assertEqual((rebuilt.status, rebuilt.reason), ("REBUILT", "different_reviewed_generation"))
                self.assertEqual((result.status, sheet.business), ("UNKNOWN", "UNKNOWN"))
                self.assertIn(coverage, sheet.gaps)
                if source is missing:
                    self.assertNotIn("outside_supported_business_fields", sheet.gaps)

    def test_rebuild_result_cannot_survive_withdrawal_or_narrowing_on_release(self):
        old, new = self.reviewed_rebuild()
        issued = audit.Grant(BOTH, old[1], new[1])
        after = new[1]
        target = next(pin for pin in after.documents if pin.document == P).source.binding.artifact_id
        narrowed = dict(after.originals.grants)
        narrowed[target] = replace(narrowed[target], last_line=1, max_lines=1)
        restricted = replace(issued, after=replace(after, originals=replace(after.originals, grants=narrowed)))
        for latest in (None, restricted):
            recheck = iter((issued, latest))
            result = self.check(old, new, scope=BOTH, transition=lambda _: next(recheck))
            self.assertEqual(result, audit.Report(reasons=("authorization_unavailable",)))

    def test_older_tombstone_and_resurrection_cannot_prove_generation_continuity(self):
        row = text("same", "PRIVATE-TEXT", ticket=21)
        old = self.anchors("old", pages={P: self.page(P, row)}, objects=(note(P, "same"),))
        later_raw = self.page(P, native.row("TEXT", "same", None, 20), text("same", "PRIVATE-TEXT", ticket=23))
        later = self.anchors("later", pages={P: later_raw},
                             objects=(note(P, "same", generation="new", tombstone=(20, "a")),))
        doc, = self.check(old, later).documents
        self.assertEqual((doc.objects[0].status, doc.objects[0].reason),
                         ("UNKNOWN", "generation_continuity_unverified"))
        prior_absent = self.anchors("absent", pages={P: self.page(P, native.row("TEXT", "same", None, 22))},
                                    objects=(note(P, "same", present=False, tombstone=(22, "a")),))
        restored = self.page(P, native.row("TEXT", "same", None, 22), text("same", "PRIVATE-TEXT", ticket=24))
        for label, outcome in (("one", "UNKNOWN"), ("new", "REBUILT")):
            next_present = self.anchors("new", pages={P: restored},
                                        objects=(note(P, "same", generation=label, tombstone=(22, "a")),))
            doc, = self.check(prior_absent, next_present).documents
            self.assertEqual(doc.objects[0].status, outcome)

    def test_line_endings_modify_bytes_not_known_text_or_order(self):
        old = self.page(P, text("note", "PRIVATE-TEXT"))
        new = old.replace(b"\r\n", b"\n")
        pin = (note(P, "note"),)
        first = self.anchors("r1", pages={P: old}, objects=pin)
        second = self.anchors("r2", pages={P: new}, objects=pin)
        checked = self.check(first, second)
        doc, = checked.documents
        self.assertEqual((doc.raw_bytes, doc.row_order, doc.business), ("CHANGED", "UNCHANGED", "UNCHANGED"))
        self.assertEqual(doc.rows, (audit.RawRow(1, 1, ("BYTES_CHANGED",)), audit.RawRow(2, 2, ("BYTES_CHANGED",))))

    def test_same_raw_key_is_separate_on_two_documents_and_unselected_page_is_opaque(self):
        old = {P: self.page(P, text("same", "A")), Q: self.page(Q, text("same", "B"))}
        new = old | {Q: self.page(Q, text("same", "B2"))}
        pair = (note(P, "same"), note(Q, "same"))
        a = self.anchors("r1", scope=BOTH, pages=old, objects=pair)
        b = self.anchors("r2", scope=BOTH, pages=new, objects=pair)
        first, second = self.check(a, b, scope=BOTH).documents
        self.assertEqual((first.document, first.objects[0].status, first.rows), (P, "UNCHANGED", ()))
        self.assertEqual((second.document, second.objects[0].status, second.objects[0].fields),
                         (Q, "CHANGED", ("value",)))
        only_a = self.anchors("r1", pages=old, objects=(pair[0],))
        only_b = self.anchors("r2", pages=new, objects=(pair[0],))
        control_b = self.anchors("r2", pages=old, objects=(pair[0],))
        self.assertEqual(self.check(only_a, only_b), self.check(only_a, control_b))

    def test_unknown_field_or_primitive_does_not_disappear_beside_a_known_change(self):
        old = self.page(P, text("known", "old", unreviewed={"flag": True}))
        new = self.page(P, text("known", "new", unreviewed={"flag": 1}),
                        native.row("FUTURE_PRIMITIVE", "not-understood", {"a": 99}))
        x = self.anchors("first", pages={P: old}, objects=(note(P, "known"),))
        y = self.anchors("second", pages={P: new}, objects=(note(P, "known"),))
        outcome = self.check(x, y)
        doc, = outcome.documents
        known, = doc.objects
        self.assertEqual((outcome.status, doc.raw_bytes, doc.business), ("UNKNOWN", "CHANGED", "UNKNOWN"))
        self.assertEqual((known.status, known.fields, known.reason),
                         ("CHANGED", ("value",), "outside_supported_business_fields"))
        self.assertIn("unmapped_or_ambiguous_rows", doc.gaps)
        self.assertTrue(any(r.changes == ("ADDED",) for r in doc.rows))
        self.assertNotIn("unreviewed", repr(outcome))

    def test_component_business_requires_real_complete_independent_pins(self):
        old, renamed = native.files(), native.files(ref="fixture renamed")
        logical = native.observe(renamed, jlc_adapter.LOGICAL, revision="r2")
        self.assertEqual(logical.status, "READ")
        self.assertEqual(set(logical.logical.components[0].pins), {"01", "1"})
        first = self.anchors("r1", scope=FULL, files=old, objects=(component(),), inventory=True)
        valid = self.anchors("r2", scope=FULL, files=renamed, objects=(component(),), inventory=True)
        _, sheet = self.check(first, valid, scope=FULL).documents
        self.assertEqual((sheet.objects[0].status, sheet.objects[0].fields), ("CHANGED", ("display_ref",)))
        pcb = renamed[1]
        original_row = native.row("PAD_NET", ["PAD_NET", native.PCB_ID, "01", "e7"], {"padNet": "$3"}, 13).encode()
        self.assertIn(original_row, pcb.raw)
        deleted = (renamed[0], replace(pcb, raw=pcb.raw.replace(original_row, b"", 1)), renamed[2])
        actual = native.observe(deleted, jlc_adapter.LOGICAL, revision="r2")
        self.assertEqual(actual.status, "UNKNOWN")
        self.assertEqual({gap.native_id for gap in actual.gaps if gap.reason == "missing_native_pin"}, {"01"})
        missing = self.anchors("r2", scope=FULL, files=deleted, objects=(component(),), inventory=True)
        outcome = self.check(first, missing, scope=FULL)
        board, sheet = outcome.documents
        self.assertEqual((outcome.status, board.raw_bytes, sheet.raw_bytes), ("UNKNOWN", "CHANGED", "CHANGED"))
        self.assertEqual((sheet.objects[0].status, sheet.objects[0].fields), ("UNKNOWN", ()))
        self.assertEqual(sheet.objects[0].reason, "business_projection_unverified")
        no_read_right = (valid[0], replace(valid[1], inventory_access=None))
        self.assertEqual(self.check(first, no_read_right, scope=FULL).documents[1].objects[0].status, "UNKNOWN")

    def test_wrong_scope_version_or_revoked_permission_releases_no_raw_locations(self):
        items = {P: self.page(P, text("known", "stable")), Q: self.page(Q, text("other", "q"))}
        first = self.anchors("r1", pages=items, objects=(note(P, "known"),))
        last = self.anchors("r2", pages=items, objects=(note(P, "known"),))
        good = audit.Grant(ONE, first[1], last[1])
        with patch.object(audit, "_document_rows", wraps=audit._document_rows) as parse:
            self.assertEqual(self.check(first, last, transition=lambda _: None).documents, ())
            swapped = self.check(first, (last[0], first[1]))
            self.assertEqual(swapped.reasons, ("capture_version_mismatch",))
            no_access = replace(last[1].originals, whole_read=())
            self.assertEqual(self.check(first, (last[0], replace(last[1], originals=no_access))).documents, ())
            changed_frame = replace(good, scope=replace(ONE, project_id="other"))
            self.assertEqual(self.check(first, last, transition=lambda _: changed_frame).documents, ())
            parse.assert_not_called()
        answers = iter((good, None))
        denied = self.check(first, last, transition=lambda _: next(answers))
        self.assertEqual((denied.reasons, denied.documents), (("authorization_unavailable",), ()))

    def test_current_permission_narrowing_returns_only_neutral_unknown(self):
        old = self.anchors("r1", pages={P: self.page(P, text("fixture", "first"))}, objects=(note(P, "fixture"),))
        new = self.anchors("r2", pages={P: self.page(P, text("fixture", "second"))}, objects=(note(P, "fixture"),))
        self.assertEqual(self.check(old, new).status, "CHANGED")
        denied = audit.Report(reasons=("authorization_unavailable",))

        for side in ("before", "after"):
            for limits in ({"last_line": 1}, {"max_lines": 1}, {"max_bytes": 1}):
                with self.subTest(side=side, limits=limits):
                    pins = tuple(replace(pin, originals=replace(pin.originals, grants=dict(pin.originals.grants)))
                                 for _, pin in (old, new))
                    granted = audit.Grant(ONE, *pins)
                    narrowed = getattr(granted, side)
                    approved_lines = narrowed.originals.grants
                    selected = narrowed.documents[0].source.binding.artifact_id
                    previous = approved_lines[selected]
                    calls, public_boundary = [], False

                    def authorize(scope):
                        nonlocal public_boundary
                        self.assertEqual(scope, ONE)
                        calls.append(scope)
                        if len(calls) == 2:
                            approved_lines[selected] = replace(previous, **limits)
                            public_boundary = True
                        return granted

                    def raw(artifact):
                        self.assertFalse(public_boundary, "outbound permission check must not reread originals")
                        return vars(artifact)["raw"]

                    with patch.object(adapters.Artifact, "raw", property(raw), create=True):
                        self.assertEqual(self.check(old, new, transition=authorize), denied)
                    self.assertEqual(len(calls), 2)

    def test_equal_fresh_permission_values_allow_legal_disclosure_without_reread(self):
        old = self.anchors("r1", scope=FULL, files=native.files(), objects=(component(),), inventory=True)
        new = self.anchors("r2", scope=FULL, files=native.files(ref="fixture name"),
                           objects=(component(),), inventory=True)
        expected = self.check(old, new, scope=FULL)
        self.assertEqual(expected.documents[1].objects[0].status, "CHANGED")

        def copy_issued(side):
            pin = side[1]
            registry = {k: replace(grant) for k, grant in pin.originals.grants.items()}
            return replace(pin, originals=replace(pin.originals, grants=registry),
                           inventory=replace(pin.inventory))

        first, last = tuple(audit.Grant(replace(FULL), copy_issued(old), copy_issued(new)) for _ in range(2))
        self.assertIsNot(first, last)
        self.assertIsNot(first.before.inventory, last.before.inventory)
        self.assertIsNot(first.before.originals.grants, last.before.originals.grants)
        calls = []

        def authorize(scope):
            calls.append(scope)
            return first if len(calls) == 1 else last

        def raw(artifact):
            self.assertLess(len(calls), 2, "no byte or inventory read during final permission comparison")
            return vars(artifact)["raw"]

        with patch.object(adapters.Artifact, "raw", property(raw), create=True):
            self.assertEqual(self.check(old, new, scope=FULL, transition=authorize), expected)
        self.assertEqual(calls, [FULL, FULL])

    def test_no_whole_inspection_permission_never_reads_saved_bytes(self):
        old = self.anchors("r1", pages={P: self.page(P, text("fixture", "first"))}, objects=(note(P, "fixture"),))
        new = self.anchors("r2", pages={P: self.page(P, text("fixture", "second"))}, objects=(note(P, "fixture"),))
        no_whole = replace(old[1], originals=replace(old[1].originals, whole_read=()))
        with patch.object(adapters.Artifact, "raw", property(
                lambda _: self.fail("whole inspection is not authorized")), create=True):
            self.assertEqual(self.check((old[0], no_whole), new),
                             audit.Report(reasons=("authorization_unavailable",)))

    def test_whole_source_does_not_replace_current_line_disclosure(self):
        a = self.anchors("r1", pages={P: self.page(P, text("known", "first"))}, objects=(note(P, "known"),))
        b = self.anchors("r2", pages={P: self.page(P, text("known", "last"))}, objects=(note(P, "known"),))
        self.assertEqual(self.check(a, b).documents[0].objects[0].fields, ("value",))
        target = b[1].documents[0].source.binding.artifact_id
        no_lines = replace(b[1].originals, grants={})
        self.assertEqual(self.check(a, (b[0], replace(b[1], originals=no_lines))).documents, ())
        for extra in ("a", "completely different unpublished text with longer size"):
            later = self.anchors("r2", pages={P: self.page(P, text("known", extra), text("h", extra))},
                                 objects=(note(P, "known"),))
            grants = dict(later[1].originals.grants)
            grants[target] = replace(grants[target], last_line=1, max_lines=1)
            narrow = replace(later[1], originals=replace(later[1].originals, grants=grants))
            fenced = self.check(a, (later[0], narrow))
            self.assertEqual(fenced, audit.Report(documents=(audit.DocumentDelta(P, gaps=(
                "document_or_record_sequence_unverified",)),)))

    def test_hidden_board_suffix_cannot_influence_authorized_sheet_business(self):
        before_files, after_files = native.files(), native.files(ref="visible ref changed")
        valid = self.anchors("r1", scope=FULL, files=before_files, objects=(component(),), inventory=True)
        other = list(after_files)
        pcb = other[1]
        other[1] = replace(pcb, raw=pcb.raw + native.row("OPAQUE", "hidden", {"x": 1}).encode())
        neutral = []
        for files in (after_files, tuple(other)):
            later = self.anchors("r2", scope=FULL, files=files, objects=(component(),), inventory=True)
            grants = dict(later[1].originals.grants)
            board_key = later[1].documents[0].source.binding.artifact_id
            grants[board_key] = replace(grants[board_key], last_line=1, max_lines=1)
            amended = replace(later[1], originals=replace(later[1].originals, grants=grants))
            with patch.object(adapters, "read", wraps=adapters.read) as logical:
                neutral.append(self.check(valid, (later[0], amended), scope=FULL))
                logical.assert_not_called()
        self.assertEqual(neutral[0], neutral[1])
        self.assertEqual(neutral[0].documents[1].objects[0].status, "UNKNOWN")
        self.assertEqual(neutral[0].documents[0].raw_bytes, "UNKNOWN")

    def test_wrong_document_binding_is_not_certified_by_equal_display(self):
        pages = {P: self.page(P, text("same", "text")), Q: self.page(Q, text("same", "text"))}
        a = self.anchors("r1", pages=pages, objects=(note(P, "same"),))
        b = self.anchors("r2", pages=pages, objects=(note(P, "same"),))
        other = next(entry for entry in b[1].originals.whole_read if entry.location.endswith(":q"))
        endpoint = replace(b[1], documents=(audit.DocumentPin(P, other),))
        checked = self.check(a, (b[0], endpoint))
        doc, = checked.documents
        self.assertEqual((checked.status, doc.raw_bytes, doc.objects, doc.rows), ("UNKNOWN", "UNKNOWN", (), ()))
        self.assertEqual(doc.gaps, ("document_or_record_sequence_unverified",))
