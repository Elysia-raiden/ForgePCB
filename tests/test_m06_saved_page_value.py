"""Managed synthetic originals and live holder tests for the internal Value read."""
from dataclasses import replace
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_value_readback as v2, project_host, saved_page_value_readback as readback
import test_protected_declarations as declared


def _side(original, *, source_change=None):
    # The test grants access directly to the pre-existing fixture's held
    # originals, not to a set report. In particular no S2 read has run.
    originals = replace(original.originals, holder="test-direct-original-owner")
    anchors = []
    for member in original.members:
        source = member.source
        if source_change is not None and source.record_id == source_change[0]:
            source = replace(source, record_id=source_change[1])
        anchors.append(replace(original.anchor, target=member.target, source=source, pins=member.pins,
                               authority_holder="test-independent-issuer", original_holder=originals.holder,
                               authority_epoch="independent-first-grant"))
    return readback.Side(originals, tuple(anchors))


def _grant(sample, *, source_change=None):
    return readback.Pair(_side(sample.before), _side(sample.after, source_change=source_change))


def _fresh(side, session):
    return replace(side, anchors=tuple(replace(
        a, target=replace(a.target, scope=replace(a.target.scope, observation_id=session.key)),
        authority_epoch="new-independent-grant") for a in side.anchors))


def _with_anchor(side, i, **edits):
    anchors = side.anchors[:i] + (replace(side.anchors[i], **edits),) + side.anchors[i+1:]
    return replace(side, anchors=anchors)


class SavedPageValueTests(TestCase):
    def make(self, *, source_change=None, **options):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        prev, host, _, held, _ = declared.fixture(Path(temp.name), **options)
        self.addCleanup(host.request, {"op": "close"})
        self.addCleanup(prev.request, {"op": "close"})
        pair = _grant(held, source_change=source_change)
        return prev, host, pair

    def check_denied(self, answer, status):
        self.assertEqual(answer["status"], status)
        self.assertLessEqual(set(answer), {"status", "reason"})

    def test_real_managed_pair_reads_each_currently_held_member(self):
        prev, host, pair = self.make()
        emitted = []

        def holder():
            emitted.append(pair)
            return pair

        view = readback.bind(prev, host, current=holder)
        target, guard = (anchor.target.persistent_id for anchor in pair.before.anchors)
        for key, expected in ((target, ("3.30k", "4.70k")), (guard, ("3.30k", "3.30k"))):
            reply = view(key)
            self.assertEqual(reply["status"], "REFERENCE_ONLY")
            self.assertEqual((reply["before"]["literal"], reply["after"]["literal"]), expected)
            self.assertEqual(reply["before"]["fingerprint"], prev.cut.fingerprint)
            self.assertEqual(reply["after"]["fingerprint"], host.cut.fingerprint)
            self.assertNotEqual(reply["before"]["root_entity"], reply["after"]["root_entity"])
            for row, session in ((reply["before"], prev), (reply["after"], host)):
                self.assertEqual(row["persistent_id"], key)
                loc = row["source"]
                self.assertEqual(loc["sha256"], session.cut.hashes[loc["file"]])
                original = (session.root / loc["file"]).read_bytes().splitlines()[loc["line"] - 1]
                self.assertIn(row["literal"].encode(), original)
                self.assertIn(loc["record_id"].encode(), original)
                self.assertIn(row["local_id"].encode(), original)
            self.assertEqual(reply["effective_value"], "UNVERIFIED")
            self.assertIs(reply["engineering_approval"], False)
            self.assertIs(reply["authorizes_write"], False)
            self.assertIs(reply["authorizes_dispatch"], False)
        self.assertEqual(len(emitted), 5)  # opening, ingress and release for each selection
        self.check_denied(view("not-in-the-joint-holder"), "UNVERIFIED")
        self.assertEqual(declared.call(host, view="page_external_v2")["reason"], "holder_unverified")

    def test_protected_change_is_a_readable_fact_not_plan_approval(self):
        prev, host, pair = self.make(peer=("LITERAL", "9.10k"))
        view = readback.bind(prev, host, current=lambda: pair)
        key = pair.before.anchors[1].target.persistent_id
        got = view(key)
        self.assertEqual((got["status"], got["before"]["literal"], got["after"]["literal"]),
                         ("REFERENCE_ONLY", "3.30k", "9.10k"))
        self.assertNotIn("plan_match", got)

    def test_external_declaration_five_states_are_not_value_fallbacks(self):
        for state, literal in (("NO_ROW", None), ("MISSING", None), ("NULL", None),
                               ("EMPTY", None), ("LITERAL", "0")):
            with self.subTest(state=state):
                prev, host, pair = self.make(peer=(state, literal))
                reply = readback.bind(prev, host, current=lambda: pair)(pair.before.anchors[1].target.persistent_id)
                self.assertEqual(reply["status"], "REFERENCE_ONLY", reply)
                row = reply["after"]
                self.assertEqual((row["state"], row["literal"]), (state, literal))
                self.assertEqual(row["source"]["line"] is None, state == "NO_ROW")
                self.assertEqual(row["source"]["record_id"] is None, state == "NO_ROW")

    def test_missing_stale_and_other_member_inputs_cannot_return_any_side(self):
        prev, host, pair = self.make()
        first, second = pair.after.anchors
        # Fresh declarations of pins or a value are not accepted as authority.
        shifted = replace(pair.after, anchors=(first, replace(second, target=replace(
            second.target, uid=first.target.uid))))
        old_tail = _with_anchor(pair.after, 1, tail=pair.before.anchors[1].tail)
        missing_member = replace(pair.after, anchors=(first,))
        old_identity = replace(pair.after.originals, identity=pair.before.originals.identity)
        for sample in (None, pair.after, replace(pair, after=shifted), replace(pair, after=old_tail),
                       replace(pair, after=missing_member), replace(pair, after=pair.before),
                       replace(pair, after=replace(pair.after, originals=old_identity))):
            with self.subTest(sample=type(sample)):
                view = readback.bind(prev, host, current=lambda: sample)
                self.check_denied(view(first.target.persistent_id), "UNVERIFIED")

    def test_same_bytes_at_another_physical_root_do_not_inherit_authority(self):
        prev, host, pair = self.make()
        with TemporaryDirectory() as space:
            clone = Path(copytree(host.root, Path(space) / "child-same-bytes")).resolve()
            other = project_host.ProjectHost(clone, parent_root=prev.root)
            self.addCleanup(other.request, {"op": "close"})
            self.assertEqual(other.request({"op": "observe"})["fingerprint"], host.cut.fingerprint)
            self.assertNotEqual(clone.stat().st_ino, host.root.stat().st_ino)
            view = readback.bind(prev, other, current=lambda: pair)
            self.check_denied(view(pair.after.anchors[0].target.persistent_id), "UNVERIFIED")

    def test_late_revocation_and_new_observation_do_not_reuse_old_contents(self):
        prev, host, pair = self.make()
        key = pair.before.anchors[0].target.persistent_id
        owner = [pair]
        events = iter((pair, pair, None, pair))
        revoked = readback.bind(prev, host, current=lambda: next(events))
        self.check_denied(revoked(key), "STALE")
        self.check_denied(revoked(key), "STALE")
        active = readback.bind(prev, host, current=lambda: owner[0])
        self.assertEqual(active(key)["status"], "REFERENCE_ONLY")
        host.request({"op": "observe"})
        self.check_denied(active(key), "STALE")
        self.check_denied(readback.bind(prev, host, current=lambda: pair)(key), "UNVERIFIED")
        owner[0] = readback.Pair(_fresh(pair.before, prev), _fresh(pair.after, host))
        reopened = readback.bind(prev, host, current=lambda: owner[0])
        self.assertEqual(reopened(key)["after"]["literal"], "4.70k")
        self.check_denied(active(key), "STALE")

    def test_release_rechecks_tail_and_saved_files_not_just_holder_shape(self):
        for change in ("tail", "files"):
            with self.subTest(change=change):
                prev, host, pair = self.make()
                key = pair.before.anchors[0].target.persistent_id
                calls = []

                def holder():
                    calls.append(1)
                    if len(calls) != 3:
                        return pair
                    if change == "tail":
                        other = _with_anchor(pair.after, 0, tail=pair.before.anchors[0].tail)
                        return replace(pair, after=other)
                    # A legitimate external writer is modelled only in the
                    # disposable fixture, between ingress and release.
                    page = host.cut.files.pages[0]
                    page.write_bytes(page.read_bytes() + b"\n")
                    return pair

                view = readback.bind(prev, host, current=holder)
                self.check_denied(view(key), "STALE")
                self.assertEqual(len(calls), 3)
                self.check_denied(view(key), "STALE")

    def test_same_value_replaced_record_is_not_the_same_source(self):
        old, new = "decl-arm-birch", "separately-registered-record"
        originals = declared.documents

        def replace_child_record(arms, fields, **kwargs):
            raw = originals(arms, fields, **kwargs)
            if fields[arms[0].uid] == declared.BEFORE:
                return raw
            return tuple((k, b.replace(old.encode(), new.encode()) if k.endswith(".esch2") else b)
                         for k, b in raw)

        with patch.object(declared, "documents", side_effect=replace_child_record):
            prev, host, pair = self.make(source_change=(old, new))
        prior, current = pair.before.anchors[1], pair.after.anchors[1]
        first = v2.rebuild(prior, pair.before.originals, cut=prev.cut)
        second = v2.rebuild(current, pair.after.originals, cut=host.cut)
        self.assertEqual((first.literal, second.literal), ("3.30k", "3.30k"))
        self.assertNotEqual(first.record_id, second.record_id)
        self.check_denied(readback.bind(prev, host, current=lambda: pair)(prior.target.persistent_id), "UNVERIFIED")

    def test_unowned_or_reused_page_value_is_not_confirmed_no_row(self):
        originals = declared.documents
        for operation in ("orphan", "repeat", "inline-conflict", "delete-reuse"):
            with self.subTest(operation=operation):
                def bad_child(arms, fields, **kwargs):
                    raw = originals(arms, fields, **kwargs)
                    if fields[arms[0].uid] == declared.BEFORE:
                        return raw
                    b = arms[1]
                    if operation == "orphan":
                        extra = declared.attr("missing-instance", "stray-val", "Value", "3.30k")
                    elif operation == "repeat":
                        extra = declared.attr(b.page, b.external, "Value", "3.30k")
                    elif operation == "delete-reuse":
                        extra = declared.row("DELETE", "removed-old", targetId=b.external)
                    else:
                        extra = b""
                    def edit(page):
                        if operation != "inline-conflict":
                            return page + extra
                        old = declared.row("COMPONENT", b.page, attrs={}, partId="A")
                        return page.replace(old, declared.row("COMPONENT", b.page, attrs={"Value": "3.30k"}, partId="A"))
                    return tuple((k, edit(page) if k.endswith(".esch2") else page) for k, page in raw)
                with patch.object(declared, "documents", side_effect=bad_child):
                    prev, host, pair = self.make()
                view = readback.bind(prev, host, current=lambda: pair)
                self.check_denied(view(pair.after.anchors[0].target.persistent_id), "UNVERIFIED")
