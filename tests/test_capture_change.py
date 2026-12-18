"""Run the real native snapshot and export guard on independently pinned fixtures."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import capture_change as audit, export_guard, nets, project


ENTRY = "private-input.eprj3"
BOARD = "private-board/板面.epcb2"
PAGE = "private-page/页.esCh2"
CONF = "private-conf/本地.ecfg"
REMOVED = "private-conf/要删.ecfg"
ADDED = "private-conf/新增.ecfg"
HIDDEN = "private-other/隐藏.evar"
DATA = {
    ENTRY: json.dumps({"format": "folder", "name": "same project display",
                       "profile": {"pcbs": {"P": {}}, "sheets": {"S": {}}}}).encode(),
    BOARD: b'["PAD_NET",{"pad":"01","net":"N1"}]|\n',
    PAGE: b'["SCH_PAGE","page"]|\n',
    CONF: b'["CONFIG",{"width":0}]|\r\n',
    REMOVED: b'["CONFIG",{}]|\n',
    HIDDEN: b'["VAR",{"label":"not-for-audience"}]|\n',
}
FILES = (audit.Artifact("pcb", BOARD), audit.Artifact("cfg", CONF),
         audit.Artifact("obsolete", REMOVED), audit.Artifact("next", ADDED))


class CaptureChangeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="capture-private-")
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.root = self.home / "original"
        self.put(self.root, DATA)
        self.grants = {}
        self.calls = []

    def authorize(self, anchors):
        """Fixture authority: candidates cannot derive or add their own grant."""
        self.calls.append(anchors)
        if any(anchor not in self.grants for anchor in anchors):
            return None
        return tuple(self.grants[anchor] for anchor in anchors)

    @staticmethod
    def put(folder, files):
        for name, data in files.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    @staticmethod
    def raw(folder):
        return {p.relative_to(folder).as_posix(): p.read_bytes()
                for p in folder.rglob("*") if p.is_file()}

    def pin(self, root, revision, files, *, visible=FILES, project_id="internal-project",
            candidate_id="internal-candidate"):
        # Independent producer fixture: compute from the pre-authored byte
        # envelope, not from audit output or a fresh digest of the tested path.
        manifest = {k: sha256(value).hexdigest() for k, value in files.items()}
        fingerprint = sha256(json.dumps(manifest, ensure_ascii=False, sort_keys=True,
                                         separators=(",", ":")).encode()).hexdigest()
        point = audit.Anchor(project_id, candidate_id, revision, root, fingerprint)
        self.grants[point] = audit.Grant(point, visible)
        return point

    def begin(self, **opts):
        before = self.pin(self.root, "v1", DATA, **opts)
        session = audit.CaptureChange(self.authorize)
        session.capture_before(before)
        return before, session

    def after(self, data, *, root=None, **opts):
        return self.pin(self.root if root is None else root, "v2", data, **opts)

    def check_private(self, result, *anchors):
        text = json.dumps(asdict(result), ensure_ascii=False)
        for private in (str(self.home), "private-board", "private-page", "private-conf",
                        "private-other", "private-input", "not-for-audience", "隐藏", "板面",
                        "same project display", "internal-project", "internal-candidate",
                        *(anchor.fingerprint for anchor in anchors)):
            self.assertNotIn(private, text)
        self.assertFalse(result.authorizes_write)

    def test_same_root_equal_length_tail_bytes_and_original_guard_refusal(self):
        old, session = self.begin()
        expected = export_guard.capture(self.root, "test before save")
        changed = DATA | {CONF: DATA[CONF][:-2] + b"\n\n"}
        self.assertEqual(len(changed[CONF]), len(DATA[CONF]))
        self.assertEqual(changed[CONF][:-2], DATA[CONF][:-2])
        (self.root / CONF).write_bytes(changed[CONF])
        after = self.after(changed)
        with patch.object(project, "snapshot", wraps=project.snapshot) as snapshot, \
                patch.object(nets, "seal", wraps=nets.seal) as seal:
            session.capture_after(after)
            result = session.report()
            self.assertEqual(snapshot.call_count, 2)
            self.assertTrue(all(call.args == (self.root, None) for call in snapshot.call_args_list))
            seal.assert_not_called()
        self.assertEqual(result.status, "CONFIG_ONLY")
        self.assertEqual(result.changes, (audit.Change("cfg", "BYTES_CHANGED"),))
        self.assertEqual(result.next_step, "review_changes_before_next_export")
        self.assertEqual(self.calls[-1], (old, after))
        self.check_private(result, old, after)

        retained = self.home / "untouched-copy"
        self.put(retained, DATA)
        with self.assertRaisesRegex(ValueError, r"字节变化:\.ecfg"):
            export_guard.check(expected, self.root, retained, "restored native reads")
        self.assertEqual(self.raw(self.root), changed)
        self.assertEqual(self.raw(retained), DATA)

    def test_add_remove_equal_length_pcb_replacement_distinct(self):
        old, session = self.begin()
        board = DATA[BOARD].replace(b"N1", b"N2")
        self.assertEqual(len(board), len(DATA[BOARD]))
        (self.root / REMOVED).unlink()
        self.put(self.root, {BOARD: board, ADDED: b"new config"})
        new_data = (DATA | {BOARD: board, ADDED: b"new config"}).copy()
        del new_data[REMOVED]
        after = self.after(new_data)
        session.capture_after(after)
        result = session.report()
        self.assertEqual(result.status, "CHANGED")
        self.assertEqual(result.changes, (audit.Change("next", "ADDED"),
                                          audit.Change("obsolete", "REMOVED"),
                                          audit.Change("pcb", "BYTES_CHANGED")))
        self.assertEqual(self.raw(self.root), new_data)
        self.check_private(result, old, after)

    def test_same_named_save_as_needs_independent_project_and_candidate_scope(self):
        old, session = self.begin()
        saved_as = self.home / "other-root"
        changed = DATA | {BOARD: DATA[BOARD].replace(b"N1", b"N2")}
        self.put(saved_as, changed)
        # Same display name and relative keys; separate native directories.
        admitted = self.after(changed, root=saved_as)
        session.capture_after(admitted)
        self.assertEqual(session.report().changes, (audit.Change("pcb", "BYTES_CHANGED"),))
        for options in ({"project_id": "foreign-project"}, {"candidate_id": "foreign-candidate"}):
            with self.subTest(options=options):
                _, denied = self.begin()
                foreign = self.after(changed, root=saved_as, **options)
                with patch.object(project, "snapshot", wraps=project.snapshot) as snapshot:
                    denied.capture_after(foreign)
                    snapshot.assert_not_called()
                self.assertEqual(denied.report().reason, "capture_binding_unverified")
                self.assertEqual(denied.report().changes, ())
                self.check_private(denied.report(), old, foreign)
        self.assertEqual(self.raw(self.root), DATA)
        self.assertEqual(self.raw(saved_as), changed)

    def test_missing_second_wrong_anchor_and_same_revision_not_a_match(self):
        old, session = self.begin()
        self.assertEqual((session.report().status, session.report().reason),
                         ("UNKNOWN", "collect_after"))
        # Even a real valid pinned fingerprint cannot authorize a new root.
        impersonator = self.home / "same-named"
        self.put(impersonator, DATA)
        after = self.after(DATA)
        swapped = replace(after, root=impersonator)
        with patch.object(project, "snapshot", wraps=project.snapshot) as snapshot:
            session.capture_after(swapped)
            snapshot.assert_not_called()
        self.assertEqual(session.report().reason, "capture_authorization_unavailable")
        self.check_private(session.report(), old, swapped)

        changed_data = DATA | {CONF: b"new"}
        # Even a trusted source must not attach different fingerprints to
        # the same revision; none of the second capture's files may be read.
        _, same_revision = self.begin()
        contradictory = self.pin(self.root, "v1", changed_data)
        self.put(self.root, {CONF: changed_data[CONF]})
        with patch.object(project, "snapshot", wraps=project.snapshot) as snapshot:
            same_revision.capture_after(contradictory)
            snapshot.assert_not_called()
        self.assertEqual(same_revision.report().reason, "capture_binding_unverified")

    def test_stable_bytes_with_stale_authorized_post_pin_remain_unknown(self):
        old, session = self.begin()
        stale = self.after(DATA)
        current = DATA | {CONF: DATA[CONF].replace(b"width", b"depth")}
        self.assertEqual(len(current[CONF]), len(DATA[CONF]))
        self.put(self.root, {CONF: current[CONF]})
        with patch.object(export_guard, "compare", wraps=export_guard.compare) as guard, \
                patch.object(nets, "seal", wraps=nets.seal) as seal:
            session.capture_after(stale)
            guard.assert_called_once()  # the two genuine after reads agree
            seal.assert_not_called()
        result = session.report()
        self.assertEqual((result.status, result.changes, result.reason),
                         ("UNKNOWN", (), "capture_unverified"))
        self.assertEqual(self.raw(self.root), current)
        self.check_private(result, old, stale)

    def test_no_read_without_current_grant_and_no_disclosure_after_revocation(self):
        denied, _ = self.begin()
        del self.grants[denied]
        with patch.object(project, "snapshot", wraps=project.snapshot) as snapshot:
            session = audit.CaptureChange(self.authorize)
            session.capture_before(denied)
            session.capture_after(self.after(DATA))
            snapshot.assert_not_called()
        self.assertEqual(session.report().reason, "capture_authorization_unavailable")

        before, session = self.begin()
        changed_data = DATA | {CONF: b"local edit"}
        after = self.after(changed_data)
        self.put(self.root, {CONF: changed_data[CONF]})
        session.capture_after(after)
        self.assertEqual(session.report().status, "CONFIG_ONLY")
        del self.grants[before]
        with patch.object(project, "snapshot", wraps=project.snapshot) as snapshot:
            result = session.report()
            snapshot.assert_not_called()
        self.assertEqual((result.status, result.changes, result.reason),
                         ("UNKNOWN", (), "capture_authorization_unavailable"))
        self.check_private(result, before, after)

    def test_revoke_while_native_reading_stops_next_stage(self):
        before = self.pin(self.root, "v1", DATA)
        real_snapshot = project.snapshot

        def read(root, dest=None, db=None):
            result = real_snapshot(root, dest, db)
            self.grants.pop(before)
            return result

        session = audit.CaptureChange(self.authorize)
        with patch.object(project, "snapshot", side_effect=read) as snapshot, \
                patch.object(project, "validate", wraps=project.validate) as validate:
            session.capture_before(before)
            self.assertEqual(snapshot.call_count, 1)
            validate.assert_not_called()
        self.assertEqual(session.report().reason, "capture_authorization_unavailable")
        self.check_private(session.report(), before)

    def test_hidden_native_changes_and_irrelevant_notes_do_not_change_visible_result(self):
        results = []
        for number in range(3):
            with self.subTest(hidden_changes=number):
                root = self.home / f"copy{number}"
                self.put(root, DATA | {"notes.txt": b"before"})
                before = self.pin(root, "v1", DATA)
                session = audit.CaptureChange(self.authorize)
                session.capture_before(before)
                received = DATA | {CONF: b"visible configuration update"}
                if number > 0:
                    received |= {HIDDEN: b"changed hidden bytes and semantics"}
                if number > 1:
                    received |= {"private-other/add.evar": b"another hidden file"}
                self.put(root, received | {"notes.txt": b"after, only notes"})
                after = self.after(received, root=root)
                session.capture_after(after)
                result = session.report()
                self.assertEqual(result.status, "CONFIG_ONLY")
                self.assertEqual(result.changes, (audit.Change("cfg", "BYTES_CHANGED"),))
                self.check_private(result, before, after)
                results.append(json.dumps(asdict(result), ensure_ascii=False))
        self.assertEqual(len(set(results)), 1)

    def test_irrelevant_file_match_with_unchanged_native_bytes(self):
        old, session = self.begin()
        (self.root / "notes.txt").write_bytes(b"not a snapshot input")
        after = self.after(DATA)
        session.capture_after(after)
        self.assertEqual((session.report().status, session.report().changes), ("UNCHANGED", ()))
        self.check_private(session.report(), old, after)

    def test_missing_logical_evidence_or_withdrawn_display_not_an_empty_match(self):
        matched_only_absences = (audit.Artifact("next", ADDED),)
        old, session = self.begin(visible=matched_only_absences)
        after = self.after(DATA, visible=matched_only_absences)
        session.capture_after(after)
        self.assertEqual(session.report().reason, "no_observed_artifacts")
        self.check_private(session.report(), old, after)

        old, session = self.begin()
        changed = DATA | {CONF: b"change that will no longer be displayable",
                          BOARD: DATA[BOARD].replace(b"N1", b"N2")}
        after = self.after(changed)
        self.put(self.root, changed)
        session.capture_after(after)
        self.assertEqual(session.report().changes, (audit.Change("cfg", "BYTES_CHANGED"),
                                                    audit.Change("pcb", "BYTES_CHANGED")))
        self.grants[old] = audit.Grant(old, (FILES[0],))
        result = session.report()
        self.assertEqual(result.changes, (audit.Change("pcb", "BYTES_CHANGED"),))
        self.check_private(result, old, after)

    def test_mutation_inside_real_snapshot_is_unknown_not_new_seal(self):
        old, session = self.begin()
        changed = DATA | {CONF: b"intended after bytes"}
        self.put(self.root, {CONF: changed[CONF]})
        point = self.after(changed)
        actual_read = Path.read_bytes
        writes = []

        def during_read(path):
            got = actual_read(path)
            if path == self.root / CONF and not writes:
                # The in-flight manifest actually retains the old bytes: the
                # writer acts after the disk read but before the second capture.
                path.write_bytes(b"other bytes")
                writes.append(path)
            return got

        with patch.object(Path, "read_bytes", during_read), \
                patch.object(export_guard, "compare", wraps=export_guard.compare) as guard, \
                patch.object(nets, "seal", wraps=nets.seal) as seal:
            session.capture_after(point)
            guard.assert_called_once()
            seal.assert_not_called()
        self.assertEqual(writes, [self.root / CONF])
        result = session.report()
        self.assertEqual((result.status, result.changes, result.reason),
                         ("UNKNOWN", (), "capture_unverified"))
        self.assertEqual(self.raw(self.root), changed | {CONF: b"other bytes"})
        self.check_private(result, old, point)

    def assert_unavailable_with_current_query(self, session, anchors):
        previous = len(self.calls)
        with (patch.object(project, "snapshot", side_effect=AssertionError("report must not sample")),
              patch.object(audit, "_native_root", side_effect=AssertionError("report must not inspect roots"))):
            result = session.report()
        self.assertEqual(self.calls[previous:], [anchors])
        self.assertEqual(result, audit.Report("UNKNOWN", (), "capture_authorization_unavailable",
                                              "recapture_with_current_authorization"))
        self.check_private(result, *anchors)
        return result

    def test_not_yet_collected_and_first_denied_share_current_authority_gate(self):
        before, pending = self.begin()
        self.assertEqual(pending.report().reason, "collect_after")
        self.assertEqual(self.calls[-1], (before,))
        del self.grants[before]
        self.assert_unavailable_with_current_query(pending, (before,))

        after = self.after(DATA)
        early_denial = audit.CaptureChange(self.authorize)
        with patch.object(project, "snapshot", side_effect=AssertionError("unapproved phase")) as snapshot:
            early_denial.capture_before(before)
            early_denial.capture_after(after)
        snapshot.assert_not_called()
        self.assert_unavailable_with_current_query(early_denial, (before,after))
        self.grants[before] = audit.Grant(before, FILES)
        denied_after = audit.CaptureChange(self.authorize)
        denied_after.capture_before(before)
        del self.grants[after]
        with patch.object(project, "snapshot", side_effect=AssertionError("unapproved later root")) as snapshot:
            denied_after.capture_after(after)
        snapshot.assert_not_called()
        self.assert_unavailable_with_current_query(denied_after, (before,after))

    def test_after_cache_and_missing_sample_cannot_reveal_hidden_drift_after_withdrawal(self):
        samples = {}
        for position in ("before", "after"):
            for denied in ("before", "after", "both"):
                for interfered in (False, True):
                    with self.subTest(phase=position, denied=denied, interfered=interfered):
                        folder = self.home / f"{position}-{denied}-{interfered}"
                        old_root, new_root = folder/"old", folder/"new"
                        changed = DATA | {CONF:DATA[CONF][:-2] + b"\n\n"}
                        self.assertEqual(len(DATA[CONF]), len(changed[CONF]))
                        self.put(old_root, DATA)
                        self.put(new_root, changed)
                        old = self.pin(old_root, "v1", DATA)
                        new = self.after(changed, root=new_root)
                        session = audit.CaptureChange(self.authorize)
                        raw_read = Path.read_bytes
                        touched = []
                        side = old_root if position=="before" else new_root

                        def hidden_writer(path):
                            data = raw_read(path)
                            if interfered and path == side/HIDDEN and not touched:
                                path.write_bytes(b"explicit synthetic writer only")
                                touched.append(path)
                            return data

                        with patch.object(Path, "read_bytes", hidden_writer):
                            session.capture_before(old)
                            session.capture_after(new)
                        initial = session.report()
                        if interfered:
                            self.assertEqual((initial.status, initial.reason), ("UNKNOWN", "capture_unverified"))
                            self.assertEqual(touched, [side/HIDDEN])
                        else:
                            self.assertEqual((initial.status, initial.changes), ("CONFIG_ONLY", (audit.Change("cfg","BYTES_CHANGED"),)))
                            self.assertFalse(touched)
                        if denied in ("before","both"):
                            del self.grants[old]
                        if denied in ("after","both"):
                            del self.grants[new]
                        one = self.assert_unavailable_with_current_query(session, (old,new))
                        current_bytes = self.raw(old_root), self.raw(new_root)
                        self.assertEqual(current_bytes[0][CONF],DATA[CONF])
                        self.assertEqual(current_bytes[1][CONF],changed[CONF])
                        samples.setdefault((position,denied), []).append(json.dumps(asdict(one), ensure_ascii=False))
        self.assertTrue(all(len(set(answers)) == 1 for answers in samples.values()))

    def test_current_grants_cannot_repurpose_a_failed_sample_into_new_display_scope(self):
        original_grant = (FILES[0],)
        new_grant = (FILES[1],)
        before, session = self.begin(visible=original_grant)
        changed = DATA | {CONF:DATA[CONF][:-2] + b"\n\n"}
        self.put(self.root, changed)
        # An authorized stale after pin causes a true, cached mismatch on
        # otherwise stable bytes while only the PCB may be disclosed.
        stale = self.after(DATA, visible=original_grant)
        session.capture_after(stale)
        self.assertEqual(session.report().reason, "capture_unverified")
        for point in (before, stale):
            self.grants[point] = audit.Grant(point,new_grant)
        self.assert_unavailable_with_current_query(session, (before,stale))
        self.assertEqual(self.raw(self.root), changed)

    def test_unsupported_native_entry_is_a_failed_attempt_not_a_missing_capture(self):
        shapes = (
            b"[37]", b"null", b"[]", b'"not-for-audience"', b"17", b"1.25", b"false",
            b"{}", b'{"format":"folder","profile":null}', b'{"format":"folder","profile":[]}',
            b'{"format":"folder","profile":{"pcbs":{},"sheets":{}}}', b'{"format":',
            b"", b"\xff",
        )
        failed = audit.Report("UNKNOWN", (), "capture_unverified",
                              "recapture_with_current_authorization")
        pending = audit.Report("UNKNOWN", (), "collect_after", "collect_independently_pinned_after")
        positive = audit.Report("CONFIG_ONLY", (audit.Change("cfg", "BYTES_CHANGED"),), None,
                                "review_changes_before_next_export")
        changed = DATA | {CONF: DATA[CONF][:-2] + b"\n\n"}
        for phase in ("before", "after", "neither"):
            for number, entry in enumerate(shapes if phase != "neither" else (DATA[ENTRY],)):
                with self.subTest(phase=phase, entry=entry):
                    here = self.home / f"{phase}-{number}"
                    old_root, new_root = here / "old", here / "new"
                    old_data = DATA | ({ENTRY: entry} if phase == "before" else {})
                    new_data = changed | ({ENTRY: entry} if phase == "after" else {})
                    self.put(old_root, old_data)
                    self.put(new_root, new_data)
                    before = self.pin(old_root, "v1", old_data)
                    after = self.after(new_data, root=new_root)
                    session = audit.CaptureChange(self.authorize)
                    with (patch.object(project, "snapshot", wraps=project.snapshot) as snapshot,
                          patch.object(export_guard, "validate_copy",
                                       wraps=export_guard.validate_copy) as validate):
                        session.capture_before(before)
                        self.assertEqual(session.report(), failed if phase == "before" else pending)
                        session.capture_after(after)
                    expected_calls = {"before": (1, 1), "after": (3, 2), "neither": (4, 2)}
                    self.assertEqual((snapshot.call_count, validate.call_count), expected_calls[phase])
                    with patch.object(project, "snapshot", side_effect=AssertionError("report must not read")):
                        result = session.report()
                    self.assertEqual(result, positive if phase == "neither" else failed)
                    self.check_private(result, before, after)
                    for revoked in (before, after):
                        grant = self.grants.pop(revoked)
                        self.assert_unavailable_with_current_query(session, (before, after))
                        self.grants[revoked] = grant
                    self.assertEqual(self.raw(old_root), old_data)
                    self.assertEqual(self.raw(new_root), new_data)

    def test_missing_native_entry_keeps_guard_failure_and_denial_does_not_read(self):
        before, session = self.begin()
        missing_root = self.home / "other-copy"
        missing = {key: value for key, value in DATA.items() if key != ENTRY}
        self.put(missing_root, missing)
        after = self.after(missing, root=missing_root)
        with (patch.object(project, "snapshot", wraps=project.snapshot) as snapshot,
              patch.object(export_guard, "validate_copy", wraps=export_guard.validate_copy) as validate):
            session.capture_after(after)
            snapshot.assert_called_once_with(missing_root, None)
            validate.assert_called_once()
        self.assertEqual(session.report().reason, "capture_unverified")
        self.check_private(session.report(), before, after)
        _, denied = self.begin()
        del self.grants[after]
        with patch.object(Path, "read_bytes", side_effect=AssertionError("denied root read")) as read:
            denied.capture_after(after)
            read.assert_not_called()
        self.assert_unavailable_with_current_query(denied, (before, after))
        self.assertEqual(self.raw(missing_root), missing)

    def test_unrelated_validator_exception_is_not_swallowed_as_input_shape(self):
        before, session = self.begin()
        after = self.after(DATA)
        # Simulate a non-input implementation defect at this one boundary.
        with patch.object(export_guard, "validate_copy", side_effect=AttributeError("unrelated")):
            with self.assertRaises(AttributeError):
                session.capture_after(after)
        # If the caller handles the exception, reporting an unattempted read
        # would still be wrong (and the error details are not report evidence).
        self.assertEqual(session.report().reason, "capture_unverified")
        self.check_private(session.report(), before, after)

    def test_valid_same_external_bytes_are_not_substitute_for_granted_root(self):
        before, session = self.begin()
        elsewhere = self.home / "external"
        self.put(elsewhere, DATA)
        alias = self.home / "alias"
        try:
            alias.symlink_to(elsewhere, target_is_directory=True)
        except (NotImplementedError, OSError):
            self.skipTest("directory symlinks are not available")
        current = self.after(DATA, root=alias)
        with patch.object(Path, "read_bytes", wraps=Path.read_bytes) as read:
            session.capture_after(current)
            read.assert_not_called()
        self.assertEqual(session.report().reason, "capture_unverified")
        self.check_private(session.report(), before, current)
