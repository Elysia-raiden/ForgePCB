"""Independent synthetic REQUESTED case files; the product reader makes no writes."""
from contextlib import closing
from dataclasses import asdict, replace
import sqlite3
from unittest import TestCase

from forgepcb import logical_requested as native, logical_requested_status as status
from forgepcb.project import digest
from test_a17_logical_requested import RequestedScene


class _StatusScene:
    def __init__(self, test):
        self.test = test
        self.requested = RequestedScene(test)
        self.slot = "ordinary-status-request"
        self.raw = self.requested.observe(self.slot)
        self.intent = self.requested.original(self.slot)
        self.issuance = self.requested.issue(self.slot, self.intent)
        self.requested.permit(self.slot, self.intent, self.issuance)
        self.current = status.selection_from(native.read_requested(self.requested.reopened(), observe=self.raw))
        test.assertIsNotNone(self.current)
        self.binding = status.RequestStatusBinding(self.requested.owner, self.requested.reopened().workspace_origin,
            self.current.cut.project_id, "run", self.current.cut.scope_sha256, "configuration")
        self.ledger = None
        self.permit = None

    def retain_test_book(self, name, *, handled=(), binding=None, ambiguous=False):
        # Existing independently provisioned reference fixture. No workbench
        # action occurred here, and there is no product provisioning interface.
        bound = self.binding if binding is None else binding
        ws = self.requested.sample.ws
        path = (ws.authored / name).resolve()
        path.touch(exist_ok=False)
        file = path.stat()
        workfiles = tuple((row.st_dev, row.st_ino) for row in (ws.db.stat(), ws.origin.stat()))
        ref = status.RequestStatusLedger(path, "independent-request-status-test-book", file.st_dev, file.st_ino,
            workfiles, status.RequestStatusHead(0, "0" * 64), (self.requested.db.resolve(),))
        binding_sha = digest([ref.format, asdict(bound), workfiles])
        head = digest([ref.format, ref.ledger_id, binding_sha])
        count = 0
        last_item_seq = {}
        with closing(sqlite3.connect(path)) as book, book:
            book.executescript("""
                CREATE TABLE requested_meta(
                    format TEXT, ledger_id TEXT, binding_sha TEXT, tail_seq INTEGER, tail_sha TEXT);
                CREATE TABLE requested_events(
                    seq INTEGER, operation TEXT, item_sha TEXT, basis_sha TEXT,
                    selection_sha TEXT, previous INTEGER, action TEXT, record_sha TEXT);
            """)
            for count, selection in enumerate(handled, 1):
                # Independently retained synthetic records, not the result of
                # invoking a REQUESTED operation or a UI action.
                fields = (count, f"fixture-handle-{count}", selection.item_sha, selection.basis_sha,
                          digest(asdict(selection)), last_item_seq.get(selection.item_sha, 0), "HANDLE")
                head = digest([ref.format, head, fields])
                book.execute("INSERT INTO requested_events VALUES(?,?,?,?,?,?,?,?)", (*fields, head))
                last_item_seq[selection.item_sha] = count
            manifest = (ref.format, ref.ledger_id, binding_sha, count, head)
            book.executemany("INSERT INTO requested_meta VALUES(?,?,?,?,?)",
                             (manifest, manifest) if ambiguous else (manifest,))
        self.ledger = replace(ref, head=status.RequestStatusHead(count, head))
        self.permit = status.RequestStatusPermission(self.binding, self.ledger, self.current)
        return self.ledger

    def observe(self, workspace):
        raw = self.raw(workspace)
        if raw is None or self.permit is None:
            return None
        return status.RequestStatusAccess(raw, self.permit)

    def report(self, **options):
        args = dict(binding=self.binding, ledger=self.ledger, expected=self.current, observe=self.observe)
        return status.read_status(self.requested.reopened(), **(args | options))

    def snapshot(self):
        book = self.ledger.path
        return (self.requested.snapshot(), book.read_bytes(), book.stat().st_mtime_ns,
                tuple(sorted(path.name for path in book.parent.iterdir())))


class A17RequestedStatusTests(TestCase):
    def assert_unverified(self, report):
        self.assertEqual((report.state, report.item_state), ("UNVERIFIED", None))

    def test_verified_complete_empty_book_is_pending_only_after_live_status_permit_and_cold_open(self):
        scene = _StatusScene(self)
        self.assert_unverified(scene.report())  # No ledger reference or permit.
        self.assertFalse((scene.requested.sample.ws.authored / "pending.sqlite").exists())
        scene.retain_test_book("pending.sqlite")
        fixed = scene.snapshot()
        permit, scene.permit = scene.permit, None
        self.assert_unverified(scene.report())
        self.assertEqual(scene.snapshot(), fixed)
        scene.permit = permit
        first = scene.report()
        self.assertEqual((first.state, first.item_state), ("CURRENT", "PENDING"))
        self.assertEqual(scene.report(), first)  # A fresh service and ledger connection.
        self.assertEqual(scene.snapshot(), fixed)
        scene.requested.sample.ws.assert_no_runtime()

    def test_current_retained_handling_can_be_read_but_reissue_does_not_carry_it(self):
        scene = _StatusScene(self)
        original = scene.current
        ref = scene.retain_test_book("held-original.sqlite", handled=(original,))
        before = scene.snapshot()
        exact = scene.report()
        self.assertEqual((exact.state, exact.item_state), ("CURRENT", "HANDLED"))
        self.assertEqual(scene.snapshot(), before)
        scene.requested.sample.confirmation("an-unrelated-current-change", **{"power.timing": "DISABLED"})
        successor = scene.requested.issue(scene.slot, scene.intent, scene.issuance)
        scene.requested.permit(scene.slot, scene.intent, successor)
        current = status.selection_from(native.read_requested(scene.requested.reopened(), observe=scene.raw))
        self.assertNotEqual(current.cut, scene.current.cut)
        self.assertEqual((current.item_sha, current.basis_sha), (scene.current.item_sha, scene.current.basis_sha))
        fixed = scene.snapshot()
        self.assert_unverified(scene.report())
        scene.current = current
        scene.permit = status.RequestStatusPermission(scene.binding, ref, current)
        self.assert_unverified(scene.report())
        self.assertEqual(scene.snapshot(), fixed)

        # A fresh host-owned book with both independently retained exact
        # selections can report the later record; it did not inherit the first.
        scene.retain_test_book("held-two-distinct-selections.sqlite", handled=(original, current))
        saved = scene.snapshot()
        latest = scene.report()
        self.assertEqual((latest.state, latest.item_state), ("CURRENT", "HANDLED"))
        self.assertEqual(scene.report(), latest)
        self.assertEqual(scene.snapshot(), saved)

    def test_two_distinct_operations_for_one_exact_selection_are_not_handled(self):
        scene = _StatusScene(self)
        scene.retain_test_book("ambiguous-selection.sqlite", handled=(scene.current, scene.current))
        fixed = scene.snapshot()
        self.assert_unverified(scene.report())
        self.assert_unverified(scene.report())
        self.assertEqual(scene.snapshot(), fixed)

    def test_no_missing_file_creation_and_reject_an_independently_bound_other_book(self):
        scene = _StatusScene(self)
        ref = scene.retain_test_book("reference.sqlite")
        absent = replace(ref, path=ref.path.with_name("no-existing-ledger.sqlite"))
        scene.permit = status.RequestStatusPermission(scene.binding, absent, scene.current)
        self.assert_unverified(scene.report(ledger=absent))
        self.assertFalse(absent.path.exists())
        other = replace(scene.binding, owner=replace(scene.binding.owner, subject_id="independent-other-subject"))
        scene.retain_test_book("independent-other-book.sqlite", binding=other)
        fixed = scene.snapshot()
        self.assert_unverified(scene.report())
        self.assertEqual(scene.snapshot(), fixed)

    def test_ambiguous_book_is_not_a_verified_empty_ledger(self):
        scene = _StatusScene(self)
        scene.retain_test_book("ambiguous-metadata.sqlite", ambiguous=True)
        fixed = scene.snapshot()
        self.assert_unverified(scene.report())
        self.assertEqual(scene.snapshot(), fixed)

    def test_terminal_status_withdrawal_does_not_remove_independently_readable_request(self):
        scene = _StatusScene(self)
        scene.retain_test_book("terminal-observation.sqlite")
        observations = []

        def count(workspace):
            observations.append(workspace)
            return scene.observe(workspace)

        saved = scene.snapshot()
        current = scene.report(observe=count)
        self.assertEqual((current.state, current.item_state), ("CURRENT", "PENDING"))
        end = len(observations)
        observations.clear()

        def withdraw_at_delivery(workspace):
            if len(observations) + 1 == end:
                scene.permit = None
            return count(workspace)

        self.assert_unverified(scene.report(observe=withdraw_at_delivery))
        self.assertEqual(len(observations), end)
        self.assertEqual(native.read_requested(scene.requested.reopened(), observe=scene.raw).followup.state, "CURRENT")
        self.assertEqual(scene.snapshot(), saved)
