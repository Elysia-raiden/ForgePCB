"""A joint, owner-only page.external binding on two real saved checkpoints."""
from dataclasses import asdict, replace
from hashlib import sha256
import io
import json
from threading import Lock
from unittest import TestCase

from forgepcb import project_host, value_change
import test_value_change as fixture
from test_saved_symbol_pins import _line


class Owner:
    def __init__(self, sample):
        self._lock = Lock()
        self.publish(sample)
        self.samples = 0
        self.before_sample = lambda: None

    def publish(self, sample):
        with self._lock:
            self._current = sample

    def sample(self):
        self.samples += 1
        self.before_sample()
        with self._lock:
            return self._current


def external(value=..., record="v"):
    return _line("ATTR", record, parentId="c", key="Value",
                 **({} if value is ... else {"value": value}))


class PageExternalTests(TestCase):
    def setUp(self):
        self.case = fixture.ChangeTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def prepare(self, before=None, after=None, *, left_record="v", right_record="v",
                left_options=None, right_options=None):
        self.case.prepare(dict(left_options or {}, after=before or ""),
                          dict(right_options or {}, after=after or ""))
        left = value_change.PageExternalSource("page.esch2", left_record if before is not None else None)
        right = value_change.PageExternalSource("page.esch2", right_record if after is not None else None)
        scope = value_change.PageExternalGrant(self.case.scope, left, right)
        return value_change.PageExternalSample(scope, self.case.left.raw, self.case.right.raw)

    def bind(self, owner):
        case = self.case
        return value_change.bind_page_external(case.host, case.previous, case.left.history, case.right.history,
                                                sample=owner.sample)

    def test_private_comparison_and_old_outputs_unchanged(self):
        data = self.prepare(external("secret test value left"), external("secret test value right"))
        old = self.case.bind()
        previous = old()
        owner = Owner(data)
        reader = self.bind(owner)
        paths = (self.case.path, self.case.left.part.side.board, self.case.right.part.side.sheet)
        def disk():
            return tuple((path.stat().st_mtime_ns, sha256(path.read_bytes()).hexdigest()) for path in paths)
        before = disk()
        histories = self.case.left.history.dumps(), self.case.right.history.dumps()
        result = reader()
        self.assertEqual(asdict(result), dict(before_state="LITERAL", after_state="LITERAL",
                                             declaration_changed=True, record_changed=False, line_changed=False,
                                             protected_changes=()))
        self.assertEqual(old(), previous)
        self.assertEqual(reader(), result)
        self.assertEqual(disk(), before)
        self.assertEqual((self.case.left.history.dumps(), self.case.right.history.dumps()), histories)
        with self.assertRaises(TypeError):
            json.dumps(result)
        serialized_fields = repr(result) + json.dumps(asdict(result))
        self.assertNotIn("secret test value", serialized_fields + repr(data))
        self.assertNotIn(self.case.scope.after.head.digest, serialized_fields)
        out = io.StringIO()
        msg = dict(op="page-external", observation_id=self.case.host.key)
        project_host.serve(self.case.host, [json.dumps(msg)], out)
        self.assertEqual(json.loads(out.getvalue()), {"status":"ERROR", "reason":"invalid_request_or_unavailable_input"})
        self.assertEqual(self.case.left.part.query()["status"], "UNVERIFIED")

    def test_no_row_missing_null_empty_and_literal_have_distinct_witnesses(self):
        states = ((None, "NO_ROW"), (external(), "MISSING"), (external(None), "NULL"),
                  (external(""), "EMPTY"), (external("390R"), "LITERAL"))
        for (left, before), (right, after) in zip(states, states[1:] + states[:1]):
            with self.subTest(before=before, after=after):
                reader = self.bind(Owner(self.prepare(left, right)))
                bound = reader()
                self.assertEqual((bound.before_state, bound.after_state), (before, after))
                self.assertTrue(bound.declaration_changed)

    def test_line_drift_is_not_value_change_and_new_id_needs_independent_row_binding(self):
        row = external("700R")
        data = self.prepare(row, row)
        # Rebuild with the later original at a different physical line.
        self.case.prepare(dict(after=row), dict(before=row))
        data = replace(data, authorization=replace(data.authorization, pair=self.case.scope),
                       before=self.case.left.raw, after=self.case.right.raw)
        drift = self.bind(Owner(data))()
        self.assertEqual((drift.declaration_changed, drift.record_changed, drift.line_changed), (False, False, True))

        new = self.prepare(row, external("700R", "replacement"), right_record="replacement")
        owner = Owner(replace(new, authorization=replace(new.authorization, after=new.authorization.before)))
        reader = self.bind(owner)
        self.assertIsNone(reader())
        owner.publish(new)
        self.assertIsNone(reader())
        rebound = self.bind(owner)()
        self.assertEqual((rebound.declaration_changed, rebound.record_changed, rebound.line_changed),
                         (False, True, False))

    def test_protected_file_delta_is_not_the_declaration(self):
        board = _line("ATTR", "board-value", parentId="placed", key="Value", value="another value")
        owner = Owner(self.prepare(external("1k"), external("1k"), right_options={"board": board}))
        bound = self.bind(owner)()
        self.assertEqual(bound.protected_changes, ("board",))
        self.assertFalse(bound.declaration_changed)

    def test_wrong_role_head_target_inventory_or_missing_originals_fail_closed(self):
        data = self.prepare(external("1k"), external("2k"))
        scope = data.authorization
        pair = scope.pair
        wrong_head = replace(pair.after.head, digest="0"*64)
        rejects = (
            replace(data, authorization=replace(scope, pair=replace(pair, after=replace(pair.after, head=wrong_head)))),
            replace(data, authorization=replace(scope, pair=replace(
                pair, before=replace(pair.before, persistent_id="other"), after=replace(pair.after, persistent_id="other")))),
            replace(data, authorization=replace(scope, after=value_change.PageExternalSource("absent.esch2", "v"))),
            replace(data, after=data.after[:2]),
        )
        for wrong in rejects:
            with self.subTest(case=rejects.index(wrong)), self.assertRaises(ValueError):
                self.bind(Owner(wrong))
        with self.assertRaises(ValueError):
            value_change.PageExternalSource("board.epcb2", "v")
        for side in ("before", "after"):
            with self.subTest(side=side):
                owner = Owner(data)
                reader = self.bind(owner)
                raw = getattr(data, side)
                owner.publish(replace(data, **{side: raw[:2] + (raw[2] + b" ",)}))
                self.assertIsNone(reader())

    def test_duplicate_or_unverified_ownership_never_becomes_a_state(self):
        for broken in (external("3k") + external("3k", "second"),
                       external("3k") + _line("ATTR", "mark", parentId="c", key="Group ID", value=False),
                       _line("ATTR", "v", parentId="another", key="Value", value="3k"),
                       external(False)):
            with self.subTest(raw=broken):
                holder = Owner(self.prepare(external("1k"), broken))
                self.assertIsNone(self.bind(holder)())

    def test_final_joint_sample_cannot_swap_any_of_the_six_originals_or_grant(self):
        data = self.prepare(external("1k"), external("9k"))
        baseline = Owner(data)
        self.assertIsNotNone(self.bind(baseline)())
        final = baseline.samples
        changed = [None, replace(data, authorization=replace(data.authorization,
                        pair=replace(data.authorization.pair, checkpoints=replace(
                            data.authorization.pair.checkpoints, protected=()))))]
        for side in ("before", "after"):
            raw = getattr(data, side)
            for i in range(3):
                changed.append(replace(data, **{side: raw[:i] + (raw[i] + b" ",) + raw[i+1:]}))
        for i, late in enumerate(changed):
            with self.subTest(i=i):
                owner = Owner(data)
                read = self.bind(owner)
                owner.before_sample = lambda: owner.publish(late) if owner.samples == final else None
                self.assertIsNone(read())
                owner.publish(data)
                after = owner.samples
                self.assertIsNone(read())
                self.assertEqual(owner.samples, after)

    def test_changed_cut_cannot_supply_binding_and_successor_session_is_preserved(self):
        data = self.prepare(external("1k"), external("2k"))
        baseline = Owner(data)
        self.assertIsNotNone(self.bind(baseline)())
        holder = Owner(data)
        reader = self.bind(holder)
        successor = []

        def switch():
            if holder.samples == baseline.samples:
                successor.append(self.case.host.request({"op":"observe"})["observation_id"])

        holder.before_sample = switch
        self.assertIsNone(reader())
        self.assertEqual(self.case.host.key, successor[0])
