"""Adjacent declaration observations must survive a single joint handoff."""
from contextlib import closing
from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import capture_change, checkpoint_change, identity_history, project, value_change
import test_client_values as fixture
from test_saved_symbol_pins import _line


def attr(value, key="v"):
    return _line("ATTR", key, parentId="c", key="Value", value=value)


class ChangeTests(TestCase):
    def setUp(self):
        store = TemporaryDirectory()
        self.addCleanup(store.cleanup)
        self.directory = Path(store.name)

    def prepare(self, left=None, right=None):
        self.left, self.right = fixture.ValueTests(), fixture.ValueTests()
        for case, opts in ((self.left, left), (self.right, right)):
            case.setUp()
            self.addCleanup(case.doCleanups)
            options = dict(opts or {})
            if "component" in options:
                case.original = case.original.replace(_line("COMPONENT", "c", attrs={}, partId="A"),
                                                       options.pop("component"))
            case.prepare(**options)
        self.previous, self.host = self.left.host, self.right.host
        self.host.parent_root = self.previous.root
        history = self.left.history
        self.right.history, _ = history.advance(identity_history.Revision("next", 2, history.head, self.right.data))
        self.path = self.directory / (self.host.key + ".forgepcb")
        first = project.init(self.previous.root, self.path, "start")
        with closing(project.open_state(self.path, write=True)) as db:
            second = project.save(db, self.host.root, "end", first["revision"])

        def grant(side, saved):
            root = side.root
            visible = tuple(capture_change.Artifact(name, key) for name, key in (
                ("entry", "demo.eprj3"), ("sheet", "page.esch2"), ("board", "board.epcb2")))
            return capture_change.Grant(capture_change.Anchor("runtime", "change", saved["revision"],
                                                              root, saved["fingerprint"]), visible)

        pair = checkpoint_change.Pair(self.path, grant(self.previous, first), grant(self.host, second),
                                      self.previous.key, self.host.key, ("board",))
        self.scope = value_change.Grant(pair, self.left.target,
                                        replace(self.right.target, head=self.right.history.head, parent=history.head))

    def bind(self, *, current=None, first=None, second=None):
        return value_change.bind(self.host, self.previous, self.left.history, self.right.history,
                                 current=current or (lambda: self.scope),
                                 read_before=first or (lambda: self.left.raw),
                                 read_after=second or (lambda: self.right.raw))

    def test_two_different_values_against_the_same_export(self):
        self.prepare(dict(after=attr("3k")), dict(after=attr("4k")))
        initial = self.path.read_bytes()
        read = self.bind()
        result = read()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["changed"], ["sheet"])
        self.assertEqual(result["declarations"], ["page.external"])
        self.assertEqual((result["origins"], result["lines"], result["protected_changes"]), ([], [], []))
        self.assertEqual(result["effective_value"], "UNVERIFIED")
        self.assertTrue(result["full_recheck"])
        for flag in ("authorizes_write", "authorizes_dispatch", "engineering_approval"):
            self.assertFalse(result[flag])
        for hidden in ("3k", "4k", self.left.stable, self.scope.after.head.digest, self.path.name):
            self.assertNotIn(hidden, json.dumps(result))
        self.assertEqual(read(), result)
        self.assertEqual(self.path.read_bytes(), initial)
        for case in (self.left, self.right):
            self.assertEqual(case.part.query()["status"], "UNVERIFIED")

    def test_location_and_origin_are_not_declarations(self):
        for right, lines, origins in ((dict(before=attr("1k")), ["page.inline", "page.external"], []),
                                      (dict(after=attr("1k", "new")), [], ["page.external"])):
            self.prepare(dict(after=attr("1k")), right)
            result = self.bind()()
            self.assertEqual(result["declarations"], [])
            self.assertEqual(result["lines"], lines)
            self.assertEqual(result["origins"], origins)

    def test_protected_board_and_export_change_are_independent(self):
        self.prepare(right=dict(board=_line("ATTR", "v", parentId="placed", key="Value", value=None),
                                board_value="2k"))
        result = self.bind()()
        self.assertEqual(result["protected_changes"], ["board"])
        self.assertEqual(result["declarations"], ["board.external", "board.export"])

    def test_second_provider_withdraws_earlier_permission(self):
        self.prepare()
        original = self.scope

        def second():
            self.scope = replace(original, before=replace(original.before, board_local="other"))
            return self.right.raw

        read = self.bind(second=second)
        self.assertEqual(read(), {"status": "STALE"})
        self.scope = original
        self.assertEqual(read(), {"status": "STALE"})

    def test_protection_loss_blocks_second_provider(self):
        self.prepare()
        calls = []

        def first():
            self.scope = replace(self.scope, checkpoints=replace(self.scope.checkpoints, protected=()))
            return self.left.raw

        self.assertEqual(self.bind(first=first, second=lambda: calls.append(1))(), {"status": "STALE"})
        self.assertEqual(calls, [])

    def test_second_read_cannot_hide_a_new_checkpoint_or_switched_session(self):
        for mode in ("save", "observe", "rewrite"):
            self.prepare()

            def second():
                if mode == "save":
                    with closing(project.open_state(self.path, write=True)) as db:
                        project.save(db, self.host.root, "late", self.scope.checkpoints.after.anchor.revision)
                elif mode == "observe":
                    self.previous.request(dict(op="observe"))
                else:
                    file = self.left.part.side.sheet
                    file.write_bytes(file.read_bytes() + b"\n")
                return self.right.raw

            with self.subTest(mode=mode):
                self.assertEqual(self.bind(second=second)(), {"status": "STALE"})

    def test_last_authority_sample_cannot_change_either_side_or_the_database(self):
        self.prepare()
        calls = []
        probe = self.bind(current=lambda: calls.append(1) or self.scope)
        self.assertEqual(probe()["status"], "REFERENCE_ONLY")
        last = len(calls)
        for mutation in ("withdraw", "replace-db", "new-observation", "file"):
            self.prepare()
            calls.clear()

            def current():
                calls.append(1)
                if len(calls) == last:
                    if mutation == "withdraw":
                        return None
                    if mutation == "replace-db":
                        copy = self.path.with_suffix(".replacement")
                        copy.write_bytes(self.path.read_bytes())
                        copy.replace(self.path)
                    elif mutation == "new-observation":
                        self.host.request(dict(op="observe"))
                    else:
                        file = self.left.part.side.board
                        file.write_bytes(file.read_bytes() + b"\n")
                return self.scope

            with self.subTest(mutation=mutation):
                read = self.bind(current=current)
                self.assertEqual(read(), {"status": "STALE"})
                self.assertEqual(read(), {"status": "STALE"})
                self.assertEqual(len(calls), last)

    def test_reader_must_not_use_or_replace_another_registration(self):
        self.prepare()
        owner_read = self.left.bind()
        with self.assertRaises(ValueError):
            self.bind()
        self.assertIsNotNone(owner_read())
        self.prepare()
        pair_read = self.bind()
        owner_read = self.left.bind()
        self.assertEqual(pair_read(), {"status": "STALE"})
        self.assertIsNotNone(owner_read())

    def test_incomplete_or_ambiguous_input_yields_no_file_delta(self):
        self.prepare(right=dict(after=attr("1k") + attr("1k", "copy")))
        self.assertEqual(self.bind()(), {"status": "UNVERIFIED"})
        self.prepare(right=dict(after=attr("1k")))
        self.assertEqual(self.bind(first=lambda: self.left.raw[:2])(), {"status": "UNVERIFIED"})

    def test_optional_inline_expectation_does_not_disclose_the_planned_values(self):
        def side(value):
            return dict(component=_line("COMPONENT", "c", attrs={"Value": value}, partId="A"))

        for before, after, expected in ((None, side("3k"), []), (side("3k"), None, []),
                                         (None, side(None), ["after_value"]),
                                         (None, side(""), ["after_value"]),
                                         (side("1k"), side("4k"), ["before_value", "after_value"])):
            self.prepare(before, after)
            self.assertNotIn("inline_review", self.bind()())
            plan = value_change.PageInline("3k", None) if after is None else value_change.PageInline(None, "3k")
            self.scope = replace(self.scope, inline=plan)
            result = self.bind()()
            self.assertEqual(result["inline_review"], {"differences": expected})
            self.assertNotIn("3k", json.dumps(result))
            self.assertEqual(result["status"], "REFERENCE_ONLY")
            self.assertFalse(result["engineering_approval"])

    def test_cannot_hide_other_fields_records_or_files_behind_a_value_change(self):
        before = _line("COMPONENT", "c", attrs={}, partId="A", locked=False, x=420)
        after = _line("COMPONENT", "c", attrs={"Value": "3k"}, partId="A", locked=0, x=420)
        self.prepare(dict(component=before), dict(component=after, after=attr("3k"),
                                                  board=_line("ATTR", "tag", parentId="placed", key="Name", value="x")))
        self.scope = replace(self.scope, inline=value_change.PageInline(None, "3k"))
        result = self.bind()()
        self.assertEqual(result["inline_review"]["differences"], ["component_fields", "page_records", "other_files"])
        self.assertEqual(result["protected_changes"], ["board"])

    def test_changed_number_lexemes_must_not_round_to_the_same_value(self):
        before = _line("COMPONENT", "c", attrs={}, partId="A", x=1.0)
        after = _line("COMPONENT", "c", attrs={"Value": "3k"}, partId="A", x=1.0)
        self.prepare(dict(component=before), dict(component=after.replace("1.0", "1.00000000000000001")))
        self.scope = replace(self.scope, inline=value_change.PageInline(None, "3k"))
        self.assertEqual(self.bind()()["inline_review"]["differences"], ["component_fields"])

    def test_change_of_plan_during_read_retires_the_pair(self):
        self.prepare()
        with self.assertRaises(ValueError):
            value_change.PageInline(None, None)
        self.scope = replace(self.scope, inline=value_change.PageInline("1k", "3k"))

        def switch():
            self.scope = replace(self.scope, inline=value_change.PageInline("1k", "4k"))
            return self.right.raw

        self.assertEqual(self.bind(second=switch)(), {"status": "STALE"})

    def test_external_add_replace_remove_use_exact_records(self):
        for before, after in ((None, "3k"), ("1k", "3k"), ("3k", None)):
            self.prepare(dict(after=attr(before) if before else ""), dict(after=attr(after) if after else ""))
            self.assertNotIn("attribute_review", self.bind()())
            rows = [attr(v).replace("\n", os.linesep).encode() if v else None for v in (before, after)]
            plan = value_change.PageAttribute(16, *rows)
            self.scope = replace(self.scope, attribute=plan)
            result = self.bind()()
            self.assertEqual(result["attribute_review"], {"differences": []})
            self.assertNotIn("3k", json.dumps(result))
            self.assertNotIn("3k", repr(plan))
            self.assertEqual(result["status"], "REFERENCE_ONLY")
            self.assertFalse(result["authorizes_write"])

    def test_external_value_cannot_hide_different_owner_or_collateral_edits(self):
        plan = value_change.PageAttribute(16, None, attr("3k").replace("\n", os.linesep).encode())
        for opts, expected in (
                (dict(before=attr("3k")), ["after_record"]),
                (dict(after=attr("3k", "another")), ["after_record"]),
                (dict(after=attr(None)), ["after_record"]),
                (dict(after=attr("3k").replace('"c"', '"elsewhere"')), ["after_record", "page_records"]),
                (dict(after=attr("3k") + _line("ATTR", "name", key="Name", parentId="c", value="x"),
                      board=_line("ATTR", "x", key="Name", parentId="placed", value="x")),
                 ["page_records", "other_files"])):
            with self.subTest(opts=opts):
                self.prepare(right=opts)
                self.scope = replace(self.scope, attribute=plan)
                self.assertEqual(self.bind()()["attribute_review"]["differences"], expected)

    def test_invalid_external_requirements_and_late_switch(self):
        self.prepare(right=dict(after=attr("3k")))
        one, three = attr("1k").encode(), attr("3k").encode()
        for malformed in (three + three, three.replace(b'"Value"', b'"Name"'), attr(None).encode(),
                          attr("3k", "new").encode(), three.replace(b'"ticket": 1', b'"ticket": 2'),
                          three.replace(b'"3k"', b'"3k", "x": 100')):
            with self.assertRaises(ValueError):
                value_change.PageAttribute(16, one, malformed)
        wrong = value_change.PageAttribute(16, None, three.replace(b'"c"', b'"other"'))
        with self.assertRaises(ValueError):
            self.bind(current=lambda: replace(self.scope, attribute=wrong))
        plan = value_change.PageAttribute(16, None, three)
        self.scope = replace(self.scope, attribute=plan)
        with self.assertRaises(ValueError):
            self.bind(current=lambda: replace(self.scope, inline=value_change.PageInline(None, "3k")))

        def switch():
            self.scope = replace(self.scope, attribute=replace(plan, line=17))
            return self.right.raw

        self.assertEqual(self.bind(second=switch)(), {"status": "STALE"})

    def test_wrong_identity_or_checkpoint_anchors_never_register(self):
        self.prepare()
        right = self.scope.after
        for bad in (replace(right, parent=None), replace(right, uid="another"), replace(right, board_local="c"),
                    replace(right, scope=self.scope.before.scope)):
            with self.assertRaises(ValueError):
                self.bind(current=lambda: replace(self.scope, after=bad))
        pair = self.scope.checkpoints
        with self.assertRaises(ValueError):
            self.bind(current=lambda: replace(self.scope, checkpoints=replace(pair, previous_id="old")))
