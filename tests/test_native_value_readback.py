"""Actual saved synthetic files and an in-process, independently fixed holder."""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import io
import json
from threading import Lock
from unittest import TestCase

from forgepcb import native_files, native_value_readback as v2, project, project_host, transaction_inputs as wire
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PhysicalReadback, Placed
from forgepcb.interface_locks import Pose
from forgepcb.source_checks import Source
from forgepcb.value_change import PageExternalSource
from test_event_inputs import native_root
from test_saved_symbol_pins import _line
from test_value_change import ChangeTests


def line(value, record="v"):
    if value is None:  # no row, not the value null
        return ""
    fields = {} if value is ... else {"value": value[0]}
    return _line("ATTR", record, parentId="c", key="Value", **fields)


def hashed(raw):
    return sha256(raw).hexdigest()


class Holder:
    def __init__(self, current):
        self.lock = Lock()
        self.swap(current)
        self.calls = 0
        self.before = lambda: None

    def swap(self, current):
        with self.lock:
            self.current = current

    def sample(self):
        self.calls += 1
        self.before()
        with self.lock:
            return self.current


def fixtures(case, first, second, *, after_record="v", moved=False, inline=False, collateral=False,
             after_board="", after_row_edit=None):
    before_row, after_row = line(first), line(second, after_record)
    if after_row_edit is not None:
        after_row = after_row_edit(after_row)
    if collateral:
        after_row += _line("ATTR", "unrelated-note", parentId="c", key="Name", value="side effect")
    after_arg = {"before" if moved else "after": after_row, "board":after_board}
    if inline:
        after_arg["component"] = _line("COMPONENT", "c", attrs={"Value":"another"}, partId="A")
    case.prepare({"after": before_row}, after_arg)
    grant = case.scope
    current = []
    physical_parent = None
    _, root, _ = native_root()
    for side_label, store, owner, source, target in (
        ("parent", case.left, grant.checkpoints.before, "v" if first is not None else None, grant.before),
        ("child", case.right, grant.checkpoints.after, after_record if second is not None else None, grant.after),
    ):
        captured = Source("held-fixture-" + side_label, target.head.version, hashed(("physical-" + side_label).encode()))
        physical = PhysicalReadback(target.head, captured, physical_parent, root.physical.stack,
                     (Placed(target.persistent_id, Pose(21, -13, 0, "front")),), ())
        pin = physical.fingerprint()
        with closing(project.open_state(case.path)) as database:
            checkpoint = project.revision(database, owner.anchor.revision)
        originally = v2.Originals(project.canonical(checkpoint).encode(), store.history.dumps().encode(),
                                  project.canonical(wire.encode(physical)).encode(),
                                  store.raw, "test-originals-b")
        pins = tuple(map(hashed, (originally.checkpoint, originally.identity, originally.physical, *originally.replies)))
        a = v2.Anchor(owner.anchor.root, native_files._ident(owner.anchor.root.lstat()), "root-" + side_label,
                      owner.anchor.revision, checkpoint["parent"], target, PageExternalSource("page.esch2", source),
                      tuple(("page" if f.logical_id == "sheet" else f.logical_id, f.key)
                            for f in owner.visible), ("board", "entry"), True,
                      pin, physical_parent, captured, pins, "test-independent-a", "test-originals-b", "current-1",
                      (), (("1", "net1"), ("2", "net2")))
        current.append((a, originally))
        physical_parent = pin
    return current


class NativeValueReadbackTests(TestCase):
    def setUp(self):
        self.case = ChangeTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def test_five_actual_states_and_old_four_key_dispatch(self):
        for value, state in ((None, "NO_ROW"), (..., "MISSING"), ((None,), "NULL"),
                             (("",), "EMPTY"), (("private synthetic literal",), "LITERAL")):
            with self.subTest(state=state):
                _, (anchor, held) = fixtures(self.case, ("1k",), value)
                got = v2.rebuild(anchor, held)
                self.assertEqual(got.state, state)
                self.assertEqual(got.key, (anchor.target.persistent_id, "page.external", "Value"))
                restored = v2.decode(got.package, anchor=anchor, held=held)
                self.assertEqual(restored.package, got.package)
                self.assertEqual(restored.native.snapshot(), got.native.snapshot())
                self.assertEqual((restored.state, restored.literal, restored.key), (got.state, got.literal, got.key))
                legacy = project.canonical(wire.encode(got.native))
                self.assertIs(type(v2.decode(legacy)), NativeReadback)
                self.assertEqual(project.canonical(wire.encode(v2.decode(legacy))), legacy)
                old_doc = wire.parse(legacy)
                for invalid in (old_doc | {"format": v2._FORMAT}, old_doc | {"format": None},
                                old_doc | {"format": "forgepcb.native-readback/999"},
                                wire.parse(got.package) | {"history": old_doc["history"]}):
                    with self.assertRaises(ValueError):
                        v2.decode(project.canonical(invalid), anchor=anchor, held=held)
                with self.assertRaises(ValueError):
                    v2.decode(got.package)
                with self.assertRaises(ValueError):
                    v2.decode(got.package.replace('"format":', '"format":"bad","format":', 1),
                              anchor=anchor, held=held)

    def test_wrong_held_checkpoint_root_tail_coverage_and_physical_fail(self):
        _, (anchor, held) = fixtures(self.case, ("1k",), ("2k",))
        for wrong in (replace(anchor, root=self.case.previous.root), replace(anchor, tail="0"*64),
                      replace(anchor, parent_tail=None), replace(anchor, full_coverage=False),
                      replace(anchor, protected=("entry",)), replace(anchor, physical_pin="0"*64),
                      replace(anchor, physical_parent="0"*64), replace(anchor, authority_holder=held.holder),
                      replace(anchor, pins=(("1", "net2"), ("2", "net1"))), replace(anchor, instance=("other",)),
                      replace(anchor, source=PageExternalSource("page.esch2", "not-v"))):
            with self.assertRaises(ValueError):
                v2.rebuild(wrong, held)
        for missing in (replace(held, identity=b""), replace(held, physical=b""),
                        replace(held, checkpoint=b""), replace(held, replies=held.replies[:2]),
                        replace(held, replies=held.replies[:2] + (held.replies[2] + b" ",))):
            with self.assertRaises(ValueError):
                v2.rebuild(anchor, missing)
        _, (anchor, held) = fixtures(self.case, ("1k",), ("2k",), inline=True)
        with self.assertRaisesRegex(ValueError, "representation_ambiguous"):
            v2.rebuild(anchor, held)

    def query(self, **updates):
        host = self.case.host
        msg = dict(op="checkpoint-review", view="page_external_v2", observation_id=host.key,
                   document="page", local_id="c")
        out = io.StringIO()
        project_host.serve(host, [json.dumps(msg | updates)], out)
        return json.loads(out.getvalue())

    def pair(self, first=("1k",), second=("2k",), **options):
        return v2.PairSample(*(v2.Sample(anchor, held, v2.rebuild(anchor, held).package)
                               for anchor, held in fixtures(self.case, first, second, **options)))

    def test_pairs_use_the_same_single_rebuilder_for_values_and_source_only_changes(self):
        for left, right, options, value_change, source_change in (
            (("1k",), ("2k",), {}, True, False),
            (("1k",), ("1k",), {"moved":True}, False, True),
            (("1k",), ("1k",), {"after_record":"other"}, False, True),
            (None, ("1k",), {}, True, True),
            (..., (None,), {}, True, False),
            ((None,), ("",), {}, True, False),
        ):
            with self.subTest(values=(left, right), options=options):
                pair = self.pair(left, right, **options)
                got = v2.compare(pair)
                self.assertEqual((got["declaration_changed"], got["source_changed"], got["source_review_required"]),
                                 (value_change, source_change, source_change))
                host = self.case.host
                host.bind_checkpoint_value_pair_v2(self.case.previous, sample=Holder(pair).sample)
                self.assertEqual(self.query(), dict(got, observation_id=host.key))
                self.assertNotIn("fingerprint", self.query())

    def test_mixed_wrong_parent_unexplained_side_and_protected_fail(self):
        pair = self.pair()
        side = pair.after
        legacy = project.canonical(wire.encode(v2.decode(side.package, anchor=side.anchor, held=side.originals).native))
        with self.assertRaisesRegex(ValueError, "same_v2_format_required"):
            v2.compare(replace(pair, after=replace(side, package=legacy)))

        # Both wrong-parent controls still reconstruct individually. They
        # cannot satisfy the exact observed predecessor across the pair.
        wrong_tail = "c"*64
        checkpoint = json.loads(side.originals.checkpoint)
        checkpoint["parent"] = wrong_tail
        del checkpoint["revision"]
        checkpoint["revision"] = project.digest(checkpoint)
        ret = replace(side.originals, checkpoint=project.canonical(checkpoint).encode())
        alt = replace(side.anchor, parent_tail=wrong_tail, tail=checkpoint["revision"],
                      original_pins=(hashed(ret.checkpoint),)+side.anchor.original_pins[1:])
        source = v2.Sample(alt, ret, v2.rebuild(alt, ret).package)
        with self.assertRaisesRegex(ValueError, "adjacent_lineage_unverified"):
            v2.compare(replace(pair, after=source))

        old = v2.decode(side.package, anchor=side.anchor, held=side.originals)
        wrong_physical = replace(old.native.physical, parent_sha256="f"*64)
        ret = replace(side.originals, physical=project.canonical(wire.encode(wrong_physical)).encode())
        alt = replace(side.anchor, physical_parent="f"*64, physical_pin=wrong_physical.fingerprint(),
                      original_pins=side.anchor.original_pins[:2]+(hashed(ret.physical),)+side.anchor.original_pins[3:])
        source = v2.Sample(alt, ret, v2.rebuild(alt, ret).package)
        with self.assertRaisesRegex(ValueError, "adjacent_lineage_unverified"):
            v2.compare(replace(pair, after=source))

        with self.assertRaisesRegex(ValueError, "unexplained_page_change"):
            v2.compare(self.pair(collateral=True))
        board = _line("ATTR", "board-changed", parentId="placed", key="Value", value="3k")
        with self.assertRaisesRegex(ValueError, "protected_original_changed"):
            v2.compare(self.pair(after_board=board))
        for alter in (lambda row: row.replace('"ticket": 1', '"ticket": 2'),
                      lambda row: row.replace('"value": "2k"', '"value": "2k", "x": 38.0')):
            with self.subTest(alter=alter), self.assertRaisesRegex(ValueError, "unexplained_external_row_change"):
                v2.compare(self.pair(after_row_edit=alter))

    def test_pair_final_lease_is_not_reused_on_denial_either_side(self):
        for action in ("withdraw", "first", "second", "reobserve"):
            with self.subTest(action=action):
                pair = self.pair()
                owner = Holder(pair)
                host = self.case.host
                before = self.case.previous
                host.bind_checkpoint_value_pair_v2(before, sample=owner.sample)
                def late():
                    if owner.calls != 3:
                        return
                    if action == "withdraw":
                        owner.swap(None)
                    elif action == "reobserve":
                        before.request({"op":"observe"})
                    else:
                        side = pair.before if action == "first" else pair.after
                        altered = replace(side, originals=replace(side.originals, checkpoint=b""))
                        owner.swap(replace(pair, **{"before" if action == "first" else "after":altered}))
                owner.before = late
                self.assertEqual(self.query(), {"status":"STALE"})
                owner.swap(pair)
                self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_real_stdio_consumer_exposes_state_not_values_or_digests(self):
        _, (a, held) = fixtures(self.case, ("1k",), ("private synthetic literal",))
        allowed = v2.rebuild(a, held)
        holder = Holder(v2.Sample(a, held, allowed.package))
        before = self.case.path.read_bytes()
        self.assertEqual(self.query()["status"], "UNVERIFIED")
        self.case.host.bind_checkpoint_value_v2(sample=holder.sample)
        reply = self.query()
        self.assertEqual(reply, dict(status="REFERENCE_ONLY", scope="checkpoint_page_external_v2",
            declaration_state="LITERAL", effective_value="UNVERIFIED", authorizes_write=False,
            authorizes_dispatch=False, engineering_approval=False, observation_id=self.case.host.key))
        self.assertNotIn("private synthetic literal", json.dumps(reply))
        self.assertEqual(self.query(document="board")["reason"], "target_unverified")
        out = io.StringIO()
        project_host.serve(self.case.host, [json.dumps(dict(op="checkpoint-review", observation_id=self.case.host.key,
            document="page", local_id="c"))], out)
        self.assertEqual(json.loads(out.getvalue())["status"], "UNVERIFIED")
        self.assertEqual(self.case.path.read_bytes(), before)

    def test_final_joint_replacement_or_withdrawal_abandons_reader_not_successor(self):
        for action in ("withdraw", "change-original", "switch-observation"):
            with self.subTest(action=action):
                _, (a, held) = fixtures(self.case, ("1k",), ("2k",))
                package = v2.rebuild(a, held).package
                item = v2.Sample(a, held, package)
                owner = Holder(item)
                host = self.case.host
                host.bind_checkpoint_value_v2(sample=owner.sample)
                next_observation = []
                def switch():
                    if owner.calls != 3:
                        return
                    if action == "withdraw":
                        owner.swap(None)
                    elif action == "change-original":
                        owner.swap(replace(item, originals=replace(held, physical=held.physical + b" ")))
                    else:
                        next_observation.append(host.request({"op":"observe"})["observation_id"])
                owner.before = switch
                self.assertEqual(self.query(), {"status":"STALE"})
                if next_observation:
                    self.assertEqual(host.key, next_observation[0])
                self.assertEqual(self.query()["status"], "UNVERIFIED")


    def test_witness_type_is_checked_at_opening_ingress_and_release(self):
        class Text(str):
            pass

        def alter(witness, fault):
            if fault == "coverage":
                return replace(witness, anchor=replace(witness.anchor, full_coverage=1))
            if fault == "retained-bytes":
                return replace(witness, originals=replace(witness.originals,
                                                         identity=bytearray(witness.originals.identity)))
            detached = deepcopy(witness)
            if fault == "nested-generation":
                head = detached.anchor.target.head
                object.__setattr__(head, "generation", float(head.generation))
            else:
                head = detached.anchor.target.parent or detached.anchor.target.head
                object.__setattr__(head, "version", Text(head.version))
            return detached

        sides = ("single", "before", "after")
        for selected in sides:
            for phase in ("opening", "ingress", "release"):
                for fault in ("coverage", "retained-bytes", "nested-generation", "nested-text"):
                    with self.subTest(side=selected, phase=phase, fault=fault):
                        pair = self.pair()
                        if selected == "single":
                            valid = pair.after
                            bad = alter(valid, fault)
                        else:
                            valid = pair
                            bad = replace(pair, **{selected: alter(getattr(pair, selected), fault)})
                        self.assertEqual(valid, bad)  # Python equality ignores each type change.
                        host = self.case.host
                        owner = Holder(bad if phase == "opening" else valid)
                        if selected == "single":
                            host.bind_checkpoint_value_v2(sample=owner.sample)
                        else:
                            host.bind_checkpoint_value_pair_v2(self.case.previous, sample=owner.sample)
                        if phase == "release":
                            owner.before = lambda: owner.swap(bad) if owner.calls == 3 else None
                        else:
                            owner.swap(valid if phase == "opening" else bad)
                        got = self.query()
                        if phase == "opening":
                            self.assertEqual(set(got), {"status", "reason", "observation_id"})
                            self.assertEqual(got["status"], "UNVERIFIED")
                            self.assertEqual(owner.calls, 1)
                        else:
                            self.assertEqual(got, {"status": "STALE"})
                            self.assertIs(owner.current, bad)
                        self.assertEqual(host.key, got.get("observation_id", host.key))
                        owner.swap(valid)
                        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_distinct_typed_witnesses_of_same_content_remain_readable(self):
        _, (a, held) = fixtures(self.case, ("1k",), None)
        initial = v2.Sample(a, held, v2.rebuild(a, held).package)
        witnesses = []

        def owner():
            witnesses.append(deepcopy(initial))
            return witnesses[-1]

        self.case.host.bind_checkpoint_value_v2(sample=owner)
        first, second = self.query(), self.query()
        self.assertEqual(first, second)
        self.assertEqual(first["declaration_state"], "NO_ROW")
        self.assertEqual(len(witnesses), 5)
        self.assertEqual(len(set(map(id, witnesses))), 5)
