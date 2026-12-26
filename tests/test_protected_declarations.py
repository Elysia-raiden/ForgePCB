"""Exercise the stdio reader on newly built native documents and retained originals."""
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import (client_netlists as tables, client_values as values, identity as ids,
                      identity_history as ledger, native_files as nf, native_value_readback as v2,
                      project, project_host, protected_declarations as review, transaction_inputs as wire)
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.interface_locks import Pose
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask
from forgepcb.value_change import PageExternalSource


PROJECT = "s1-fresh-double"
PAGE, BOARD = "s1-page", "s1-board"
DEVICE, SYMBOL, FP = "s1-device", "s1-symbol", "s1-footprint"
FILES = (("entry", "demo.eprj3"), ("page", "page.esch2"), ("board", "board.epcb2"))
PINS = (("1", "s1-net-one"), ("2", "s1-net-two"))
ROLE = "page.external"
BEFORE, AFTER = ("LITERAL", "3.30k"), ("LITERAL", "4.70k")
POSITIONS = (Pose(-127000, 0, 0, "front"), Pose(228600, 25400, 90000, "front"),
             Pose(304800, -50800, 180000, "front"), Pose(355600, 76200, 270000, "front"))


def encoded(obj):
    return project.canonical(obj).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def immutable_write(path, data):
    with path.open("xb") as out:
        out.write(data)


def row(kind, record, **body):
    return (encoded(dict(type=kind, id=record, ticket=1)) + b"||" +
            encoded(body) + b"|\n")


def head(kind, uid):
    return row("DOCHEAD", "head", docType=kind, uuid=uid, client="local", version="v1")


def attr(local, record, key, value):
    return row("ATTR", record, parentId=local, key=key, value=value)


def declaration(local, record, field):
    state, text = field
    if state == "NO_ROW":
        return b""
    if state == "MISSING":
        return row("ATTR", record, parentId=local, key="Value")
    if state == "NULL":
        return attr(local, record, "Value", None)
    if state == "EMPTY":
        return attr(local, record, "Value", "")
    if state == "LITERAL" and type(text) is str and text:
        return attr(local, record, "Value", text)
    raise ValueError("bad independent fixture state")


def definitions():
    return (head("SYMBOL", SYMBOL) + row("PART", "A", title="A")
            + row("PIN", "first-pin", partId="A", x=1, y=-10)
            + row("ATTR", "first-pin-number", partId="A", parentId="first-pin", key="Pin Number", value="1")
            + row("PIN", "second-pin", partId="A", x=1, y=10)
            + row("ATTR", "second-pin-number", partId="A", parentId="second-pin", key="Pin Number", value="2")
            + head("DEVICE", DEVICE)
            + row("META", "META", source="s1-fixed-source",
                  attributes=dict(Symbol=SYMBOL, Footprint=FP, Value=BEFORE[1])))


@dataclass(frozen=True)
class Arm:
    uid: str
    ref: str
    page: str
    board: str
    external: str
    pose: Pose


def arm_specs(count=2, rename=False):
    names = (("az-a", "R37"), ("az-b", "R88"), ("az-c", "R12"), ("az-d", "R56")) if rename else (
             ("arm-alder", "R104"), ("arm-birch", "R207"), ("arm-cedar", "R309"), ("arm-dogwood", "R416"))
    return tuple(Arm(uid, ref, "page-" + uid, "board-" + uid, "decl-" + uid, pose)
                 for (uid, ref), pose in zip(names[:count], POSITIONS, strict=False))


def documents(arms, fields, *, reverse=False):
    page = head("SCH_PAGE", PAGE)
    board = head("PCB", BOARD)
    ordered = arms[::-1] if reverse else arms
    for arm in ordered:
        p, b, pose = arm.page, arm.board, arm.pose
        page += row("COMPONENT", p, attrs={}, partId="A")
        for label, val in (("Unique ID", arm.uid), ("Designator", arm.ref), ("Symbol", SYMBOL),
                           ("Device", DEVICE), ("Footprint", FP)):
            page += attr(p, p + "-" + label.lower().replace(" ", "-"), label, val)
        page += declaration(p, arm.external, fields.get(arm.uid, BEFORE))
        board += row("COMPONENT", b, x=pose.x_nm // 25400, y=pose.y_nm // 25400,
                     angle=pose.angle_mdeg // 1000, layerId=1, locked=False, attrs={"Unique ID": arm.uid})
        for label, val in (("Designator", arm.ref), ("Device", DEVICE), ("Footprint", FP)):
            board += attr(b, b + "-" + label.lower().replace(" ", "-"), label, val)
    entry = encoded(dict(format="folder", name=PROJECT, profile=dict(sheets={PAGE: {}}, pcbs={BOARD: {}})))
    return ((FILES[0][1], entry), (FILES[1][1], definitions() + page), (FILES[2][1], board + definitions()))


def create_root(path, originals):
    path.mkdir()
    for rel, payload in originals:
        immutable_write(path / rel, payload)


def reply_bytes(arms):
    stamps = dict(project=PROJECT, doc=PAGE, tab=PAGE + "@" + PROJECT, type=1)

    def table(role):
        rows = {}
        for arm in arms:
            fields = {"Unique ID": arm.uid, "Designator": arm.ref, "Device": DEVICE,
                      "Footprint": FP, "Symbol": SYMBOL, "Value": BEFORE[1]}
            pins = {pin: dict(number=pin, net=net) for pin, net in PINS}
            rows[role + "-" + arm.uid] = dict(props=fields, pinInfoMap=pins)
        return encoded(dict(projectId=PROJECT, version="2.0.0", components=rows))

    sch, pcb = table("schematic"), table("board")
    reply = encoded(dict(ok=True, value=dict(project=PROJECT, tab=stamps["tab"], text=sch.decode("utf-8"),
        before=stamps, after=stamps, rows=[dict(uid=arm.uid, ref=arm.ref, id=arm.page, sub="A",
            device=dict(uuid=DEVICE), symbol=dict(uuid=SYMBOL), footprint=dict(uuid=FP)) for arm in arms])))
    return sch, pcb, reply


def identity(arms):
    components = tuple(ids.Component((), a.uid, PAGE, a.ref, FP, {"1": ids.Pin("n-one"), "2": ids.Pin("n-two")})
                       for a in arms)
    return ids.Snapshot(PROJECT, {PAGE: "S1 same page"}, {"n-one": PINS[0][1], "n-two": PINS[1][1]}, components)


def physical(history, stable, arms, parent):
    def source(kind):
        return Source("s1-" + kind, history.head.version, digest(("s1-" + kind + history.head.version).encode()))
    top = Layer("top", "copper", Interval(10, 35000), source("top"))
    core = Layer("core", "dielectric", Interval(400000, 910000), source("core"), Interval(400, 4000000))
    stack = PhysicalStack((top, core, replace(top, layer_id="bottom", material=source("bottom"))),
                          Mask(source("mask"), False))
    # Materials are independently held; material source stays invariant across both captures.
    if parent is not None:
        stack = parent.stack
    traces = tuple(Trace("trace-" + a.uid, "n-one" if pin == "1" else "n-two", "top",
                         12700, ((a.pose.x_nm, a.pose.y_nm), (a.pose.x_nm + 12700, a.pose.y_nm + 25400)),
                         (PadEnd(stable[a.uid], pin),), ("bottom",))
                   for a, pin in zip(arms, ("1", "2", "1", "2"), strict=False))
    return PhysicalReadback(history.head, source("capture"), parent.fingerprint() if parent else None, stack,
                            tuple(Placed(stable[a.uid], a.pose) for a in arms), traces)


class FixedTime:
    @staticmethod
    def now(tz):
        return datetime(2026, 12, 26, 11, 45, tzinfo=timezone.utc).astimezone(tz)


def side(host, cp, h, p, raw, stable, arms, fields, parent):
    cut = host.cut or project_host._Cut.capture(host.root)
    scope = tables.Scope(host.key or "not-observed", cut.fingerprint, BOARD, PAGE, PROJECT,
                         tuple(map(digest, raw[:2])), digest(raw[2]))
    originals = v2.Originals(encoded(cp), h.dumps().encode("utf-8"), encoded(wire.encode(p)), raw, "retained-owner")
    pins = tuple(map(digest, (originals.checkpoint, originals.identity, originals.physical, *raw)))
    members = tuple(review.Member(values.Target(scope, h.head, parent, arm.uid, stable[arm.uid], arm.page,
                                                 arm.board, DEVICE, SYMBOL),
                                  PageExternalSource(FILES[1][1], None if fields.get(arm.uid, BEFORE)[0] == "NO_ROW"
                                                     else arm.external), PINS) for arm in arms)
    first = members[0]
    common = v2.Anchor(host.root, nf._ident(host.root.lstat()), "current-local-cut", cp["revision"], cp["parent"],
                       first.target, first.source, FILES, ("board", "entry"), True, p.fingerprint(),
                       p.parent_sha256, p.source, pins, "plan-owner", originals.holder, "operation-1", (), first.pins)
    return review.Side(common, originals, members)


def call(host, **override):
    request = dict(op="checkpoint-review", view="page_external_set", observation_id=host.key,
                   document=PAGE, local_id=arm_specs()[0].page) | override
    output = StringIO()
    project_host.serve(host, StringIO(json.dumps(request) + "\n"), output)
    return json.loads(output.getvalue())


def fixture(base, *, actual=AFTER, peer=None, count=2, changed_order=False, mutate_reply=None,
            mutate_physical=None, link=True, open_twice=False, select_other_root=False):
    arms = arm_specs(count, rename=count > 2)
    h1 = ledger.History.bootstrap(ledger.Revision("s1-first", 1, None, identity(arms)))
    stable = {x["native_id"]: x["persistent_id"] for x in h1.bindings(h1.head)}
    keys = tuple((stable[a.uid], ROLE, "Value") for a in arms)
    roots = base/"before", base/"after"
    prev = project_host.ProjectHost(roots[0])
    host = project_host.ProjectHost(roots[1], parent_root=roots[0])
    state = base/"checkpoints.forgepcb"
    left_fields = {arms[0].uid: BEFORE}
    create_root(roots[0], documents(arms, left_fields))
    prev.request(dict(op="observe"))
    with patch.object(project, "datetime", FixedTime):
        init = project.init(roots[0], state, "fixed parent")
    with closing(project.open_state(state)) as db:
        before = project.revision(db, init["revision"])
    op = host.prepare_checkpoint_value_set(prev, plan=review.Plan(PROJECT, before["revision"], keys[0],
                                                                  BEFORE, AFTER, keys[1:]))
    right_fields = {arms[0].uid: actual}
    if peer:
        right_fields[arms[1].uid] = peer
    create_root(roots[1], documents(arms, right_fields))
    with patch.object(project, "datetime", FixedTime), closing(project.open_state(state, write=True)) as db:
        saved_cut = project.save(db, roots[1], "controlled new cut", before["revision"])
        after = project.revision(db, saved_cut["revision"])
    h2, report = h1.advance(ledger.Revision("s1-second", 2, h1.head, identity(arms)))
    assert report["recorded"]
    p1 = physical(h1, stable, arms, None)
    p2 = physical(h2, stable, arms, p1)
    if mutate_physical:
        p2 = mutate_physical(p2)
    raw1, raw2 = reply_bytes(arms), reply_bytes(arms[::-1] if changed_order else arms)
    if mutate_reply:
        raw2 = mutate_reply(raw2, arms)
    a = side(prev, before, h1, p1, raw1, stable, arms, left_fields, None)
    if select_other_root:
        host.root = Path(copytree(host.root, base/"other-identical"))
    b = side(host, after, h2, p2, raw2, stable, arms, right_fields, h1.head)
    token = op.link(a.anchor, b.anchor) if link else None
    host.request(dict(op="observe"))
    if open_twice:
        host.request(dict(op="observe"))
    b = side(host, after, h2, p2, raw2, stable, arms, right_fields, h1.head)
    if changed_order:
        b = replace(b, members=b.members[::-1])
    return prev, host, op, review.Sample(a, b, token), arms


class ProtectedDeclarationTests(unittest.TestCase):
    def test_members_by_stable_key_and_single_view(self):
        with TemporaryDirectory() as root:
            prev, host, op, sample, arms = fixture(Path(root), count=4, changed_order=True)
            host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: sample)
            got = call(host, local_id=arms[0].page)
            self.assertEqual(got, dict(status="REFERENCE_ONLY", scope="checkpoint_page_external_set",
                 plan_match=True, full_recheck_required=True, effective_value="UNVERIFIED",
                 engineering_approval=False, authorizes_write=False, authorizes_dispatch=False,
                 observation_id=host.key))
            self.assertEqual(call(host, local_id=arms[2].page)["reason"], "target_unverified")
            self.assertEqual(call(host, local_id=arms[0].page, view="page_external_v2")["reason"], "holder_unverified")

    def test_no_late_plan_or_reused_first_observation(self):
        with TemporaryDirectory() as root:
            prev, host, op, sample, _ = fixture(Path(root), open_twice=True)
            with self.assertRaises(ValueError):
                host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: sample)
            with self.assertRaises(ValueError):
                host.prepare_checkpoint_value_set(prev, plan=op._plan)
            self.assertEqual(call(host)["status"], "UNVERIFIED")
        with TemporaryDirectory() as root:
            prev, host, op, sample, _ = fixture(Path(root), link=False)
            host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: sample)
            self.assertEqual(call(host)["reason"], "association_unverified")
            with self.assertRaises(ValueError):
                op.link(sample.before.anchor, sample.after.anchor)

    def test_distinct_target_and_protected_conflicts_stay_private(self):
        for options, reason, evidence in (({"actual": ("LITERAL", "8.20k")}, "target_mismatch", "planned_transition"),
                  ({"actual": BEFORE}, "target_mismatch", "planned_transition"),
                  ({"peer": ("NULL", None)}, "protected_conflict", "saved_page_value"),
                  ({"peer": ("NO_ROW", None)}, "protected_conflict", "saved_page_value")):
            with self.subTest(reason=reason, options=options), TemporaryDirectory() as root:
                prev, host, op, sample, _ = fixture(Path(root), **options)
                host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: sample)
                self.assertEqual(call(host), dict(status="BLOCKED", reason=reason, observation_id=host.key))
                detail = op.inspect()
                self.assertEqual(detail.evidence, evidence)
                self.assertIsNotNone(detail.member)

    def test_export_drift_even_if_both_tables_agree(self):
        for changed in ((0,), (1,), (0, 1)):
            with self.subTest(changed=changed), TemporaryDirectory() as root:
                def tables_changed(raw, arms):
                    out = list(raw)
                    for i in changed:
                        parsed = json.loads(out[i])
                        part = next(p for p in parsed["components"].values() if p["props"]["Unique ID"] == arms[1].uid)
                        part["props"]["Value"] = "1.20k"
                        out[i] = encoded(parsed)
                    reply = json.loads(raw[2])
                    reply["value"]["text"] = out[0].decode("utf-8")
                    out[2] = encoded(reply)
                    return tuple(out)
                prev, host, op, sample, _ = fixture(Path(root), mutate_reply=tables_changed)
                host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: sample)
                self.assertEqual(call(host)["reason"], "protected_conflict")
                self.assertEqual(op.inspect().evidence, ("schematic_export_value" if 0 in changed else "board_export_value"))

    def test_a_readback_needs_every_pose_even_if_the_rest_matches(self):
        with TemporaryDirectory() as root:
            prev, host, op, sample, _ = fixture(Path(root), mutate_physical=lambda p: replace(p, placements=p.placements[:1]))
            host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: sample)
            self.assertEqual(call(host)["reason"], "coverage_unverified")

    def test_last_point_withdrawal_cannot_reuse_same_witness(self):
        with TemporaryDirectory() as root:
            prev, host, op, sample, _ = fixture(Path(root))
            calls = []
            def sample_last():
                calls.append(len(calls))
                if len(calls) == 3:
                    op.withdraw()
                return sample
            host.bind_checkpoint_value_set(prev, operation=op, sample=sample_last)
            self.assertEqual(call(host), {"status": "STALE"})
            self.assertEqual(len(calls), 3)
            self.assertEqual(call(host)["status"], "UNVERIFIED")
            self.assertEqual(op.inspect().status, "STALE")
            with self.assertRaises(ValueError):
                host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: sample)



    def test_a_root_switch_after_plan_cannot_become_the_linked_operation(self):
        with TemporaryDirectory() as root:
            with self.assertRaisesRegex(ValueError, "association_unverified"):
                fixture(Path(root), select_other_root=True)

    def test_equal_typed_target_member_is_rechecked_at_release(self):
        class SamePins(tuple):
            pass
        with TemporaryDirectory() as root:
            prev, host, op, sample, _ = fixture(Path(root))
            first, *rest = sample.after.members
            bad = replace(first, pins=SamePins(first.pins))
            wrong = replace(sample, after=replace(sample.after, members=(bad, *rest)))
            self.assertEqual(sample, wrong)
            live = iter((sample, sample, wrong))
            host.bind_checkpoint_value_set(prev, operation=op, sample=lambda: next(live))
            self.assertEqual(call(host), {"status": "STALE"})
            self.assertEqual(op.inspect().status, "STALE")
