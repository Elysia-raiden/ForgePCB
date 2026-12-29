"""Synthetic regression for a protected PCB teardrop in an allowed C10 translation.

Run the observation class against the pinned tree; the separated ContractTests
assert the missing product behavior without demanding a new API field name.
"""
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import capture_change, checkpoint_change, native_poses, project, project_host
from forgepcb.identity_history import History, Revision
from forgepcb.placement_binding import PlacementScope
from forgepcb.pose_delta import InstanceLink
from test_event_inputs import bound, native_child, native_root
from test_native_poses import doc, record, rows

FILESET = (("entry", "demo.eprj3"), ("board", "demo.epcb2"), ("page", "one.esch2"))
START = 615, 1440
SHIFTED = 622, 1445
NM_PER_MIL = 25400
KEY = "e-synthetic-teardrop"
TEARDROP = {
    "layerId": 1, "netName": "target", "refs": ["e-synthetic-line", "board-apad1"],
    "path": [615, 1440, "L", 620, 1441, "L", 625, 1440, "L", 615, 1440],
    "locked": False, "groupId": 0, "partitionId": "",
}


def pcb(*, xy=START, metadata=1, loss=False):
    data = rows(top=dict(x=xy[0], y=xy[1], angle=0, attrs={"Unique ID": "orig"}),
                bottom=dict(x=30, y=25, angle=0, attrs={"Unique ID": "fixed"}, locked=False))
    data[6] = record("ATTR", "r", dict(parentId="board-a", key="Designator", value="C10"))
    data[8] = record("ATTR", "r2", dict(parentId="board-b", key="Designator", value="R2"))
    data.extend((
        record("LINE", "e-synthetic-line", dict(layerId=1, netName="target", startX=618,
                                               startY=1440, endX=635, endY=1440, lineWidth=3)),
        record("PAD_NET", ["PAD_NET", "board-a", "1", "pad1"], {"padNet": "target"}),
        record("TEARDROP", KEY, None, ticket=2) if loss == "compact" else record("TEARDROP", KEY, TEARDROP),
    ))
    if loss and loss != "compact":
        data.append(record("TEARDROP", KEY, None, ticket=2))
    head = record("DOCHEAD", None, dict(docType="PCB", uuid="board", client="fixture", updateTime=metadata))
    return (head + "".join(data)).encode()


def physical_pair(xy):
    design, sample, identifiers = native_root()
    a, b = design.components
    design = replace(design, components=(replace(a, ref="C10"), b))
    history = History.bootstrap(Revision("1", 1, None, design))
    ids = {row["native_id"]: row["persistent_id"] for row in history.bindings(history.head)}
    assert ids == identifiers
    def placements(candidate):
        locs = {ids["orig"]: candidate, ids["fixed"]: (30,25)}
        return tuple(replace(v, pose=replace(v.pose, x_nm=locs[v.component_id][0]*NM_PER_MIL,
                                             y_nm=locs[v.component_id][1]*NM_PER_MIL))
                     for v in sample.physical.placements)
    first = bound(history, replace(sample.physical, identity=history.head, placements=placements(START)))
    second = native_child(first,design,placements=placements(xy))
    return first, second, InstanceLink(ids["orig"],"orig","board-a",("i",))


def experiment(base, *, move=False, loss=False, protected=("page",)):
    with TemporaryDirectory(prefix="cuts-",dir=base) as tmp:
        base = Path(tmp)
        before = pcb()
        after_xy = SHIFTED if move else START
        after = pcb(xy=after_xy, metadata=2, loss=loss)
        first_data, second_data, link = physical_pair(after_xy)
        hosts = []
        for n, raw in enumerate((before, after)):
            root = base/str(n)
            root.mkdir()
            root.joinpath("demo.eprj3").write_text(json.dumps(dict(format="folder", name="test",
                profile=dict(pcbs={"board":{}},sheets={"page":{}}))),encoding="utf-8")
            root.joinpath("one.esch2").write_bytes(doc("SCH_PAGE","page").encode())
            root.joinpath("demo.epcb2").write_bytes(raw)
            host = project_host.ProjectHost(root,parent_root=hosts[0].root if hosts else None)
            observed=host.request(dict(op="observe"))
            assert observed.get("observation_id"),observed
            hosts.append(host)
        old, new = hosts
        state = base/"checkpoints.forgepcb"
        first = project.init(old.root,state,"before")
        with closing(project.open_state(state,write=True)) as db:
            second = project.save(db,new.root,"after",first["revision"])
        visible = tuple(capture_change.Artifact(*k) for k in FILESET)
        def grant(h, cut):
            return capture_change.Grant(capture_change.Anchor(
                "demo","move",cut["revision"],h.root,cut["fingerprint"]),visible)
        pair = checkpoint_change.Pair(state,grant(old,first),grant(new,second),old.key,new.key,protected)
        def placement(h,data):
            return PlacementScope(h.key,h.cut.fingerprint,"board",data.expected,
                                  data.expected_physical_sha256,link,False,"native-top-xy-mil")
        scope = checkpoint_change.Translation("t-c10",pair,placement(old,first_data),
                                      placement(new,second_data),((7*NM_PER_MIL,5*NM_PER_MIL) if move else (0,0)))
        new.bind_checkpoint_review(old,first_data,second_data,current=lambda:scope)
        out = StringIO()
        project_host.serve(new,[json.dumps(dict(op="checkpoint-review",observation_id=new.key,
                                            document="board",local_id="board-a"))],out)
        response=json.loads(out.getvalue())
        evidence=[]
        for raw in (before,after):
            saved=native_poses._read_saved(raw,"board")
            source=saved.board[KEY]
            evidence.append(dict(kind=source.kind,key=source.key,line=source.line,ticket=source.ticket,
                     effective="TOMBSTONE" if source.body is None else "PRESENT",
                     in_pose=KEY in saved.project(poses=True).get("TEARDROP",{}),
                     in_board=KEY in saved.project(poses=False).get("TEARDROP",{}),
                     sha256=sha256(raw).hexdigest()))
        return {"response":response,"records":evidence}


def check_normal(test, arm, delta, protected):
    value=arm["response"]
    test.assertEqual(value["status"],"REFERENCE_ONLY")
    test.assertEqual(value["changed"],["board"])
    test.assertEqual(value["protected_changes"],protected)
    test.assertEqual(value["placement"]["delta_nm"],delta)
    for key in ("authorizes_write","authorizes_dispatch","engineering_approval"):
        test.assertFalse(value[key])
    return value


def reduced(value):
    return {k:value[k] for k in ("status","protected_changes","required_actions","authorizes_write",
                                 "authorizes_dispatch","engineering_approval")}


class ContractTests(TestCase):
    def test_teardrop_loss_requires_own_diagnostic_not_used_for_metadata_only(self):
        with TemporaryDirectory(prefix="synth-",dir=Path.cwd()) as base:
            clean=experiment(base,move=True)["response"]
            torn=experiment(base,move=True,loss="compact")["response"]
            meta=experiment(base)["response"]
        self.assertNotIn(KEY,json.dumps(clean))
        self.assertNotIn(KEY,json.dumps(meta))
        # The same permitted placement delta must not hide a lost protected row.
        # A future gate may use any names/status, but must expose a differentiated
        # blocker naming the EDA record kind and its native identity.
        self.assertTrue(torn.get("required_actions") != clean.get("required_actions")
                        or torn.get("status") != clean.get("status"),
                        f"Allowed move and geometry loss have same disposition: {reduced(torn)}")
        self.assertIn("TEARDROP",json.dumps(torn))
        self.assertIn(KEY,json.dumps(torn))

    def test_boolean_and_numeric_payloads_are_distinct(self):
        same = checkpoint_change._same_payload
        for a,b in ((False,0),(0,False),([True],[1]),({"a":[1]}, {"a":[True]})):
            with self.subTest(a=a,b=b):
                self.assertFalse(same(a,b))
        self.assertTrue(same({"a":[1]}, {"a":[1.0]}))

    def test_deleted_row_locations_are_retained(self):
        with TemporaryDirectory(prefix="delete-",dir=Path.cwd()) as base:
            for loss in (True, "compact"):
                arm=experiment(base,move=True,loss=loss)
                item,=arm["response"]["teardrop_changes"]["items"]
                self.assertEqual(item["change"],"removed")
                self.assertEqual(item["after_line"],arm["records"][1]["line"])
