"""Execute the three real read paths on fresh managed synthetic pairs."""

from dataclasses import replace
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import nets, project_host, saved_readback_alignment as alignment
import test_m06_saved_page_value as page_fixture
import test_protected_declarations as fixture


def with_layer_originals(arms, fields, **args):
    """Author the new fixture with supported T/B records before its first save."""
    saved = _ORIGINAL_DOCUMENTS(arms, fields, **args)
    physics = b""
    for layer, role, z in ((1, "TOP", 10), (2, "BOTTOM", 30)):
        physics += fixture.row("LAYER", json.dumps(["LAYER", layer]), layerId=layer, layerType=role, use=True)
        physics += fixture.row("LAYER_PHYS", json.dumps(["LAYER_PHYS", layer]), zIndex=z)
    return tuple((name, b.replace(b"|\n", b"|\n" + physics, 1) if name.endswith(".epcb2") else b)
                 for name, b in saved)


_ORIGINAL_DOCUMENTS = fixture.documents


def board_source(held, arms, *, wrong_uid=False):
    a = held.anchor
    # This simulated producer uses the separately authored arm intent, not the
    # board reader result. This is not native editor authority.
    pcb_parts = {arm.ref: dict(props={"Designator": arm.ref, "Unique ID":
                ("unknown-uid" if wrong_uid and i == 0 else arm.uid)},
                pinInfoMap={pin: dict(number=pin, net=net) for pin,net in fixture.PINS})
                for i,arm in enumerate(arms)}
    sch_parts = {arm.ref: dict(props={"Designator":arm.ref,"Unique ID":arm.uid},
                 pinInfoMap={pin:dict(number=pin,net=net) for pin,net in fixture.PINS}) for arm in arms}
    poses = [dict(ref=arm.ref,object_id=arm.uid,x=arm.pose.x_nm/25400,y=arm.pose.y_nm/25400,
                  angle=arm.pose.angle_mdeg/1000,layer=1,locked=False) for arm in arms]
    def layer(parts):
        return dict(projectId=fixture.PROJECT,version="2.0.0",components=parts)
    packet = dict(ok=True,value=dict(sch=layer(sch_parts),pcb=layer(pcb_parts),poses=poses))
    packet["forgepcb"] = nets.seal(packet, a.target.scope.fingerprint, "km03-unit-pose-owner")
    raw=fixture.encoded(packet)
    return alignment.PoseSource(a.root,a.root_entity,a.tail,a.target.scope.fingerprint,
                               a.target.scope.document,fixture.digest(raw),raw)


class ReadbackAlignmentTests(TestCase):
    def pair(self, *, peer=None):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with patch.object(fixture,"documents",with_layer_originals):
            previous,host,operation,held,arms=fixture.fixture(Path(tmp.name),peer=peer)
        self.addCleanup(previous.request,{"op":"close"})
        self.addCleanup(host.request,{"op":"close"})
        return previous, host, operation, alignment.Sample(page_fixture._grant(held),True,
            (board_source(held.before,arms),board_source(held.after,arms)),held),arms

    def test_three_real_paths_have_same_object_but_do_not_grant_permission(self):
        previous,host,op,held,arms=self.pair()
        polls=[]
        def current():
            polls.append(held)
            return held
        got=alignment.bind(previous, host, current=current, operation=op)()
        self.assertEqual(len(polls),3)
        self.assertEqual(got["status"],"REFERENCE_ONLY",got)
        self.assertEqual(got["plan"],dict(status="REFERENCE_ONLY",reason=None))
        self.assertEqual(got["pose_issues"],dict(before=None,after=None))
        self.assertEqual({(r["plan_role"],r["relation"]) for r in got["members"]},
                         {("target","ALIGNED"),("protected","ALIGNED")})
        by_role={m["plan_role"]:m for m in got["members"]}
        for role,arm,expected in (("target",arms[0],("3.30k","4.70k")),("protected",arms[1],("3.30k","3.30k"))):
            member=by_role[role]
            for tag,sess,text in zip(("before","after"),(previous,host),expected):
                side=member["evidence"][tag]
                self.assertEqual((side["uid"],side["fingerprint"]),(arm.uid,sess.cut.fingerprint))
                self.assertEqual((side["page_value"]["local_id"],side["pose"]["local_id"]),(arm.page,arm.board))
                self.assertEqual(side["page_value"]["literal"],text)
                self.assertEqual(side["pose"]["uid"],arm.uid)
            self.assertNotEqual(member["evidence"]["before"]["root_entity"],member["evidence"]["after"]["root_entity"])
        self.assertEqual(got["effective_value"],"UNVERIFIED")
        self.assertIs(got["engineering_approval"],False)
        self.assertIs(got["authorizes_write"],False)
        self.assertIs(got["authorizes_dispatch"],False)

    def test_protected_drift_is_aligned_fact_with_blocked_plan(self):
        previous,host,op,held,_=self.pair(peer=("LITERAL","9.10k"))
        got=alignment.bind(previous,host,current=lambda:held,operation=op)()
        self.assertEqual(got["plan"],dict(status="BLOCKED",reason="protected_conflict"))
        guard,=(m for m in got["members"] if m["plan_role"]=="protected")
        self.assertEqual(guard["relation"],"ALIGNED")
        self.assertEqual(guard["evidence"]["after"]["page_value"]["literal"],"9.10k")
        self.assertIsNotNone(guard["evidence"]["after"]["pose"])

    def test_old_seal_and_correct_pose_wrong_uid_fail_only_the_board_route(self):
        for kind in ("old-seal","wrong-uid"):
            with self.subTest(kind=kind):
                previous,host,op,held,arms=self.pair()
                if kind=="old-seal":
                    now=replace(held.poses[1],original=held.poses[0].original,sha256=held.poses[0].sha256)
                else:
                    now=board_source(held.plan_inputs.after,arms,wrong_uid=True)
                bad=replace(held,poses=(held.poses[0],now))
                got=alignment.bind(previous,host,current=lambda:bad,operation=op)()
                reason="pose_envelope_cut_mismatch" if kind=="old-seal" else "pose_original_unverified"
                self.assertEqual(got["pose_issues"],dict(before=None,after=reason))
                for member in got["members"]:
                    self.assertEqual(member["relation"],"PARTIAL")
                    self.assertIsNone(member["evidence"]["after"]["pose"])
                    self.assertIsNotNone(member["evidence"]["after"]["page_value"])

    def test_missing_route_never_becomes_a_joined_result(self):
        for missing in ("page","board","protection"):
            with self.subTest(missing=missing):
                previous,host,op,held,_=self.pair()
                if missing=="page":
                    sample=replace(held,page_allowed=False)
                elif missing=="board":
                    sample=replace(held,poses=(held.poses[0],None))
                else:
                    incomplete=replace(held.plan_inputs.after,members=held.plan_inputs.after.members[:1])
                    sample=replace(held,plan_inputs=replace(held.plan_inputs,after=incomplete))
                got=alignment.bind(previous,host,current=lambda:sample,operation=op)()
                self.assertEqual(got["status"],"REFERENCE_ONLY",got)
                self.assertTrue(all(row["relation"]=="PARTIAL" for row in got["members"]))
                if missing=="page":
                    self.assertEqual(got["page_issue"],"page_not_held")
                    self.assertTrue(all(row["evidence"]["after"]["page_value"] is None
                                        and row["evidence"]["after"]["page_local"] is None for row in got["members"]))
                elif missing=="board":
                    self.assertEqual(got["pose_issues"]["after"],"pose_not_held")
                else:
                    self.assertEqual(got["plan"],dict(status="UNVERIFIED",reason="plan_coverage_unverified"))
                    self.assertTrue(all(row["plan_role"] is None for row in got["members"]))

    def test_last_withdrawal_is_whole_and_old_grant_cannot_resume(self):
        previous,host,op,held,_=self.pair()
        sequence=iter((held,held,None,held))
        read=alignment.bind(previous,host,current=lambda:next(sequence),operation=op)
        self.assertEqual(read(),{"status":"STALE"})
        self.assertEqual(read(),{"status":"STALE"})

    def test_s2_operation_withdrawn_at_release_cannot_reuse_its_old_result(self):
        previous,host,op,held,_=self.pair()
        calls=[]
        def current():
            calls.append(1)
            if len(calls)==3:
                op.withdraw()
            return held
        read=alignment.bind(previous,host,current=current,operation=op)
        self.assertEqual(read(),{"status":"STALE"})
        self.assertEqual(calls,[1,1,1])
        self.assertEqual(read(),{"status":"STALE"})

    def test_same_byte_other_root_cannot_borrow_live_custody(self):
        previous,host,_,held,_=self.pair()
        sibling=Path(copytree(host.root,host.root.parent/"another-same-bytes")).resolve()
        other=project_host.ProjectHost(sibling,parent_root=previous.root)
        self.addCleanup(other.request,{"op":"close"})
        self.assertEqual(other.request({"op":"observe"})["fingerprint"],host.cut.fingerprint)
        self.assertNotEqual(sibling.stat().st_ino,host.root.stat().st_ino)
        got=alignment.bind(previous,other,current=lambda:held)()
        self.assertEqual(got,dict(status="UNVERIFIED",reason="independent_pair_unverified"))

    def test_reordered_member_witnesses_do_not_determine_identity(self):
        previous,host,op,held,_=self.pair()
        sides = tuple(replace(s, anchors=s.anchors[::-1]) for s in (held.custody.before,held.custody.after))
        alternate=replace(held,custody=replace(held.custody,before=sides[0],after=sides[1]))
        # Order may differ before a new holder opens. Selection remains by
        # authenticated persistent key rather than by position.
        got=alignment.bind(previous,host,current=lambda:alternate,operation=op)()
        self.assertEqual({m["plan_role"]:m["evidence"]["after"]["page_value"]["literal"] for m in got["members"]},
                         {"target":"4.70k","protected":"3.30k"})
