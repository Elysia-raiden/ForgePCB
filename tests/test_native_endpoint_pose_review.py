"""Stdio consumes real registered native events; never the registering convenience API."""
from contextlib import closing, ExitStack
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import capture_change, event_inputs, native_files as nf, project, project_host
from forgepcb import native_endpoint_pose_dependency_recheck as core
from forgepcb import native_endpoint_pose_review as view
from forgepcb.checkpoint_change import Pair
from forgepcb.events import EventLog
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PadEnd, PhysicalReadback, Placed, Trace
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.receipts import CheckResult, Finding
from forgepcb.rules import Interval, Rule, Selector
from test_protected_declarations import attr, create_root, encoded, head, row
from test_rule_inputs import source, stack


PROJECT, PAGE, BOARD = "si4-pose-coupon", "si4-page", "si4-board"
FILES = (("demo.eprj3", "ENTRY", None), ("page.esch2", "SCHEMATIC", PAGE), ("board.epcb2", "PCB", BOARD))
RULE = Rule("wire-width", "1", "independent-coupon", Selector(roles=("trace",)), ("bench",),
            "native", "width", "nm", Interval(50, 200), "wire.check", "1")
SCOPE_A = "rules:" + project.digest(["wire-width", "native", "bench", "copper/x", "whole"])
SCOPE_B = "rules:" + project.digest(["wire-width", "native", "bench", "copper/y", "whole"])
ORIGIN = ((0, 0, 0), (0, 508000, 0))
MOVED = ((254000, 0, 0), ORIGIN[1])
ROTATED = ((0, 0, 90000), ORIGIN[1])


def wire(host, message):
    sink = StringIO()
    project_host.serve(host, [json.dumps(message)], sink)
    return json.loads(sink.getvalue())


class Coupon:
    """Separate synthetic saved bytes and held captures, never issued from the query result."""

    def __init__(self, root, *, related=False, initial_arms=ORIGIN):
        self.root = root
        self.db = root / "synthetic-checkpoints.forgepcb"
        self.data, self.spec, self.records = {}, {}, {}
        self.related = related
        self.capture("P", initial_arms, "R7A", None)
        self.live_log = EventLog(self.data["P"].snapshot())

    def capture(self, version, arms, ref, prior, *, known=True, remove_target_trace=False, duplicate_board_uid=False):
        refs = (ref, "R7B")
        uids = ("native-a", "native-b")
        snapshot = Snapshot(PROJECT, {PAGE: "synthetic-main"}, {"n": "KEEP"},
                            tuple(Component((side,), uid, PAGE, name, "local-part", {"01": Pin("n")})
                                  for side, uid, name in zip(("left", "right"), uids, refs, strict=True)))
        prev = self.data[prior] if prior else None
        revision = Revision(version, prev.expected.generation + 1 if prev else 1,
                            prev.expected if prev else None, snapshot)
        if prev:
            history, fact = prev.history.advance(revision)
            assert fact["recorded"]
        else:
            history = History.bootstrap(revision)
        ids = {r["native_id"]: r["persistent_id"] for r in history.bindings(history.head)}
        terminal = PadEnd(ids[uids[0]], "01")
        traces = (Trace("x", "n", "top", 100, ((0, 0), (254000, 0)), (terminal,) if known else None, ("ref",)),
                  Trace("y", "n", "top", 100, ((0, 508000), (254000, 508000)),
                        (PadEnd(ids[uids[1]], "01"), terminal) if self.related else (PadEnd(ids[uids[1]], "01"),),
                        ("ref",)))
        if remove_target_trace:
            traces = traces[1:]
        physical = PhysicalReadback(history.head, source("synthetic-held-input", version),
                                    prev.expected_physical_sha256 if prev else None, stack,
                                    tuple(Placed(ids[uid], Pose(x, y, angle, "front"))
                                          for uid, (x,y,angle) in zip(uids, arms, strict=True)), traces)
        # Freeze input digests before the owner registration and before any product query.
        self.data[version] = NativeReadback(history, history.head, physical, physical.fingerprint())
        self.ids = ids
        entry = encoded(dict(format="folder", name=PROJECT, profile=dict(sheets={PAGE:{}}, pcbs={BOARD:{}})))
        page = head("SCH_PAGE", PAGE)
        board = head("PCB", BOARD)
        for num, role, z in ((1, "TOP", 10), (2, "BOTTOM", 30)):
            board += row("LAYER", json.dumps(["LAYER", num]), layerId=num, layerType=role, use=True)
            board += row("LAYER_PHYS", json.dumps(["LAYER_PHYS", num]), zIndex=z)
        for uid, name, (x,y,angle) in zip(uids, refs, arms, strict=True):
            page += row("COMPONENT", uid, attrs={}, partId="A") + attr(uid, uid+"-ref", "Designator", name)
            key = "pcb-row-" + uid  # Board record key is not the native UID.
            board += row("COMPONENT", key, x=x//25400, y=y//25400, angle=angle//1000,
                         layerId=1, locked=False, attrs={"Unique ID":uids[0] if duplicate_board_uid else uid})
            board += attr(key, uid+"-ref", "Designator", name)
        authored = dict(zip((p for p,_,_ in FILES), (entry, page, board), strict=True))
        self.spec[version] = nf.NativeFileIdentity(PROJECT, version, PROJECT, tuple(
            nf.ExpectedNativeFile(p, role, doc, sha256(authored[p]).hexdigest()) for p, role, doc in FILES))
        create_root(self.root/version, tuple(authored.items()))
        if prev:
            with closing(project.open_state(self.db, write=True)) as db:
                checkpoint = project.save(db, self.root/version, "synthetic authorized input", self.records[prior]["revision"])
        else:
            checkpoint = project.init(self.root/version, self.db, "synthetic initial input")
        with closing(project.open_state(self.db)) as db:
            self.records[version] = project.revision(db, checkpoint["revision"])

    def register(self, a, b):
        events = self.live_log.events
        event, _ = event_inputs.record_commit(
            self.live_log, self.data[a], self.data[b], kind="native_readback",
            operation_id="confirmed-"+b, cause_id="synthetic-owner", sequence=len(events)+1,
            parent_event_id=events[-1].event_id if events else None)
        checkpoint = self.live_log.checkpoint
        # Actual verified replay, completed before the read-only test patch.
        replay = EventLog.loads(self.live_log.dumps(), expected=checkpoint)
        self.previous = project_host.ProjectHost(self.root/a)
        self.current = project_host.ProjectHost(self.root/b, parent_root=self.root/a)
        self.observe()
        visible = tuple(capture_change.Artifact(role, name) for name, role, _ in FILES)
        def grant(revision):
            d = self.records[revision]
            return capture_change.Grant(capture_change.Anchor(
                PROJECT, "independent-coupon", d["revision"], self.root/revision, d["fingerprint"]), visible)
        pair = Pair(self.db, grant(a), grant(b), self.previous.key, self.current.key, ())
        scope = view.Scope(pair, tuple(nf._ident(p.lstat()) for p in (self.root/a, self.root/b)),
                           (self.spec[a], self.spec[b]),
                           tuple(self.data[v].expected_physical_sha256 for v in (a,b)),
                           checkpoint, event.event_id, "bench", self.ids["native-a"])
        self.active = view.Capture(scope, replay, self.data[a], self.data[b], (RULE,))
        self.calls = 0

    def observe(self):
        for host in (self.previous, self.current):
            assert wire(host, {"op":"observe"})["status"] == "OBSERVED"

    def holder(self):
        self.calls += 1
        return self.active

    def bind(self, current=None):
        self.current.bind_endpoint_pose_recheck(self.previous, current=current or self.holder)

    def query(self, target=None, **extra):
        return wire(self.current, {"op":"endpoint-pose-recheck","observation_id":self.current.key,
                                  "target_persistent_id":self.ids["native-a"] if target is None else target} | extra)

    def rescope(self):
        self.observe()
        s = self.active.scope
        self.active = replace(self.active, scope=replace(s, checkpoints=replace(
            s.checkpoints, previous_id=self.previous.key, observation_id=self.current.key)))


class NativeEndpointPoseReviewTests(TestCase):
    def setup_pair(self, arms=MOVED, *, ref="R7A", known=True, related=False, initial_arms=ORIGIN,
                   duplicate_board_uid=False):
        root = self.enterContext(TemporaryDirectory())
        w = Coupon(Path(root).resolve(), related=related, initial_arms=initial_arms)
        w.capture("D", arms, ref, "P", known=known, duplicate_board_uid=duplicate_board_uid)
        w.register("P","D")
        return w

    def _query_without_writes(self, w):
        # A zero call count proves that exact duplicate event replays also did not occur.
        log = w.active.log
        before = log.dumps(), log.checkpoint, w.db.read_bytes()
        with ExitStack() as held:
            watched = [held.enter_context(patch.object(module, key, side_effect=AssertionError(key)))
                       for module, key in ((core,"prepare_placed_endpoint_recheck"),
                                           (event_inputs,"record_commit"), (EventLog,"append"),
                                           (EventLog,"receive"))]
            answer = w.query()
        self.assertTrue(all(x.call_count == 0 for x in watched))
        self.assertEqual(before, (log.dumps(),log.checkpoint,w.db.read_bytes()))
        return answer

    def test_moved_rotated_via_real_stdio_only_target_needs_recheck(self):
        for arms in (MOVED, ROTATED):
            with self.subTest(arms=arms):
                w=self.setup_pair(arms)
                w.bind()
                out=self._query_without_writes(w)
                self.assertEqual(out["status"],"REFERENCE_ONLY")
                self.assertTrue(out["pose_changed"])
                self.assertFalse(out["full_recheck"])
                self.assertEqual(out["check_execution"],"NOT_PERFORMED_BY_QUERY")
                self.assertFalse(out["authorizes_dispatch"] or out["authorizes_write"] or out["engineering_approval"])
                item,=out["needs_recheck"]
                self.assertEqual((item["object_id"],item["scope"],item["evidence_gap"]),
                                 ("copper/x",SCOPE_A,"missing_receipt"))
                self.assertEqual(item["after_endpoints"],[["copper/x",["01"]]])
                self.assertNotEqual(item["before_input_hash"],item["after_input_hash"])
                self.assertNotIn(SCOPE_B,json.dumps(out))

    def test_rename_and_neighbor_changes_are_not_target_pose_motion(self):
        for arms,ref in ((ORIGIN,"R70"), ((ORIGIN[0],(254000,508000,0)),"R7A")):
            with self.subTest(ref=ref):
                w=self.setup_pair(arms,ref=ref);w.bind()
                out=self._query_without_writes(w)
                self.assertEqual(out["status"],"REFERENCE_ONLY")
                self.assertFalse(out["pose_changed"])
                self.assertEqual(out["needs_recheck"],[])

    def test_shared_dependency_is_not_treated_as_unrelated(self):
        w=self.setup_pair(related=True);w.bind()
        out=self._query_without_writes(w)
        self.assertEqual({r["scope"] for r in out["needs_recheck"]},{SCOPE_A,SCOPE_B})

    def test_old_result_remains_stale_after_equal_byte_restoration(self):
        w=self.setup_pair();w.bind()
        first=self._query_without_writes(w)["needs_recheck"][0]
        old_id=w.current.key
        old=CheckResult("P","wire.check",SCOPE_A,"COMPLETED","PASS",("synthetic",),
                        input_hash=first["before_input_hash"])
        old_reader=w.current
        w.capture("R",ORIGIN,"R7A","D")
        self.assertEqual(w.records["P"]["files"],w.records["R"]["files"])
        self.assertNotEqual(w.records["P"]["revision"],w.records["R"]["revision"])
        self.assertEqual(w.query(),{"status":"STALE"})
        w.register("D","R")
        w.active=replace(w.active,receipts=(old,))
        w.bind()
        row2,=self._query_without_writes(w)["needs_recheck"]
        self.assertEqual(row2["after_input_hash"],old.input_hash)
        self.assertEqual(row2["evidence_gap"],"stale_receipt")
        self.assertEqual(w.query(observation_id=old_id),{"status":"STALE"})
        self.assertIsNot(w.current,old_reader)

    def test_current_failed_receipt_is_not_promoted(self):
        w=self.setup_pair();w.bind()
        item,=self._query_without_writes(w)["needs_recheck"]
        w.rescope()
        result=CheckResult("D","wire.check",SCOPE_A,"COMPLETED","FAIL",("synthetic",),
                           findings=(Finding("WIRE.FAIL",("copper/x",),"wire","width","blocking"),),
                           input_hash=item["after_input_hash"])
        w.active=replace(w.active,receipts=(result,));w.bind()
        self.assertEqual(self._query_without_writes(w)["needs_recheck"][0]["evidence_gap"],"receipt_fail")

    def test_unknown_endpoint_opens_full_recheck_not_guessed_mapping(self):
        w=self.setup_pair(known=False);w.bind()
        out=self._query_without_writes(w)
        self.assertEqual(out["status"],"REFERENCE_ONLY")
        self.assertTrue(out["full_recheck"])
        self.assertEqual(out["full_recheck_reason"],"incomplete_dependency_evidence")
        self.assertEqual(out["needs_recheck"],[])

    def test_message_cannot_grant_authority_or_pick_neighbor_or_display_name(self):
        w=self.setup_pair()
        self.assertEqual(w.query(),{"status":"UNVERIFIED"})
        w.bind()
        self.assertEqual(w.query(event_id=w.active.scope.event_id)["status"],"ERROR")
        self.assertEqual(w.query(path=str(w.db))["status"],"ERROR")
        self.assertEqual(w.query("R7A"),{"status":"UNVERIFIED"})
        self.assertEqual(w.query(w.ids["native-b"]),{"status":"UNVERIFIED"})
        self.assertEqual(w.query(observation_id="prior"),{"status":"STALE"})
        self.assertEqual(w.query()["status"],"REFERENCE_ONLY")
        self.assertEqual(wire(w.current,{"op":"checkpoint-change","observation_id":w.current.key})["status"],"UNVERIFIED")

    def test_wrong_event_wrong_saved_cut_wrong_physical_and_wrong_project_refused(self):
        w=self.setup_pair()
        original=w.active
        s=original.scope
        first,later=s.file_identities
        for altered in (replace(s,event_id="1"*64),replace(s,log_checkpoint="1"*64),
                        replace(s,root_entities=s.root_entities[::-1]),
                        replace(s,physical_sha256=s.physical_sha256[::-1]),
                        replace(s,file_identities=(first,replace(later,project_id="other"))),
                        replace(s,file_identities=(first,replace(later,revision="P"))),
                        replace(s,file_identities=(first,replace(later,files=(
                            replace(later.files[0],sha256="a"*64),*later.files[1:]))))):
            w.active=replace(original,scope=altered)
            with self.assertRaises(ValueError):
                w.bind()
            self.assertEqual(w.query(),{"status":"UNVERIFIED"})
        w.active=original
        w.bind()
        self.assertEqual(w.query()["status"],"REFERENCE_ONLY")

    def test_independently_valid_other_pair_does_not_bind_by_same_project_title(self):
        w, other = self.setup_pair(), self.setup_pair(ROTATED)
        actual = w.active
        foreign = other.active
        self.assertEqual(actual.after.expected.project_id, foreign.after.expected.project_id)
        self.assertNotEqual(actual.scope.log_checkpoint, foreign.scope.log_checkpoint)
        for wrong in (foreign, replace(foreign, scope=actual.scope),
                      replace(actual, after=foreign.after)):
            w.active = wrong
            with self.assertRaises(ValueError):
                w.bind()
            self.assertEqual(w.query(), {"status": "UNVERIFIED"})

    def test_withdrawn_scope_still_reports_its_independently_mapped_prior_endpoint(self):
        w = Coupon(Path(self.enterContext(TemporaryDirectory())).resolve())
        w.capture("D", MOVED, "R7A", "P", remove_target_trace=True)
        w.register("P", "D")
        w.bind()
        out = self._query_without_writes(w)
        self.assertEqual(out["status"], "REFERENCE_ONLY")
        self.assertEqual(out["needs_recheck"], [])
        dropped, = out["withdrawn_scopes"]
        self.assertEqual((dropped["scope"], dropped["before_endpoints"]), (SCOPE_A, [["copper/x", ["01"]]]))
        self.assertFalse(out["full_recheck"])

    def _cross_pair(self, saved, physical):
        # Both fixtures have valid but different authority references. Keep the
        # saved-side ownership intact and substitute the fully valid other event.
        local, other = saved.active.scope, physical.active
        saved.active = replace(other, scope=replace(other.scope, checkpoints=local.checkpoints,
                              root_entities=local.root_entities, file_identities=local.file_identities))
        with self.assertRaisesRegex(ValueError, "实例位姿"):
            saved.bind()
        self.assertEqual(saved.query(), {"status": "UNVERIFIED"})

    def test_other_valid_predecessor_does_not_bind_even_when_successor_pose_agrees(self):
        self._cross_pair(self.setup_pair(ROTATED),
                         self.setup_pair(ROTATED, initial_arms=((0, 0, 180000), ORIGIN[1])))

    def test_target_pose_agrees_but_supplied_peer_pose_is_from_a_different_board(self):
        self._cross_pair(self.setup_pair(ROTATED),
                         self.setup_pair((ROTATED[0], (254000, 508000, 0))))

    def test_ambiguous_saved_uid_cannot_pick_a_board_row(self):
        w = self.setup_pair(duplicate_board_uid=True)
        with self.assertRaisesRegex(ValueError, "实例位姿"):
            w.bind()
        self.assertEqual(w.query(), {"status": "UNVERIFIED"})

    def test_saved_position_and_physical_position_must_match_exactly(self):
        w = self.setup_pair(((254001, 0, 0), ORIGIN[1]))
        with self.assertRaisesRegex(ValueError, "实例位姿"):
            w.bind()
        self.assertEqual(w.query(), {"status": "UNVERIFIED"})

    def test_terminal_revocation_then_only_fresh_observation_and_authorization_recovers(self):
        w=self.setup_pair()
        retained=w.active
        calls=[]
        def withdraw_on_last_sample():
            calls.append(True)
            return retained if len(calls)!=3 else None
        w.bind(withdraw_on_last_sample)
        self.assertEqual(self._query_without_writes(w),{"status":"STALE"})
        self.assertEqual(len(calls),3)
        self.assertEqual(w.query(),{"status":"STALE"})
        with self.assertRaises(ValueError):
            w.bind()
        w.rescope();w.bind()
        self.assertEqual(self._query_without_writes(w)["status"],"REFERENCE_ONLY")

    def test_a_later_checkpoint_tail_cannot_admit_the_earlier_file_pair(self):
        w=self.setup_pair()
        w.capture("R",ORIGIN,"R7A","D")
        # Build only an extra typed capture here; the current file DB must still be D.
        # The genuine save above makes the old observation stale at bind, not in a query.
        with self.assertRaises(ValueError):
            w.bind()
        self.assertEqual(w.query(),{"status":"UNVERIFIED"})

    def test_terminal_sample_detects_even_same_object_log_advanced_by_owner(self):
        w, independent = self.setup_pair(), self.setup_pair()
        independent.capture("R", ORIGIN, "R7A", "D")
        retained = w.active

        def advance_log():
            answer = w.holder()
            if w.calls == 3:
                event_inputs.record_commit(retained.log, retained.after, independent.data["R"],
                    kind="native_readback", operation_id="next-by-owner", cause_id="outside-query",
                    sequence=2, parent_event_id=retained.scope.event_id)
            return answer

        w.bind(advance_log)
        self.assertEqual(w.query(), {"status": "STALE"})
        self.assertEqual(len(retained.log.events), 2)
        self.assertEqual(w.query(), {"status": "STALE"})

    def test_terminal_reobserve_does_not_disclose_old_details(self):
        w=self.setup_pair()
        old=w.current.key
        def replace_observation():
            result=w.holder()
            if w.calls==3:
                self.assertEqual(wire(w.current,{"op":"observe"})["status"],"OBSERVED")
            return result
        w.bind(replace_observation)
        self.assertEqual(self._query_without_writes(w),{"status":"STALE"})
        self.assertNotEqual(w.current.key,old)
        self.assertEqual(w.query(),{"status":"UNVERIFIED"})

    def test_ledger_only_generation_cannot_be_registered_by_reading(self):
        w=self.setup_pair(ORIGIN,ref="R70")
        w.capture("R",ORIGIN,"R70","D")
        previous=w.live_log.checkpoint
        with self.assertRaisesRegex(ValueError,"不是工程变化"):
            w.register("D","R")
        self.assertEqual(w.live_log.checkpoint,previous)
