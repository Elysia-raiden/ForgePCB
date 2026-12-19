"""Z08: one fixed engineering intent, independent proposals, and separate advisory evidence."""

from dataclasses import asdict, replace
import json
import unittest

from forgepcb import boundary, context_budget as context, identity, identity_history as ledger
from forgepcb import interface_locks as locks, placement_review as geometry
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source


PROJECT, PARENT, MODE = "public-placement-coupon", "saved-parent", "connector-service"
INSTANCE = ("coupon",)
PORT, DEVICE = (INSTANCE, "anchor-native"), (INSTANCE, "movable-native")
MM = 1_000_000
HOLE = "mount-hole-H1-envelope"
NOTE = "clearance-layout-preference"
NOTE_TEXT = "装配经验：优先靠内的提示区 x=36–46 mm, y=25–35 mm；这不是限位或净空证明。"


def rect(x0, y0, x1, y1):
    return geometry.Rect(x0 * MM, y0 * MM, x1 * MM, y1 * MM)


def pose(x, y):
    return locks.Pose(x * MM, y * MM, 0, "front")


PORT_HOME, DEVICE_HOME = pose(12, 20), pose(37, 42)
PREFERRED, ALTERNATIVE, IN_HOLE = pose(40, 30), pose(76, 51), pose(58, 30)


def source(name, evidence):
    return Source("synthetic:" + name, "evidence-1", digest(evidence))


INTENT = source("fixed chassis task", "preserve the connector, usable board and reserved hole")
LOCK = source("fixture lock register", ("anchor-native", asdict(PORT_HOME)))
HOLE_SOURCE = source("mounting authority", ("H1", "reserved keep-clear box 55,27–61,33 mm; both faces"))
NOTE_SOURCE = source("assembly suggestion", NOTE_TEXT)
PREFERENCE_BOX = rect(36, 25, 46, 35)


def body(extents, top_mm, from_source):
    return (geometry.FaceShape("front", from_source, geometry.Box(rect(*extents), (0, top_mm * MM))),)


class PlacementCase:
    def __init__(self):
        self.logical = identity.Snapshot(PROJECT, {"p": "板卡夹具"}, {"a": "signal", "b": "return"}, (
            identity.Component(*PORT, "p", "J17", "PORT-2",
                               {"01": identity.Pin("a"), "1": identity.Pin("b")}),
            identity.Component(*DEVICE, "p", "U3", "MODULE-2",
                               {"01": identity.Pin("a"), "1": identity.Pin("b")}),
        ))
        warm = ledger.History.bootstrap(ledger.Revision(PARENT, 1, None, self.logical))
        self.history = ledger.History.loads(warm.dumps(), expected=warm.head)
        self.uid = {(tuple(row["instance"]), row["native_id"]): row["persistent_id"]
                    for row in self.history.bindings(self.history.head)}
        self.port, self.device = self.uid[PORT], self.uid[DEVICE]
        self.start = {PORT: PORT_HOME, DEVICE: DEVICE_HOME}
        sense = locks.Signal("sense", "in", 3300, "high_z", "AUX", "coupon-v1")
        ground = locks.Signal("return", "return", 0, "low", "AUX", "coupon-v1")
        read_source = source("fixed parent capture", ("initial poses", asdict(PORT_HOME), asdict(DEVICE_HOME)))
        self.before = locks.InterfaceView(
            self.logical, PARENT, MODE, read_source.reference, self.start,
            {PORT: locks.Device("port", "PORT-2", "port-map", "fit"),
             DEVICE: locks.Device("module", "MODULE-2", "module-map", "fit")},
            {"a": sense, "b": ground}, {}, {(*PORT, "01"): sense, (*PORT, "1"): ground},
        )
        self.parent = self.layout(self.before, read_source)
        pins = {(INSTANCE, self.port, "01"): locks.PinLock("a", sense),
                (INSTANCE, self.port, "1"): locks.PinLock("b", ground)}
        self.lockset = locks.LockSet(
            self.history.head, self.before.fingerprint(),
            locks.Intent(PROJECT, PARENT, MODE, INTENT.reference, LOCK.reference, pins, ("board top view",)),
        )
        self.limits = boundary.Boundary(PROJECT, PARENT, (
            boundary.Fact("permissions", "write", "allowed", "confirmed", "synthetic:scope-ticket",
                          "fixture-owner", (MODE,), "position trial", "before-write"),
        ))
        # The mounting-hole owner reserves this entire rectangular projection.
        # It is an explicit keep-clear envelope, not an inferred drill shape.
        keep_clear = geometry.Obstacle(HOLE, "reserved_mount_hole", HOLE_SOURCE,
                                       geometry.Box(rect(55, 27, 61, 33), None),
                                       ("front", "back"), MM, True, False)
        self.mover = geometry.Part(self.device, INTENT, ("front",), (0,),
                                   body((-2, -1, 2, 1), 3, source("module envelope", (-2, -1, 2, 1, 3))))
        self.scene = geometry.Scene(
            PROJECT, PARENT, MODE, INTENT,
            geometry.Board(source("chassis", (100, 80, 2)), rect(0, 0, 100, 80), 2 * MM,
                           (-10 * MM, 12 * MM), 2 * MM, MM),
            (geometry.Part(self.port, LOCK, ("front",), (0,),
                           body((-3, -2, 3, 2), 5, source("port envelope", (-3, -2, 3, 2, 5))),
                           locked=PORT_HOME), self.mover),
            (keep_clear,), (), (), True,
        )

    def layout(self, observation, provenance):
        return geometry.Layout(observation.logical.project_id, observation.revision, observation.mode,
                               provenance, tuple(geometry.Positioned(self.uid[key], p)
                                                 for key, p in observation.poses.items()))

    def candidate(self, revision, position, *, anchor=PORT_HOME):
        provenance = source("fixture proposal:" + revision, (asdict(position), asdict(anchor)))
        readback = replace(self.before, revision=revision, source=provenance.reference,
                           poses={PORT: anchor, DEVICE: position})
        return readback, self.layout(readback, provenance)

    def evaluate(self, proposal, allowed_position, *, scene=None):
        trial = geometry.Move(self.device, PROJECT, PARENT, MODE, DEVICE_HOME, allowed_position,
                              source("declared exact pose trial", (self.device, asdict(DEVICE_HOME), asdict(allowed_position))))
        return geometry.evaluate(self.scene if scene is None else scene, self.parent, proposal, grants=(trial,))

    def preflight(self, approved, allowed_position, *, submitted=None, revoked=False):
        edit = locks.Edit("pose", self.device, DEVICE_HOME, allowed_position, INSTANCE)
        contract = replace(self.lockset, intent=replace(self.lockset.intent, allowed=(edit,)))
        permit = locks.WritePermit(self.history.head, MODE, boundary.Operation.WRITE,
                                   contract.scope_hash(approved), "synthetic:scope-ticket", "fixture-owner",
                                   10, 20, revoked)
        candidate = approved if submitted is None else submitted
        return locks.preflight(self.before, candidate, contract, self.limits, history=self.history,
                               candidate=ledger.Revision(candidate.revision, 2, self.history.head,
                                                         candidate.logical),
                               now=12, permit=permit)

    def advisory(self, proposal, *, finding=None, note_current=True):
        # R10c is an actual preflight with a synthetic meter; no model is
        # called. A local caller keeps suggestions separate from geometry.
        scope = context.Scope(PROJECT, proposal.revision, digest(asdict(proposal)), MODE)
        target = context.Target("design", "local_model", "fixture designer", "fixture meter", "1")
        note = context.Fragment(NOTE, scope, (self.device,), "experience", "public", NOTE_SOURCE,
                                "preference-1", NOTE_TEXT, current=note_current, coverage="complete")
        fragments = (note,)
        if finding is not None:
            fragments += (context.Fragment(
                "known-hole-conflict", scope, (self.device, HOLE), "check", "public",
                Source(**finding["source"]), "H1", "独立保留孔包络核查",
                current=True, coverage="complete", verdict=finding["status"],
                severity="blocking", margin=finding["margin_nm"], unit="nm"),)
        ids = tuple(f.fact_id for f in fragments)
        objects = (self.device,) if finding is None else (self.device, HOLE)
        request = context.Request(scope, target, objects, ids, ids, True, 0)
        grant = context.Grant(scope, target, objects, ids, ("public",), max_bytes=8192,
                              max_cost_micros=0, max_input_tokens=100)
        return context.assess(request, grant, fragments, token_count=lambda *_: 42)

    def unchanged(self):
        return self.history.dumps(), self.before.fingerprint(), canonical(asdict(self.scene))


def findings(report):
    return tuple(row for row in report["checks"] if row["status"] == "FAIL")


class PlacementIntentFlowTests(unittest.TestCase):
    def test_fixed_intent_allows_two_positions_even_outside_the_suggestion(self):
        w = PlacementCase()
        fingerprint = w.unchanged()
        boxes, inputs, advice = [], [], []
        choices = (("a-inside", PREFERRED, (38, 29, 42, 31)),
                   ("b-alternative", ALTERNATIVE, (74, 50, 78, 52)))
        for name, option, expected_box in choices:
            with self.subTest(name=name):
                observed, proposal = w.candidate(name, option)
                report = w.evaluate(proposal, option)
                self.assertEqual((report["status"], report["planar"], report["spatial"], report["access"]),
                                 ("PASS", "PASS", "PASS", "NOT_REQUESTED"))
                self.assertEqual(report["intent_source"], asdict(INTENT))
                self.assertEqual(report["preserve_revision"], PARENT)
                self.assertEqual(report["physical_verification"], "NOT_REQUESTED")
                move, = report["changes"]
                self.assertEqual((move["object_id"], move["before"], move["after"], move["whitelisted"]),
                                 (w.device, asdict(DEVICE_HOME), asdict(option), True))
                reviewed = w.preflight(observed, option)
                self.assertEqual((reviewed["status"], reviewed["permit_status"]), ("PASS", "CURRENT"))
                self.assertEqual([(r["object_id"], r["after"], r["whitelisted"]) for r in reviewed["changes"]],
                                 [(w.device, asdict(option), True)])
                self.assertEqual({(r["persistent_id"], r["pin"], r["status"]) for r in reviewed["pins"]},
                                 {(w.port, "01", "PASS"), (w.port, "1", "PASS")})
                self.assertFalse(reviewed["electrical_change"])
                self.assertFalse(reviewed["write_authorized"])
                self.assertFalse(reviewed["authorizes_execution"])
                self.assertEqual(reviewed["physical_verification"], "UNKNOWN")
                actual_box = report["boxes"][w.device]["envelope"]["xy"]
                self.assertEqual(actual_box, asdict(rect(*expected_box)))
                boxes.append(geometry.Rect(**actual_box))
                inputs.append(report["input_hash"])
                delivery = w.advisory(proposal)
                self.assertTrue(delivery.admitted)
                packet = json.loads(delivery.payload)
                item, = packet["fragments"]
                self.assertEqual((item["id"], item["authority"], item["text"], packet["coverage"]["verdict"]),
                                 (NOTE, "advisory", NOTE_TEXT, "UNKNOWN"))
                self.assertIsNone(packet["coverage"]["critical_ref"])
                advice.append(item)
        self.assertEqual(len(boxes), 2)
        self.assertGreaterEqual(boxes[0].x0, PREFERENCE_BOX.x0)
        self.assertLessEqual(boxes[0].x1, PREFERENCE_BOX.x1)
        self.assertGreaterEqual(boxes[0].y0, PREFERENCE_BOX.y0)
        self.assertLessEqual(boxes[0].y1, PREFERENCE_BOX.y1)
        self.assertGreater(boxes[1].x0, PREFERENCE_BOX.x1)
        self.assertNotEqual(*inputs)
        self.assertEqual(*advice)
        self.assertEqual(w.unchanged(), fingerprint)

    def test_an_exact_pose_trial_cannot_override_an_independent_position_lock(self):
        w = PlacementCase()
        _, proposal = w.candidate("same-proposal", ALTERNATIVE)
        self.assertEqual(w.evaluate(proposal, ALTERNATIVE)["status"], "PASS")
        fixed = replace(w.mover, locked=DEVICE_HOME)
        scene = replace(w.scene, parts=tuple(fixed if p.object_id == w.device else p for p in w.scene.parts))
        blocked = w.evaluate(proposal, ALTERNATIVE, scene=scene)
        row, = findings(blocked)
        self.assertEqual((blocked["status"], blocked["planar"], blocked["spatial"]), ("FAIL", "PASS", "PASS"))
        self.assertTrue(blocked["changes"][0]["whitelisted"])
        self.assertEqual((row["code"], row["objects"], row["expected"], row["after"]),
                         ("locked_pose", (w.device,), asdict(DEVICE_HOME), asdict(ALTERNATIVE)))

    def test_scope_preflight_refuses_a_clear_but_unapproved_anchor_move(self):
        w = PlacementCase()
        approved, _ = w.candidate("bound-proposal", ALTERNATIVE)
        edited, layout = w.candidate("bound-proposal", ALTERNATIVE, anchor=pose(15, 20))
        report = w.evaluate(layout, ALTERNATIVE)
        self.assertEqual((report["status"], report["planar"], report["spatial"]), ("FAIL", "PASS", "PASS"))
        self.assertIn(("locked_pose", (w.port,)), {(r["code"], r["objects"]) for r in findings(report)})
        review = w.preflight(approved, ALTERNATIVE, submitted=edited)
        self.assertEqual(review["status"], "FAIL")
        self.assertIn("outside_whitelist", review["blockers"])
        self.assertIn("permit_scope", review["blockers"])
        self.assertEqual([(c["object_id"], c["whitelisted"]) for c in review["changes"] if not c["whitelisted"]],
                         [(w.port, False)])
        self.assertFalse(review["write_authorized"])
        withdrawn = w.preflight(approved, ALTERNATIVE, revoked=True)
        self.assertEqual((withdrawn["status"], withdrawn["blockers"]), ("FAIL", ["revoked_permit"]))

    def test_reserved_hole_rejects_a_locally_allowed_pose_without_erasing_advice(self):
        w = PlacementCase()
        observed, proposal = w.candidate("same-coordinates", IN_HOLE)
        unreserved = w.evaluate(proposal, IN_HOLE, scene=replace(w.scene, obstacles=()))
        self.assertEqual(unreserved["status"], "PASS")
        self.assertEqual(w.preflight(observed, IN_HOLE)["status"], "PASS")  # scope only, no geometry authority
        blocked = w.evaluate(proposal, IN_HOLE)
        self.assertEqual((blocked["status"], blocked["planar"], blocked["spatial"]),
                         ("FAIL", "FAIL", "PASS"), "the independently reserved hole must block this pose")
        hit, = findings(blocked)
        self.assertEqual((hit["code"], hit["objects"], hit["measured_nm"], hit["minimum_nm"], hit["margin_nm"]),
                         ("reserved_mount_hole", (w.device, HOLE), -4 * MM, MM, -5 * MM))
        self.assertEqual(hit["source"], asdict(HOLE_SOURCE))
        assessed = w.advisory(proposal, finding=hit)
        self.assertTrue(assessed.admitted)
        packet = json.loads(assessed.payload)
        parts = {row["id"]: row for row in packet["fragments"]}
        self.assertEqual((parts[NOTE]["authority"], parts[NOTE]["verdict"]), ("advisory", "UNKNOWN"))
        self.assertEqual((packet["coverage"]["verdict"], packet["coverage"]["critical_ref"]["id"],
                          parts["known-hole-conflict"]["margin"]), ("FAIL", "known-hole-conflict", -5 * MM))
        stale_note = w.advisory(proposal, finding=hit, note_current=False)
        self.assertFalse(stale_note.admitted)
        self.assertIsNone(stale_note.payload)

    def test_an_alternative_with_unobserved_height_is_not_a_pass_or_a_violation(self):
        w = PlacementCase()
        shape, = w.mover.shapes
        unspecified = replace(w.mover, shapes=(replace(shape, envelope=replace(shape.envelope, z_nm=None)),))
        scene = replace(w.scene, parts=tuple(unspecified if p.object_id == w.device else p for p in w.scene.parts))
        _, proposal = w.candidate("unknown-height", ALTERNATIVE)
        result = w.evaluate(proposal, ALTERNATIVE, scene=scene)
        self.assertEqual((result["status"], result["planar"], result["spatial"]), ("UNKNOWN", "PASS", "UNKNOWN"))
        self.assertEqual(findings(result), ())
        self.assertTrue(any(r["code"] == "height_window" and r["status"] == "UNKNOWN"
                            and r["objects"] == (w.device,) for r in result["checks"]))
        _, crossing = w.candidate("known-keep-clear-conflict", IN_HOLE)
        veto = w.evaluate(crossing, IN_HOLE, scene=scene)
        self.assertEqual((veto["status"], veto["planar"], veto["spatial"]), ("FAIL", "FAIL", "UNKNOWN"))
        self.assertEqual([row["code"] for row in findings(veto)], ["reserved_mount_hole"])
