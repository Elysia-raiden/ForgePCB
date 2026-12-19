"""Use both actual native software checkers on independently framed synthetic bytes."""

from dataclasses import asdict, replace
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import (adapters, board_delta, frame_audit, jlc_adapter, original_index,
                      outline_frame_join as join, pcb_preflight, project, source_locator)

if __package__:
    from . import test_board_delta as native_stack
    from . import test_build_join as generator, test_jlc_adapter as native, test_pcb_preflight as stage_tools
else:
    import test_board_delta as native_stack
    import test_build_join as generator
    import test_jlc_adapter as native
    import test_pcb_preflight as stage_tools


W, H = 600, 450
SHAPE = ("R", 0, H, W, H, 0, 0)
FRONT = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
WORLD = "independent common reference"
SCOPE = join.Scope(native.PROJECT, "private-global-board-id", "saved-first", "candidate-second")
ENTRY = "secret-entry.eprj3"
PCB = "hidden-board/target.epcb2"


class OutlineFrameJoinTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="private-outline-")
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.allowed = {}
        self.authorizations = []
        self.case = generator.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def authorize(self, scope):
        self.authorizations.append(scope)
        return self.allowed.get(scope)

    @staticmethod
    def review_original(binding, items):
        inspection = tuple(source_locator.Entry(item.location, original_index.OriginalBinding(
            SCOPE.project_id, SCOPE.original_revision, f"private-artifact-{i}", item.sha256))
            for i, item in enumerate(items))
        return board_delta.SourceReview(binding, WORLD, inspection)

    def static(self, *, path=SHAPE, frame=FRONT, composite=False, **options):
        # Capture fixed original inputs and independent frame and raw pins
        # before calling the actual static producer. The tested view is not used.
        items = native.files(path=path, **options)
        if composite:
            library = native.doc("DEVICE", "separate-device") + native.row(
                "META", "META", {"title":"native synthetic library", "attributes":{"Name":"local-only"}})
            board = jlc_adapter.artifact(library.encode() + items[1].raw, location=items[1].location)
            items = items[0], board, *items[2:]
        binding = native.bind(items, SCOPE.original_revision, frame, pins=None)
        reviewed = self.review_original(binding, items)
        reader = (jlc_adapter.CompositeJLC if composite else jlc_adapter.StaticJLC)(binding, items[1:])
        observed = adapters.read(reader, items[0], jlc_adapter.GEOMETRY,
                                 project_id=SCOPE.project_id, revision=SCOPE.original_revision)
        return observed, reviewed

    def stage(self, *, transform=FRONT, library_first=False, change=None):
        self.case.set_case(library_first=library_first)
        folder = self.home / f"stage-{len(list(self.home.iterdir()))}"
        board = folder / PCB
        board.parent.mkdir(parents=True)
        self.case.make_doc(board, (2, 1, 3, 0),
                           vias=[dict(net="A", at=[400, 310], drill=12, diameter=24)])
        entry = folder / ENTRY
        entry.write_text(json.dumps(dict(format="folder", name="locally same display",
            profile={"pcbs": {"p-b": {}}, "sheets": {"page": {}}})), encoding="utf-8")
        (folder / "ignored-hidden-page.esch2").write_bytes(b"opaque neighboring original, not authority")
        if change:
            change(board)
        pins = join.Stage(folder, ENTRY, sha256(entry.read_bytes()).hexdigest(),
                          PCB, sha256(board.read_bytes()).hexdigest(), "p-b", W, H,
                          transform, WORLD)
        return pins

    def grant(self, observation_review, stage, scope=SCOPE):
        review = join.Review(scope, observation_review, "board-id", stage)
        self.allowed[scope] = review
        return review

    def protect(self, result, observed, stage):
        text = json.dumps(asdict(result), ensure_ascii=False)
        for private in (str(self.home), ENTRY, PCB, "p-b", "board-id", "private-artifact",
                        native.PROJECT, "private-global-board-id", "locally same display",
                        "ignored-hidden-page", stage.entry_sha256, stage.pcb_sha256,
                        observed.artifact.sha256, observed.outline.source.locator if observed.outline else "图 .epcb2"):
            self.assertNotIn(private, text)
        self.assertFalse(result.authorizes_write)

    def accept(self, observed, reviewed, stage, *, expected=("MATCH", None, "SUPPORTED")):
        self.grant(reviewed, stage)
        first = project.snapshot(stage.root)
        raw = tuple((a.raw, a.sha256) for a in (observed.artifact, *observed.related))
        result = join.compare(observed, scope=SCOPE, authorize=self.authorize)
        self.assertEqual((result.status, result.reason, result.stage_preflight), expected)
        self.assertEqual(project.snapshot(stage.root), first)
        self.assertEqual(tuple((a.raw, a.sha256) for a in (observed.artifact, *observed.related)), raw)
        self.protect(result, observed, stage)
        return result

    def test_real_static_and_preflight_positive_mixed_stage_both_library_orders(self):
        observed, original = self.static()
        self.assertEqual(frame_audit.audit(observed)["status"], "MATCH")
        for library_first in (False, True):
            with self.subTest(library_first=library_first):
                stage = self.stage(library_first=library_first)
                upstream = pcb_preflight.preflight(stage.root, outline={"width": W, "height": H})
                self.assertEqual(upstream["status"], "SUPPORTED")
                self.assertEqual(upstream["coverage"]["components"], 4)
                with patch.object(frame_audit, "audit", wraps=frame_audit.audit) as audit, \
                        patch.object(pcb_preflight, "_inspect", wraps=pcb_preflight._inspect) as preflight, \
                        patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
                    self.accept(observed, original, stage)
                    audit.assert_called_once_with(observed)
                    preflight.assert_called_once()
                    self.assertEqual([c.args[1] for c in read.call_args_list], [PCB, ENTRY] * 2)

    def test_real_rotated_axes_relative_to_target_nonzero_and_bottom_provenance(self):
        # Source raw width/height are interchanged, then the independently
        # specified quarter turn and origin map them to the target rectangle.
        origin = (12300, -17800)
        target = replace(FRONT, origin_nm=origin)
        source = adapters.Frame((15_252_300, -17_800), (0, 1), (-1, 0), "back")
        observed, original = self.static(path=("R", 0, W, H, W, 0, 0), frame=source)
        self.assertEqual(frozenset(observed.outline.outer_nm), frozenset({
            (12300, -17800), (15252300, -17800), (15252300, 11412200), (12300, 11412200)}))
        self.accept(observed, original, self.stage(transform=target))

        # Explicit reflecting basis is already sufficient even when the source
        # is from below; a second flip must not follow from observed_face.
        mirrored = adapters.Frame((15_252_300, -17_800), (-1, 0), (0, 1), "back")
        observed, original = self.static(frame=mirrored)
        self.accept(observed, original, self.stage(transform=target))
        stage = self.stage(transform=replace(target, origin_nm=(12301, -17800)))
        self.accept(observed, original, stage, expected=("MISMATCH", "position", "SUPPORTED"))

    def test_outlines_with_reverse_traversal_and_other_start_are_absolute_matches(self):
        for ring in ((W, 0, "L", W, H, 0, H, 0, 0, W, 0),
                     (0, H, "L", 0, 0, W, 0, W, H, 0, H),
                     (W, 0, "L", 0, 0, 0, H, W, H, W, 0)):
            with self.subTest(ring=ring):
                source, original = self.static(path=ring)
                self.assertEqual(frame_audit.audit(source)["status"], "MATCH")
                self.accept(source, original, self.stage())

    def test_true_translation_is_not_a_size_match_and_changed_size_is_separate(self):
        for shape, reason in ((("R", 10, H, W, H, 0, 0), "position"),
                              (("R", 0, H, W + 1, H, 0, 0), "extents")):
            with self.subTest(reason=reason):
                source, original = self.static(path=shape)
                self.assertEqual(frame_audit.audit(source)["status"], "MATCH")
                self.accept(source, original, self.stage(),
                            expected=("MISMATCH", reason, "SUPPORTED"))

    def test_arc_is_unknown_in_both_domains_not_a_size_comparison(self):
        # Real rounded R is not the supported straight-sided rectangle.
        arc = ("R", 0, H, W, H, 0, 3)
        source, original = self.static(path=arc)
        self.assertEqual(frame_audit.audit(source)["status"], "UNKNOWN")
        stage = self.stage()
        with patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
            self.accept(source, original, stage,
                        expected=("UNKNOWN", "original_outline_unverified", None))
            read.assert_not_called()

        source, original = self.static()
        stage = self.stage(change=lambda path: stage_tools.edit(
            path, "PCB", "p-b",
            lambda doc: next(body for head, body in doc if head["type"] == "POLY").update(path=arc)))
        self.assertEqual(pcb_preflight.preflight(
            stage.root, outline={"width": W, "height": H})["issue"]["code"], "BOARD_OUTLINE")
        self.accept(source, original, stage, expected=("UNKNOWN", "stage_outline_unverified", "UNKNOWN"))

    def test_local_copper_unknown_does_not_erase_proved_outline_mismatch(self):
        stage = self.stage(change=lambda path: stage_tools.edit(
            path, "PCB", "p-b", lambda doc: next(
                body for head, body in doc if head["type"] == "VIA").update(netName="nonpublic-unbound-name")))
        upstream = pcb_preflight.preflight(stage.root, outline={"width": W, "height": H})
        self.assertEqual((upstream["status"], upstream["issue"]["code"]),
                         ("UNKNOWN", "COPPER_NET_UNPROVEN"))
        source, original = self.static(path=("R", -1, H, W, H, 0, 0))
        result = self.accept(source, original, stage, expected=("MISMATCH", "position", "UNKNOWN"))
        self.assertNotIn("nonpublic-unbound-name", repr(result))
        source, original = self.static()
        self.accept(source, original, stage, expected=("MATCH", None, "UNKNOWN"))

    def test_original_local_thickness_unknown_keeps_independent_outline_mismatch(self):
        reviews = []
        stack = (native_stack.STACK[0], (16, "SIGNAL", 1, -0.20001), *native_stack.STACK[2:])
        source, _ = native_stack.capture(stack=stack, path=("R", 3, H, W, H, 0, 0),
            frame=FRONT, version=SCOPE.original_revision,
            admit=lambda binding, items: reviews.append(self.review_original(binding, items)))
        self.assertEqual(frame_audit.audit(source)["status"], "UNKNOWN")
        self.assertEqual({item.reason for item in source.gaps}, {"invalid_layer"})
        self.accept(source, reviews[0], self.stage(), expected=("MISMATCH", "position", "SUPPORTED"))

    def test_sub_nanometer_target_does_not_get_rounded_into_a_match(self):
        def fractional_outline(doc):
            body = next(body for head, body in doc if head["type"] == "POLY")
            body["path"][3] = 600.000001

        stage = self.stage(change=lambda path: stage_tools.edit(path, "PCB", "p-b", fractional_outline))
        stage = replace(stage, width_mil=Decimal("600.000001"))
        self.assertEqual(pcb_preflight.preflight(
            stage.root, outline={"width": stage.width_mil, "height": H})["status"], "SUPPORTED")
        source, original = self.static()
        self.accept(source, original, stage,
                    expected=("UNKNOWN", "stage_read_or_coordinates_unverified", None))

    def test_unrelated_canvas_label_does_not_become_the_reviewed_world_origin(self):
        source, original = self.static(ref="ref changed", title="unrelated",
            pcb_canvas=native.PCB_CANVAS | {"originX": 37, "originY": -37})
        self.assertEqual(frame_audit.audit(source)["status"], "MATCH")
        self.accept(source, original, self.stage(library_first=True))

    def test_current_original_outline_role_requires_one_real_native_key(self):
        for composite in (False, True):
            stage = self.stage(library_first=composite)
            source, review = self.static(composite=composite)
            for role in ("SIGNAL", "OUTLINE"):
                with self.subTest(composite=composite, second_role=role):
                    alias = native.row("LAYER", " "+native.encode(["LAYER",11]),
                                       {"layerId":11, "layerType":role, "use":True}, 40)
                    altered, revised = self.static(composite=composite, extra=alias)
                    self.assertEqual(altered.outline.outer_nm, source.outline.outer_nm)
                    self.assertEqual(frame_audit.audit(altered)["status"], "MATCH")
                    _, pcb, _ = board_delta._native_scope(altered, strict_document_scope=True)
                    self.assertEqual(len([r for r in pcb["LAYER"] if jlc_adapter._tuple_id(r,1)==[11]]), 2)
                    with patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
                        self.accept(altered, revised, stage, expected=("UNKNOWN", "original_outline_unverified", None))
                    read.assert_not_called()

            latest = native.row("LAYER", ["LAYER",11], {"layerId":11, "layerType":"BOARD_OUTLINE", "use":True}, 41)
            after, trusted = self.static(composite=composite, extra=latest)
            _, pcb, _ = board_delta._native_scope(after, strict_document_scope=True)
            edge, = [r for r in pcb["LAYER"] if jlc_adapter._tuple_id(r,1)==[11]]
            self.assertEqual(edge.source.ticket, 41)
            self.accept(after, trusted, stage)
            self.accept(source, review, stage)

    def test_missing_actual_pad_net_is_disjoint_but_unproved_board_primitive_is_not(self):
        def remove_relation(path):
            raw = path.read_bytes().splitlines(keepends=True)
            rows = [i for i,line in enumerate(raw) if b'"type":"PAD_NET"' in line]
            self.assertGreater(len(rows), 1)
            del raw[rows[0]]
            path.write_bytes(b"".join(raw))

        for composite in (False, True):
            for library_first in (False, True):
                with self.subTest(composite=composite, library_first=library_first):
                    stage = self.stage(library_first=library_first, change=remove_relation)
                    preflight = pcb_preflight.preflight(stage.root, outline={"width":W,"height":H})
                    self.assertEqual((preflight["status"],preflight["issue"]["code"]), ("UNKNOWN","PAD_NET_COVERAGE"))
                    for offset in (0, 1, -1):
                        source, review = self.static(composite=composite, frame=replace(FRONT,origin_nm=(offset,0)))
                        result = self.accept(source, review, stage, expected=(
                            "MISMATCH" if offset else "MATCH", "position" if offset else None, "UNKNOWN"))
                        self.assertEqual(result.stage_inventory, "UNKNOWN")

                    def unknown_primitive(path):
                        remove_relation(path)
                        stage_tools.edit(path,"PCB","p-b",lambda rows:rows.append((
                            {"type":"UNSUPPORTED", "id":"unknown-edge-definition", "ticket":60},
                            {"path":["R",0,H,W,H,0,0], "layerId":11})))
                    doubtful = self.stage(library_first=library_first, change=unknown_primitive)
                    source, review = self.static(composite=composite, frame=replace(FRONT,origin_nm=(1,0)))
                    self.accept(source, review, doubtful, expected=("UNKNOWN", "stage_outline_unverified","UNKNOWN"))

    def test_stage_pair_inspection_does_not_walk_hidden_directory_or_borrow_new_original(self):
        stage = self.stage()
        source, review = self.static(frame=replace(FRONT,origin_nm=(1,0)))
        self.grant(review,stage)
        original_files = [(stage.root/key).read_bytes() for key in (PCB,ENTRY)]
        reports = []
        for hidden in (False, True):
            if hidden:
                (stage.root/"arbitrary-hidden-file.epcb2").write_bytes(b"not included in this inspection authority")
                (stage.root/"hidden-new-subdir").mkdir()
            def examined(path):
                approved = {stage.root, *stage.root.parents, stage.root/ENTRY, stage.root/PCB,
                            (stage.root/PCB).parent}
                self.assertIn(path,approved)  # metadata as well as raw opens
                return lstat(path)
            lstat = Path.lstat
            with (patch.object(Path,"iterdir",side_effect=AssertionError("no directory inventory")),
                  patch.object(Path,"lstat",examined),
                  patch.object(pcb_preflight,"_read",wraps=pcb_preflight._read) as read):
                result = join.compare(source,scope=SCOPE,authorize=self.authorize)
            self.assertEqual([call.args[1] for call in read.call_args_list],[PCB,ENTRY]*2)
            self.assertEqual((result.status,result.reason,result.stage_preflight,result.stage_inventory),
                             ("MISMATCH","position","SUPPORTED","UNKNOWN"))
            self.protect(result,source,stage)
            reports.append(result)
        self.assertEqual(*reports)
        self.assertEqual([(stage.root/key).read_bytes() for key in (PCB,ENTRY)],original_files)

    def test_wrong_scope_version_board_frame_and_rewritten_projection(self):
        source, original = self.static()
        good_stage = self.stage()
        correct = self.grant(original, good_stage)
        bad = (
            (source, replace(correct, original_native_board_id="not-this-board"), "original_board_unverified"),
            (source, replace(correct, stage=replace(good_stage, native_board_id="not-this-board")), "stage_board_unverified"),
            (source, replace(correct, stage=replace(good_stage, frame_scope="unconnected")),
             "independent_authority_or_frame_missing"),
            (source, replace(correct, stage=replace(good_stage, native_to_common=None)),
             "independent_authority_or_frame_missing"),
            (replace(source, revision="stale"), correct, "original_outline_unverified"),
            (replace(source, outline=replace(source.outline,
                      outer_nm=((1, H * 25400), *source.outline.outer_nm[1:]))),
             correct, "original_outline_unverified"),
            (source, replace(correct, original=replace(original, whole_read=())),
             "original_outline_unverified"),
        )
        for observed, review, expected in bad:
            with self.subTest(expected=expected):
                self.allowed[SCOPE] = review
                result = join.compare(observed, scope=SCOPE, authorize=self.authorize)
                self.assertEqual((result.status, result.reason), ("UNKNOWN", expected))
                self.protect(result, observed, good_stage)
        for foreign in (replace(SCOPE, project_id="other"), replace(SCOPE, board_id="other"),
                        replace(SCOPE, stage_revision="wrong")):
            with self.subTest(cross_scope=foreign):
                with patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
                    result = join.compare(source, scope=foreign, authorize=self.authorize)
                    read.assert_not_called()
                self.assertEqual(result.status, "UNKNOWN")

    def test_wrong_stage_original_bytes_and_new_path_do_not_repin(self):
        source, original = self.static()
        stage = self.stage()
        self.grant(original, stage)
        approved_pcb = stage.root / PCB
        old = approved_pcb.read_bytes()
        approved_pcb.write_bytes(old.replace(b'"originX":800', b'"originX":801'))
        self.assertNotEqual(approved_pcb.read_bytes(), old)
        result = join.compare(source, scope=SCOPE, authorize=self.authorize)
        self.assertEqual((result.status, result.reason), ("UNKNOWN", "stage_revision_unverified"))
        self.protect(result, source, stage)
        approved_pcb.rename(stage.root / "other-retained.epcb2")
        with patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
            result = join.compare(source, scope=SCOPE, authorize=self.authorize)
            read.assert_not_called()
        self.assertEqual(result.reason, "stage_scope_unverified")

    def test_revoked_authority_before_use_and_during_stage_no_scope_output(self):
        source, original = self.static()
        stage = self.stage()
        with patch.object(frame_audit, "audit", wraps=frame_audit.audit) as audit, \
                patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read:
            result = join.compare(source, scope=SCOPE, authorize=self.authorize)
            audit.assert_not_called()
            read.assert_not_called()
        self.assertEqual(result.status, "UNKNOWN")

        self.grant(original, stage)
        real_read = pcb_preflight._read

        def revoke(*args):
            got = real_read(*args)
            del self.allowed[SCOPE]
            return got

        with patch.object(pcb_preflight, "_read", side_effect=revoke) as read:
            result = join.compare(source, scope=SCOPE, authorize=self.authorize)
            read.assert_called_once()
        self.assertEqual((result.status, result.reason), ("UNKNOWN", "authorization_changed"))
        self.protect(result, source, stage)

    def test_post_source_authority_masks_both_real_failures_and_success(self):
        actual_frame = frame_audit.audit
        neutral = join.Report("UNKNOWN", "authorization_changed")
        for composite in (False, True):
            origin = (337, -491)
            backward = adapters.Frame((W*25400+origin[0], origin[1]), (-1,0), (0,1), "back")
            exact, original = self.static(frame=backward, composite=composite)
            role_alias = native.row("LAYER", " "+native.encode(["LAYER",11]),
                                    {"layerId":11, "layerType":"SIGNAL", "use":True}, 91)
            conflict, bad_role = self.static(frame=backward, composite=composite, extra=role_alias)
            stage = self.stage(transform=replace(FRONT, origin_nm=origin), library_first=composite)
            granted = self.grant(original, stage)
            controls = (
                (exact, granted, join.Report("MATCH", None, "SUPPORTED")),
                (conflict, replace(granted, original=bad_role),
                 join.Report("UNKNOWN", "original_outline_unverified")),
                (exact, replace(granted, original_native_board_id="same-display-other-board"),
                 join.Report("UNKNOWN", "original_board_unverified")),
            )

            def actual_read_then_revoke(sample):
                result = actual_frame(sample)
                del self.allowed[SCOPE]
                return result

            for observed, review, authorized in controls:
                with self.subTest(composite=composite, control=authorized):
                    self.allowed[SCOPE] = review
                    self.assertEqual(join.compare(observed, scope=SCOPE, authorize=self.authorize), authorized)
                    snapshot = project.snapshot(stage.root)
                    with (patch.object(frame_audit, "audit", side_effect=actual_read_then_revoke) as frame,
                          patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read,
                          patch.object(Path, "iterdir", side_effect=AssertionError("no stage inventory"))):
                        verdict = join.compare(observed, scope=SCOPE, authorize=self.authorize)
                    frame.assert_called_once_with(observed)
                    read.assert_not_called()
                    self.assertEqual(verdict, neutral)
                    self.protect(verdict, observed, stage)
                    self.assertEqual(project.snapshot(stage.root), snapshot)

    def test_reissue_must_preserve_exact_types_and_binding_at_both_read_boundaries(self):
        source, original = self.static(composite=True)
        stage = self.stage(library_first=True)
        granted = self.grant(original, stage)
        neutral = join.Report("UNKNOWN", "authorization_changed")
        invalid = (
            replace(granted, stage=replace(stage, width_mil=float(W))),
            replace(granted, stage=replace(stage, height_mil=float(H))),
            replace(granted, stage=replace(stage, width_mil=True)),
            replace(granted, stage=replace(stage, height_mil=Decimal("sNaN"))),
        )
        nearby = (
            # The Decimal contract itself is valid; rewriting a typed pin
            # midway is not the current authorization for the sampled pair.
            replace(granted, stage=replace(stage, width_mil=Decimal(W))),
            replace(granted, scope=replace(SCOPE, stage_revision="other-revision")),
            replace(granted, original=replace(original, binding=replace(original.binding, revision="other"))),
            replace(granted, original=replace(original, whole_read=())),
            replace(granted, stage=replace(stage, native_to_common=replace(FRONT, origin_nm=(1,0)))),
            replace(granted, stage=replace(stage, pcb_sha256="a"*64)),
        )
        for wrong in invalid:
            self.allowed[SCOPE] = wrong
            with patch.object(frame_audit, "audit", wraps=frame_audit.audit) as frame:
                self.assertEqual(join.compare(source, scope=SCOPE, authorize=self.authorize),
                                 join.Report("UNKNOWN", "independent_authority_or_frame_missing"))
                frame.assert_not_called()
        actual_frame, actual_bytes = frame_audit.audit, pcb_preflight._read
        for wrong in (*invalid, *nearby):
            for phase, expected in (("source", []), ("first_pcb", [PCB]), ("end_pair", [PCB, ENTRY]*2)):
                with self.subTest(phase=phase, wrong=wrong):
                    self.allowed[SCOPE] = granted
                    keys = []

                    def source_read(sample):
                        answer = actual_frame(sample)
                        if phase == "source":
                            self.allowed[SCOPE] = wrong
                        return answer

                    def stage_read(*args):
                        answer = actual_bytes(*args)
                        keys.append(args[1])
                        if phase == "first_pcb" and len(keys) == 1 or phase == "end_pair" and len(keys) == 4:
                            self.allowed[SCOPE] = wrong
                        return answer

                    with (patch.object(frame_audit, "audit", side_effect=source_read),
                          patch.object(pcb_preflight, "_read", side_effect=stage_read),
                          patch.object(Path, "iterdir", side_effect=AssertionError("no stage inventory"))):
                        verdict = join.compare(source, scope=SCOPE, authorize=self.authorize)
                    self.assertEqual(keys, expected)
                    self.assertEqual(verdict, neutral)
                    self.protect(verdict, source, stage)
        self.accept(source, original, replace(stage, width_mil=Decimal(W), height_mil=Decimal(H)))

    def test_observed_stage_withdrawal_cannot_be_overridden_by_next_grant(self):
        source, original = self.static(frame=replace(FRONT, origin_nm=(1, 0)))
        control = self.stage()
        def remove_relation(path):
            raw = path.read_bytes().splitlines(keepends=True)
            line = next(i for i, row in enumerate(raw) if b'"type":"PAD_NET"' in row)
            del raw[line]
            path.write_bytes(b"".join(raw))
        incomplete = self.stage(change=remove_relation)
        self.assertEqual(pcb_preflight.preflight(incomplete.root, outline={"width":W,"height":H})
                         ["issue"]["code"], "PAD_NET_COVERAGE")
        real_inspect = pcb_preflight._inspect
        for stage, status in ((control, "SUPPORTED"), (incomplete, "UNKNOWN")):
            with self.subTest(pair_status=status):
                self.accept(source, original, stage, expected=("MISMATCH", "position", status))
                seen, drop = [], []

                def inspect(*args):
                    try:
                        return real_inspect(*args)
                    finally:
                        drop.append(True)

                def current(scope):
                    seen.append(scope)
                    if drop and drop.pop():
                        return None
                    return self.authorize(scope)

                with (patch.object(pcb_preflight, "_inspect", side_effect=inspect),
                      patch.object(pcb_preflight, "_read", wraps=pcb_preflight._read) as read):
                    result = join.compare(source, scope=SCOPE, authorize=current)
                self.assertEqual([call.args[1] for call in read.call_args_list], [PCB, ENTRY])
                self.assertEqual(drop, [])  # actual comparison observed the revocation
                self.assertTrue(all(scope == SCOPE for scope in seen))
                self.assertEqual(result, join.Report("UNKNOWN", "authorization_changed"))
                self.protect(result, source, stage)
                # A fresh comparison under restored authority still sees the
                # same true local mismatch, regardless of the independent gap.
                self.accept(source, original, stage, expected=("MISMATCH", "position", status))

    def test_stage_mutates_during_real_check_no_remaining_partial_pass(self):
        source, original = self.static()
        stage = self.stage()
        self.grant(original, stage)
        check = pcb_preflight._inspect

        def change(*args):
            check(*args)
            pcb = stage.root / PCB
            pcb.write_bytes(pcb.read_bytes().replace(b'"originX":800', b'"originX":801'))

        with patch.object(pcb_preflight, "_inspect", side_effect=change):
            result = join.compare(source, scope=SCOPE, authorize=self.authorize)
        self.assertEqual((result.status, result.reason, result.stage_preflight),
                         ("UNKNOWN", "stage_changed_during_read", None))
        self.protect(result, source, stage)
