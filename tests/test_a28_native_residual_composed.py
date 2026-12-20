"""Real separate A28 intent originals coupled to exact native two-cut pieces."""

from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import native_file_residual as residual, native_file_residual_intent as intent
from forgepcb.native_file_expected_terminals import PinnedExpectedTerminalPair, read_expected_pair
import a28_residual_fixture as held
import test_a28_native_residual_intent as side
import test_pcb_preflight as pcb


class A28ComposedNativeResidualTests(TestCase):
    def setUp(self):
        self.fixture = held.ResidualFixture(self)

    def pair(self, snapshot):
        version = snapshot.matched_identity.revision
        criteria = dict(format="forgepcb.native-files-expected-terminal-pair/1", source_id="held-A-B",
                        project_id=held.PROJECT, revision=version, native_fingerprint=snapshot.observed_fingerprint,
                        pcb_document_id=held.PCB, intent="CONNECT", terminals=[
                            dict(zip(("uid", "pin", "owner_id", "local_pad_id"), row, strict=True))
                            for row in held.PAD_IDENTITIES[:2]])
        data = json.dumps(criteria).encode()
        supplied = PinnedExpectedTerminalPair(criteria["source_id"], "held/current-path.json", data,
                                             sha256(data).hexdigest(), held.PROJECT, version,
                                             snapshot.observed_fingerprint, held.PCB)
        pair, report = read_expected_pair(snapshot, supplied=supplied)
        self.assertIsNotNone(pair, report)
        selected = residual.selection(snapshot, anchors=pair)
        self.assertEqual(selected, (2, "A", (held.A, held.B)))
        return selected

    def run_two(self, p, c, *, retired=True, modify=None, limit=4096):
        declaration = side.A28ResidualIntentTests.declaration(p, c, retired=retired)
        for version in ("parent", "current"):
            declaration[version]["line_intents"].append(dict(object_id="track:0", retain=False, purpose="ROUTE",
                                                            reason="held ordinary synthetic main line"))
        if modify:
            modify(declaration)
        bound, evidence = intent.read_terminal_change(p, c, supplied=side.A28ResidualIntentTests.supplied(p, c, declared=declaration))
        self.assertIsNotNone(bound, evidence)
        layer, name, anchors = self.pair(c)
        return residual.analyze(p, c, operands=bound, native_layer=layer, net_id=name, anchor_pad_net_ids=anchors,
                                walk_limit=limit)

    def test_retained_vs_deleted_direct_and_T_both_directions_and_doc_orders(self):
        for middle, reverse, retired in ((False, False, True), (True, False, True), (True, True, True),
                                         (False, False, False), (True, True, False)):
            with self.subTest(middle=middle, reverse=reverse, retired=retired):
                p = self.fixture.make("p", middle=middle, reverse=reverse, library_first=not reverse)
                c = self.fixture.make("c", middle=middle, reverse=reverse, retired=retired,
                                      metadata_revision=not retired, library_first=reverse)
                result = self.run_two(p.capture(), c.capture(), retired=retired)
                self.assertEqual((result["state"], result["main_path"], result["write_authorized"]),
                                 ("OBSERVED", "CONNECTED", False))
                self.assertFalse(result["release_authorized"])
                if not retired:
                    self.assertEqual(result["candidates"], [])
                    continue
                row, = result["candidates"]
                tail = "track:0" if middle else "track:1"
                topological = (7620000, 10668000) if middle and not reverse else (0, 3048000)
                span = ((0, 2921000) if reverse else (7747000, 10668000)) if middle else (381000, 3048000)
                self.assertEqual((row["state"], row["object_id"], row["span_nm"], row["retired_pad_net_id"]),
                                 ("REVIEW_ONLY", tail, span, held.C))
                self.assertEqual(row["classification"], "PARTIAL_BRANCH" if middle else "DEAD_SEGMENT")
                self.assertEqual(row["parent_route_to_retired"][0]["span_nm"], topological)
                self.assertEqual(row["native_piece_span_nm"], topological)
                boundary = row["contact_bound"]
                self.assertEqual(boundary["strictly_beyond_nm"], span[1] if reverse else span[0])
                self.assertEqual(boundary["excluded_bound"], "end" if reverse else "start")
                self.assertIn("track:1" if middle else held.B, {w["source"]["object_id"]
                                                               for w in boundary["attached_peer_sources"]})
                self.assertEqual(row["retirement_source_ref"], "held/termination.json#/retirements/0")
                self.assertEqual(row["retired_source"]["line"], pcb.location(p.files.pcb, held.PCB, held.C))
                for k, scene in (("parent_piece", p), ("current_piece", c)):
                    self.assertEqual(row[k]["source"]["line"], pcb.location(scene.files.pcb, held.PCB, tail))
                    self.assertEqual(row[k]["native_layer"], 2)

    def test_preexisting_unused_piece_is_not_a_new_candidate_and_changed_geometry_is_not_same(self):
        p = self.fixture.make("p")
        c = self.fixture.make("c", retired=True)
        for cut in (p, c):
            pcb.edit(cut.files.pcb, "PCB", held.PCB, lambda rows: rows.append(
                pcb.record("LINE", "ordinary-old-unused", dict(layerId=2, netName="A", width=10, locked=False,
                           startX=360, startY=160, endX=360, endY=80))))
        p = self.fixture.repin(p.root, p.files, "p")
        c = self.fixture.repin(c.root, c.files, "c")

        def authorize_old_wire(raw):
            for cut in ("parent", "current"):
                raw[cut]["line_intents"].append(dict(object_id="ordinary-old-unused", retain=False, purpose="ROUTE",
                                                     reason="separately held disposition for earlier line"))
        result = self.run_two(p.capture(), c.capture(), modify=authorize_old_wire)
        self.assertEqual((result["state"], result["main_path"], [r["object_id"] for r in result["candidates"]]),
                         ("OBSERVED", "CONNECTED", ["track:1"]))
        pcb.edit(c.files.pcb, "PCB", held.PCB, lambda rows: side.A28ResidualIntentTests.target(rows, "LINE", "track:1").update(endX=485))
        later = self.fixture.repin(c.root, c.files, "c")
        result = self.run_two(p.capture(), later.capture(), modify=authorize_old_wire)
        self.assertEqual((result["main_path"], result["candidates"]), ("CONNECTED", []))

    def test_another_real_active_end_does_not_become_the_selected_AB_attachment(self):
        p = self.fixture.make("p")
        c = self.fixture.make("c", retired=True)
        key = '["PAD_NET","local:uid-b","2","e9"]'
        for cut in (p, c):
            pcb.edit(cut.files.pcb, "FOOTPRINT", pcb.BOTTOM, lambda rows:
                     side.A28ResidualIntentTests.target(rows, "PAD", "e9").update(centerX=-160, centerY=220))
            def edit_board(rows):
                side.A28ResidualIntentTests.target(rows, "PAD_NET", key)["padNet"] = "A"
                rows.append(pcb.record("LINE", "still-active-arm", dict(layerId=2, netName="A", width=10,
                                locked=False, startX=420, startY=220, endX=420, endY=160)))
            pcb.edit(cut.files.pcb, "PCB", held.PCB, edit_board)
        p = self.fixture.repin(p.root, p.files, "p")
        c = self.fixture.repin(c.root, c.files, "c")

        def activate(raw):
            for cut in ("parent", "current"):
                end, = (row for row in raw[cut]["terminals"] if row["uid"] == "uid-b" and row["pin"] == "2")
                end.update(pcb_pad_net="A", purpose="ACTIVE", reason="independent surviving end")
                raw[cut]["line_intents"].append(dict(object_id="still-active-arm", retain=False, purpose="ROUTE",
                                                     reason="independent existing line disposition"))
        result = self.run_two(p.capture(), c.capture(), modify=activate)
        self.assertEqual((result["main_path"], result["candidates"]), ("CONNECTED", []))
        self.assertTrue(any(row["state"] == "ACTIVE_PATH" and row["object_id"] == "still-active-arm"
                            for row in result["observations"]))

    def test_fractional_nm_contact_extent_is_not_a_review_interval(self):
        p = self.fixture.make("p", middle=True)
        c = self.fixture.make("c", middle=True, retired=True)
        for cut in (p, c):
            pcb.edit(cut.files.pcb, "PCB", held.PCB, lambda rows: side.A28ResidualIntentTests.target(
                rows, "LINE", "track:1").update(width=10.000001))
        p = self.fixture.repin(p.root, p.files, "p")
        c = self.fixture.repin(c.root, c.files, "c")
        result = self.run_two(p.capture(), c.capture())
        self.assertEqual((result["state"], result["main_path"], result["candidates"]), ("UNKNOWN", "CONNECTED", []))
        issue, = result["issues"]
        self.assertEqual((issue["code"], issue["location"]["object_id"]), ("RESIDUAL_REVIEW_INTERVAL_UNVERIFIED", "track:0"))

    def test_protection_missing_intent_and_bounded_walk_preserve_AB_without_new_candidate(self):
        p = self.fixture.make("p").capture()
        c = self.fixture.make("c", retired=True).capture()

        def protect(declaration):
            for cut in ("parent", "current"):
                declaration[cut]["line_intents"][0]["retain"] = True

        def omit(declaration):
            declaration["current"]["line_intents"].pop(0)

        for edit, limit in ((protect, 4096), (omit, 4096), (None, 1)):
            with self.subTest(edit=edit, limit=limit):
                result = self.run_two(p, c, modify=edit, limit=limit)
                self.assertEqual((result["main_path"], result["candidates"]), ("CONNECTED", []))
                if edit == protect:
                    self.assertTrue(any(i["object_id"] == "track:1" and i["state"] == "RETAINED"
                                        for i in result["observations"]))
                else:
                    self.assertEqual(result["state"], "UNKNOWN")
