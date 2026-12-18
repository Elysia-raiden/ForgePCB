"""Actual public StaticJLC/lineage and exporter, with synthetic editor boundary."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import __main__ as cli, endpoint_crosscheck as audit, identity_preview, net_endpoint_delta
from forgepcb import identity, nets, project
from forgepcb.jlc_adapter import LOGICAL, StaticJLC

if __package__:
    from .test_identity_preview import _case, _edge, _revision, _root
    from .test_jlc_adapter import PROJECT, UID, WIRE, attr, expected_pins, observe, row
    from .test_net_endpoint_delta import double, native as netlist, part
else:
    from test_identity_preview import _case, _edge, _revision, _root
    from test_jlc_adapter import PROJECT, UID, WIRE, attr, expected_pins, observe, row
    from test_net_endpoint_delta import double, native as netlist, part


SECOND = "second-independent-UID"
PINS = (("01", "e7", "A"), ("1", "e8", "B"))
SWAPPED = (("01", "e7", "B"), ("1", "e8", "A"))
FIRST_EXPORT = {"01": "A", "1": "B"}
SECOND_EXPORT = {"01": "A", "1": "B"}


def fixture(revision, *, uid=UID, ref="U01", other_ref="U02", net="A", assigned=PINS,
            inventory=("01", "1"), reorder=False, move=False, title="第一 张", rekey=False):
    _, original, _ = _case(revision, uid=uid, ref=ref, net=net, title=title, move=move,
                            assigned=assigned, expected_pins=inventory, reorder=reorder)
    entry, board, page, *others = original
    board_extra = (row("COMPONENT", "completely-separate-native-key",
                       dict(layerId=2, attrs={"Unique ID": SECOND}), 100)
                   + attr("completely-separate-native-key", "Designator", other_ref, 101)
                   + attr("completely-separate-native-key", "Footprint", "PKG-8", 102)
                   + row("PAD_NET", ["PAD_NET", "completely-separate-native-key", "01", "second-pad-Z"],
                         dict(padNet=net), 103)
                   + row("PAD_NET", ["PAD_NET", "completely-separate-native-key", "1", "second-pad-A"],
                         dict(padNet="B"), 104))
    page_extra = (row("COMPONENT", "second-unrelated-symbol", dict(x=20, y=20), 112)
                  + attr("second-unrelated-symbol", "Unique ID", SECOND, 113)
                  + attr("second-unrelated-symbol", "Designator", other_ref, 114)
                  + attr("second-unrelated-symbol", "Footprint", "PKG-8", 115))
    page_bytes = page.raw + page_extra.encode()
    if rekey:
        page_bytes = page_bytes.replace(WIRE.encode(), b"separate-saved-wire-native-id")
    originals = (entry, replace(board, raw=board.raw + board_extra.encode()),
                 replace(page, raw=page_bytes), *others)
    pins = expected_pins(revision, components=[dict(native_id=uid, package="PKG-8", pins=list(inventory)),
                                                dict(native_id=SECOND, package="PKG-8", pins=["01", "1"])])
    observed = observe(originals, LOGICAL, revision=revision, pins=pins)
    assert observed.status == "READ", (observed.reason, observed.gaps)
    return observed, originals, pins


def listing(*, uid=UID, ref="U01", other_ref="U02", primary=FIRST_EXPORT,
            second=SECOND_EXPORT, reverse=False):
    # Editor response oracle is explicit; never constructed from observed pins,
    # native trace, the lineage report or endpoint_crosscheck output.
    rows = [part(uid, ref, primary), part(SECOND, other_ref, second)]
    if reverse:
        rows.reverse()
        for item in rows:
            item["pinInfoMap"] = dict(reversed(tuple(item["pinInfoMap"].items())))
    return netlist(rows, PROJECT)


class EndpointCrosscheckTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.scripts = self.root/"scripts"
        self.scripts.mkdir()
        self.count = 0

    def capture(self, facts, value):
        observation, originals, pin_inventory = facts
        self.count += 1
        folder = self.root/f"project-{self.count}"
        folder.mkdir()
        raw = {item.location: item.raw for item in originals}
        raw["editor.ecfg"] = b'{"synthetic-only":true}'
        # Trusted synthetic capture freezes native declarations before any
        # export or comparison and pins the retained output after export.
        manifest = tuple((name, sha256(content).hexdigest()) for name, content in sorted(raw.items()))
        sources = tuple(audit.NativeSource(a.location, a.encoding, sha256(a.raw).hexdigest(), a.location)
                        for a in originals) + (audit.NativeSource(pin_inventory.location, pin_inventory.encoding,
                                         sha256(pin_inventory.raw).hexdigest(), None),)
        for name, content in raw.items():
            (folder/name).write_bytes(content)
        output = self.root/f"networks-{self.count}.json"
        scratch = []

        def tool(args):
            if args[-1] == "doctor":
                return '{"ok":true,"value":{"ok":true,"version":"synthetic boundary"}}'
            self.assertEqual(Path(args[args.index("--file")+1]).name, "export-nets.js")
            copied = Path(args[args.index("--dir")+1])
            self.assertNotEqual(copied, folder)
            self.assertEqual({p.name: p.read_bytes() for p in copied.iterdir()}, raw)
            scratch.append(copied)
            return json.dumps(value, ensure_ascii=False)

        with patch.object(cli, "run", side_effect=tool) as called:
            info = cli.export(SimpleNamespace(project=folder, scripts=self.scripts, out=output,
                                              node="node", limit=5))
        self.assertEqual(called.call_count, 2)
        self.assertEqual(info["fingerprint"], project.digest(dict(manifest)))
        self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, raw)
        self.assertEqual(len(scratch), 1)
        self.assertFalse(scratch[0].exists())
        captured = output.read_bytes()
        anchor = audit.Anchor(PROJECT, observation.revision, manifest, sources, sha256(captured).hexdigest())
        return observation, captured, anchor

    def labeled_capture(self, facts, value, *, labels, keys, inventory=None):
        # Independent capture substitute for virtual labels that must never be
        # passed to the operating system. Labels, manifest IDs and exporter
        # assignments are independent inputs, not derived from one another.
        _, originals, declared = facts
        revision = facts[0].revision
        originals = tuple(replace(item, location=label)
                          for item, label in zip(originals, labels, strict=True))
        pinset = replace(declared if inventory is None else inventory,
                         location=labels[0] + "#/pinned-inventory.json")
        observed = observe(originals, LOGICAL, revision=revision, pins=pinset)
        manifest = tuple((key, sha256(item.raw).hexdigest())
                         for item, key in zip(originals, keys, strict=True))
        bindings = tuple(audit.NativeSource(item.location, item.encoding, item.sha256, key)
                         for item, key in zip(originals, keys, strict=True)) + (
                             audit.NativeSource(pinset.location, pinset.encoding, pinset.sha256, None),)
        exported = dict(value)
        exported["forgepcb"] = nets.seal(exported, project.digest(dict(manifest)), "separate synthetic capture")
        raw = project.canonical(exported).encode()
        anchor = audit.Anchor(PROJECT, revision, manifest, bindings, sha256(raw).hexdigest())
        return observed, raw, anchor

    def check(self, first, second, **overrides):
        a, old, a_anchor = first
        b, new, b_anchor = second
        history = _root(a)
        facts = dict(history=history, expected_parent=history.head, candidate=_revision(history, b),
                     before_anchor=a_anchor, after_anchor=b_anchor) | overrides
        immutable_history = facts["history"].dumps()
        raw_snapshot = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        with (patch.object(identity_preview, "preview", wraps=identity_preview.preview) as ip,
              patch.object(net_endpoint_delta, "compare", wraps=net_endpoint_delta.compare) as ne):
            report = audit.compare(a, b, old, new, **facts)
        if report["endpoints"]:
            ip.assert_called_once()
            ne.assert_called_once()
        self.assertEqual(facts["history"].dumps(), immutable_history)
        self.assertEqual(raw_snapshot, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
        self.assertFalse(report["write_authorized"])
        self.assertIn("physical_pad_identity_and_connectivity", report["unverified"])
        return report

    def rows(self, report, uid=UID):
        return {row["pin"]: row for row in report["endpoints"] if row["before"]["object_id"] == uid}

    def test_both_native_and_dual_agree_real_pin_assignment_changes_not_same_count(self):
        a = self.capture(fixture("r1"), double(listing()))
        b = self.capture(fixture("r2", assigned=SWAPPED, reorder=True),
                         double(listing(primary={"01": "B", "1": "A"}, reverse=True)))
        result = self.check(a, b)
        self.assertEqual((result["status"], result["lineage"]), ("CHANGED", "VERIFIED_PARENT_PREVIEW"))
        self.assertEqual(result["export_delta"]["status"], "CHANGED")
        old, new = (result["fingerprints"][side] for side in ("before", "after"))
        self.assertNotEqual(old, new)
        rows = self.rows(result)
        self.assertEqual(list(rows), ["01", "1"])
        for p, before, after in (("01", "A", "B"), ("1", "B", "A")):
            item = rows[p]
            self.assertEqual((item["status"], item["kind"]), ("CONSISTENT_CHANGE", "net_assignment_changed"))
            self.assertEqual((item["before"]["schematic"], item["after"]["pcb"]), (before, after))
            self.assertNotEqual(item["before"]["native"]["net_id"], item["after"]["native"]["net_id"])
            self.assertEqual(json.loads(item["after_source"]["pad"]["native_id"])[2], p)
        self.assertEqual({r["status"] for r in self.rows(result, SECOND).values()}, {"MATCH"})

    def test_two_export_sides_can_agree_and_still_conflict_at_unchanged_native_endpoint(self):
        # Both export deltas are zero for the replaced facts, despite genuine
        # native anchors, full inventories, and independent raw envelope pins.
        wrong = double(listing(primary={"01": "B", "1": "A"}))
        a = self.capture(fixture("r1"), wrong)
        b = self.capture(fixture("r2", reorder=True), wrong)
        result = self.check(a, b)
        self.assertEqual((result["status"], result["export_delta"]["status"]), ("CONFLICT", "MATCH"))
        for change in self.rows(result).values():
            self.assertEqual((change["status"], change["kind"]), ("CONFLICT", "unchanged"))
            self.assertEqual({(i["version"], i["projection"]) for i in change["issues"]},
                             {("before", "schematic"), ("before", "pcb"), ("after", "schematic"), ("after", "pcb")})

    def test_one_projection_only_and_both_disagree_after_real_native_change(self):
        a = self.capture(fixture("r1"), double(listing()))
        correct = listing(primary={"01": "B", "1": "A"})
        wrong = listing(primary={"01": "third-net", "1": "A"})
        for value, dissent in ((double(correct, wrong), {"pcb"}), (double(wrong), {"schematic", "pcb"})):
            b = self.capture(fixture("r2", assigned=SWAPPED), value)
            result = self.check(a, b)
            self.assertEqual(result["status"], "CONFLICT")
            one, other = self.rows(result)["01"], self.rows(result)["1"]
            self.assertEqual(one["status"], "CONFLICT")
            self.assertEqual({(i["version"], i["projection"]) for i in one["issues"]},
                             {("after", which) for which in dissent})
            self.assertEqual(other["status"], "CONSISTENT_CHANGE")
        self.assertEqual(self.check(a, self.capture(fixture("r2", assigned=SWAPPED), double(correct, wrong)))
                         ["export_delta"]["issues"][0]["code"], "dual_endpoint_disagreement")

    def test_page_move_ref_swap_net_label_and_order_are_not_endpoint_reassignment(self):
        clean = self.capture(fixture("r1"), double(listing()))
        rename = self.capture(fixture("r2", ref="U02", other_ref="U01", move=True,
                                title="第二显示名", net="new net display", reorder=True),
                              double(listing(ref="U02", other_ref="U01",
                                              primary={"01": "new net display", "1": "B"},
                                              second={"01": "new net display", "1": "B"}, reverse=True)))
        result = self.check(clean, rename)
        self.assertEqual(result["status"], "CHANGED")
        self.assertEqual(result["export_delta"]["partition_status"], "MATCH")
        self.assertEqual({r["kind"] for r in result["display_changes"]}, {"net", "ref", "page"})
        self.assertEqual([(r["native_id"], r["before"], r["after"]) for r in result["page_moves"]],
                         [(UID, "p", "added")])
        self.assertEqual({r["kind"] for r in result["endpoints"]}, {"unchanged", "net_label_changed"})
        only_order = self.capture(fixture("r2", reorder=True), double(listing(reverse=True)))
        self.assertEqual(self.check(clean, only_order)["status"], "MATCH")

    def test_related_document_transport_order_keeps_roles_and_pin_arrays(self):
        a = self.capture(fixture("r1"), double(listing()))
        b = self.capture(fixture("r2", move=True), double(listing()))
        obs, export, trusted = b
        reordered = replace(obs, related=(*reversed(obs.related[:-1]), obs.related[-1]))
        self.assertEqual(self.check(a, (reordered, export, trusted)), self.check(a, b))
        wrong = replace(obs, related=(obs.related[-1], *obs.related[:-1]))
        blocked = self.check(a, (wrong, export, trusted))
        self.assertEqual((blocked["status"], blocked["issues"][0]["code"]),
                         ("UNKNOWN", "native_capture_bytes_or_roles_mismatch"))

    def test_projection_uses_same_native_snapshot_as_preview_even_if_holder_updates_its_dict(self):
        a = self.capture(fixture("r1"), double(listing()))
        b = self.capture(fixture("r2", assigned=SWAPPED), double(listing(primary={"01": "B", "1": "A"})))
        parts = next(p for p in b[0].logical.components if p.native_id == UID)
        expected = self.check(a, b)
        original_delta = net_endpoint_delta.compare

        def late_change(*args, **kwargs):
            parts.pins["01"] = identity.Pin(parts.pins["1"].net_id)
            return original_delta(*args, **kwargs)

        with patch.object(net_endpoint_delta, "compare", side_effect=late_change):
            result = self.check(a, b)
        self.assertEqual(result, expected)
        self.assertEqual(parts.pins["01"], parts.pins["1"])  # Holder actually updated its view.

    def test_pad_and_native_net_id_changes_are_not_proved_by_equal_export_names(self):
        a = self.capture(fixture("r1"), double(listing()))
        pad_only = self.capture(fixture("r2", assigned=(("01", "new-pad", "A"), ("1", "e8", "B"))),
                                double(listing()))
        pad_then_net = self.capture(fixture("r2", assigned=(("01", "new-pad", "B"), ("1", "e8", "A"))),
                                    double(listing(primary={"01": "B", "1": "A"})))
        for captured, assignment in ((pad_only, "MATCH"), (pad_then_net, "CONSISTENT_CHANGE")):
            result = self.check(a, captured)
            self.assertEqual(result["status"], "UNKNOWN")
            pin = self.rows(result)["01"]
            self.assertEqual((pin["status"], pin["assignment_status"]), ("UNKNOWN", assignment))
            self.assertEqual(pin["issues"], [{"code": "native_pad_binding_changed"}])
            self.assertEqual(pin["after_source"]["pad"]["local_pad_id"], "new-pad")
        rekey = self.capture(fixture("r2", rekey=True), double(listing()))
        result = self.check(a, rekey)
        self.assertEqual(result["status"], "UNKNOWN")
        state = self.rows(result)["01"]
        self.assertEqual((state["kind"], state["status"]), ("native_net_identity_changed", "UNKNOWN"))
        self.assertEqual(state["before"]["schematic"], state["after"]["schematic"])

    def test_pins_are_exact_and_empty_does_not_mean_absent(self):
        a = self.capture(fixture("r1"), double(listing()))
        change = fixture("r2", assigned=(("001", "e7", "A"), ("1", "e8", "B")), inventory=("001", "1"))
        b = self.capture(change, double(listing(primary={"001": "A", "1": "B"})))
        result = self.check(a, b)
        rows = self.rows(result)
        self.assertEqual({n: r["kind"] for n, r in rows.items()},
                         {"001": "pin_added", "01": "pin_removed", "1": "unchanged"})
        self.assertEqual(result["status"], "CHANGED")
        extra_empty = self.capture(change, double(listing(primary={"001": "A", "01": "", "1": "B"})))
        rows = self.rows(self.check(a, extra_empty))
        self.assertEqual(rows["01"]["status"], "CONFLICT")
        self.assertIsNone(rows["01"]["after"]["native"])
        self.assertEqual(rows["01"]["after"]["pcb"], "")

    def test_same_display_name_new_object_requires_an_independent_migration(self):
        a = self.capture(fixture("r1"), double(listing()))
        new_uid = "independent-new-native-key"
        b = self.capture(fixture("r2", uid=new_uid, move=True), double(listing(uid=new_uid)))
        blocked = self.check(a, b)
        self.assertEqual((blocked["status"], blocked["endpoints"]), ("UNKNOWN", []))
        h = _root(a[0])
        c = _revision(h, b[0])
        proof = _edge(c, UID, new_uid)
        accepted = self.check(a, b, history=h, expected_parent=h.head, candidate=c, trusted_migrations=(proof,))
        self.assertEqual(accepted["status"], "CHANGED")
        linked = self.rows(accepted)
        self.assertEqual({r["after"]["object_id"] for r in linked.values()}, {new_uid})
        old_pid = next(item["persistent_id"] for item in h.bindings(h.head) if item["native_id"] == UID)
        self.assertEqual({r["persistent_id"] for r in linked.values()}, {old_pid})
        self.assertEqual({r["status"] for r in linked.values()}, {"MATCH"})
        self.assertNotEqual(accepted["export_delta"]["status"], "MATCH")

    def test_mismatched_anchors_and_export_bytes_cannot_establish_complete_pair(self):
        a = self.capture(fixture("r1"), double(listing()))
        b = self.capture(fixture("r2", reorder=True), double(listing()))
        expected_head = _root(a[0]).head
        for invalid, changes, code in (
            (b, {"after_anchor": None}, "independent_capture_anchor_required"),
            (b, {"after_anchor": a[2]}, "native_capture_version_mismatch"),
            (b, {"after_anchor": replace(b[2], sources=(*b[2].sources[:-1], a[2].sources[-1]))},
             "native_capture_bytes_or_roles_mismatch"),
            ((b[0], a[1], b[2]), {}, "retained_export_bytes_mismatch"),
            (b, {"after_anchor": replace(b[2], project_files=(*b[2].project_files, b[2].project_files[0]))},
             "invalid_independent_project_manifest"),
            (b, {"expected_parent": replace(expected_head, digest="d"*64)}, "current_parent_required"),
            (b, {"candidate": replace(_revision(_root(a[0]), b[0]), generation=3)}, "current_parent_required"),
        ):
            with self.subTest(code=code):
                report = self.check(a, invalid, **changes)
                self.assertEqual((report["status"], report["endpoints"]), ("UNKNOWN", []))
                self.assertEqual(report["issues"][0]["code"], code)
        altered_anchor = replace(b[2], project_files=tuple((name, "f"*64 if name.endswith(".ecfg") else digest)
                                                          for name, digest in b[2].project_files))
        bad_envelope = self.check(a, b, after_anchor=altered_anchor)
        self.assertEqual((bad_envelope["status"], bad_envelope["issues"][0]["code"]),
                         ("UNKNOWN", "export_fingerprint_mismatch"))

    def test_export_ref_is_not_a_crosswalk_and_unknown_component_is_separate(self):
        a = self.capture(fixture("r1"), double(listing()))
        current = fixture("r2", reorder=True)
        renamed_wrong = listing(ref="U02", other_ref="U01")
        b = self.capture(current, double(renamed_wrong))
        report = self.check(a, b)
        self.assertEqual(report["status"], "CONFLICT")
        self.assertEqual({r["status"] for r in report["endpoints"]}, {"MATCH"})
        self.assertEqual({r["object_id"] for r in report["display_issues"]}, {UID, SECOND})
        missing = self.capture(current, double(netlist([part("same-display-new-item", "U01", FIRST_EXPORT),
                                                       part(SECOND, "U02", SECOND_EXPORT)], PROJECT)))
        report = self.check(a, missing)
        self.assertEqual(report["status"], "CONFLICT")
        self.assertEqual({r["object_id"] for r in report["issues"]}, {UID, "same-display-new-item"})
        self.assertEqual({r["status"] for r in self.rows(report, SECOND).values()}, {"MATCH"})

    def test_all_native_source_reports_use_the_independent_key_per_side(self):
        old = fixture("r1")
        current = fixture("r2", ref="U17", other_ref="U19", title="新合成页标题",
                          move=True, reorder=True, assigned=SWAPPED)
        before_keys = ("previous/project.eprj3", "previous/facts/旧板.epcb2", "previous/sections/main.esch2")
        after_keys = ("current/project.eprj3", "current/facts/新板.epcb2",
                      "current/sections/main.esch2", "current/sections/new.esch2")
        backslash = chr(92)
        for prefix, sep in (("/synthetic/private POSIX", "/"),
                            ("D:" + backslash + "hidden transport Windows", backslash),
                            ("independent/relative transport#/literal:byte", "/")):
            with self.subTest(transport=prefix):
                # Same complete display name in both versions, but a different
                # independently declared engineering key and actual raw bytes.
                labels = tuple(prefix + sep + label for label in
                               ("wire.eprj3", "not-the-public-board.epcb2", "foreign.esch2", "other.esch2"))
                a = self.labeled_capture(old, double(listing()), labels=labels[:3], keys=before_keys)
                b = self.labeled_capture(current, double(listing(ref="U17", other_ref="U19",
                                         primary={"01": "B", "1": "A"})), labels=labels, keys=after_keys)
                reported = self.check(a, b)
                self.assertEqual((reported["status"], reported["lineage"]), ("CHANGED", "VERIFIED_PARENT_PREVIEW"))
                selected = self.rows(reported)["01"]
                self.assertEqual((selected["before"]["pcb"], selected["after"]["pcb"]), ("A", "B"))
                self.assertTrue(reported["display_changes"])
                self.assertTrue(reported["page_moves"])
                self.assertTrue(reported["added_pages"])
                expected = {}
                for side, capture, keys in (("before", a, before_keys), ("after", b, after_keys)):
                    observed = capture[0]
                    locations = {label: key for label, key in zip(labels[:len(keys)], keys, strict=True)}
                    by_identity = {}
                    for r in observed.records:
                        root, sep2, line = r.locator.rpartition(":")
                        if sep2 and root in locations:
                            by_identity.setdefault((r.kind, r.native_id), set()).add(f"{locations[root]}:{line}")
                    expected[side] = by_identity
                seen = set()

                def visit(value, side=None):
                    if type(value) is list:
                        for item in value:
                            visit(item, side)
                    if type(value) is dict:
                        if "locator" in value:
                            ident = (value["kind"], value["native_id"])
                            self.assertIn(value["locator"], expected[side][ident])
                            seen.add(value["kind"])
                        for key, item in value.items():
                            visit(item, {"before_source": "before", "after_source": "after",
                                         "added_pages": "after", "removed_pages": "before"}.get(key, side))

                visit(reported)
                self.assertTrue({"PAD_NET", "COMPONENT", "NET", "WIRE", "META"} <= seen)
                self.assertTrue(selected["before_source"]["pad"]["locator"].startswith(before_keys[1]+":"))
                self.assertTrue(selected["after_source"]["pad"]["locator"].startswith(after_keys[1]+":"))
                for label in labels:
                    self.assertNotIn(label, project.canonical(reported))

    def test_missing_or_ambiguous_public_address_does_not_change_the_endpoint_result(self):
        old = fixture("r1")
        current = fixture("r2", assigned=SWAPPED, reorder=True)
        pinned = ("portable/start.eprj3", "portable/board.epcb2", "portable/schematic.esch2")
        labels = ("/virtual/config", "/virtual/native actual:byte", "/virtual/page")
        a = self.labeled_capture(old, double(listing()), labels=labels, keys=pinned)
        value = double(listing(primary={"01": "B", "1": "A"}))
        stable = self.labeled_capture(current, value, labels=labels, keys=pinned)
        exact = self.check(a, stable)
        board_raw = current[1][1].raw
        pad_line = int(self.rows(exact)["01"]["after_source"]["pad"]["locator"].rpartition(":")[2])
        self.assertIn(b'PAD_NET', board_raw.splitlines()[pad_line-1])
        collision = (labels[0], labels[1], f"{labels[1]}:{pad_line}")
        cases = (
            (labels, (pinned[0], "Z:/synthetic-driver-private/board.epcb2", pinned[2])),
            (collision, pinned),
        )
        for names, keys in cases:
            with self.subTest(labels=names, keys=keys):
                alternative = self.labeled_capture(current, value, labels=names, keys=keys)
                report = self.check(a, alternative)
                self.assertEqual(report["status"], exact["status"])
                rs = self.rows(report)["01"]
                self.assertEqual((rs["kind"], rs["status"], rs["before"], rs["after"]),
                                 tuple(self.rows(exact)["01"][field]
                                       for field in ("kind", "status", "before", "after")))
                self.assertNotIn("locator", rs["after_source"]["pad"])
                self.assertTrue(rs["after_source"]["schematic_component"]["locator"].startswith(pinned[2]+":"))
                self.assertNotIn("synthetic-driver-private", project.canonical(report))
                self.assertNotIn(labels[1], project.canonical(report))

    def test_real_known_diagnostic_line_can_be_published_but_missing_pin_is_not_one(self):
        old = fixture("r1")
        pinned = ("accepted/start.eprj3", "accepted/fabrication.epcb2", "accepted/logic.esch2")
        labels = tuple(chr(92).join(("D:", "synthetic restricted", name))
                       for name in ("entry", "original", "input"))
        a = self.labeled_capture(old, double(listing()), labels=labels, keys=pinned)
        current = fixture("r2", title="new capture")
        bad_pin_inventory = expected_pins("r2", components=[dict(native_id=UID, package="PKG-8",
                                                                pins=["01", "1", "009"]),
                                                           dict(native_id=SECOND, package="PKG-8", pins=["01", "1"])])
        missing = self.labeled_capture(current, double(listing()), labels=labels, keys=pinned,
                                       inventory=bad_pin_inventory)
        self.assertTrue(any(gap.reason == "missing_native_pin" for gap in missing[0].gaps))
        held = self.check(a, missing)
        self.assertEqual((held["status"], held["issues"][0]),
                         ("UNKNOWN", {"code":"incomplete_native_evidence", "side":"after", "native_id":"009"}))
        actual, docs, inventory = current
        opaque = row("future-unrecognized-primitive", "unsupported-row", {}, 198).encode()
        amended = (actual, (docs[0], replace(docs[1], raw=docs[1].raw + opaque), *docs[2:]), inventory)
        unknown = self.labeled_capture(amended, double(listing()), labels=labels, keys=pinned)
        observed = next(r for r in unknown[0].opaque if r.native_id == "unsupported-row")
        number = observed.locator.rpartition(":")[2]
        observed_unknown = self.check(a, unknown)
        self.assertEqual((observed_unknown["status"], observed_unknown["issues"][0]),
                         ("UNKNOWN", {"code": "incomplete_native_evidence", "side": "after",
                                      "native_id": "unsupported-row", "locator": f"{pinned[1]}:{number}"}))
        self.assertNotIn(labels[1], project.canonical(observed_unknown))

    def test_full_transport_identity_and_digest_stay_binding_preconditions(self):
        old = fixture("r1")
        current = fixture("r2", reorder=True)
        pinned = ("snapshot/project.eprj3", "snapshot/board.epcb2", "snapshot/logic.esch2")
        posix = ("/virtual/auth/config", "/virtual/auth/native", "/virtual/auth/sheet")
        same_base = ("/virtual/other/config", "/virtual/other/native", "/virtual/other/sheet")
        a = self.labeled_capture(old, double(listing()), labels=posix, keys=pinned)
        b = self.labeled_capture(current, double(listing()), labels=posix, keys=pinned)
        now = self.labeled_capture(current, double(listing()), labels=same_base, keys=pinned)
        for substituted in ((now[0], b[1], b[2]),
                            self.labeled_capture(fixture("r2", title="same label changed raw"), double(listing()),
                                                 labels=posix, keys=pinned)):
            wrong_anchor = self.check(a, substituted, after_anchor=b[2])
            self.assertEqual(wrong_anchor["issues"], [{"code":"native_capture_bytes_or_roles_mismatch", "side":"after"}])
            self.assertEqual(wrong_anchor["endpoints"], [])
            self.assertNotIn("virtual/", project.canonical(wrong_anchor))
        self.assertTrue(self.check(a, now)["endpoints"])


    def test_diagnostic_location_that_looks_like_a_line_requires_exact_native_replay(self):
        old = fixture("r1")
        current = fixture("r2", title="distinct capture")
        pinned = ("fixed/project.eprj3", "fixed/board.epcb2", "fixed/page.esch2")
        labels = ("/virtual/restricted/config", "/virtual/restricted/board", "/virtual/restricted/page")
        a = self.labeled_capture(old, double(listing()), labels=labels, keys=pinned)
        view, docs, inventory = current
        primitive = row("future-unrecognized-primitive", "replayed-row", {}, 198).encode()
        changed = (view, (docs[0], replace(docs[1], raw=docs[1].raw + primitive), docs[2]), inventory)
        original = self.labeled_capture(changed, double(listing()), labels=labels, keys=pinned)
        observed, exported, anchor = original
        genuine = next(item for item in observed.opaque if item.native_id == "replayed-row")
        number = int(genuine.locator.rpartition(":")[2])
        self.assertIn(b"replayed-row", changed[1][1].raw.splitlines()[number-1])
        self.assertNotIn(b"replayed-row", changed[1][1].raw.splitlines()[number-2])
        with patch.object(StaticJLC, "extract", autospec=True, side_effect=StaticJLC.extract) as replay:
            truth = self.check(a, original)
        replay.assert_called_once()
        self.assertIs(replay.call_args.args[2], LOGICAL)
        self.assertEqual(replay.call_args.args[0].binding.pin_inventory_sha256, anchor.sources[-1].sha256)
        stripped = {"code": "incomplete_native_evidence", "side": "after", "native_id": "replayed-row"}
        self.assertEqual(truth["issues"], [stripped | {"locator": f"{pinned[1]}:{number}"}])

        # Everything pinned, including both captured reports and entire native
        # bytes, stays unchanged; only the supplied projection is modified.
        for altered in (replace(genuine, locator=f"{labels[1]}:999"),
                        replace(genuine, locator=f"{labels[1]}:{number-1}"),
                        replace(genuine, kind="ATTR"), replace(genuine, reason="unproven_component_generation")):
            with self.subTest(altered=altered):
                # A matching Opaque or Gap supplied by the same observation
                # is not independent proof.
                wrong = replace(observed, opaque=(altered,), gaps=tuple(
                    replace(gap, locator=altered.locator, reason=altered.reason)
                    if gap.locator == genuine.locator else gap for gap in observed.gaps))
                report = self.check(a, (wrong, exported, anchor))
                self.assertEqual((report["status"], report["issues"]), ("UNKNOWN", [stripped]))
                self.assertNotIn(labels[1], project.canonical(report))

    def test_diagnostic_role_is_parsed_and_is_not_a_property_of_the_transport_label(self):
        old = fixture("r1")
        keys = ("expected/project.eprj3", "expected/board.epcb2", "expected/page.esch2")
        labels = ("transport:/project", "transport:/absolute-looking board", "transport:/page")
        before = self.labeled_capture(old, double(listing()), labels=labels, keys=keys)
        view, docs, pins = fixture("r2", title="different domain transport")
        primitive = row("same-unsupported-kind", "reused-native-id", {}, 199).encode()
        # Identical transport strings in both controls. In the second position
        # we now really have a sheet with an actual diagnostic, not a board.
        contents = (view, (docs[0], replace(docs[2], raw=docs[2].raw + primitive), docs[1]), pins)
        right = self.labeled_capture(contents, double(listing()), labels=labels,
                                     keys=(keys[0], keys[2], keys[1]))
        wrong = self.labeled_capture(contents, double(listing()), labels=labels, keys=keys)
        candidates = [next(x for x in case[0].opaque if x.native_id == "reused-native-id")
                      for case in (right, wrong)]
        self.assertEqual(candidates[0], candidates[1])
        number = candidates[0].locator.rpartition(":")[2]
        stripped = {"code": "incomplete_native_evidence", "side": "after", "native_id": "reused-native-id"}
        self.assertEqual(self.check(before, right)["issues"], [stripped | {"locator": f"{keys[2]}:{number}"}])
        self.assertEqual(self.check(before, wrong)["issues"], [stripped])

    def test_replayed_diagnostic_cannot_cross_ambiguous_full_label_or_duplicate_dochead(self):
        old = fixture("r1")
        keys = ("proof/project.eprj3", "proof/board.epcb2", "proof/page.esch2")
        labels = ("/private/project", "/private/board", "/private/page")
        before = self.labeled_capture(old, double(listing()), labels=labels, keys=keys)
        view, docs, pins = fixture("r2", title="native ambiguity controls")
        primitive = row("future-unrecognized-primitive", "diag", {}, 199).encode()
        raw = docs[1].raw + primitive
        good = (view, (docs[0], replace(docs[1], raw=raw), docs[2]), pins)
        canonical = self.labeled_capture(good, double(listing()), labels=labels, keys=keys)
        genuine = next(item for item in canonical[0].opaque if item.native_id == "diag")
        number = genuine.locator.rpartition(":")[2]
        stripped = {"code": "incomplete_native_evidence", "side": "after", "native_id": "diag"}
        self.assertEqual(self.check(before, canonical)["issues"], [stripped | {"locator": f"{keys[1]}:{number}"}])
        ambiguous = self.labeled_capture(good, double(listing()),
                                         labels=(labels[0], labels[1], genuine.locator), keys=keys)
        self.assertEqual(self.check(before, ambiguous)["issues"], [stripped])

        # Legacy native logical reads still report the diagnostic with a
        # repeated identical DOCHEAD, but the display path cannot resolve its
        # unique document scope under the strict existing parser.
        repeated = (view, (docs[0], replace(docs[1], raw=raw.splitlines(keepends=True)[0] + raw), docs[2]), pins)
        hold = self.labeled_capture(repeated, double(listing()), labels=labels, keys=keys)
        self.assertTrue(any(item.native_id == "diag" for item in hold[0].opaque))
        self.assertEqual(self.check(before, hold)["issues"], [stripped])

    def test_success_sources_need_role_proof_and_only_ambiguous_document_loses_addresses(self):
        pinned = ("project/content.eprj3", "project/pcb.epcb2", "project/sch.esch2")
        labels = ("/private/role check/config", chr(92).join(("Q:", "private role check", "pcb")),
                  "/private/role check/page")
        a = self.labeled_capture(fixture("r1"), double(listing()), labels=labels, keys=pinned)
        current = fixture("r2", title="independent native title", assigned=SWAPPED)
        value = double(listing(primary={"01": "B", "1": "A"}))
        correct = self.check(a, self.labeled_capture(current, value, labels=labels, keys=pinned))
        normal = self.rows(correct)["01"]
        self.assertTrue(normal["after_source"]["pcb_component"]["locator"].startswith(pinned[1] + ":"))
        self.assertTrue(normal["after_source"]["schematic_component"]["locator"].startswith(pinned[2] + ":"))
        opposite = self.labeled_capture(current, value, labels=labels, keys=(pinned[0], pinned[2], pinned[1]))
        observed, docs, inventory = current
        head = docs[1].raw.splitlines(keepends=True)[0]
        duplicate = (observed, (docs[0], replace(docs[1], raw=head + docs[1].raw), docs[2]), inventory)
        repeated = self.labeled_capture(duplicate, value, labels=labels, keys=pinned)
        for changed, pcb_only in ((opposite, False), (repeated, True)):
            with self.subTest(pcb_only=pcb_only):
                self.assertEqual(changed[0].status, "READ")
                report = self.check(a, changed)
                self.assertEqual((report["status"], report["lineage"]), (correct["status"], correct["lineage"]))
                selected = self.rows(report, UID)["01"]
                for field in ("persistent_id", "status", "assignment_status", "kind", "before", "after"):
                    self.assertEqual(selected[field], normal[field])
                self.assertEqual(selected["before_source"], normal["before_source"])
                for path in ("pcb_component", "pad", "pcb_net"):
                    self.assertNotIn("locator", selected["after_source"][path])
                for path in ("schematic_component", "schematic_wire"):
                    if pcb_only:
                        self.assertEqual(selected["after_source"][path], normal["after_source"][path])
                    else:
                        self.assertNotIn("locator", selected["after_source"][path])
                for label in labels:
                    self.assertNotIn(json.dumps(label, ensure_ascii=False)[1:-1], project.canonical(report))

    def test_diagnostic_id_is_replayed_and_transport_labels_never_escape_nested_fields(self):
        pinned = ("project/start.eprj3", "project/actual-board.epcb2", "project/actual-sheet.esch2")
        labels = ("/private/endpoint holder/config", chr(92).join(("D:", "private endpoint holder", "board")),
                  "/private/endpoint holder/sheet")
        a = self.labeled_capture(fixture("r1"), double(listing()), labels=labels, keys=pinned)
        current = fixture("r2", title="verified different raw source")
        obs, docs, pins = current
        primitive = row("future-unrecognized-primitive", "short-actual-id", {}, 198).encode()
        known = (obs, (docs[0], replace(docs[1], raw=docs[1].raw + primitive), docs[2]), pins)
        b = self.labeled_capture(known, double(listing()), labels=labels, keys=pinned)
        captured, exported, anchor = b
        genuine = next(item for item in captured.opaque if item.native_id == "short-actual-id")
        number = genuine.locator.rpartition(":")[2]
        visible = {"code": "incomplete_native_evidence", "side": "after"}
        self.assertEqual(self.check(a, b)["issues"],
                         [visible | {"native_id": "short-actual-id", "locator": pinned[1] + ":" + number}])
        for spoof in (*labels, "unverified-but-short"):
            with self.subTest(spoof=spoof):
                altered = replace(captured, opaque=(replace(genuine, native_id=spoof),))
                report = self.check(a, (altered, exported, anchor))
                self.assertEqual((report["status"], report["issues"]), ("UNKNOWN", [visible]))
        # A real raw identifier can itself contain a protected label; only the
        # independently proven public line may be included.
        private_diag = row("future-unrecognized-primitive", labels[1], {}, 198).encode()
        protected = (obs, (docs[0], replace(docs[1], raw=docs[1].raw + private_diag), docs[2]), pins)
        held = self.labeled_capture(protected, double(listing()), labels=labels, keys=pinned)
        self.assertEqual(self.check(a, held)["issues"], [visible | {"locator": pinned[1] + ":" + number}])

        modified = fixture("r2", ref=labels[0], title="changed named facts",
                           assigned=(("01", labels[1], "A"), ("1", "e8", "B")))
        admitted = self.labeled_capture(modified, double(listing(ref=labels[0])), labels=labels, keys=pinned)
        report = self.check(a, admitted)
        self.assertEqual(report["lineage"], "VERIFIED_PARENT_PREVIEW")
        self.assertEqual(report["status"], "UNKNOWN")  # actual native pad-key change
        pad = self.rows(report)["01"]["after_source"]["pad"]
        self.assertTrue(pad["locator"].startswith(pinned[1] + ":"))
        self.assertNotIn("local_pad_id", pad)
        self.assertNotIn("native_id", pad)
        ref = next(row for row in report["display_changes"] if row["kind"] == "ref")
        ref_delta = next(row for row in report["export_delta"]["delta"]["reference_changes"] if row["object_id"] == UID)
        self.assertEqual((ref["before"], ref_delta["before"]), ("U01", "U01"))
        self.assertNotIn("after", ref)
        self.assertNotIn("after", ref_delta)
        output = project.canonical(report)
        for label in labels:
            self.assertNotIn(label, output)
            self.assertNotIn(json.dumps(label, ensure_ascii=False)[1:-1], output)

    def test_protected_relative_label_is_filtered_as_an_exact_native_json_field(self):
        private = "moved-board.epcb2"
        keys = ("public/project.eprj3", "public/independent-board.epcb2", "public/page.esch2")
        labels = ("transport.project.eprj3", private, "transport.page.esch2")
        base = self.labeled_capture(fixture("r1"), double(listing()), labels=labels, keys=keys)
        protected = (
            private,
            json.dumps({"kind": [private]}, ensure_ascii=True),
            json.dumps(json.dumps({"nested": {private: "bounded"}}, ensure_ascii=True)),
            '{"local":"' + private + '","local":"not-the-original-token"}',
        )
        normal = ("short-local", "prefix-" + private + "-suffix", json.dumps(["prefix-" + private + "-suffix"]))
        for item, hidden in (*((item, True) for item in protected), *((item, False) for item in normal)):
            with self.subTest(value=item, hidden=hidden):
                current = fixture("r2", assigned=(("01", item, "A"), ("1", "e8", "B")),
                                  title="independently changed page label")
                captured = self.labeled_capture(current, double(listing()), labels=labels, keys=keys)
                trace = next(row for row in captured[0].records if row.kind == "PAD_NET"
                             and json.loads(row.native_id)[-1] == item)
                line = int(trace.locator.rpartition(":")[2])
                anchored = next(a for a in captured[0].related if a.location == private)
                parsed = json.loads(anchored.raw.splitlines()[line-1].split(b"||", 1)[0])
                self.assertEqual(json.loads(parsed["id"])[-1], item)
                report = self.check(base, captured)
                result = self.rows(report)["01"]
                self.assertEqual((report["lineage"], result["status"], result["assignment_status"]),
                                 ("VERIFIED_PARENT_PREVIEW", "UNKNOWN", "MATCH"))
                pad = result["after_source"]["pad"]
                self.assertEqual(pad["locator"], f"{keys[1]}:{line}")
                if hidden:
                    self.assertNotIn("local_pad_id", pad)
                    self.assertNotIn("native_id", pad)
                    self.assertNotIn(private, project.canonical(report))
                else:
                    self.assertEqual(pad["local_pad_id"], item)
                    self.assertEqual(json.loads(pad["native_id"])[-1], item)

    def test_json_wrapping_is_bounded_without_removing_approved_or_other_domain_short_ids(self):
        leaf = "复查来源.epcb2"
        keys = ("public/project.eprj3", "public/capture-key.epcb2", "public/page.esch2")

        def pair(label, public_key, value):
            labels = ("transport-entry.eprj3", label, "transport-page.esch2")
            admitted = (keys[0], public_key, keys[2])
            a = self.labeled_capture(fixture("r1"), double(listing()), labels=labels, keys=admitted)
            b = self.labeled_capture(fixture("r2", title="independent display",
                                             assigned=(("01", value, "A"), ("1", "e8", "B"))),
                                     double(listing()), labels=labels, keys=admitted)
            source = next(row for row in b[0].records if row.kind == "PAD_NET"
                          and json.loads(row.native_id)[-1] == value)
            reported = self.rows(self.check(a, b))["01"]
            self.assertEqual((reported["status"], reported["assignment_status"]), ("UNKNOWN", "MATCH"))
            pad = reported["after_source"]["pad"]
            self.assertEqual(pad["locator"], f"{public_key}:{source.locator.rpartition(':')[2]}")
            return pad

        unicode_wrapper = json.dumps({"key": leaf}, ensure_ascii=True)
        self.assertNotIn(leaf, unicode_wrapper)
        pads = (pair(leaf, keys[1], unicode_wrapper),
                pair(leaf, keys[1], "[" * 36 + json.dumps(leaf) + "]" * 36),
                pair("7", keys[1], json.dumps({"pin": "7"})),
                pair(leaf, keys[1], json.dumps([0] * 4200 + [leaf])))
        for pad in pads:
            self.assertNotIn("local_pad_id", pad)
            self.assertNotIn("native_id", pad)

        # A name in a different namespace or a token of a different type is
        # not the actual secret: never split its basename or coerce a number.
        for captured, published, value in (
                ("/private/" + leaf, keys[1], leaf),
                (leaf, leaf, leaf),
                ("subdir/" + leaf, keys[1], "known-prefix-subdir/" + leaf + "-other-id"),
                ("7", keys[1], json.dumps({"pin": 7})),
        ):
            with self.subTest(captured=captured, value=value):
                pad = pair(captured, published, value)
                self.assertEqual(pad["local_pad_id"], value)
                self.assertEqual(json.loads(pad["native_id"])[-1], value)

    def test_replayed_diagnostic_can_have_public_line_without_wrapped_transport_id(self):
        hidden = "x"
        labels = ("transport-entry.eprj3", hidden, "transport-page.esch2")
        keys = ("known/folder.eprj3", "known/native.epcb2", "known/sheet.esch2")
        a = self.labeled_capture(fixture("r1"), double(listing()), labels=labels, keys=keys)
        observed, docs, inventory = fixture("r2", title="another independent capture")
        for raw_id, allowed in ((json.dumps({"nested": json.dumps([hidden])}), False), ("extend-x-v2", True)):
            piece = row("future-unknown-primitive", raw_id, {}, 200).encode()
            packet = (observed, (docs[0], replace(docs[1], raw=docs[1].raw + piece), docs[2]), inventory)
            b = self.labeled_capture(packet, double(listing()), labels=labels, keys=keys)
            real = next(entry for entry in b[0].opaque if entry.native_id == raw_id)
            number = real.locator.rpartition(":")[2]
            redirected = self.check(a, b)
            self.assertEqual(redirected["status"], "UNKNOWN")
            truth = {"code": "incomplete_native_evidence", "side": "after", "locator": keys[1] + ":" + number}
            if allowed:
                truth["native_id"] = raw_id
            self.assertEqual(redirected["issues"], [truth])
