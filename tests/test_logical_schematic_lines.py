"""Native lines are sourced, versioned page members, not electrical endpoints."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb import adapters, emit, identity_history, identity_preview, jlc_adapter as jlc, project, sch_scope


PROJECT = "synthetic-two-page"
FILES = ("board.epcb2", "one.esch2", "two.esch2")
PINS = [
    {"native_id": "UID-A", "package": "P", "pins": ["01"]},
    {"native_id": "UID-B", "package": "P", "pins": ["1"]},
]
FRAME = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
NATIVE_PARTS = (("J13", "UID-A", "part-A", "01", "red"), ("J21", "UID-B", "part-B", "1", "green"))


def row(kind, row_id=None, ticket=0, **body):
    header = {"type": kind, "ticket": ticket}
    if row_id is not None:
        header["id"] = json.dumps(row_id) if type(row_id) is list else row_id
    value = json.dumps(body)
    return json.dumps(header) + "||" + value + "|\n"


def deleted(kind, key, ticket):
    return json.dumps({"type": kind, "id": key, "ticket": ticket}) + "|||\n"


def attr(owner, field, value):
    return row("ATTR", owner + "-" + field, 5, parentId=owner, key=field, value=value)


def segment(key="segment", owner="wire-one", ticket=12, **overrides):
    return row("LINE", key, ticket, **({"lineGroup": owner, "startX": 10.5, "startY": 20,
                                      "endX": 30, "endY": 20} | overrides))


class SchematicLineEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def specimen(self, label, revision="r1", *, moved=False, lines=True, same_wire=False,
                 edit=lambda pages: None, encoding="utf-8"):
        folder = self.base / label
        folder.mkdir()
        boards = row("DOCHEAD", docType="PCB", uuid="board", client="fixture")
        pages, landings, circuit = {}, {}, {"parts": {}}
        for i, page in enumerate(("one", "two")):
            net = NATIVE_PARTS[i][-1]
            wire = "wire-one" if same_wire else "wire-" + page
            pages[page] = (row("DOCHEAD", docType="SCH_PAGE", uuid=page, client="fixture")
                           + row("WIRE", wire, 4, zIndex=1) + attr(wire, "NET", net))
            if lines:
                pages[page] += segment(owner=wire)
            landings[page] = []
            boards += row("NET", ["NET", net], 7, retLine=True)
        for i, (ref, uid, key, pin, net) in enumerate(NATIVE_PARTS):
            page = "two" if i or moved else "one"
            if moved and not i:
                ref = "J99"
            props = attr(key, "Unique ID", uid) + attr(key, "Footprint", "P") + attr(key, "Designator", ref)
            part = row("COMPONENT", key, 3, attrs={}, x=1, y=2) + props
            pages[page] += part
            boards += row("COMPONENT", key, 3, attrs={"Unique ID": uid}, x=1, y=2, angle=0, layerId=1) + props
            boards += row("PAD_NET", ["PAD_NET", key, pin, "pad-" + pin], 6, padNet=net)
            landings[page].append(emit.Binding(ref, uid, "channel-" + uid))
            circuit["parts"][ref] = {"sheet": page, "pins": {pin: net}, "object_id": uid}
        edit(pages)
        authored = {
            "root.eprj3": json.dumps(dict(name=PROJECT, format="folder",
                                         profile=dict(pcbs={"board": {}}, sheets={k: {} for k in pages}))).encode(),
            "board.epcb2": boards.encode(),
            **{k + ".esch2": text.encode(encoding) for k, text in pages.items()},
        }
        for name, raw in authored.items():
            (folder / name).write_bytes(raw)
        inventory = self.base / (label + "-trusted-pins")
        inventory.write_text(json.dumps(dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT,
                                             revision=revision, components=PINS)), encoding="utf-8")
        binding = jlc.Binding(
            PROJECT, revision, "4.1.128",
            tuple((str(folder / name), sha256(raw).hexdigest()) for name, raw in authored.items()),
            FRAME, sha256(inventory.read_bytes()).hexdigest())
        plan = emit.Plan(tuple(emit.Page(k, tuple(v), k + ".esch2") for k, v in landings.items()), {}, None, None)
        return folder, inventory, binding, authored, plan, circuit

    def read(self, case, *, binding=None, scope=jlc.LOGICAL):
        folder, inventory, source, authored, _, _ = case
        obs = jlc.read_paths(folder / "root.eprj3", tuple(folder / f for f in FILES), scope,
                             binding=binding or source, project_id=PROJECT, revision=source.revision,
                             pin_inventory_path=inventory)
        self.assertEqual({name: (folder / name).read_bytes() for name in authored}, authored)
        self.assertEqual(project.snapshot(folder), {name: sha256(raw).hexdigest() for name, raw in authored.items()})
        return obs

    def test_public_page_gate_then_real_identity_preview_for_two_bound_revisions(self):
        before = self.specimen("before")
        after = self.specimen("after", "r2", moved=True)
        views = []
        for case in (before, after):
            folder, _, _, _, plan, circuit = case
            admitted = sch_scope.admitted_plan(folder, circuit, plan)
            self.assertEqual(admitted.pages, plan.pages)
            view = self.read(case)
            self.assertEqual((view.status, view.gaps, view.opaque), ("READ", (), ()))
            records = [r for r in view.records if r.kind == "LINE"]
            self.assertEqual(len(records), 2)
            self.assertEqual({Path(r.locator.rsplit(":", 1)[0]).name for r in records}, {"one.esch2", "two.esch2"})
            views.append(view)
        old, new = views
        self.assertEqual([c.ref for c in old.logical.components], ["J13", "J21"])
        self.assertEqual([c.ref for c in new.logical.components], ["J99", "J21"])
        history = identity_history.History.bootstrap(identity_history.Revision("r1", 1, None, old.logical))
        head = history.head
        serial = history.dumps()
        candidate = identity_history.Revision("r2", 2, head, new.logical)
        result = identity_preview.preview(old, new, history=history, expected_parent=head, candidate=candidate)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual([(r["before"], r["after"]) for r in result["page_moves"]], [("one", "two")])
        self.assertEqual((len(result["mappings"]), result["write_authorized"], result["ledger_written"]),
                         (2, False, False))
        self.assertEqual(history.dumps(), serial)

    def test_same_native_wire_and_line_keys_across_documents_do_not_cross_bind(self):
        compared = self.read(self.specimen("utf16", same_wire=True, encoding="utf-16"))
        self.assertEqual(compared.status, "READ")
        self.assertEqual(sorted(compared.logical.nets.values()), ["green", "red"])
        self.assertEqual({p.native_id: tuple(p.pins) for p in compared.logical.components},
                         {"UID-A": ("01",), "UID-B": ("1",)})
        self.assertEqual([(r.native_id, r.ticket) for r in compared.records if r.kind == "LINE"],
                         [("segment", 12), ("segment", 12)])
        # The named owner really exists, but only in a *different* document.
        mixed = self.specimen("cross-page", edit=lambda pages: pages.update(
            one=pages["one"].replace(segment(), segment(owner="wire-two"))))
        obs = self.read(mixed)
        self.assertEqual(obs.status, "UNKNOWN")
        self.assertIn("unproven_schematic_line_owner", {g.reason for g in obs.gaps})
        self.assertTrue(all("one.esch2" in g.locator for g in obs.gaps))

    def test_missing_pair_and_unsupported_or_nonfinite_rows_never_make_a_logical_projection(self):
        for tag, update, reason in (
            ("missing-wire", lambda t: t.replace(row("WIRE", "wire-one", 4, zIndex=1), ""),
             "unproven_schematic_line_owner"),
            ("missing-required-owner", lambda t: t.replace(segment(), row("LINE", "segment", 12, startX=1)),
             "unproven_schematic_line_owner"),
            ("partial-members", lambda t: t + row("WIRE", "unused-wire", 6, zIndex=1) + attr("unused-wire", "NET", "extra"),
             "unproven_schematic_wire_members"),
            ("foreign-domain", lambda t: t.replace(segment(), segment(docType="PCB")), "invalid_schematic_line_scope"),
            ("explicit-parent", lambda t: t.replace(segment(), segment(parentId="part-A")), "invalid_schematic_line_scope"),
            ("nonfinite", lambda t: t.replace('"startX": 10.5', '"startX": 1e99999'), "invalid_schematic_line_scope"),
            ("boolean", lambda t: t.replace(segment(), segment(endX=True)), "invalid_schematic_line_scope"),
            ("missing-end", lambda t: t.replace(', "endX": 30', ""), "invalid_schematic_line_scope"),
            ("unknown-primitive", lambda t: t + row("UNSUPPORTED_GRAPHIC", "opaque", 15, value=1), "unsupported_primitive"),
        ):
            with self.subTest(case=tag):
                case = self.specimen(tag, edit=lambda pages: pages.update(one=update(pages["one"])))
                obs = self.read(case)
                self.assertEqual(obs.status, "UNKNOWN")
                self.assertIsNone(obs.logical)
                self.assertIn(reason, {gap.reason for gap in obs.gaps})

    def test_lifecycle_original_changes_not_page_order_determine_current_owner(self):
        def case(tag, added, reason):
            obs = self.read(self.specimen(tag, edit=lambda pages: pages.update(one=pages["one"] + added)))
            self.assertEqual(obs.status, "UNKNOWN")
            self.assertIsNone(obs.logical)
            self.assertIn(reason, {g.reason for g in obs.gaps})

        case("wire-rebuilt", deleted("WIRE", "wire-one", 25) + row("WIRE", "wire-one", 26, zIndex=1),
             "unproven_schematic_line_or_wire_generation")
        # A new LINE with a bigger ticket is not an independent generation binding.
        case("both-rebuilt", deleted("WIRE", "wire-one", 25) + row("WIRE", "wire-one", 26, zIndex=1)
             + segment(ticket=27), "unproven_schematic_line_or_wire_generation")
        case("line-rebuilt", deleted("LINE", "segment", 25) + segment(ticket=26),
             "unproven_schematic_line_or_wire_generation")
        case("same-key-collision", row("WIRE", "segment", 25, zIndex=1), "ambiguous_schematic_line_or_wire")
        case("duplicate-ticket", segment(), "ambiguous_schematic_line_or_wire")
        case("only-one-member-deleted", deleted("LINE", "segment", 25), "unproven_schematic_wire_members")

        def reorder(pages):
            text = pages["one"].splitlines(keepends=True)
            pages["one"] = (text[0] + segment(ticket=25, endX=-30.75) + row("WIRE", "wire-one", 26, zIndex=9)
                            + "".join(reversed(text[1:])))
        obs = self.read(self.specimen("continuous-update", edit=reorder))
        self.assertEqual(obs.status, "READ")
        self.assertEqual(sorted(r.ticket for r in obs.records if r.kind == "LINE"), [12, 25])
        unchanged = self.read(self.specimen("prior-static"))
        self.assertEqual(obs.logical, unchanged.logical)  # LINE coordinates are not logical endpoints.

    def test_legacy_no_line_and_other_scope_and_stale_pins_unchanged(self):
        legacy = self.specimen("legacy", lines=False)
        self.assertEqual(self.read(legacy).status, "READ")
        with self.assertRaisesRegex(ValueError, "WIRE 在本页没有 LINE 成员"):
            sch_scope.admitted_plan(legacy[0], legacy[-1], legacy[-2])
        current = self.specimen("current", "r2")
        wrong = replace(current[2], pin_inventory_sha256=legacy[2].pin_inventory_sha256)
        self.assertEqual(self.read(current, binding=wrong).status, "UNKNOWN")
        stale = replace(current[2], hashes=((current[2].hashes[0][0], "0"*64), *current[2].hashes[1:]))
        observed = self.read(current, binding=stale)
        self.assertEqual(observed.status, "STALE")
        self.assertIsNone(observed.logical)
        other_scope = self.read(current, scope=jlc.GEOMETRY)
        self.assertIn("unsupported_primitive", {g.reason for g in other_scope.gaps})
        self.assertTrue(any(item.kind == "LINE" for item in other_scope.opaque))


if __name__ == "__main__":
    unittest.main()
