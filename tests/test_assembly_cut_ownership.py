"""Assembly ownership and zero-overlap controls on synthetic archive bytes."""
from dataclasses import replace
from decimal import Decimal
import json
from unittest import TestCase

from forgepcb import assembly_cut as cut
from test_assembly_cut import digest, fixture, pnp, pnp_row, stamp, wire


def _row(head, body):
    return wire(head) + b"||" + wire(body) + b"|\n"


def _rebind(args, mutate, *, schematic=False):
    held, reg, kw = args
    uid = held.requested.page if schematic else held.requested.pcb
    doc, = (item for item in reg.inventory.documents if item.uid == uid)
    before = kw["files"][doc.path]
    built = []
    for raw in before.splitlines(keepends=True):
        header, body = raw.rstrip(b"\r\n").removesuffix(b"|").split(b"||", 1)
        built.append(mutate(json.loads(header), json.loads(body), raw))
    after = b"".join(built)
    assert after != before
    files = {**kw["files"], doc.path: after}
    documents = tuple(replace(item, sha256=digest(after)) if item.path == doc.path
                      else item for item in reg.inventory.documents)
    pins = tuple(stamp(name, value) for name, value in sorted(files.items()))
    snapshot = digest(wire([(p.name, p.size, p.sha256) for p in pins]))
    return (replace(held, saved_members=pins, board_snapshot_sha256=snapshot,
                    workbook_snapshot_sha256=snapshot),
            replace(reg, inventory=replace(reg.inventory, documents=documents)),
            {**kw, "files": files})


def _edit(kind, key, fields):
    def mutate(head, body, raw):
        return _row(head, {**body, **fields}) if (head["type"], head["id"]) == (kind, key) else raw
    return mutate


def _marker(*markers, owner="r42-local", after="ref-text"):
    def mutate(head, body, raw):
        if head["id"] != after:
            return raw
        return raw + b"".join(
            _row(dict(type="ATTR", id=f"owner-marker-{i}", ticket=20+i),
                 dict(parentId=owner, key=key, value=value, **metadata))
            for i, (key, value, metadata) in enumerate(markers))
    return mutate


def _run(args):
    held, reg, kw = args
    return cut.review_assembly_cut(held, reg, **kw)


def _measurable(group=None):
    row = list(pnp_row(face="B", angle=270))
    row[5:7] = ["1.271mm", "-2.540mm"]
    return fixture(group=group, pnp_file=pnp(tuple(row)))


class AssemblyOwnershipTests(TestCase):
    def test_original_ownership_counterexamples_no_longer_attribute_ref(self):
        base = _measurable()
        result = _run(base)
        witness, = result["placement"]["coordinate_conflicts"]
        self.assertEqual((witness["ref"], witness["saved_line"], witness["placement_row"]),
                         ("R42", 6, 2))
        self.assertEqual(list(map(Decimal, witness["delta_mm"])), [Decimal("0.001"), Decimal(0)])
        cases = (
            ("designator wrong kind", _edit("ATTR", "ref-text", {"docType": "SCH_PAGE"})),
            ("designator foreign line group", _edit("ATTR", "ref-text", {"lineGroup": "other"})),
            ("component wrong kind", _edit("COMPONENT", "r42-local", {"docType": "SCH_PAGE"})),
            ("component foreign line group", _edit("COMPONENT", "r42-local", {"lineGroup": "other"})),
            ("component alternate group id", _edit("COMPONENT", "r42-local", {"groupID": 91})),
            ("external unresolved group", _marker(("Group ID", 91, {}))),
            ("external reuse", _marker(("Reuse Block", "other", {}))),
            ("external clear group in foreign partition", _marker(("Group ID", 0, {"partitionId": "other"}))),
        )
        for label, edit in cases:
            with self.subTest(label=label):
                with self.assertRaisesRegex(cut.CutMismatch, "designator attribution not local|not a direct supported instance"):
                    _run(_rebind(base, edit))

    def test_group_annotation_and_clear_local_markers_preserve_narrow_result(self):
        base = _measurable({"groupName": "annotation-only"})
        result = _run(base)
        self.assertEqual(result["placement"]["annotated_groups"],
                         [{"ref": "R42", "group_id": "1", "saved_group_line": 8}])
        controls = (_marker(("Group ID", 0, {}), ("Reuse Block", "", {}), after="1"),
                    _marker(("Group ID", 99, {"lineGroup": "other"}), owner="unrelated", after="1"),
                    _edit("COMPONENT", "r42-local", {"attrs": {
                        "Unique ID": "synthetic-uid-42", "Symbol": "unrelated"}}))
        for edit in controls:
            with self.subTest(edit=edit):
                # Each raw document change legitimately changes the bound digest.
                changed = _run(_rebind(base, edit))
                self.assertNotEqual(changed["saved_snapshot_sha256"], result["saved_snapshot_sha256"])
                self.assertEqual({k:v for k,v in changed.items() if k != "saved_snapshot_sha256"},
                                 {k:v for k,v in result.items() if k != "saved_snapshot_sha256"})
        with self.assertRaisesRegex(cut.CutMismatch, "direct supported"):
            _run(_rebind(base, _marker(("Group ID", 0, {}), ("Group ID", 0, {}))))

    def test_no_pnp_overlap_is_not_a_measured_zero(self):
        v = _run(fixture(pnp_file=pnp(pnp_row(ref="R99"))))
        placement = v["placement"]
        self.assertEqual(v["coverage"]["designator_coverage"], "DIFFERENT")
        self.assertEqual(v["coverage"]["coverage"]["pnp_vs_pcb"],
                         {"missing_when_compared": ["R42"], "unexpected_when_compared": ["R99"]})
        self.assertEqual(placement["compared_refs"], 0)
        self.assertEqual(placement["missing_workbook_refs"], ["R42"])
        self.assertEqual(placement["extra_workbook_refs"], ["R99"])
        self.assertEqual(placement["coordinate_conflicts"], [])
        self.assertIsNone(placement["max_ref_residual_mm"])
        paired = _run(fixture())
        self.assertEqual(paired["coverage"]["designator_coverage"], "MATCH")
        self.assertEqual(paired["placement"]["compared_refs"], 1)
        self.assertEqual(Decimal(paired["placement"]["max_ref_residual_mm"]), 0)
