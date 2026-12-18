"""Synthesize native bytes and an independently frozen pin inventory."""

from dataclasses import asdict, replace
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import adapters, jlc_adapter as jlc, pin_gap_evidence as evidence
from forgepcb.original_index import OriginalBinding, OriginalGrant


PROJECT, REVISION = "公开合成工程", "saved-17"
ENTRY, PCB, SCH, INVENTORY = (
    "工程入口: 配置", "工件#/交接区: 真实板 文件:byte", "板样.epcb2", "清单#/独立:inventory")
BOARD_ID, SHEET_ID = "pcb-doc", "schematic-doc"
A, B = "stable-A", "stable-B"
KEY_A, KEY_B, PKG = "component-A", "component-B", "PKG-2-role"
TARGET = evidence.Target((), A, BOARD_ID, KEY_A, PKG, "1")
FRAME = adapters.Frame((0, 0), (1, 0), (0, 1), "front")

# Expected physical labels are manually declared, not extracted from the board.
DECLARED = [{"native_id": B, "package": PKG, "pins": ["1", "01"]},
            {"native_id": A, "package": PKG, "pins": ["01", "1"]}]


def encode(obj):
    return json.dumps(obj, ensure_ascii=False)


def row(kind, key, ticket, body):
    h = {"type": kind}
    if key is not None:
        h |= {"id": encode(key) if type(key) is list else key, "ticket": ticket}
    return encode(h) + "||" + ("" if body is None else encode(body)) + "|"


def doc(kind, uid):
    return row("DOCHEAD", None, None, dict(docType=kind, uuid=uid, client="native-client"))


def attr(parent, suffix, key, value):
    return row("ATTR", parent + "/" + suffix, 4, dict(parentId=parent, key=key, value=value))


def pad(parent, number, n=5):
    return row("PAD_NET", ["PAD_NET", parent, number, "p-" + number], n, dict(padNet="power"))


def golden_inventory(rows=DECLARED, revision=REVISION, location=INVENTORY):
    return jlc.artifact(encode(dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT,
                                    revision=revision, components=rows)).encode(), location=location)


def fixture(*, a=("01",), b=("01", "1"), pcb_changes=None, sch_changes=None, encoding="utf-8-sig"):
    pcb_rows = [
        doc("PCB", BOARD_ID),
        row("COMPONENT", KEY_A, 2, dict(x=11, y=22, attrs={"Unique ID": A})),
        row("COMPONENT", KEY_B, 2, dict(x=31, y=41, attrs={"Unique ID": B})),
        attr(KEY_A, "ref", "Designator", "P11"),
        attr(KEY_A, "pkg", "Footprint", PKG),
        attr(KEY_B, "ref", "Designator", "P12"),
        attr(KEY_B, "pkg", "Footprint", PKG),
        row("NET", ["NET", "power"], 5, dict(retLine=True)),
        *(pad(KEY_A, p) for p in a),
        *(pad(KEY_B, p) for p in b),
    ]
    # The SCH row literally has the same native key as the target PCB row, and
    # its label looks more like a PCB pathname than the genuine PCB label.
    sch_rows = [
        doc("SCH_PAGE", SHEET_ID),
        row("COMPONENT", KEY_A, 2, dict(x=1, y=2, attrs={"Unique ID": A})),
        row("COMPONENT", "schematic-only-B", 2, dict(x=3, y=4)),
        attr(KEY_A, "uid", "Unique ID", A),
        attr(KEY_A, "ref", "Designator", "P11"),
        attr(KEY_A, "pkg", "Footprint", PKG),
        attr("schematic-only-B", "uid", "Unique ID", B),
        attr("schematic-only-B", "ref", "Designator", "P12"),
        attr("schematic-only-B", "pkg", "Footprint", PKG),
        row("WIRE", "wire-key", 10, dict(zIndex=4)),
        attr("wire-key", "net", "NET", "power"),
    ]
    if pcb_changes:
        pcb_changes(pcb_rows)
    if sch_changes:
        sch_changes(sch_rows)
    native = {ENTRY: jlc.artifact(encode(dict(format="folder", profile=dict(
        pcbs={BOARD_ID: {"path": "never-authorized.epcb2"}},
        sheets={SHEET_ID: {"path": "never-authorized.esch2"}}))).encode(), location=ENTRY)}
    for label, rows in ((PCB, pcb_rows), (SCH, sch_rows)):
        native[label] = jlc.artifact(("\r\n".join(rows) + "\r\n").encode(encoding), location=label)
    return native


def plan(native, inventory, revision=REVISION):
    return jlc.Binding(PROJECT, revision, "4.1.128",
                       tuple((label, item.sha256) for label, item in native.items()), FRAME,
                       pin_inventory_sha256=inventory.sha256)


def scope(native, inventory, revision=REVISION):
    return tuple(evidence.WholeArtifactGrant(OriginalBinding(PROJECT, revision, loc, src.sha256))
                 for loc, src in (native | {INVENTORY: inventory}).items())


class RecordingLoader:
    def __init__(self, artifacts):
        self.artifacts = artifacts
        self.calls = []

    def __call__(self, ref):
        self.calls.append(ref)
        return self.artifacts[ref.artifact_id]


class PinGapEvidenceTests(unittest.TestCase):
    def run_case(self, native=None, inventory=None, target=TARGET, *, binding=None,
                 authorization=None, **kwargs):
        native, inventory = native or fixture(), inventory or golden_inventory()
        loader = RecordingLoader(native | {INVENTORY: inventory})
        options = dict(binding=binding or plan(native, inventory), entry_id=ENTRY,
                       inventory_id=INVENTORY, read_artifact=loader,
                       authorization=scope(native, inventory) if authorization is None else authorization)
        result = evidence.inspect(target, **(options | kwargs))
        return result, loader

    def assert_no_sources(self, report):
        self.assertIsNone(report.host)
        self.assertIsNone(report.expected)
        self.assertIsNone(report.subject)

    def test_actual_missing_A_and_present_B_same_board_and_inventory(self):
        native = fixture()
        expected_inventory = golden_inventory()
        binding = plan(native, expected_inventory)
        upstream = adapters.read(jlc.StaticJLC(binding, (native[PCB], native[SCH]), expected_inventory),
                                 native[ENTRY], jlc.LOGICAL, project_id=PROJECT, revision=REVISION)
        self.assertEqual(upstream.status, "UNKNOWN")
        self.assertIn(adapters.Gap("missing_native_pin", f"{PCB}:2", "1"), upstream.gaps)
        self.assertIn(adapters.Gap("missing_native_pin", f"{INVENTORY}#/components/1/pins", "1"),
                      upstream.gaps)
        original_extract = jlc.StaticJLC.extract
        with patch.object(jlc.StaticJLC, "extract", autospec=True, side_effect=original_extract) as called, \
                patch.object(Path, "open", side_effect=AssertionError("no directory or paths opened")):
            report, loader = self.run_case(native, expected_inventory, binding=binding)
        called.assert_called_once()
        self.assertIs(called.call_args.args[2], jlc.LOGICAL)
        self.assertEqual(called.call_args.kwargs, {"action": "read"})
        self.assertEqual(report.status, "MISSING")
        self.assertEqual(report.subject, TARGET)
        self.assertEqual(report.host, evidence.Host(OriginalBinding(PROJECT, REVISION, PCB, native[PCB].sha256),
                                                    "PCB", BOARD_ID, KEY_A, 2, 2, "native-client"))
        self.assertEqual(report.expected, evidence.InventoryItem(
            OriginalBinding(PROJECT, REVISION, INVENTORY, expected_inventory.sha256),
            "/components/1/pins/1"))
        self.assertEqual({ref.artifact_id for ref in loader.calls}, {ENTRY, PCB, SCH, INVENTORY})
        self.assertNotIn("raw", json.dumps(asdict(report)))
        self.assertNotIn("offset", json.dumps(asdict(report)))
        self.assertNotIn("authorization", json.dumps(asdict(report)))

        present, _ = self.run_case(native, expected_inventory,
                                   replace(TARGET, component_id=B, native_key=KEY_B))
        self.assertEqual((present.status, present.reason), ("NOT_MISSING", "pin_present"))
        self.assert_no_sources(present)
        swapped_request, _ = self.run_case(native, expected_inventory, replace(TARGET, native_key=KEY_B))
        self.assertEqual((swapped_request.status, swapped_request.reason), ("UNKNOWN", "host_unproven"))
        self.assert_no_sources(swapped_request)

    def test_two_missing_same_literal_pin_are_bound_only_to_their_own_pair(self):
        native = fixture(b=("01",))
        first, _ = self.run_case(native)
        other = replace(TARGET, component_id=B, native_key=KEY_B)
        second, _ = self.run_case(native, target=other)
        swapped, _ = self.run_case(native, target=replace(other, native_key=KEY_A))
        self.assertEqual((first.host.line, first.expected.pointer), (2, "/components/1/pins/1"))
        self.assertEqual((second.host.line, second.expected.pointer), (3, "/components/0/pins/0"))
        self.assertEqual(swapped.status, "UNKNOWN")
        self.assert_no_sources(swapped)
        other_subject, _ = self.run_case(native, target=replace(other, component_id="P12"))
        self.assertEqual(other_subject.status, "UNKNOWN")  # no ref-based matching

    def test_exact_01_and_1_with_actual_utf16_bom_and_reordered_inventory(self):
        native = fixture(a=("1",), encoding="utf-16")
        # Reorder complete independent inventory and its pins, not the observed results.
        independent = golden_inventory([{"native_id": A, "package": PKG, "pins": ["1", "01"]}, DECLARED[0]])
        false, _ = self.run_case(native, independent)
        true, _ = self.run_case(native, independent, target=replace(TARGET, pin="01"))
        self.assertEqual(false.status, "NOT_MISSING")
        self.assertEqual((true.status, true.host.line, true.expected.pointer),
                         ("MISSING", 2, "/components/0/pins/1"))
        with self.assertRaises(ValueError):
            replace(TARGET, pin=1)

    def test_domain_package_instance_and_actual_current_component_are_required(self):
        for target, reason in (
            (replace(TARGET, document_id=SHEET_ID), "pcb_document_mismatch"),
            (replace(TARGET, native_key="schematic-only-B"), "host_unproven"),
            (replace(TARGET, package="other-package"), "host_unproven"),
            (replace(TARGET, instance=("ambiguous-hierarchy",)), "unsupported_instance_or_subject"),
        ):
            with self.subTest(reason=reason):
                report, loader = self.run_case(target=target)
                self.assertEqual((report.status, report.reason), ("UNKNOWN", reason))
                self.assert_no_sources(report)
                if target.instance:
                    self.assertEqual(loader.calls, [])
        duplicate = fixture(pcb_changes=lambda rows: rows.insert(2, doc("PCB", BOARD_ID)))
        held, _ = self.run_case(duplicate)
        self.assertEqual((held.status, held.reason), ("UNKNOWN", "ambiguous_document_scope"))
        self.assert_no_sources(held)
        # Renaming schematic bytes to the authorized board label changes no
        # document kind. Pins and names are not a substitute for a PCB DOCHEAD.
        native = fixture()
        bogus = native | {PCB: jlc.artifact(native[SCH].raw, location=PCB)}
        held, _ = self.run_case(bogus)
        self.assertEqual(held.status, "UNKNOWN")
        self.assert_no_sources(held)

    def test_native_lifecycle_and_unsupported_material_never_promote_host(self):
        # Same-type ordinary revision becomes the actual host line, even if
        # physically placed at the end of the saved file.
        def edited(rows):
            rows.append(row("COMPONENT", KEY_A, 20, dict(x=90, y=10, attrs={"Unique ID": A})))

        changed = fixture(pcb_changes=edited)
        replay, _ = self.run_case(changed)
        self.assertEqual((replay.status, replay.host.line, replay.host.ticket), ("MISSING", 12, 20))
        for mutation in (
            lambda rows: rows.append(row("COMPONENT", KEY_A, 2, dict(attrs={"Unique ID": B}))),
            lambda rows: rows.extend([row("COMPONENT", KEY_A, 17, None),
                                      row("COMPONENT", KEY_A, 20, dict(attrs={"Unique ID": A}))]),
            lambda rows: rows.append(row("NOT_A_SUPPORTED_TYPE", "unknown", 13, {})),
        ):
            report, _ = self.run_case(fixture(pcb_changes=mutation))
            self.assertEqual(report.status, "UNKNOWN")
            self.assert_no_sources(report)

    def test_same_class_pin_tombstone_is_missing_but_all_pads_unknown(self):
        tomb = row("PAD_NET", ["PAD_NET", KEY_A, "1", "p-1"], 90, None)
        native = fixture(a=("01", "1"), pcb_changes=lambda rows: rows.append(tomb))
        result, _ = self.run_case(native)
        self.assertEqual(result.status, "MISSING")
        self.assertEqual((result.host.line, result.expected.pointer), (2, "/components/1/pins/1"))
        # Stock StaticJLC cannot bind a component with no surviving PAD_NET at
        # all. This service must not promote that gap to a supported host.
        all_missing, _ = self.run_case(fixture(a=()))
        self.assertEqual((all_missing.status, all_missing.reason), ("UNKNOWN", "static_jlc_unresolved"))
        self.assert_no_sources(all_missing)

    def test_inventory_must_be_independent_complete_exact_and_current(self):
        native, original = fixture(), golden_inventory()
        selected = {"native_id": A, "package": PKG, "pins": ["01"]}
        alternatives = (golden_inventory([DECLARED[0], selected]),
                        golden_inventory(revision="old"), golden_inventory([DECLARED[1], DECLARED[1]]),
                        golden_inventory([DECLARED[0], selected | {"package": "wrong"}]))
        for inventory in alternatives:
            with self.subTest(digest=inventory.sha256):
                report, _ = self.run_case(native, inventory)
                self.assertEqual(report.status, "UNKNOWN")
                self.assert_no_sources(report)
        # A new grant for new inventory bytes does not amend the pinned binding.
        mismatch, loader = self.run_case(native, alternatives[0], binding=plan(native, original))
        self.assertEqual(mismatch.reason, "whole_read_not_authorized")
        self.assertEqual(loader.calls, [])
        fake_loader = RecordingLoader(native | {INVENTORY: alternatives[0]})
        changed, _ = self.run_case(native, original, read_artifact=fake_loader)
        self.assertEqual((changed.status, changed.reason), ("UNKNOWN", "artifact_binding_mismatch"))
        self.assert_no_sources(changed)

    def test_authorization_checked_for_all_files_before_any_reader_or_pin_parsing(self):
        native, inventory = fixture(), golden_inventory()
        grants = scope(native, inventory)
        for absent in (ENTRY, PCB, SCH, INVENTORY):
            no_grant = tuple(g for g in grants if g.binding.artifact_id != absent)
            report, loader = self.run_case(native, inventory, authorization=no_grant)
            self.assertEqual(report.reason, "whole_read_not_authorized")
            self.assertEqual(loader.calls, [])
            self.assert_no_sources(report)
        pcb_grant = next(g for g in grants if g.binding.artifact_id == PCB)
        all_except_pcb = tuple(g for g in grants if g is not pcb_grant)
        for substitute in (OriginalGrant(pcb_grant.binding, 1, 1000, 1000, 1_000_000, True),
                           evidence.WholeArtifactGrant(replace(pcb_grant.binding, revision="previous")),
                           evidence.WholeArtifactGrant(replace(pcb_grant.binding, project_id="other-project"))):
            denied, loader = self.run_case(native, inventory, authorization=all_except_pcb + (substitute,))
            self.assertEqual(denied.reason, "whole_read_not_authorized")
            self.assertEqual(loader.calls, [])
        retagged = replace(native[PCB], encoding="utf-8")
        loader = RecordingLoader((native | {PCB: retagged}) | {INVENTORY: inventory})
        report, _ = self.run_case(native, inventory, read_artifact=loader)
        self.assertEqual(report.reason, "artifact_encoding_mismatch")
        self.assert_no_sources(report)
        extra = evidence.WholeArtifactGrant(OriginalBinding(PROJECT, REVISION, "never-authorized.epcb2", "a"*64))
        allowed, loader = self.run_case(native, inventory, authorization=grants + (extra,))
        self.assertEqual(allowed.status, "MISSING")
        self.assertNotIn(extra.binding, loader.calls)

    def test_replaced_original_and_stale_version_cannot_reuse_prior_proof(self):
        original, expected = fixture(), golden_inventory()
        first, _ = self.run_case(original, expected)
        replacements = fixture(a=("01", "1"))
        tampered = RecordingLoader(replacements | {INVENTORY: expected})
        report, _ = self.run_case(original, expected, read_artifact=tampered)
        self.assertEqual(report.reason, "artifact_binding_mismatch")
        self.assert_no_sources(report)
        current, _ = self.run_case(replacements, expected)
        self.assertEqual(current.status, "NOT_MISSING")
        self.assertNotEqual(first.host.artifact.sha256, replacements[PCB].sha256)
        previous, loader = self.run_case(original, expected, binding=plan(original, expected, revision="previous"))
        self.assertEqual(previous.reason, "whole_read_not_authorized")
        self.assertEqual(loader.calls, [])
