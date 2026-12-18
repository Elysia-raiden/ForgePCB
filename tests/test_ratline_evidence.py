"""Native DRC/ratline gate through actual consumers; all editor/CAM edges are synthetic."""
from argparse import Namespace
from base64 import b64encode
import json
import shutil
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli
from forgepcb import fabrication, nets, project

if __package__:
    from . import test_assembly_export as assembly_cases
    from . import test_build_binding as build_cases
    from . import test_export_snapshot as export_cases
else:
    import test_assembly_export as assembly_cases
    import test_build_binding as build_cases
    import test_export_snapshot as export_cases


def evidence():
    return dict(schematic={"pass": True, "issues": []}, layout={"pass": True, "issues": []},
                ratlines={"items": [], "hasMore": False})


def set_total(value):
    return lambda drc: drc["ratlines"].update(total=value)


def next_page(drc):
    drc["ratlines"].update(items=[{"net": "sample"}], hasMore=True, total=87)


def layout_violation(drc):
    drc["layout"] = {"pass": False, "issues": [{"rule": "sample-clearance"}]}


_NO_TOTAL = object()


def page(size, more, total=_NO_TOTAL):
    def mutate(drc):
        lines = drc["ratlines"]
        lines.update(items=[{"net": f"sample-{i}"} for i in range(size)], hasMore=more)
        if total is _NO_TOTAL:
            lines.pop("total", None)
        else:
            lines["total"] = total
    return mutate


CONTRADICTORY_PAGES = (
    ("two visible, total one", page(2, False, 1), 2),
    ("one visible, no room for next", page(1, True, 1), 2),
    ("two visible, no room for next", page(2, True, 2), 3),
)
VALID_FAILED_PAGES = (
    ("final page shorter than total", page(2, False, 7)),
    ("more with room in total", page(2, True, 7)),
    ("more at the lower bound", page(2, True, 3)),
    ("final page exactly equals total", page(2, False, 2)),
    ("old page without total", page(2, False)),
    ("positive total with empty page", page(0, False, 7)),
)

class RatlineEvidenceTests(unittest.TestCase):
    def fixture(self, cls):
        case = cls()
        case.setUp()
        self.addCleanup(case.doCleanups)
        return case

    def test_declared_count_is_typed_and_missing_total_preserves_old_shape(self):
        self.assertEqual(nets.review(evidence()),
                         dict(schematic=True, layout=True, zero_ratlines=True, status="PASS"))
        for total in (0, False, 0.0, -0.0, "0", None, [], {}, True, -1, 2.0):
            with self.subTest(total=total, literal=type(total).__name__):
                drc = evidence()
                drc["ratlines"]["total"] = total
                if type(total) is int and total == 0:
                    self.assertEqual(nets.review(drc)["status"], "PASS")
                else:
                    with self.assertRaisesRegex(ValueError, r"UNKNOWN：drc\.ratlines\.total"):
                        nets.review(drc)

    def test_missing_wrong_or_contradictory_participating_fields_are_not_rule_failures(self):
        scenarios = [
            ("drc", None),
            ("drc.schematic", []),
            ("drc.layout", False),
            ("drc.ratlines", None),
            ("drc.schematic.pass", "true"),
            ("drc.layout.pass", 1),
            ("drc.schematic.issues", {}),
            ("drc.layout.issues", None),
            ("drc.ratlines.items", {}),
            ("drc.ratlines.hasMore", 0),
            ("drc.ratlines.hasMore", "false"),
            ("drc.ratlines.items", [None]),
            ("drc.ratlines.items", ["wire"]),
        ]
        for location, value in scenarios:
            with self.subTest(location=location, value=value):
                drc = evidence()
                levels = location.split(".")[1:]
                if not levels:
                    drc = value
                elif len(levels) == 1:
                    drc[levels[0]] = value
                else:
                    drc[levels[0]][levels[1]] = value
                with self.assertRaisesRegex(ValueError, f"UNKNOWN：{location.replace('.', '[.]')}"):
                    nets.review(drc)
        for parent, key in (("schematic", "pass"), ("layout", "issues"),
                            ("ratlines", "items"), ("ratlines", "hasMore")):
            drc = evidence()
            del drc[parent][key]
            with self.subTest(missing=(parent, key)), self.assertRaisesRegex(
                    ValueError, f"缺少 drc[.]{parent}[.]{key}"):
                nets.review(drc)
        drc = evidence()
        drc["layout"] = {"pass": False, "issues": None}
        with self.assertRaisesRegex(ValueError, r"drc\.layout\.issues"):
            nets.review(drc)  # A boolean result does not supply a missing detail list.
        for page in (dict(total=0, hasMore=True), dict(total=0, items=[{"net": "sample"}])):
            drc = evidence()
            drc["ratlines"].update(page)
            with self.assertRaisesRegex(ValueError, r"UNKNOWN：drc\.ratlines\.total 为零"):
                nets.review(drc)

    def test_valid_drc_and_paged_failures_keep_existing_report_and_no_page_equality(self):
        for name, mutate, failed in (
            ("total exceeds page", next_page, "zero_ratlines"),
            ("positive total with empty page", set_total(37), "zero_ratlines"),
            ("known layout violation", layout_violation, "layout"),
            ("known schematic detail", lambda v: v["schematic"]["issues"].append({"rule": "sample"}), "schematic"),
            ("opaque PCB diagnostic", lambda v: v["layout"]["issues"].append("sample-group"), "layout"),
        ):
            with self.subTest(case=name):
                drc = evidence()
                mutate(drc)
                before = project.canonical(drc)
                verdict = nets.review(drc)
                self.assertEqual(verdict["status"], "FAIL")
                self.assertIs(verdict[failed], False)
                self.assertEqual(project.canonical(drc), before)

    def test_query_total_has_a_lower_bound_not_page_equality(self):
        for label, mutate, minimum in CONTRADICTORY_PAGES:
            drc = evidence()
            mutate(drc)
            original = project.canonical(drc)
            with self.subTest(case=label), self.assertRaisesRegex(
                    ValueError, rf"UNKNOWN：drc\.ratlines\.total .*分页证据下限 {minimum}"):
                nets.review(drc)
            self.assertEqual(project.canonical(drc), original)
        for label, mutate in VALID_FAILED_PAGES:
            drc = evidence()
            mutate(drc)
            original = project.canonical(drc)
            with self.subTest(case=label):
                self.assertEqual(nets.review(drc),
                                 dict(schematic=True, layout=True, zero_ratlines=False, status="FAIL"))
                self.assertEqual(project.canonical(drc), original)

    def test_actual_export_refuses_bad_evidence_before_seal_and_keeps_valid_fail_receipts(self):
        variants = (
            ("bool zero", set_total(False), None), ("float zero", set_total(0.0), None),
            ("int zero", set_total(0), "PASS"), ("old absent total", lambda d: d["ratlines"].pop("total"), "PASS"),
            ("paged failure", next_page, "FAIL"), ("layout violation", layout_violation, "FAIL"),
            *((label, mutate, None) for label, mutate, _ in CONTRADICTORY_PAGES),
            *((label, mutate, "FAIL") for label, mutate in VALID_FAILED_PAGES),
        )
        for label, mutate, status in variants:
            case = self.fixture(export_cases.ExportSnapshotTests)
            opts = {"drc": True, "ground": True}

            def adapter(cmd):
                result = json.loads(case.adapter(cmd, opts))
                if cmd[-1] != "doctor":
                    mutate(result["value"]["drc"])
                return json.dumps(result)

            with self.subTest(case=label), patch.object(cli, "run", side_effect=adapter), \
                    patch.object(nets, "seal", wraps=nets.seal) as seal:
                if status is None:
                    with self.assertRaisesRegex(ValueError, r"UNKNOWN：drc\.ratlines\.total"):
                        cli.export(case.options(opts))
                    self.assertFalse(case.out.exists())
                    seal.assert_not_called()
                else:
                    report = cli.export(case.options(opts))
                    self.assertEqual(report["status"], status)
                    seal.assert_called_once()
                    _, _, receipt = nets.decode(case.out.read_bytes())
                    self.assertEqual(report["fingerprint"], receipt["fingerprint"])
                    value = json.loads(case.out.read_bytes())["value"]
                    self.assertEqual(value["groundFills"], 1)
                    self.assertEqual(report["native"], nets.review(value["drc"]))
                self.assertEqual(case.bytes_at(case.root), case.unchanged)

    def test_actual_top_builds_reject_bad_total_and_keep_old_valid_diagnostic_routes(self):
        case = self.fixture(build_cases.BuildBindingTests)
        for legacy in (True, False):
            for label, mutate, status in (
                ("bool zero", set_total(False), None), ("float zero", set_total(0.0), None),
                ("int zero", set_total(0), "PASS"), ("old absent total", lambda d: None, "PASS"),
                ("paged failure", next_page, "FAIL"),
                *((label, mutate, None) for label, mutate, _ in CONTRADICTORY_PAGES),
                *((label, mutate, "FAIL") for label, mutate in VALID_FAILED_PAGES),
            ):
                case.inputs(build_cases.MIXED)
                if legacy:
                    for part in case.parts:
                        del part["object_id"]
                raw_diagnostics = case.out/"nets.json"
                with self.subTest(legacy=legacy, case=label), patch.object(
                        case, "mutate", lambda value: mutate(value["drc"])):
                    if status is None:
                        with self.assertRaisesRegex(ValueError, r"UNKNOWN：drc\.ratlines\.total"):
                            case.build(legacy=legacy)
                        self.assertFalse(raw_diagnostics.exists())
                    elif status == "FAIL":
                        with self.assertRaisesRegex(ValueError, "DRC"):
                            case.build(legacy=legacy)
                        raw = raw_diagnostics.read_bytes()
                        nets.decode(raw)
                        self.assertEqual(nets.review(json.loads(raw)["value"]["drc"])["status"], "FAIL")
                    else:
                        report = case.build(legacy=legacy)
                        self.assertEqual(report["native"]["status"], "PASS")
                        contract = json.loads(case.final.read_bytes())
                        self.assertEqual("assembly" in contract, not legacy)
                        self.assertEqual(json.loads(raw_diagnostics.read_bytes())["value"]["groundFills"], 1)
                    self.assertEqual(case.final.exists(), status == "PASS")

    def test_actual_top_builds_recheck_presealed_page_before_contract(self):
        case = self.fixture(build_cases.BuildBindingTests)
        for legacy in (True, False):
            for label, mutate, minimum in CONTRADICTORY_PAGES:
                case.inputs(build_cases.MIXED)
                if legacy:
                    for part in case.parts:
                        del part["object_id"]
                published = {}

                def export(args):
                    # Historical producer seal + affirmative report, both on the actual saved version.
                    report = case.old_count_export(1, 1)(args)
                    raw = json.loads(args.out.read_bytes())
                    mutate(raw["value"]["drc"])
                    raw["forgepcb"] = nets.seal(raw, report["fingerprint"], report["editor"])
                    published["raw"] = project.canonical(raw).encode()
                    args.out.write_bytes(published["raw"])
                    return report | raw["forgepcb"]

                with self.subTest(legacy=legacy, case=label), self.assertRaisesRegex(
                        ValueError, rf"UNKNOWN：drc\.ratlines\.total .*分页证据下限 {minimum}"):
                    case.build(export, legacy=legacy)
                raw = (case.out/"nets.json").read_bytes()
                self.assertEqual(raw, published["raw"])
                nets.decode(raw)
                self.assertFalse(case.final.exists())
                self.assertFalse((case.out/"project").exists())

    def test_actual_cam_gate_rejects_malformed_already_sealed_raw_and_keeps_real_fail_distinct(self):
        case = self.fixture(assembly_cases.AssemblyExportTests)
        rows = [(ref, "FIT", "machine") for ref in assembly_cases.TIMER_REFS]
        original, _ = case.export(case.root/"fixed", rows, bottom=True, timer_candidate=True, include_poses=False)
        base = original.parent/"candidate"
        original_cam = {kind: (original/name).read_bytes() for kind, name in fabrication.FILES.items()}
        payload = dict(ok=True, value={kind: dict(size=len(content), data=b64encode(content).decode())
                                      for kind, content in original_cam.items()})
        for label, mutate, state in (
            ("bool", set_total(False), "UNKNOWN"), ("float", set_total(0.0), "UNKNOWN"),
            ("old absent", lambda d: d["ratlines"].pop("total"), "PASS"),
            ("int", set_total(0), "PASS"), ("paged", next_page, "FAIL"),
            *((label, mutate, "UNKNOWN") for label, mutate, _ in CONTRADICTORY_PAGES),
            *((label, mutate, "FAIL") for label, mutate in VALID_FAILED_PAGES),
        ):
            root = case.root/label
            source = root/"candidate"
            shutil.copytree(base, source)
            out = root/"out"
            observation = source/"nets.json"
            raw = json.loads(observation.read_bytes())
            manipulate = raw["value"]["drc"]
            mutate(manipulate)
            current = raw["forgepcb"]
            raw["forgepcb"] = nets.seal(raw, current["fingerprint"], current["editor"])
            observation.write_bytes(project.canonical(raw).encode())
            nets.decode(observation.read_bytes())
            design = json.loads((source/"design.json").read_bytes())
            before = export_cases.ExportSnapshotTests.bytes_at(source)
            with self.subTest(case=label), patch.object(fabrication, "run", return_value=json.dumps(payload)) as cam:
                args = Namespace(source=source, out=out, node="unused", scripts=root)
                if state == "PASS":
                    result = fabrication.collect(args, design)
                    cam.assert_called_once()
                    self.assertEqual(result["fingerprint"], current["fingerprint"])
                    self.assertEqual(set(p.name for p in out.iterdir()), set(fabrication.FILES.values()))
                else:
                    regex = (r"UNKNOWN：drc\.ratlines\.total" if state == "UNKNOWN"
                             else "缺少通过原生检查的候选版本")
                    with self.assertRaisesRegex(ValueError, regex):
                        fabrication.collect(args, design)
                    cam.assert_not_called()
                    self.assertFalse(out.exists())
                self.assertEqual(export_cases.ExportSnapshotTests.bytes_at(source), before)
