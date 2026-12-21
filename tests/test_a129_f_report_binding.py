"""Explicit report availability is different from independently bound evidence."""
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_reconcile, native_files, native_file_strict
import test_a24_native_files_tables as public


POSITION = "saved-position-tables"
ASSEMBLY_TABLES = "assembly-tables"
THREE = ("assembly", ASSEMBLY_TABLES, POSITION)
REPORT = "verification_report"


class A129FReportBindingTests(TestCase):
    def fixture(self):
        case = public.A24NativeFilesTablesTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    @staticmethod
    def wrong_original(case):
        # Reuse the existing independent netlist body as a deliberately wrong
        # kind of original. It isn't a report and must never be accepted as one.
        case.report.write_bytes(case.scene.netlists[0].read_bytes())

    @staticmethod
    def issues(lane):
        return {row["input"]: (row["reason"], row["file"], row["state"]) for row in lane["issues"]}

    def test_position_and_assembly_distinguish_absent_and_unbound_by_real_cli(self):
        for mode in ("absent", "unbound", "malformed_binding", "bound_wrong_kind", "bound_changed"):
            case = self.fixture()
            if mode != "absent":
                self.wrong_original(case)
            if mode == "malformed_binding":
                case.add_report_reference()
                evidence = json.loads(case.scene.evidence.read_bytes())
                evidence[REPORT]["unrecognized_descriptor_field"] = True
                case.scene.evidence.write_bytes(public.previous._json(evidence))
            if mode in ("bound_wrong_kind", "bound_changed"):
                case.add_report_reference()
            if mode == "bound_changed":
                case.report.write_bytes(case.report.read_bytes() + b"\n")
            args = ["--positions", case.table]
            if mode != "absent":
                args += ["--verification-report", case.report]
            for required in ((POSITION,), THREE, THREE[::-1]):
                with self.subTest(mode=mode, required=required):
                    rc, body, lanes = case.cold(*args, domains=required)
                    self.assertEqual((rc, body["state"], body["identity_state"]),
                                     (1, "OBSERVED", "MATCH"))
                    self.assertEqual(tuple(lanes), required)
                    position = lanes[POSITION]
                    self.assertEqual((position["state"], position["native_status"], position["tables"]),
                                     ("UNVERIFIED", "UNKNOWN", []))
                    wanted = {"observations": ("missing_observations", None, "UNVERIFIED")}
                    locator = "verification_report/" + case.report.name
                    if mode == "absent":
                        wanted[REPORT] = ("missing_verification_report", None, "UNVERIFIED")
                    elif mode in ("unbound", "malformed_binding"):
                        wanted[REPORT] = ("missing_report_binding", locator, "UNVERIFIED")
                    self.assertEqual(self.issues(position), wanted)
                    if THREE[0] in lanes:
                        self.assertEqual(lanes[THREE[0]]["state"], "MATCH")
                    if ASSEMBLY_TABLES in lanes:
                        other = {
                            "absent": "independent_verification_report_missing",
                            "unbound": "missing_report_binding",
                            "malformed_binding": "missing_report_binding",
                            "bound_wrong_kind": "unverified_fabrication_report",
                            "bound_changed": "report_digest_mismatch",
                        }[mode]
                        self.assertEqual([r["reason"] for r in lanes[ASSEMBLY_TABLES]["issues"]], [other])

    @staticmethod
    def inspect(case, required, *, relative_report=True):
        entry, pcb, first, second = case.scene.entries
        return native_file_strict.inspect(
            native_files.NativeFileSet(entry, (second, first), pcb),
            required=required, identity_path=case.scene.identity,
            evidence_path=case.scene.evidence, pin_inventory_path=case.scene.pins,
            assembly_intent_path=case.scene.intent, positions_path=case.table,
            verification_report_path=case.report if relative_report else None,
        )

    def test_no_table_reads_or_parsing_when_report_unbound_and_no_unrequested_report_read(self):
        case = self.fixture()
        self.wrong_original(case)
        before = case.scene._freeze()
        real_read = native_files._read

        def get_read(required):
            with (patch.object(native_files, "_read", wraps=real_read) as opened,
                  patch.object(assembly_reconcile, "_read_table", wraps=assembly_reconcile._read_table) as parsed):
                actual = self.inspect(case, required)
            parsed.assert_not_called()
            names = [c.args[1] for c in opened.call_args_list]
            self.assertNotIn(case.table.name, names)
            return actual, names

        missed, seen = get_read(("assembly",))
        self.assertNotIn(case.report.name, seen)
        self.assertEqual(missed["strict"]["state"], "MATCH")
        for required in ((POSITION,), THREE, THREE[::-1]):
            actual, seen = get_read(required)
            self.assertEqual(seen.count(case.report.name), 2)  # capture and local closing reread only
            self.assertEqual(actual["strict"]["state"], "UNVERIFIED")
        self.assertEqual(case.scene._freeze(), before)

    def test_capture_alias_and_post_capture_drift_are_not_a_missing_report_binding(self):
        case = self.fixture()
        self.wrong_original(case)
        args = ("--positions", case.table, "--verification-report", case.scene.intent)
        rc, body, lanes = case.cold(*args, domains=THREE)
        self.assertEqual((rc, body["identity_state"], lanes["assembly"]["state"]), (1, "MATCH", "MATCH"))
        self.assertEqual(self.issues(lanes[POSITION]), {
            REPORT: ("optional_consumer_source_alias", REPORT + "/" + case.scene.intent.name, "UNVERIFIED"),
            "observations": ("missing_observations", None, "UNVERIFIED"),
        })

        real_check = native_files._still_current
        writing_events = []
        before = case.scene._freeze()
        original = case.report.read_bytes()

        def replace_after_capture(asset):
            if asset[1] == case.report.name:
                writing_events.append(case.report.name)
                case.report.write_bytes(original + b"\n")
            return real_check(asset)

        with patch.object(native_files, "_still_current", side_effect=replace_after_capture):
            got = self.inspect(case, THREE)
        self.assertEqual(writing_events, [case.report.name])
        self.assertEqual((got["state"], got["strict"]["state"]), ("HOLD", "UNVERIFIED"))
        self.assertEqual({(r["reason"], r["input"]) for d in got["strict"]["domains"] for r in d["issues"]},
                         {("consumer_input_drifted", REPORT)})
        after = case.scene._freeze()
        edited = case.report.relative_to(case.scene.root).as_posix()
        self.assertEqual(tuple(row for row in after if row[0] != edited),
                         tuple(row for row in before if row[0] != edited))
