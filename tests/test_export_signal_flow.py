"""Exercise the actual export script and Python gates; no real EDA process."""

from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli
from forgepcb import export_guard, nets, project

if __package__:
    from . import test_jlc_adapter as fixture
else:
    import test_jlc_adapter as fixture


NODE = which("node")
EDITOR = "fixture-editor"
SCRIPT = r"""
const fs = require("node:fs");
const {AsyncFunction} = {AsyncFunction:Object.getPrototypeOf(async function(){}).constructor};
const inputs = JSON.parse(fs.readFileSync(0,"utf8"));
const trace = [];
const drc = (side) => ({check:(...args) => {
    trace.push([side,...args]);
    return args[2] ? inputs.drc[side].issues : inputs.drc[side].pass;
}});
const eda = {
    dmt_EditorControl: {
        openDocument(uuid) {trace.push(["open",uuid]); return "tab-"+uuid;},
        activateDocument(tab) {trace.push(["activate",tab]); return true;},
        waitForDocumentReady(tab) {trace.push(["ready",tab]); return true;}
    },
    sch_Document: {waitForAllDocsConsistent(options) {trace.push(["stable",options]); return {ok:true};}},
    sch_ManufactureData: {getNetlistFile(...args) {
        trace.push(["schNetlist",...args]); return {text:() => JSON.stringify(inputs.sch)};
    }},
    pcb_ManufactureData: {getNetlistFile(...args) {
        trace.push(["pcbNetlist",...args]); return {text:() => JSON.stringify(inputs.pcb)};
    }},
    sch_Drc:drc("schematic"), pcb_Drc:drc("layout"),
    pcb_Document: {
        getCalculatingRatlineStatus() {trace.push(["ratlineStatus"]); return "active";},
        getRatlines(options) {trace.push(["ratlines",options]); return inputs.drc.ratlines;}
    }
};
const run = new AsyncFunction("__args", "pagesOf", "pcbsOf", "eda", fs.readFileSync(process.argv[1],"utf8"));
run(inputs.flags, () => [{uuid:"p"}], () => [{uuid:"board-id"}], eda)
    .then(value => process.stdout.write(JSON.stringify({value,trace})))
    .catch(error => { console.error(error.message); process.exitCode=1; });
"""


def side():
    return {"version":"2.0.0", "projectId":fixture.PROJECT, "components":{
        "native-entry":{"props":{"Unique ID":fixture.UID, "Designator":"U11", "Device":"device-base"},
                        "pinInfoMap":{"01":{"number":"01", "net":"RETURN"},
                                      "1":{"number":"1", "net":"SIGNAL"}}},
    }}


def inputs():
    return dict(sch=side(), pcb=side(), drc=dict(schematic={"pass":True, "issues":[]},
                                               layout={"pass":True, "issues":[]},
                                               ratlines={"items":[], "hasMore":False, "total":0}))


@unittest.skipUnless(NODE, "本机没有 Node，无法实际执行导出脚本")
class ExportSignalFlowTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "source"
        self.root.mkdir()
        self.tools = Path(folder.name) / "tools"
        self.tools.mkdir()
        self.native = {a.location:a.raw for a in fixture.files()} | {"version.ecfg":b"exact configuration\n"}
        for relative, content in self.native.items():
            (self.root / relative).write_bytes(content)
        self.fingerprint = project.digest({k:sha256(v).hexdigest() for k,v in self.native.items()})

    @staticmethod
    def _bytes(folder):
        return {f.relative_to(folder).as_posix():f.read_bytes() for f in folder.rglob("*") if f.is_file()}

    def export(self, proposed, *, diagnostic="fixture", drc=True, unknown=None, partial=None,
               command=False, rewrite=None, source_drift=False, advisory_drift=False,
               netlist_checked=True, diagnostic_drift=False):
        out = self.root.parent / (diagnostic + ".json")
        calls, raw, trace = [], {}, []
        frozen_input = deepcopy(proposed)

        def edge(command):
            calls.append(command)
            self.assertEqual(command[:2], [NODE, str(self.tools / "eda.js")])
            if command[-1] == "doctor":
                return json.dumps({"ok":True, "value":{"ok":True, "version":EDITOR}})
            self.assertEqual(command[2], "run")
            copy = Path(command[command.index("--dir")+1])
            copies.append(copy)
            self.assertNotEqual(copy, self.root)
            self.assertEqual(self._bytes(copy), self.native)
            script = command[command.index("--file")+1]
            self.assertEqual(Path(script), Path(cli.__file__).with_name("export-nets.js"))
            flags = json.loads(command[command.index("--args")+1]) if "--args" in command else {}
            self.assertEqual(flags, {"drc":True, "ground":False} if drc else {})
            node = subprocess.run([NODE, "-e", SCRIPT, script], input=json.dumps(proposed | {"flags":flags}),
                                  text=True, capture_output=True, check=True, timeout=10)
            decoded = json.loads(node.stdout)
            trace.extend(decoded["trace"])
            raw.update(ok=True, value=decoded["value"])
            if rewrite:
                rewrite(raw)
            if source_drift:
                (copy / "version.ecfg").write_bytes(b"changed during native read")
            return json.dumps(raw, ensure_ascii=False)

        def check_netlist(*args):
            result = actual_check(*args)
            if advisory_drift:
                (copies[0] / "version.ecfg").write_bytes(b"changed after native read")
            return result

        original_review = nets.review_domains

        def diagnostics(*args):
            result = original_review(*args)
            if diagnostic_drift:
                (copies[0] / "version.ecfg").write_bytes(b"changed before diagnostic")
            return result

        copies = []
        actual_check = nets.check
        with (patch.object(cli, "run", side_effect=edge),
              patch.object(nets, "review_domains", side_effect=diagnostics),
              patch.object(nets, "decode", wraps=nets.decode) as decode,
              patch.object(nets, "check", side_effect=check_netlist) as check,
              patch.object(nets, "review", wraps=nets.review) as review,
              patch.object(nets, "seal", wraps=nets.seal) as seal,
              patch.object(export_guard, "publish", wraps=export_guard.publish) as publish):
            opts = SimpleNamespace(project=self.root, out=out, scripts=self.tools, node=NODE, limit=5, drc=drc)
            if command:
                argv = ["forgepcb", "export", str(self.root), "--out", str(out), "--scripts",
                        str(self.tools), "--node", NODE, "--drc"]
                stdout = StringIO()
                with patch.object(sys, "argv", argv), redirect_stdout(stdout):
                    self.assertEqual(cli.main(), 2)
                response = json.loads(stdout.getvalue())
                self.assertEqual(response["status"], "ERROR")
                self.assertRegex(response["reason"], unknown)
                self.assertIn("已证原生 DRC 失败：layout", response["reason"])
                self.assertNotIn(str(self.root), response["reason"])
                self.assertNotIn("private-rule-content", stdout.getvalue())
                report = None
            elif unknown is None:
                report = cli.export(opts)
                self.assertEqual((seal.call_count, publish.call_count), (1, 1))
            else:
                with self.assertRaisesRegex(ValueError, unknown) as raised:
                    cli.export(opts)
                if partial is None:
                    self.assertIs(type(raised.exception), ValueError)
                else:
                    self.assertIsInstance(raised.exception, cli.ExportEvidenceError)
                    self.assertEqual(raised.exception.report, dict(
                        status="FAIL", connectivity="PASS" if netlist_checked else "UNKNOWN",
                        properties="MATCH" if netlist_checked else "UNKNOWN", native=partial))
                    self.assertNotIn(str(self.root), str(raised.exception))
                    self.assertNotIn("private-rule-content", str(raised.exception))
                report = None
            if unknown is not None:
                self.assertEqual((seal.call_count, publish.call_count), (0, 0))
                self.assertFalse(out.exists())
            self.assertEqual((decode.call_count, check.call_count, review.call_count),
                             (int(not source_drift and "forgepcb" not in raw), int(netlist_checked), int(drc and netlist_checked)))
        self.assertEqual((len(calls), len(copies)), (2, 1))
        self.assertFalse(copies[0].exists())
        self.assertEqual(self._bytes(self.root), self.native)
        self.assertEqual(proposed, frozen_input)
        self.assertEqual(raw["value"]["sch"], proposed["sch"])
        if rewrite is None:
            self.assertEqual(raw["value"]["pcb"], proposed["pcb"])
        self.assertEqual([call for call in trace if call[0] in ("open", "schNetlist", "pcbNetlist")],
                         [["open","p"], ["schNetlist","schematic","JLCEDA"],
                          ["open","board-id"], ["pcbNetlist","board","JLCEDA"]])
        self.assertEqual([call for call in trace if call[0] in ("schematic", "layout", "ratlines")],
                         [["schematic",True,False,False], ["schematic",True,False,True],
                          ["layout",True,False,False], ["layout",True,False,True], ["ratlines",{"limit":100}]]
                         if drc else [])
        if drc:
            self.assertEqual(raw["value"]["drc"], proposed["drc"])
        if report is None:
            return None, raw
        sch, pcb, evidence = nets.decode(out.read_bytes())
        self.assertEqual(evidence["fingerprint"], self.fingerprint)
        self.assertEqual(evidence["editor"], EDITOR)
        self.assertEqual({k:report[k] for k in evidence}, evidence)
        observed = json.loads(out.read_bytes())
        self.assertEqual(observed["value"], raw["value"])
        for field, expected in nets.check(sch, pcb).items():
            self.assertEqual(report[field], expected)
        if drc:
            self.assertEqual(report["native"], nets.review(observed["value"]["drc"]))
        return report, observed

    def test_normal_and_not_requested_are_distinct_not_missing_as_zero(self):
        normal, _ = self.export(inputs(), diagnostic="normal")
        self.assertEqual((normal["status"], normal["connectivity"], normal["properties"]), ("PASS", "PASS", "MATCH"))
        self.assertEqual(normal["native"], dict(status="PASS", schematic=True, layout=True, zero_ratlines=True))
        plain, observed = self.export(inputs(), diagnostic="no-drc-requested", drc=False)
        self.assertEqual((plain["connectivity"], plain["properties"]), ("PASS", "MATCH"))
        self.assertNotIn("drc", observed["value"])
        self.assertNotIn("native", plain)
        self.assertNotIn("status", plain)

    def test_zero_ratlines_does_not_resolve_definite_device_property_difference(self):
        data = inputs()
        data["pcb"]["components"]["native-entry"]["props"]["Device"] = "another-device"
        report, _ = self.export(data, diagnostic="device-different")
        self.assertEqual(report["connectivity"], "PASS")
        self.assertIs(report["native"]["zero_ratlines"], True)
        self.assertEqual(report["properties"], "REVIEW")
        self.assertEqual(report["counts"], {"property":1})
        self.assertEqual(report["sample"]["property"], [["U11","Device","device-base","another-device"]])

    def test_equal_netlists_do_not_cancel_explicit_schematic_failure(self):
        data = inputs()
        data["drc"]["schematic"] = {"pass":False, "issues":[{"rule":"ERC example", "level":"error"}]}
        report, _ = self.export(data, diagnostic="schematic-failure")
        self.assertEqual((report["status"], report["connectivity"], report["properties"]), ("FAIL", "PASS", "MATCH"))
        self.assertEqual(report["native"], dict(status="FAIL", schematic=False, layout=True, zero_ratlines=True))

    def test_empty_incomplete_page_known_nonzero_or_invalid_evidence_not_pass(self):
        for label, lines, issue in (
                ("more-known", {"items":[], "hasMore":True}, None),
                ("more-same-total", {"items":[], "hasMore":True, "total":1}, None),
                ("zero-contradicts-more", {"items":[], "hasMore":True, "total":0}, r"UNKNOWN：drc[.]ratlines[.]total"),
                ("missing-pagination", {"items":[]}, r"UNKNOWN：缺少 drc[.]ratlines[.]hasMore")):
            with self.subTest(label=label):
                data = inputs()
                data["drc"]["ratlines"] = lines
                report, raw = self.export(data, diagnostic=label, unknown=issue)
                sch, pcb, _ = nets.decode(json.dumps(raw).encode())
                self.assertEqual(nets.check(sch, pcb)["connectivity"], "PASS")
                if issue is None:
                    self.assertEqual(report["status"], "FAIL")
                    self.assertIs(report["native"]["zero_ratlines"], False)

    def test_row_level_drc_evidence_overrides_pass_flag_on_either_side(self):
        for side in ("schematic", "layout"):
            with self.subTest(side=side):
                data = inputs()
                data["drc"][side]["issues"] = [{"rule":"different local check", "level":"error"}]
                report, raw = self.export(data, diagnostic="declared-pass-" + side)
                self.assertIs(raw["value"]["drc"][side]["pass"], True)
                self.assertIs(report["native"][side], False)
                self.assertIs(report["native"]["zero_ratlines"], True)
                self.assertEqual((report["status"], report["properties"], report["connectivity"]), ("FAIL", "MATCH", "PASS"))


    def test_incomplete_pagination_does_not_erase_either_known_drc_failure(self):
        for failed in (("schematic",), ("layout",), ("schematic", "layout")):
            with self.subTest(failed=failed):
                data = inputs()
                # True aggregate with a real diagnostic row cannot overrule that row.
                for side in failed:
                    data["drc"][side]["issues"] = [{"rule":"private-rule-content"}]
                del data["drc"]["ratlines"]["hasMore"]
                original_message = r"UNKNOWN：缺少 drc[.]ratlines[.]hasMore"
                with self.assertRaisesRegex(ValueError, original_message) as strict:
                    nets.review(data["drc"])
                self.assertIs(type(strict.exception), ValueError)
                native = dict(status="FAIL", schematic="schematic" not in failed,
                              layout="layout" not in failed, zero_ratlines=None)
                _, raw = self.export(data, diagnostic="-".join(failed), unknown=original_message, partial=native)
                self.assertNotIn("hasMore", raw["value"]["drc"]["ratlines"])

    def test_empty_components_preserve_the_same_calls_drc_failure(self):
        data = inputs()
        data["sch"]["components"] = {}
        data["drc"]["layout"]["issues"] = [{"rule": "private-rule-content"}]
        self.export(data, diagnostic="empty-sch", command=True, netlist_checked=False,
                    unknown="空网表.*schematic")
        data = inputs()
        data["pcb"]["components"] = {}
        data["drc"]["schematic"]["pass"] = False
        del data["drc"]["ratlines"]["hasMore"]
        self.export(data, diagnostic="empty-pcb", netlist_checked=False,
                    unknown="空网表.*board.*已证原生 DRC 失败：schematic",
                    partial=dict(schematic=False, layout=True, zero_ratlines=None, status="FAIL"))

    def test_both_empty_and_two_failures_never_create_a_seal(self):
        data = inputs()
        for side in ("sch", "pcb"):
            data[side]["components"] = {}
        for side in ("schematic", "layout"):
            data["drc"][side]["pass"] = False
        self.export(data, diagnostic="empty-both", netlist_checked=False,
                    unknown="空网表.*schematic, board.*已证原生 DRC 失败：schematic, layout",
                    partial=dict(schematic=False, layout=False, zero_ratlines=True, status="FAIL"))

    def test_empty_components_and_unusable_issues_are_not_confirmed_failures(self):
        for i, issues in enumerate(([None], [{}], [False], [{"rule": "  "}], [{"other": 1}])):
            with self.subTest(issues=issues):
                data = inputs()
                data["sch" if i % 2 else "pcb"]["components"] = {}
                data["drc"]["schematic" if i % 2 else "layout"]["issues"] = issues
                self.export(data, diagnostic=f"empty-unusable-{i}", netlist_checked=False, unknown="空网表")

    def test_invalid_rows_neither_erase_a_known_failure_nor_assert_a_second_one(self):
        data = inputs()
        data["sch"]["components"] = {}
        data["drc"]["schematic"]["issues"] = [None]
        data["drc"]["layout"]["pass"] = False
        self.export(data, diagnostic="empty-one-unknown", netlist_checked=False,
                    unknown="已证原生 DRC 失败：layout",
                    partial=dict(schematic=None, layout=False, zero_ratlines=True, status="FAIL"))
        data["drc"]["layout"]["pass"] = True
        data["drc"]["layout"]["issues"] = [{}, {"ruleName": "private-rule-content"}]
        self.export(data, diagnostic="empty-one-known", netlist_checked=False,
                    unknown="已证原生 DRC 失败：layout",
                    partial=dict(schematic=None, layout=False, zero_ratlines=True, status="FAIL"))

    def test_empty_components_do_not_authorize_a_diagnostic_on_drift(self):
        data = inputs()
        data["sch"]["components"] = {}
        data["drc"]["layout"]["pass"] = False
        with patch.object(nets, "review_domains", wraps=nets.review_domains) as observed:
            self.export(data, diagnostic="empty-other", netlist_checked=False, unknown="不属于同一工程",
                        rewrite=lambda raw: raw["value"]["pcb"].update(projectId="other"))
            self.export(data, diagnostic="empty-sealed", netlist_checked=False, unknown="拒绝重封",
                        rewrite=lambda raw: raw.update(forgepcb={}))
            self.export(data, diagnostic="empty-disabled", netlist_checked=False, drc=False, unknown="空网表")
            self.export(data, diagnostic="empty-version", netlist_checked=False, unknown="空网表",
                        rewrite=lambda raw: raw["value"]["pcb"].update(version="unknown"))
            observed.assert_not_called()
        self.export(data, diagnostic="empty-drift", netlist_checked=False, unknown="诊断前副本已变化",
                    diagnostic_drift=True)

    def test_empty_components_alone_are_not_a_drc_failure(self):
        data = inputs()
        data["sch"]["components"] = {}
        self.export(data, diagnostic="empty-no-failure", netlist_checked=False, unknown="空网表")
        del data["drc"]["ratlines"]["hasMore"]
        self.export(data, diagnostic="empty-invalid-drc", netlist_checked=False, unknown="空网表")
        data["drc"]["layout"]["pass"] = False
        data["sch"]["components"] = {"entry": {"props": {"Designator": "U1", "Unique ID": "ref"},
                                                "pinInfoMap": {}}}
        self.export(data, diagnostic="no-pins", netlist_checked=False, unknown="空网表")

    def test_real_command_exposes_failure_without_changing_error_exit_or_publishing(self):
        data = inputs()
        data["drc"]["layout"]["pass"] = False
        del data["drc"]["ratlines"]["hasMore"]
        self.export(data, diagnostic="real-command", unknown=r"缺少 drc[.]ratlines[.]hasMore", command=True)

    def test_diagnostic_requires_the_same_live_read_and_admitted_unsealed_response(self):
        data = inputs()
        data["drc"]["schematic"]["pass"] = False
        del data["drc"]["ratlines"]["hasMore"]
        self.export(data, diagnostic="source-drift", source_drift=True, netlist_checked=False,
                    unknown="重开副本已变化")
        self.export(data, diagnostic="diagnostic-drift", advisory_drift=True, unknown="诊断前副本已变化")

        self.export(data, diagnostic="different-project", netlist_checked=False,
                    unknown="原理图与 PCB 不属于同一工程",
                    rewrite=lambda raw: raw["value"]["pcb"].update(projectId="wrong-candidate"))
        self.export(data, diagnostic="already-sealed", netlist_checked=False,
                    unknown="拒绝重封", rewrite=lambda raw: raw.update(forgepcb={"fingerprint":"old"}))


if __name__ == "__main__":
    unittest.main()
