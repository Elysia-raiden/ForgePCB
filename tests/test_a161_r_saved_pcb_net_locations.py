"""Preserve only the real operand of a one-sided saved PCB net gap."""

import json
import os
from pathlib import Path
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files, native_file_strict
import test_a44_f_same_version as fixture
from test_a44_f_same_version import digest, wire


_DOMAINS = ("saved-pcb-nets", "dual-netlist", "saved-endpoints", "assembly")
_PCB = "pcb_netlist/pcb-table.json"
_UID = "A44-F-U2"


class SavedPcbNetLocationTests(TestCase):
    def case(self, edit=lambda _: None, *, keep_digest=False):
        root, raw, paths, fingerprint = fixture.A44FSameVersionTests.load_case(self, "BASE")
        table_name = paths["pcb_netlist"]
        table = json.loads(raw[table_name])
        edit(table)
        evidence = json.loads(raw["evidence.json"])
        new = wire(table)
        if not keep_digest:
            evidence["netlists"]["pcb"]["sha256"] = digest(new)
        (root / table_name).write_bytes(new)
        (root / "evidence.json").write_bytes(wire(evidence))
        return root, paths, fingerprint

    @staticmethod
    def stamps(root):
        return {p.name: (digest(p.read_bytes()), p.stat().st_mtime_ns) for p in root.iterdir()}

    def retained(self, case):
        root, paths, fingerprint = case
        before = self.stamps(root)
        sources = native_files.NativeFileSet(root / "A44-F.eprj3",
                                             tuple(root / key for key in ("first.esch2", "second.esch2")),
                                             root / "board.epcb2")
        report = native_files.inspect_retained(sources, identity_path=root / "identity.json",
                    evidence_path=root / "evidence.json", pcb_netlist_path=root / paths["pcb_netlist"],
                    saved_pcb_nets=True)
        self.assertEqual((report.state, report.identity_state, report.observed_fingerprint),
                         ("OBSERVED", "MATCH", fingerprint))
        self.assertEqual(self.stamps(root), before)
        return report.consumers["saved_pcb_nets"]

    def cold(self, case, required, *, reverse=False):
        root, paths, _ = case
        before = self.stamps(root)
        argv = [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
                "--entry", "A44-F.eprj3", "--pcb", "board.epcb2", "--identity", "identity.json",
                "--evidence", "evidence.json"]
        for page in (("second.esch2", "first.esch2") if reverse else ("first.esch2", "second.esch2")):
            argv.extend(("--page", page))
        for slot in ("pin_inventory", "schematic_netlist", "pcb_netlist", "assembly_intent"):
            argv.extend(("--" + slot.replace("_", "-"), paths[slot]))
        for domain in required:
            argv.extend(("--require", domain))
        src = Path(native_files.__file__).resolve().parents[1]
        run = subprocess.run(argv, cwd=root, env=dict(os.environ, PYTHONPATH=str(src)), capture_output=True,
                             encoding="utf-8", timeout=30)
        self.assertEqual((run.stderr, self.stamps(root)), ("", before))
        return run.returncode, json.loads(run.stdout)

    @staticmethod
    def pins(table):
        return table["components"]["p-omega"]["pinInfoMap"]

    def test_missing_table_pin_uses_exact_saved_board_row_only(self):
        case = self.case(lambda table: self.pins(table).pop("01"))
        row, = self.retained(case)["issues"]
        self.assertEqual(row, dict(reason="retained_pcb_pin_missing", uid=_UID, pin="01",
                                   related_locator="board.epcb2:18"))
        physical = (case[0] / "board.epcb2").read_bytes().splitlines()[17]
        header, body = physical.split(b"||", 1)
        self.assertEqual(json.loads(json.loads(header)["id"]), ["PAD_NET", "pcb-b", "01", "e1"])
        self.assertEqual(json.loads(body.removesuffix(b"|"))["padNet"], "N21")

    def test_extra_table_pin_uses_both_escaped_true_table_keys(self):
        def add(table):
            rows = table["components"]
            pins = rows["pcb/u~2"] = rows.pop("p-omega")
            pins["pinInfoMap"]["0/0~1"] = {"number": "0/0~1", "net": "N21"}

        case = self.case(add)
        row, = self.retained(case)["issues"]
        self.assertEqual(row, dict(reason="saved_pcb_pin_missing", uid=_UID, pin="0/0~1",
           related_locator=_PCB + "#/components/pcb~1u~02/pinInfoMap/0~10~01"))
        source = json.loads((case[0] / case[1]["pcb_netlist"]).read_bytes())
        original = source["components"]["pcb/u~2"]
        self.assertEqual(original["props"]["Unique ID"], _UID)
        self.assertIn("0/0~1", original["pinInfoMap"])

    def test_changed_net_does_not_turn_missing_pin_into_hard_error(self):
        def edit(table):
            self.pins(table).pop("01")
            self.pins(table)["1"]["net"] = "N21"

        case = self.case(edit)
        report = self.retained(case)
        self.assertEqual(report["state"], "MISMATCH")
        missing, conflict = report["issues"]
        self.assertEqual(missing, dict(reason="retained_pcb_pin_missing", uid=_UID, pin="01",
                                       related_locator="board.epcb2:18"))
        self.assertEqual((conflict["reason"], conflict["uid"], conflict["pin"]),
                         ("pcb_pad_net_mismatch", _UID, "1"))
        self.assertEqual(conflict["comparison"]["saved"]["location"], "board.epcb2:19")
        self.assertEqual(conflict["comparison"]["input"]["location"], "/components/p-omega/pinInfoMap/1/net")
        self.assertNotIn("related_locator", conflict)

    def test_whole_locator_bound_and_no_invisible_component_key(self):
        prefix, suffix = _PCB + "#/components/", "/pinInfoMap/001"
        width = 230 - len(prefix) - len(suffix)
        visible = "X" + " " + "字" * (width - 2)
        for key, locator in ((visible, prefix + visible + suffix),
                             (visible + "X", None), ("un\u200bseen", None)):
            with self.subTest(length=len(key), visible=key.isprintable()):
                def edit(table):
                    rows = table["components"]
                    item = rows[key] = rows.pop("p-omega")
                    item["pinInfoMap"]["001"] = {"number": "001", "net": "N21"}
                row, = self.retained(self.case(edit))["issues"]
                self.assertEqual((row["reason"], row["uid"], row["pin"]), ("saved_pcb_pin_missing", _UID, "001"))
                self.assertEqual(row.get("related_locator"), locator)
                self.assertEqual("related_locator" in row, locator is not None)

    def test_retained_only_uid_does_not_borrow_same_name_native_component(self):
        def edit(table):
            table["components"]["p-omega"]["props"]["Unique ID"] = "replacement-only"

        lane = self.retained(self.case(edit))
        self.assertEqual((lane["state"], lane["coverage"]), ("UNVERIFIED", dict(saved=4, retained=4, common=2)))
        self.assertEqual([(row["uid"], row["pin"], row.get("related_locator")) for row in lane["issues"]],
                         [(_UID, "01", "board.epcb2:18"), (_UID, "1", "board.epcb2:19"),
                          ("replacement-only", "01", None), ("replacement-only", "1", None)])

    def test_stale_table_wrong_project_and_duplicate_uid_have_no_attribution(self):
        missing = lambda table: self.pins(table).pop("01")

        def duplicate(table):
            table["components"]["p-extra"] = dict(props={"Unique ID": _UID, "Designator": "U3"},
                                                  pinInfoMap={"001": {"number": "001", "net": "N21"}})

        for edit, stale, reason in ((missing, True, "pcb_netlist_source_or_cut_unverified"),
            (lambda table: table.update(projectId="different-cut-project"), False, "netlist_project_unverified"),
            (duplicate, False, "invalid_netlist_original")):
            with self.subTest(reason=reason):
                self.assertEqual(self.retained(self.case(edit, keep_digest=stale)),
                                 dict(state="UNVERIFIED", reason=reason))

    def test_actual_cli_four_domains_and_unselected_sources(self):
        base = self.case()
        code, before = self.cold(base, _DOMAINS)
        self.assertEqual(code, 0)
        self.assertEqual([x["state"] for x in before["strict"]["domains"]], ["MATCH"] * 4)
        missing = self.case(lambda table: self.pins(table).pop("01"))
        first, forward = self.cold(missing, _DOMAINS)
        second, backward = self.cold(missing, tuple(reversed(_DOMAINS)), reverse=True)
        self.assertEqual((first, second), (1, 1))
        a, b = ({x["domain"]: x for x in result["strict"]["domains"]} for result in (forward, backward))
        self.assertEqual(a, b)
        self.assertEqual([a[domain]["state"] for domain in _DOMAINS],
                         ["UNVERIFIED", "MISMATCH", "MISMATCH", "MATCH"])
        item, = a["saved-pcb-nets"]["issues"]
        self.assertEqual((item["reason"], item["file"], item["object_id"], item["pin"]),
                         ("retained_pcb_pin_missing", None, _UID, "01"))
        self.assertEqual(forward["strict"]["summary"], backward["strict"]["summary"])

        root, paths, _ = missing
        files = native_files.NativeFileSet(root / "A44-F.eprj3",
                       (root / "first.esch2", root / "second.esch2"), root / "board.epcb2")
        original = native_files._selected_bytes
        selected = []

        def read(*args, **kwargs):
            selected.append(args[1])
            return original(*args, **kwargs)

        with patch.object(native_files, "_selected_bytes", side_effect=read):
            only = native_file_strict.inspect(files, required=("saved-pcb-nets",), identity_path=root / "identity.json",
                      evidence_path=root / "evidence.json",
                      **{slot + "_path": root / filename for slot, filename in paths.items()})
        self.assertEqual(only["strict"]["domains"], [a["saved-pcb-nets"]])
        self.assertEqual(selected.count(paths["pcb_netlist"]), 2)
        self.assertTrue(set(selected).isdisjoint(paths[slot] for slot in paths if slot != "pcb_netlist"))
