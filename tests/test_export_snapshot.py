"""所有既有导出分支的合成门禁证明；只用受控进程替身，不连接 EDA。"""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli, nets, project


MODES = [("ordinary", {}), ("drc", {"drc": True}), ("ground-count", {"drc": True, "ground": True}),
         ("ground_geometry", {"drc": True, "ground": True, "ground_geometry": True})]


# Independent synthetic disk representation, not an adapter response.
def ground_board_original(owner, net, boundary, fills):
    def raw_paths(path):
        return path if isinstance(path[0], list) else [path]

    rows = (
        (dict(type="DOCHEAD"), dict(docType="PCB", uuid="pcb", client="synthetic")),
        (dict(type="LAYER", ticket=1, id=json.dumps(["LAYER", 2])),
         dict(layerId=2, layerType="BOTTOM", use=True)),
        (dict(type="POUR", ticket=2, id=owner),
         dict(layerId=2, netName=net, path=raw_paths(boundary))),
        (dict(type="POURED", ticket=3, id=json.dumps(["POURED", owner])),
         dict(pourFill=[row | dict(path=raw_paths(row["path"])) for row in fills])),
        (dict(type="PAD_NET", ticket=4, id=json.dumps(["PAD_NET", "unit", "01", "pad"])),
         dict(padNet="N1")),
    )
    return "".join(json.dumps(head) + "||" + json.dumps(body) + "|\n"
                   for head, body in rows).encode()


class ExportSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.home = Path(self.scratch.name)
        self.root = self.home / "original"
        self.root.mkdir()
        self.scripts = self.home / "tools"
        self.scripts.mkdir()
        self.out = self.home / "nets.json"
        self.native = {
            "synthetic.eprj3": json.dumps(dict(name="synthetic", format="folder", profile={
                "pcbs": {"pcb": {}}, "sheets": {"sheet": {}}})).encode(),
            "pages/sheet.esch2": b"SCH_PAGE|\r\n",
            "boards/pcb.epcb2": ground_board_original(
                "ground", "GND", ["R", 22, 50, 48, 28, 0, 0],
                [dict(id="solid", fill=True, strokeWidth=0, path=["R", 25, 45, 30, 20, 0, 0])]),
            "local.ecfg": b'["CONFIG",{"val":0}]|\n',
            "local.evar": b'["VAR",{}]|\n',
        }
        self.path_only = "synthetic-not-for-diagnostics"
        for key, value in self.native.items():
            self.write(self.root, key, value)
        self.write(self.root, "not-an-input.txt", b"source-local notes")
        self.unchanged = self.bytes_at(self.root)
        self.fingerprint = project.digest({k: sha256(data).hexdigest() for k, data in self.native.items()})
        self.copy = None

    def ground_original(self, *, owner="ground", net="GND", boundary, fills):
        key = "boards/pcb.epcb2"
        data = ground_board_original(owner, net, boundary, fills)
        self.native[key] = data
        self.write(self.root, key, data)
        self.unchanged = self.bytes_at(self.root)
        self.fingerprint = project.digest({k: sha256(v).hexdigest() for k, v in self.native.items()})

    @staticmethod
    def write(folder, key, data):
        path = folder / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    @staticmethod
    def bytes_at(folder):
        return {p.relative_to(folder).as_posix(): p.read_bytes()
                for p in folder.rglob("*") if p.is_file()}

    def options(self, opts):
        return SimpleNamespace(project=self.root, out=self.out, scripts=self.scripts,
                               node="synthetic-node", limit=5, **opts)

    def adapter(self, command, opts, change=None):
        if command[-1] == "doctor":
            return json.dumps({"ok": True, "value": {"ok": True, "version": "fixture-editor"}})
        self.assertEqual(command[2], "run")
        copy = Path(command[command.index("--dir") + 1])
        self.copy = copy
        self.assertNotEqual(self.root.resolve(), copy.resolve())
        self.assertEqual(self.bytes_at(copy), self.native)
        self.assertEqual(Path(command[command.index("--file") + 1]).name, "export-nets.js")
        if not opts.get("drc"):
            self.assertNotIn("--args", command)
        else:
            flags = json.loads(command[command.index("--args") + 1])
            self.assertEqual(flags, {"drc": True, "ground": opts.get("ground", False)} |
                             ({"ground_geometry": True} if opts.get("ground_geometry") else {}))
        # 独立的合成读回；不以变化后的设计重构任何导出表。
        component = {"props": {"Unique ID": "unit", "Designator": "J7"},
                     "pinInfoMap": {"01": {"number": "01", "net": "N1"}}}
        native = {"version": "2.0.0", "projectId": "synthetic", "components": {"unit": component}}
        result = {"sch": native, "pcb": native}
        if opts.get("drc"):
            result["drc"] = dict(schematic={"pass": True, "issues": []},
                                 layout={"pass": True, "issues": []},
                                 ratlines={"items": [], "hasMore": False, "total": 0})
        if opts.get("ground"):
            result["groundFills"] = 1
        if opts.get("ground_geometry"):
            result["groundGeometry"] = dict(
                schema=1, pour_id="ground", parent_id="ground", net="GND", layer=2,
                boundary=["R", 22, 50, 48, 28, 0, 0],
                fills=[dict(id="solid", fill=True, strokeWidth=0, path=["R", 25, 45, 30, 20, 0, 0])])
        if change:
            change(copy)
        return json.dumps({"ok": True, "value": result})

    def rejected(self, opts, expected, *, change=None):
        with patch.object(cli, "run", side_effect=lambda cmd: self.adapter(cmd, opts, change)) as runner, \
                patch.object(nets, "seal", wraps=nets.seal) as seal:
            with self.assertRaisesRegex(ValueError, expected) as err:
                cli.export(self.options(opts))
            reason = str(err.exception)
            for private in (str(self.home), self.path_only, "local.ecfg", "board/"):
                self.assertNotIn(private, reason)
            seal.assert_not_called()
            self.assertFalse(self.out.exists())
            return runner.call_count

    def test_valid_native_input_and_clean_copy_export_every_existing_path(self):
        for name, opts in MODES:
            with self.subTest(path=name):
                self.out = self.home / (name + ".json")
                with patch.object(cli, "run", side_effect=lambda cmd: self.adapter(cmd, opts)):
                    result = cli.export(self.options(opts))
                sch, pcb, evidence = nets.decode(self.out.read_bytes())
                self.assertEqual(sch, pcb)
                self.assertEqual(result["connectivity"], "PASS")
                self.assertEqual(result["fingerprint"], self.fingerprint)
                self.assertEqual(evidence["editor"], "fixture-editor")
                self.assertEqual(result.get("ground_fills"), 1 if opts.get("ground") else None)
                self.assertEqual(self.bytes_at(self.root), self.unchanged)
                self.assertFalse(self.copy.exists())

    def test_reopened_copy_byte_change_missing_extra_unknown_and_nonregular_every_path(self):
        for name, opts in MODES:
            for branch, reason, change in (
                ("tail", r"重开副本.*字节变化:\.ecfg",
                 lambda d: self.write(d, "local.ecfg", self.native["local.ecfg"][:-2])),
                ("network", r"重开副本.*字节变化:\.epcb2",
                 lambda d: self.write(d, "boards/pcb.epcb2", self.native["boards/pcb.epcb2"].replace(b"N1", b"N2"))),
                ("missing", r"重开副本.*缺失:\.evar", lambda d: (d / "local.evar").unlink()),
                ("additional", r"重开副本.*新增:\.ecfg",
                 lambda d: self.write(d, self.path_only + ".ecfg", b"new")),
                ("extra-not-native", r"重开副本.*新增:未登记文件",
                 lambda d: self.write(d, self.path_only + ".log", b"not an input")),
                ("extra-directory", r"重开副本.*新增:未登记目录", lambda d: (d / self.path_only).mkdir()),
                ("directory-instead-of-file", r"重开副本.*新增:未登记目录",
                 lambda d: ((d / "local.ecfg").unlink(), (d / "local.ecfg").mkdir())),
            ):
                with self.subTest(path=name, case=branch):
                    self.assertEqual(self.rejected(opts, reason, change=change), 2)
                    self.assertEqual(self.bytes_at(self.root), self.unchanged)

    def test_copy_stage_is_compared_to_independent_fixed_manifest_before_sending(self):
        snapshot = project.snapshot
        for name, opts in MODES:
            for branch in ("copy", "source", "verify-error"):
                def observed(root, dest=None, db=None):
                    if dest is not None and branch == "source":
                        (root / "local.ecfg").write_bytes(b"source-change")
                    result = snapshot(root, dest, db)
                    if dest is not None and branch != "source":
                        if branch == "verify-error":
                            raise PermissionError(13, "simulated", str(dest / (self.path_only + ".evar")))
                        (dest / "local.ecfg").write_bytes(b"copy-change")
                    return result

                pattern = {
                    "copy": r"复制后副本.*字节变化:\.ecfg",
                    "source": r"复制期间原工程.*字节变化:\.ecfg",
                    "verify-error": r"复制阶段无法读取：\.evar",
                }[branch]
                with self.subTest(path=name, case=branch), patch.object(project, "snapshot", observed):
                    self.assertEqual(self.rejected(opts, pattern), 1)
                current = self.bytes_at(self.root)
                if branch == "source":
                    self.assertEqual(current, self.unchanged | {"local.ecfg": b"source-change"})
                    self.write(self.root, "local.ecfg", self.native["local.ecfg"])
                else:
                    self.assertEqual(current, self.unchanged)

    def test_source_after_reopening_detected_even_if_copy_remains_exact(self):
        for name, opts in MODES:
            with self.subTest(path=name):
                self.assertEqual(self.rejected(opts, r"重开原工程.*字节变化:\.ecfg",
                                               change=lambda _: self.write(self.root, "local.ecfg", b"source-edit")), 2)
                self.assertEqual(self.bytes_at(self.root), self.unchanged | {"local.ecfg": b"source-edit"})
                self.write(self.root, "local.ecfg", self.native["local.ecfg"])

    def test_reopen_observation_error_blocks_seal_with_category(self):
        snapshot = project.snapshot
        for name, opts in MODES:
            def broken(root, dest=None, db=None):
                if root == self.copy and self.copy is not None:
                    raise PermissionError(13, "simulated", str(root / (self.path_only + ".epcb2")))
                return snapshot(root, dest, db)

            self.copy = None
            with self.subTest(path=name), patch.object(project, "snapshot", broken):
                self.assertEqual(self.rejected(opts, r"重开副本无法读取：\.epcb2"), 2)
            self.assertEqual(self.bytes_at(self.root), self.unchanged)

    def test_prediction_of_stable_state_not_enough_near_seal_or_publish(self):
        check = nets.check

        def late(*args, **kwargs):
            result = check(*args, **kwargs)
            self.write(self.copy, "local.ecfg", b"during review")
            return result

        with patch.object(nets, "check", side_effect=late):
            self.rejected({}, r"封存前副本.*字节变化:\.ecfg")
        seal = nets.seal

        def after_local_seal(*args, **kwargs):
            result = seal(*args, **kwargs)
            self.write(self.copy, "local.ecfg", b"after in-memory seal")
            return result

        with patch.object(nets, "seal", side_effect=after_local_seal), \
                patch.object(cli, "run", side_effect=lambda cmd: self.adapter(cmd, {})):
            with self.assertRaisesRegex(ValueError, r"发布前副本.*字节变化:\.ecfg"):
                cli.export(self.options({}))
        self.assertFalse(self.out.exists())
        self.assertEqual(self.bytes_at(self.root), self.unchanged)

    def test_existing_output_and_race_protect_existing_content(self):
        self.out.write_bytes(b"existing")
        with patch.object(cli, "run") as runner, patch.object(nets, "seal") as seal:
            with self.assertRaisesRegex(ValueError, "新文件"):
                cli.export(self.options({}))
            runner.assert_not_called()
            seal.assert_not_called()
        self.assertEqual(self.out.read_bytes(), b"existing")
        self.out = self.home / "appeared-before-seal.json"
        with patch.object(cli, "run", side_effect=lambda cmd: self.adapter(
                cmd, {}, lambda _: self.out.write_bytes(b"arrived early"))), patch.object(nets, "seal") as seal:
            with self.assertRaisesRegex(FileExistsError, "未覆盖"):
                cli.export(self.options({}))
            seal.assert_not_called()
        self.assertEqual(self.out.read_bytes(), b"arrived early")
        late = self.home / "race.json"
        self.out = late
        link = os.link

        def another_publisher(draft, target):
            target.write_bytes(b"other publisher")
            return link(draft, target)

        with patch.object(cli, "run", side_effect=lambda cmd: self.adapter(cmd, {})), \
                patch.object(os, "link", side_effect=another_publisher):
            with self.assertRaisesRegex(FileExistsError, "未覆盖"):
                cli.export(self.options({}))
        self.assertEqual(late.read_bytes(), b"other publisher")
        self.assertEqual(self.bytes_at(self.root), self.unchanged)

    def test_public_cli_emits_no_receipt_or_absolute_path_on_guard_failure(self):
        for opts in ({}, {"drc": True}):
            cmd = ["forgepcb", "export", str(self.root), "--out", str(self.out), "--scripts", str(self.scripts)]
            if opts:
                cmd.append("--drc")
            def run(command):
                return self.adapter(command, opts, lambda p: self.write(p, "local.ecfg", b"new config"))
            output = StringIO()
            with patch("sys.argv", cmd), patch.object(cli, "run", side_effect=run), redirect_stdout(output):
                self.assertEqual(cli.main(), 2)
            observed = json.loads(output.getvalue())
            self.assertEqual(set(observed), {"status", "reason"})
            self.assertIn(".ecfg", observed["reason"])
            self.assertNotIn(str(self.home), observed["reason"])
            self.assertFalse(self.out.exists())
