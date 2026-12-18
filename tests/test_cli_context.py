"""在真实 CLI 子进程中核对 P03；配置用公共例，几何和原件为合成输入。"""
from base64 import b64decode
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import time
import unittest
from zlib import compress, crc32

from forgepcb import context_budget as cb, resources
from forgepcb.cli_context_inputs import document
from forgepcb.configuration import Actor, Configuration
from forgepcb.placement_review import Rect
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.task_context import Origin, RelationFact, Task, Window, pin_key
from forgepcb.task_context_access import Access, Version
from forgepcb.task_context_original import Location, Manifest, OriginalFile, OriginalRequest
from test_configuration import BASE, USER, physical, value, write_permission
from test_task_context import approved_access, fixture, keys_for, source


def png_chunk(kind, data):
    return pack(">I", len(data)) + kind + data + pack(">I", crc32(kind + data))


def test_raster_payload(*bodies, width=1, height=1):
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
            + b"".join(png_chunk(b"IDAT", body) for body in bodies) + png_chunk(b"IEND", b""))


class CLITests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        now = int(time())
        self.expires = now + 3600
        self.cfg = Configuration.create(self.root / "config.db", project="project", mode="run",
                                        resource_spec=resources.read(BASE / "board.json"),
                                        resource_library=resources.read(BASE / "stm32g030f6p6.json"),
                                        initial=((USER, (write_permission(),)),))
        self.initial = self.cfg.recover()
        self.host_path = self.root / "host.json"
        self.host = dict(format="forgepcb.context-host/1", project="project",
                         configuration=dict(file="config.db", origin=self.cfg.origin),
                         actor=asdict(USER), configuration_read=True,
                         edit_keys=[["resource","console"],["resource","sensor"],["lock","console"],
                                    ["lock","sensor"],["fact","label"]],
                         approvals={}, capture=None, tasks={}, originals={})

    def json_file(self, name, data):
        path = self.root / name
        path.write_text(canonical(data), encoding="utf-8")
        return path

    def cli(self, *args, code=0, env_adjust=None):
        path = self.json_file("host.json", self.host)
        env = os.environ | {"FORGEPCB_CONTEXT_HOST": str(path),
                            "FORGEPCB_CONTEXT_HOST_SHA256": sha256(path.read_bytes()).hexdigest()}
        for k, v in (env_adjust or {}).items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
        p = subprocess.run([sys.executable, "-B", "-m", "forgepcb", "context", *map(str, args)],
                           text=True, capture_output=True, env=env)
        self.assertEqual(p.returncode, code, (args, p.stdout, p.stderr))
        return document(p.stdout) if p.stdout else p.stderr

    def draft(self, op, *edits, **extra):
        return self.json_file(op + ".json", dict(operation=op, parent=self.cfg.recover()["pin"],
                                                edits=[asdict(e) for e in edits]) | extra)

    def approval(self, request, proposal):
        row = document(request.read_bytes())
        self.host["approvals"][proposal] = dict(operation=row["operation"], parent=row["parent"],
              actor=self.host["actor"].copy(), approver=asdict(USER), starts=0, expires=self.expires,
              withdrawn=False)

    def config_commit(self, op, *edits):
        request = self.draft(op, *edits)
        proposal = self.cli("preview", request)["proposal"]
        self.approval(request, proposal)
        return self.cli("commit", request, "--approve", proposal)

    def capture(self, cap=None, *, allow_right=True, issue=True, issuance="cli-fixture-review"):
        if cap is None:
            cap, left, right, ground = fixture()
        else:
            _, left, right, ground = fixture()
        _, ver, _ = cap.prepare("run")
        original = b"unknown prefix, ORIGINAL, other bytes"
        src = Source("fixture:raw", ver.revision, sha256(original).hexdigest())
        loc = Location("native:1", "sheet", 16, 8)
        request = OriginalRequest(ver, "raw", "board", src.sha256, loc)
        cap = replace(cap, origins=(Origin("copper/local", request),))
        manifest = Manifest(ver, (OriginalFile("raw", "board", src, (loc,), "public", 0, self.expires),))
        self.host["originals"] = {"raw-window": dict(request=asdict(request), manifest=asdict(manifest),
                    manifest_sha256=manifest.fingerprint, file="raw.dat",
                    access=self.access(ver, request.selector, (request.object_id,), (request.fact_id,)))}
        (self.root / "raw.dat").write_bytes(original)
        _, ver, stamp = cap.prepare("run")
        task = Task(ver, "route", "propose", ("copper/local",), Window("board-top", ("top",), Rect(-1, 1, 11, 10)))
        permitted = keys_for(cap, left, right, ground) | {row.key for row in cap.relations}
        if not allow_right:
            permitted.remove(pin_key(right, "01"))
        scope = self.scope(ver, task.selector, permitted, permitted)
        if issue:
            scope = approved_access(task, cap, ver, stamp, scope, issuance=issuance)
        self.host["tasks"] = {"local-route": dict(task=asdict(task), access=asdict(scope))}
        locks = cap.locks
        i = locks.intent
        intent = dict(project_id=i.project_id, parent_revision=i.parent_revision,
                      mode=i.mode, source=i.source, interface_source=i.interface_source,
                      pinout=[(key, asdict(lock)) for key, lock in i.pinout.items()],
                      conditions=i.conditions, allowed=i.allowed)
        binding = dict(parent=asdict(locks.parent), baseline_hash=locks.baseline_hash,
                       intent=intent)
        data = dict(format="forgepcb.context-capture/1", history=cap.readback.history.dumps(),
                    identity=asdict(cap.readback.expected), physical=asdict(cap.readback.physical),
                    physical_sha256=cap.readback.expected_physical_sha256,
                    coordinate_ref=cap.coordinate_ref, classification=cap.classification,
                    routes=[asdict(r) for r in cap.routes], relations=[asdict(r) for r in cap.relations],
                    origins=[asdict(r) for r in cap.origins], locks=binding, events=None)
        f = self.json_file("capture.json", data)
        self.host["capture"] = dict(file=f.name, sha256=sha256(f.read_bytes()).hexdigest(),
                                   stamp=stamp, version=asdict(ver), configuration_pin=self.cfg.recover()["pin"],
                                   frame=dict(coordinate_ref="board-top", units="nm",
                                              axes=dict(x="right", y="down", layers="top_to_bottom"),
                                              layer_order=["top","core","ref"]))
        return left, right, ground

    def access(self, ver, selector, objects, facts):
        return asdict(self.scope(ver, selector, objects, facts))

    def scope(self, ver, selector, objects, facts):
        target = cb.Target("parser", "local_parser", self.host["actor"]["id"], "p03-local", "1")
        return Access(cb.Grant(ver.scope(selector), target, tuple(sorted(objects)),
                               tuple(sorted(facts)), ("public",), 32000, 0), 0, self.expires, False)

    def test_z02_three_configuration_paths_and_public_conflict(self):
        choices = (physical("console", ["USART1","USART2"], nature="DESIGN_CHOICE"),
                   physical("sensor", ["I2C1"], nature="DESIGN_CHOICE"))
        results, rejects = [], []
        for name, actors in (("manual", ("USER","USER")), ("model", ("AGENT","AGENT")),
                             ("mixed", ("USER","AGENT"))):
            self.cfg = Configuration.create(self.root / (name + ".db"), project="project", mode="run",
                                            resource_spec=resources.read(BASE / "board.json"),
                                            resource_library=resources.read(BASE / "stm32g030f6p6.json"),
                                            initial=((USER, (write_permission(),)),))
            self.host["configuration"] = dict(file=name + ".db", origin=self.cfg.origin)
            for idx, role in enumerate(actors):
                self.host["actor"] = dict(id=role.lower(), role=role)
                self.assertEqual(self.config_commit(name + str(idx), choices[idx])["status"], "COMMITTED")
            self.assertEqual([r["actor"]["role"] for r in self.cfg.recover()["events"]], list(actors))
            results.append(self.cli("config")["resources"])
            self.host["actor"] = asdict(USER)
            self.config_commit(name + "-lock", physical("sensor", "I2C1"))
            impossible = self.draft(name + "-two-locks", physical("console","USART1"))
            report = self.cli("preview", impossible, code=1)
            self.assertEqual(report["status"], "REJECT")
            rejects.append(report["resources"])
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[1], results[2])
        self.assertEqual(results[0]["feasible"], [{"console":"USART2","debug":"SWD","sensor":"I2C1"}])
        self.assertEqual({r["resource"] for r in results[0]["conflicts"]}, {"1","20"})
        self.assertIn("PB6", canonical(results[0]["conflicts"]))
        self.assertIn("PB7", canonical(results[0]["conflicts"]))
        self.assertEqual(rejects[0], rejects[1])
        self.assertEqual(rejects[1], rejects[2])
        self.assertEqual(rejects[0]["resolution_options"]["console"], ["USART2"])
        self.host["actor"] = dict(id="assistant", role="AGENT")
        self.assertEqual(self.config_commit("model-fills-unlocked", physical(
            "console", ["USART2"], nature="DESIGN_CHOICE"))["status"], "COMMITTED")
        locked = self.cli("config")["resources"]
        self.assertEqual(locked["locks"], {"sensor":"I2C1"})
        self.assertEqual(locked["feasible"], results[0]["feasible"])

    def test_z07_preview_approval_cas_and_replay(self):
        first = self.cli("changes")
        request = self.draft("commit-one", value("label","hello"))
        stale = self.draft("stale-op", value("label","stale"))
        proposal = self.cli("preview", request)["proposal"]
        stale_proposal = self.cli("preview", stale)["proposal"]
        self.assertEqual(self.cli("commit", request, "--approve", proposal, code=1)["reason"],
                         "explicit_approval_required")
        self.cli("config")
        self.assertEqual(self.cli("changes", "--since", first["next_change_cursor"])["status"], "UNCHANGED")
        self.assertEqual(self.cfg.recover(), self.initial)
        self.approval(request, proposal)
        self.approval(stale, stale_proposal)
        self.assertEqual(self.cli("commit", request, "--approve", proposal)["status"], "COMMITTED")
        self.assertEqual(self.cli("commit", request, "--approve", proposal)["status"], "ALREADY_COMMITTED")
        self.assertEqual(self.cli("commit", stale, "--approve", stale_proposal, code=1)["status"], "STALE")
        doc = document(request.read_bytes())
        doc["edits"][0]["value"] = "different content"
        request = self.json_file(request.name, doc)
        self.assertEqual(self.cli("commit", request, "--approve", proposal, code=2)["status"], "ERROR")
        changes = self.cli("changes", "--since", first["next_change_cursor"])
        self.assertEqual(changes["status"], "CHANGES")
        self.assertEqual([row["operation"] for row in changes["events"]], ["commit-one"])
        self.assertEqual(changes["events"][0]["changes"][0]["after"]["value"], "hello")
        self.assertEqual(self.cli("changes", "--since", first["next_change_cursor"]), changes)
        after = self.cli("changes", "--since", changes["next_change_cursor"])
        self.assertEqual(after["events"], [])
        gap = self.cli("changes", "--gap", "--since", first["next_change_cursor"])
        self.assertEqual(gap["reason"], "known_gap")
        self.assertEqual(gap["next_change_cursor"], changes["next_change_cursor"])
        self.assertEqual(self.cli("changes", "--kind", "lock", "--since",
                                  first["next_change_cursor"], code=1)["reason"], "change_cursor_scope")
        self.assertEqual(len(self.cfg.recover()["events"]), 1)
        self.assertFalse(self.cfg.recover()["runtime"])

    def test_snapshot_pages_are_recoverable_and_fail_closed_after_a_commit(self):
        self.config_commit("first", value("label","hello"))
        initial = self.cli("changes", "--gap", "--limit", "1")
        cursor = initial["snapshot"]["next_snapshot_cursor"]
        self.assertTrue(cursor)
        second = self.cli("changes", "--snapshot-cursor", cursor, "--limit", "1")
        self.assertIsNone(second["snapshot"]["next_snapshot_cursor"])
        self.assertEqual(second["snapshot"]["values"][0]["key"], ["fact","label"])
        self.assertEqual(second["next_change_cursor"], initial["next_change_cursor"])
        self.config_commit("next", value("label","another"))
        self.assertEqual(self.cli("changes", "--snapshot-cursor", cursor, "--limit", "1", code=1)["status"], "STALE")
        self.assertEqual(self.cli("changes", "--since", initial["next_change_cursor"])["events"][0]["operation"],
                         "next")

    def test_reject_claimed_principal_approval_or_alternate_host(self):
        self.host["actor"] = dict(id="assistant", role="AGENT")
        first = self.draft("forged", physical("sensor", "I2C1"), actor=asdict(USER), approved=True)
        self.assertEqual(self.cli("preview", first, code=2)["status"], "ERROR")
        normal = self.draft("attempt", physical("sensor", "I2C1"))
        verdict = self.cli("preview", normal, code=1)
        self.assertEqual(verdict["authority"][0]["reason"], "user_boundary")
        self.approval(normal, verdict["proposal"])
        self.assertEqual(self.cli("commit", normal, "--approve", verdict["proposal"], code=1)["status"], "REJECT")
        fake = self.json_file("other.json", self.host | {"actor": asdict(USER)})
        self.assertIn("unrecognized arguments", self.cli("config", "--host", fake, code=2))
        self.assertEqual(self.cli("config", env_adjust={"FORGEPCB_CONTEXT_HOST": str(fake)}, code=2)["status"], "ERROR")
        self.assertEqual(self.cfg.recover(), self.initial)

    def test_deployment_rejects_untrusted_writes_and_recovers(self):
        # 只放宽临时合成目录/文件的一项权限，不改系统或项目权限。
        self.assertEqual(self.cli("config")["status"], "CURRENT")
        for path, reason in (
            (self.root, "启动器目录必须由部署人控制"),
            (self.host_path, "不信任可被替换的部署文件"),
            (self.root / self.host["configuration"]["file"], "不信任可被替换的部署文件"),
        ):
            with self.subTest(name=path.name):
                if os.name == "nt":
                    def change(*args):
                        subprocess.run(["icacls", str(path), *args], check=True, capture_output=True)
                    change("/grant", "*S-1-1-0:(W)")  # Everyone；不受系统显示语言影响。
                    try:
                        self.assertEqual(self.cli("config", code=2)["reason"], reason)
                    finally:
                        change("/remove:g", "*S-1-1-0")
                else:
                    mode = path.stat().st_mode & 0o777
                    path.chmod(mode | 0o020)
                    try:
                        self.assertEqual(self.cli("config", code=2)["reason"], reason)
                    finally:
                        path.chmod(mode)
                self.assertEqual(self.cli("config")["status"], "CURRENT")

    @unittest.skipUnless(os.name == "nt", "需真实 Windows 访问控制")
    def test_deployment_rejects_windows_replaceable_ancestor(self):
        outer = self.root  # 仅本测试专属临时目录，不更改全局 TMP。
        filename = self.host["configuration"]["file"]
        self.root = outer / "deployment"
        self.root.mkdir()
        (self.root / filename).write_bytes((outer / filename).read_bytes())
        self.assertEqual(self.cli("config")["status"], "CURRENT")
        subprocess.run(["icacls", str(outer), "/grant", "*S-1-1-0:(DC)"],
                       check=True, capture_output=True)
        try:
            self.assertEqual(self.cli("config", code=2)["reason"], "启动器目录必须由部署人控制")
        finally:
            subprocess.run(["icacls", str(outer), "/remove:g", "*S-1-1-0"],
                           check=True, capture_output=True)
        self.assertEqual(self.cli("config")["status"], "CURRENT")

    def test_deployment_still_requires_pin_and_regular_configuration(self):
        allowed = self.cli("config")
        self.assertEqual(allowed["status"], "CURRENT")
        for pin in (None, "0"*64):
            with self.subTest(pin=pin):
                self.assertEqual(self.cli("config", code=2,
                    env_adjust={"FORGEPCB_CONTEXT_HOST_SHA256": pin})["status"], "ERROR")
        (self.root / "not-a-file").mkdir()
        self.host["configuration"]["file"] = "not-a-file"
        self.assertEqual(self.cli("config", code=2)["reason"], "不信任可被替换的部署文件")
        self.assertEqual(self.cfg.recover(), self.initial)

    def test_z04_z06_z07_bounded_same_facts_through_actual_cli(self):
        left, right, ground = self.capture()
        args = ("query", "--task", "local-route", "--limit", "50")
        results = {view: self.cli(*args, "--view", view)
                   for view in ("structured", "text", "topology", "coordinates", "render")}
        self.assertEqual(len({v["selection_digest"] for v in results.values()}), 1)
        entries = results["structured"]["representation"]
        expected = {"copper/local", "copper/later", "copper/neighbor", "corridor/neck", "constraint/share",
                    "return/reference", "net/signal", "layer/top", "layer/core", "layer/ref", "solder-mask",
                    pin_key(left, "01"), pin_key(right, "01"), "lock/" + pin_key(right, "01"),
                    "component/" + left, "component/" + right, "placement/" + left, "placement/" + right}
        self.assertEqual({row["object_id"] for row in entries["facts"]}, expected)
        self.assertNotIn(ground, canonical(results))
        self.assertNotIn("copper/irrelevant", canonical(results))
        for result in results.values():
            self.assertEqual(result["representation"]["facts"], entries["facts"])
            self.assertEqual(result["representation"]["gaps"], entries["gaps"])
            self.assertEqual(result["version"], self.host["capture"]["version"])
        projections = {row["object_id"]: {k:v for k,v in row.items() if k != "object_id"}
                       for row in entries["nodes"]}
        self.assertEqual(projections, {key: document(line) for key,line in results["text"]["representation"]["lines"]})
        self.assertEqual(projections, {row["object_id"]: {k:v for k,v in row.items() if k != "object_id"}
                                       for row in results["coordinates"]["representation"]["objects"]})
        self.assertEqual(projections["copper/local"]["layer"], "top")
        self.assertEqual(projections["copper/local"]["data"]["vertices_nm"], [[0,5],[20,5]])
        self.assertEqual(entries["frame"]["units"], "nm")
        self.assertEqual(entries["frame"]["axes"]["y"], "down")
        self.assertEqual(entries["frame"]["layer_order"], ["top","core","ref"])
        origin = next(r for r in entries["facts"] if r["object_id"] == "copper/local")
        self.assertEqual(origin["original_ref"], "raw-window")
        self.assertEqual(results["render"]["representation"]["render"]["reason"], "no_trusted_render")
        self.assertEqual(self.cli(*args, "--known", results["text"]["selection_digest"])["unchanged"], True)
        page = self.cli("query", "--task", "local-route", "--limit", "1")
        self.assertEqual(len(page["representation"]["facts"]), 1)
        self.assertEqual(page["counts"]["omitted"], len(expected)-1)
        page2 = self.cli("query", "--task", "local-route", "--limit", "1", "--cursor", page["next_page_cursor"])
        self.assertEqual(page["selection_digest"], page2["selection_digest"])
        self.assertNotEqual(page["representation"]["facts"], page2["representation"]["facts"])
        self.assertEqual(self.cli("changes", "--since", page["next_page_cursor"], code=2)["status"], "ERROR")
        self.assertEqual(self.cfg.recover(), self.initial)
        self.config_commit("changed", value("label", "new"))
        self.assertEqual(self.cli("query", "--task", "local-route", code=1)["status"], "STALE")
        self.host["capture"]["configuration_pin"] = self.cfg.recover()["pin"]
        self.assertEqual(self.cli("query", "--task", "local-route", "--limit", "1", "--cursor",
                                  page["next_page_cursor"], code=1)["reason"], "fact_cursor_scope")

    def test_h4_stale_signed_selection_blocks_cli_cursors_and_cached_views(self):
        cap, *_ = fixture()
        occupancy = RelationFact("constraint/h4-synthetic", source("H4_SYNTHETIC_SOURCE"),
                                 "H4_SYNTHETIC_LOCATOR", ("corridor/neck",),
                                 ("top",), Rect(30, 2, 39, 9))
        cap = replace(cap, relations=(*cap.relations, occupancy))
        args = ("query", "--task", "local-route", "--limit", "1")
        self.capture(cap, issue=False)
        # 模拟旧部署：旧 ACL 字段齐全，未登记任何可信签发；不能进入查询。
        legacy = self.host["tasks"]["local-route"]["access"]
        del legacy["approval"], legacy["authorization_sha256"]
        self.assertEqual(self.cli(*args, code=1), dict(
            status="DENIED", reason="selection_authorization_required", writes=0))
        self.capture(cap)
        old_access = self.host["tasks"]["local-route"]["access"]
        first = self.cli(*args)
        self.assertEqual(first["status"], "CONTEXT")
        noise = replace(occupancy, key="constraint/ignored", depends_on=(), mode="sleep")
        self.capture(replace(cap, relations=(*cap.relations, noise)), issue=False)
        self.host["tasks"]["local-route"]["access"] = old_access
        self.assertEqual(self.cli(*args, "--cursor", first["next_page_cursor"])["status"], "CONTEXT")
        new_cap = replace(cap, relations=(*cap.relations[:-1], replace(
            occupancy, bounds=Rect(31, 3, 45, 10), locator="H4_SYNTHETIC_UPDATED")))
        self.capture(new_cap, issuance="separate-cli-renewal")
        row = self.host["tasks"]["local-route"]
        new_access = row["access"]
        row["access"] = old_access
        for extra in ((), ("--cursor", first["next_page_cursor"]), ("--known", first["selection_digest"])):
            denied = self.cli(*args, *extra, code=1)
            self.assertEqual(denied, dict(status="DENIED", reason="selection_authorization_stale",
                                         entries=[], writes=0, write_authorized=False))
        row["access"] = old_access | {"approval": new_access["approval"]}
        self.assertEqual(self.cli(*args, code=1)["reason"], "selection_authorization_binding")
        row["access"] = new_access
        self.assertEqual(self.cli(*args, "--cursor", first["next_page_cursor"], code=1)["status"], "STALE")
        safe = self.cli("query", "--task", "local-route", "--limit", "50")
        facts = {fact["object_id"]: fact for fact in safe["representation"]["facts"]}
        self.assertEqual(facts[occupancy.key]["locator"], "H4_SYNTHETIC_UPDATED")
        self.assertEqual(safe["writes"], 0)
        self.assertEqual(self.cfg.recover(), self.initial)

    def test_frame_units_layers_and_rights_do_not_follow_query_claims(self):
        _, right, _ = self.capture(allow_right=False)
        args = ("query", "--task", "local-route", "--view", "coordinates", "--limit", "50")
        data = self.cli(*args, code=1)
        self.assertEqual(data["status"], "UNKNOWN")
        self.assertNotIn(pin_key(right,"01"), canonical(data))
        self.assertGreater(data["counts"]["reasons"]["read_scope_gap"], 0)
        frame = self.host["capture"]["frame"]
        for broken in ({k:v for k,v in frame.items() if k != "units"},
                       frame | {"layer_order":["ref","core","top"]},
                       frame | {"axes": frame["axes"] | {"y":"up"}},
                       frame | {"units":"mil"}):
            self.host["capture"]["frame"] = broken
            self.assertEqual(self.cli(*args, code=2)["status"], "ERROR")
        self.host["capture"]["frame"] = frame
        self.host["actor"] = dict(id="intruder", role="AGENT")
        self.assertEqual(self.cli(*args, code=1)["reason"], "fact_principal")

    def test_original_remains_independent_of_parser_and_requires_current_access(self):
        self.capture()
        (self.root / "capture.json").write_text("unknown-unsupported-contents", encoding="utf-8")
        self.assertEqual(self.cli("query", "--task", "local-route", code=2)["status"], "ERROR")
        raw = self.cli("original", "--ref", "raw-window")
        self.assertEqual(raw["status"], "READ")
        self.assertEqual(raw["parse_status"], "NOT_EVALUATED")
        self.assertEqual(b64decode(raw["data"]), b"ORIGINAL")
        self.assertEqual(self.cli("original", "--ref", "raw.dat", code=1)["reason"], "original_not_authorized")
        self.host["originals"]["raw-window"]["access"]["withdrawn"] = True
        (self.root / "raw.dat").unlink()
        self.assertEqual(self.cli("original", "--ref", "raw-window", code=1)["reason"], "inactive_read_grant")

    def test_query_does_not_reveal_an_original_alias_without_its_own_projection_grant(self):
        self.capture()
        args = ("query", "--task", "local-route", "--limit", "1")
        initial = self.cli(*args)
        expected = initial["representation"]["facts"][0]
        self.assertEqual(expected["original_ref"], "raw-window")
        allowed = deepcopy(self.host["originals"]["raw-window"])

        def edits(row, *p):
            parent = row
            for k in p[:-2]:
                parent = parent[k]
            parent[p[-2]] = p[-1]

        controls = (
            ("foreign", ("access", "grant", "target", "actor", "other")),
            ("revoked", ("access", "withdrawn", True)),
            ("expired", ("access", "expires", 1)),
            ("wrong_project", ("access", "grant", "scope", "project", "other")),
            ("wrong_version", ("manifest", "version", "revision", "another")),
            ("wrong_source", ("manifest_sha256", "1"*64)),
            ("wrong_fact", ("access", "grant", "facts", ["location/unrelated"])),
            ("too_small", ("access", "grant", "max_bytes", 80)),
            ("byte_unavailable", ("file", "no.dat")),
        )
        for name, change in controls:
            with self.subTest(name=name):
                forbidden = deepcopy(allowed)
                edits(forbidden, *change)
                alias = "NONDISCLOSED_ORIGINAL_" + name
                self.host["originals"] = {alias: forbidden}
                data = self.cli(*args)
                self.assertNotIn(alias, canonical(data))
                self.assertEqual(data["representation"]["facts"][0],
                                 {k:v for k,v in expected.items() if k != "original_ref"})
                self.assertEqual(data["selection_digest"], initial["selection_digest"])
        # 相同位置的未授权名称不能覆盖独立获准的深链接。
        self.host["originals"]["raw-window"] = allowed
        self.assertEqual(self.cli(*args)["representation"]["facts"][0], expected)

    def register_render(self, raw, page, keys):
        v = Version(**self.host["originals"]["raw-window"]["request"]["version"])
        source = Source("fixture:synthetic-raster-receipt", v.revision, sha256(raw).hexdigest())
        loc = Location("synthetic-raster", "sheet", 0, len(raw))
        request = OriginalRequest(v, "render", "window", source.sha256, loc)
        manifest = Manifest(v, (OriginalFile("render", "window", source, (loc,), "public", 0, self.expires),))
        self.host["originals"]["synthetic-raster"] = dict(request=asdict(request), manifest=asdict(manifest),
                    manifest_sha256=manifest.fingerprint, file="render.png",
                    access=self.access(v, request.selector, (request.object_id,), (request.fact_id,)))
        (self.root / "render.png").write_bytes(raw)
        self.host["renders"] = {"local-route": dict(selection_digest=page["selection_digest"], objects=keys,
                                                      original_ref="synthetic-raster", media_type="image/png")}

    def test_render_uses_exact_trusted_selection_and_authorized_complete_original(self):
        self.capture()
        args = ("query", "--task", "local-route", "--limit", "1")
        page = self.cli(*args)
        keys = [row["object_id"] for row in page["representation"]["facts"]]
        compressed = compress(b"\0\x80")
        self.register_render(test_raster_payload(compressed[:3], compressed[3:]), page, keys)
        report = self.cli(*args, "--view", "render")["representation"]["render"]
        self.assertEqual(report["status"], "AVAILABLE")
        self.assertFalse(report["bytes_included"])
        self.assertEqual(report["objects"], keys)
        self.assertEqual(self.cli(*args, "--view", "render", "--cursor", page["next_page_cursor"])
                         ["representation"]["render"]["reason"], "render_coverage_or_version")
        self.host["originals"]["synthetic-raster"]["access"]["withdrawn"] = True
        self.assertEqual(self.cli(*args, "--view", "render")["representation"]["render"]["status"], "UNAVAILABLE")

    def test_render_rejects_sealed_but_undecodable_or_oversized_content(self):
        self.capture()
        args = ("query", "--task", "local-route", "--limit", "1")
        page = self.cli(*args)
        keys = [row["object_id"] for row in page["representation"]["facts"]]
        valid = compress(b"\0\x80")
        controls = (
            ("not_zlib", test_raster_payload(b"complete-chunk-not-compressed-data")),
            ("truncated_zlib", test_raster_payload(valid[:-2])),
            ("truncated_png", test_raster_payload(valid)[:-1]),
            ("dimensions", test_raster_payload(valid, width=1025)),
            ("excess_inflate", test_raster_payload(compress(b"\0" * 2000000))),
            ("trailing_zlib", test_raster_payload(valid + valid)),
            ("unknown_filter", test_raster_payload(compress(b"\x05\x80"))),
            ("short_scanline", test_raster_payload(compress(b"\0"))),
        )
        for name, payload in controls:
            with self.subTest(name=name):
                self.register_render(payload, page, keys)
                got = self.cli(*args, "--view", "render")["representation"]["render"]
                self.assertEqual(got["status"], "UNAVAILABLE")
                self.assertEqual(got["reason"], "render_original_not_verified")
                self.assertNotIn("original_ref", got)
