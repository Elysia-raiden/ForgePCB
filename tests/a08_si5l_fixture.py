"""Independent A08 inputs, one persistent Workspace, and a real CLI driver.

This is logical data only: no model-service credentials, EDA, local runtime
solver, private observer, or synthesized service/GUI verdicts.
"""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

from forgepcb.circuit_evidence import Case, Circuit, Model, Part
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.event_inputs import LogicalDesign
from forgepcb.rules import Interval
from forgepcb.source_checks import PinTable, Source
from forgepcb.stackup import Layer, Mask, Scope, Stackup
from forgepcb.transaction_inputs import TaskPackage, encode


ROOT = Path(__file__).resolve().parents[1]
AUTHORED = Path(__file__).with_name("fixtures") / "a08_si5l_originals.json"
AUTHORED_SHA256 = "f00e48c0be5b3c0ddde82f8ded1bc2eb48ffe820c5c7e0d69c51104ddf3e71ea"
POLICY_REFERENCE = "forgepcb.configuration-policy"


def json_bytes(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def source(reference, content):
    return Source(reference, "a08-independent-1", sha256(content.encode("utf-8")).hexdigest()), content


def cli_env():
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONSTARTUP")
           and not k.startswith(("FORGEPCB_TEST_", "FORGEPCB_NGSPICE"))}
    env["PYTHONUTF8"] = "1"
    return env


class Si5lWorkspace:
    def __init__(self, test, area):
        self.t = test
        raw = AUTHORED.read_bytes()
        test.assertEqual(sha256(raw).hexdigest(), AUTHORED_SHA256)
        self.inputs = json.loads(raw)
        self.work = area / "同父 Workspace # A08"
        self.authored = area / "drafts"
        self.runtime_vacant = area / "no runtime"
        for item in (self.work, self.authored, self.runtime_vacant):
            item.mkdir()
        self.db = self.work / "project.sqlite"
        self.origin = self.work / "origin.txt"
        self.public = ROOT / "examples" / "control"
        self.requirements = json.loads((self.public / "board.json").read_bytes())
        for name, choices in self.inputs["instances"].items():
            self.requirements["ports"][name]["instances"] = choices.copy()
        self.library, text = source(
            "a08:registered-pinmux-example", (self.public / "stm32g030f6p6.json").read_text(encoding="utf-8"))
        settings = {self.inputs["manual"]: {"required": True, "default": "MANUAL"},
                    self.inputs["optional"]: {"required": False, "default": "AUTO"}}
        self.policy, policy_text = source(POLICY_REFERENCE, json_bytes(dict(
            library=asdict(self.library), locks=self.inputs["policy_locks"], checks=settings)).decode())
        self.bundle = self.write("init", self._bundle(((self.library, text), (self.policy, policy_text))))
        self.ledger_file = self.work / "independent-ledger.sqlite"
        self.ledger = Ledger.create(self.ledger_file, Budget(self.inputs["project"], **self.inputs["budget"]))
        self.empty_ledger = self.ledger.audit()
        self.initial = self.cli("init", "--bundle", self.bundle)
        self.t.assertEqual((self.initial["status"], self.initial["project_id"], self.initial["events"]),
                           ("INITIALIZED", self.inputs["project"], []))

    def _bundle(self, configuration_sources):
        project = self.inputs["project"]
        originals = {name: source("a08:" + name, text) for name, text in {
            "logical": "synthetic two-net logical circuit", "model": "synthetic potential source",
            "pin-table": "synthetic package terminals", "case": "independent nominal endpoints",
            "stack": "synthetic stack", "copper": "synthetic copper",
            "core": "synthetic dielectric", "mask": "synthetic absence of mask",
        }.items()}
        src = {name: item[0] for name, item in originals.items()}
        terminals = (("p", "supply"), ("n", "ground"))
        part = Part("input", "supply-model", 100, "mV", terminals)
        circuit = Circuit("synthetic", "ground", (part,), src["logical"], "/circuit", True)
        model = Model("supply-model", "source", ("p", "n"), 0, 500, ("run",), src["model"], "/model")
        pins = PinTable(src["pin-table"], model.id, "r1", "/pins", ("a08-independent-extractor",),
                        model.id, "synthetic", (("1", "p"), ("2", "n")), True)
        case = Case("nominal", circuit.id, "run", "nominal",
                    tuple((part.id, pin, net) for pin, net in terminals), (), part.id, "supply",
                    (("ground", 0), ("supply", 0)), 100, 50, 5, 10, 1, 20, src["case"], "/case")
        top = Layer("top", "copper", Interval(1, 2), src["copper"])
        core = Layer("core", "dielectric", Interval(4, 5), src["core"], Interval(2, 3))
        stack = Stackup(Scope(project, "1", "link", "zone", "run", "top", ("ref",), "single", 1000),
                        src["stack"], (top, core, replace(top, layer_id="ref")), Mask(src["mask"], False))
        design = LogicalDesign(project, "1", "独立合成逻辑工程", (circuit,), (model,), (case,), (pins,), stack)
        task = TaskPackage(project, 1, (("configuration", "在独立来源与父版约束下配置接口"),),
                           (("logical", "title", "不得修改图签"),),
                           (*originals.values(), *configuration_sources), "a08:independent",
                           "run", (("logical", "configuration"),))
        return dict(task=encode(task), logical=encode(design))

    def write(self, name, value):
        path = self.authored / (name + ".json")
        with path.open("xb") as handle:
            handle.write(json_bytes(value))
        return path

    def draft(self, *, pair=None, locks=None):
        requirements = json.loads(json_bytes(self.requirements))
        if pair is not None:
            for port, instance in zip(("console", "sensor"), pair, strict=True):
                requirements["ports"][port]["instances"] = [instance]
        document = dict(requirements=requirements, library=asdict(self.library),
                        checks={self.inputs["optional"]: "DISABLED"})
        if locks is not None:
            document["locks"] = locks.copy()
        return document

    def cli(self, action, *args, code=0):
        child = subprocess.run(
            [sys.executable, "-S", "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
            cwd=ROOT, env=cli_env(), capture_output=True, encoding="utf-8", timeout=30)
        self.t.assertEqual((child.returncode, child.stderr), (code, ""), child.stdout)
        self.t.assertEqual(len(child.stdout.splitlines()), 1, child.stdout)
        return json.loads(child.stdout)

    def preview(self, path, *, feasible=True):
        return self.cli("preview", "--draft", path, code=0 if feasible else 1)

    def confirm(self, path, preview, actor, operation, *, code=0):
        return self.cli("confirm", "--draft", path, "--pin", preview["pin"],
                        "--preview-digest", preview["preview_digest"], "--actor", actor,
                        "--operation-id", operation, code=code)

    def snapshot(self):
        return {path.relative_to(self.work).as_posix(): self._file_identity(path)
                for path in self.work.rglob("*") if path.is_file()}

    @staticmethod
    def _file_identity(path):
        info = path.stat()
        return (sha256(path.read_bytes()).hexdigest(), info.st_size, info.st_mtime_ns, info.st_ino)

    def assert_no_runtime(self):
        self.t.assertEqual(self.ledger.audit(), self.empty_ledger)
        self.t.assertEqual(self.empty_ledger["rows"], [])
        self.t.assertEqual((self.empty_ledger["calls"], self.empty_ledger["held_micros"]), (0, 0))
        self.t.assertEqual(set(self.snapshot()), {self.db.name, self.origin.name, self.ledger_file.name})
        self.t.assertEqual(tuple(self.runtime_vacant.iterdir()), ())
