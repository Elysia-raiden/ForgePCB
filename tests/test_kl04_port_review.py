"""Real opt-in port review: registered originals, existing consumer, bounded wire."""
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import mode_lock_matrix as matrix
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_port_review import PortReviewAccess
from forgepcb.project import digest
from forgepcb.project_host import LogicalHost, serve
from forgepcb.resource_conflicts import PortLock
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from test_configuration_cli import prepare_fixture
from test_resource_conflicts import inputs


def registered(reference, revision, value):
    raw = value if isinstance(value, str) else json.dumps(value)
    return Source(reference, revision, sha256(raw.encode()).hexdigest()), raw


class Fixture:
    def __init__(self, root, *, missing=(), partial=False, unsingle=False):
        prepare_fixture(root / "inputs")
        bundle = json.loads((root / "inputs/bundle.json").read_bytes())
        task = decode(TaskPackage, bundle["task"])
        self.spec, self.library = inputs()
        self.spec["modes"] = {"run": ["console", "sensor"], "reset": ["debug"]}
        if partial:
            self.spec["ports"]["extra"] = dict(instances=["UART2"], signals={"TX": "ETX", "RX": "ERX"},
                                                peer={"TX": "in", "RX": "out"})
            self.spec["modes"]["run"].append("extra")
        if unsingle:
            self.spec["ports"]["console"]["instances"].append("UART2")
        req = registered("synthetic:requirements", "req-9", self.spec)
        lib = registered("synthetic:registered-pinmux", "model-7", self.library)
        self.requirements, self.lib_source = req[0], lib[0]
        lock_entries = [registered("synthetic:" + p + "-lock", "original-5", "fixed user resource " + p)
                        for p in ("console", "sensor", "debug")]
        self.locks = tuple(PortLock(p, instance, digest(self.spec), orig[0], "lock/" + p)
                           for (p, instance), orig in zip((("console", "UART1"), ("sensor", "I2C1"),
                                                          ("debug", "DEBUG")), lock_entries))
        decl = [registered("synthetic:declared-" + mode, "window-2", "coexists in " + mode)
                for mode in ("run", "reset")]
        self.subject = matrix.Subject("demo", bundle["logical"]["revision"], "fixed-draft", "pinmux")
        self.declarations = {mode: matrix.Declaration(self.subject, matrix.Window(mode + "-steady", "STEADY", (mode,)),
                                                    "COEXIST", source)
                             for mode, (source, _) in zip(("run", "reset"), decl)}
        added = (req, lib, *decl, *lock_entries)
        task = replace(task, sources=task.sources + tuple((src, raw) for src, raw in added
                                                         if src.reference not in missing))
        self.db, self.origin = root / "review.db", root / "anchor"
        self.pin = ConfigurationService.initialize(self.db, self.origin, bundle | {"task": json.loads(json.dumps(encode(task)))})["pin"]
        self.calls = []
        self.alter = None
        self.only = {"run", "reset"}
        self.host = LogicalHost(self.db, self.origin, self.pin, port_review_authorize=self.owner)
        self.key = self.wire({"op": "observe"})["observation_id"]

    def owner(self, host, key, workspace, cut, target, mode):
        self.calls.append((key, target, mode))
        if host is not self.host or key != self.key or cut.pin != self.pin or mode not in self.only:
            return None
        declaration = self.declarations[mode]
        auth = matrix.Authority(self.subject, digest(self.spec), digest(self.library),
                                (matrix.WindowGrant(declaration.window, declaration.fingerprint),),
                                tuple(matrix.LockGrant(lock.port, matrix.lock_fingerprint(self.subject, lock))
                                      for lock in self.locks), 20)
        access = PortReviewAccess(workspace, cut, target, mode, self.requirements,
                                  self.lib_source, self.locks, declaration, auth)
        return self.alter(access) if self.alter else access

    def wire(self, msg, host=None):
        out = StringIO()
        serve(self.host if host is None else host, [json.dumps(msg)], out)
        return json.loads(out.getvalue())

    def review(self, target="port/console", mode="run", **fields):
        msg = dict(op="port-review", target=target, mode=mode, observation_id=self.key)
        return self.wire(msg | fields)


class PortReviewTests(unittest.TestCase):
    def fixture(self, **options):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return Fixture(Path(temp.name), **options)

    def test_real_locked_pad_scoped_to_one_mode(self):
        f = self.fixture(partial=True)
        before = tuple(p.read_bytes() for p in (f.db, f.origin))
        with patch.object(matrix, "analyze", wraps=matrix.analyze) as actual:
            got = f.review()
        self.assertEqual(actual.call_count, 1)
        self.assertEqual(actual.call_args.kwargs["authority"].windows[0].window.modes, ("run",))
        self.assertEqual(got["status"], "CONFLICT", got)
        self.assertEqual(set(got), {"status", "observation_id", "target", "mode", "conflicts", "gaps"})
        row, = got["conflicts"]
        self.assertEqual((row["pad"], row["target"]["port"], row["target"]["instance"], row["target"]["role"],
                          row["peer"]["port"], row["peer"]["instance"], row["peer"]["role"]),
                         ("20", "port/console", "UART1", "TX", "port/sensor", "I2C1", "SDA"))
        self.assertEqual(row["target"]["lock"], asdict(f.locks[0].source) | {"locator": "lock/console"})
        self.assertEqual(row["peer"]["lock"], asdict(f.locks[1].source) | {"locator": "lock/sensor"})
        self.assertEqual(row["peer"]["library"], asdict(f.lib_source) | {"locator": "/functions/I2C1/SDA"})
        self.assertIn("active_port_coverage_unverified", got["gaps"])
        serial = json.dumps(got)
        for omitted in ("SWDIO", "DEBUG", "fixed user resource", "solver_witness", "UTX", "port/extra"):
            self.assertNotIn(omitted, serial)
        self.assertEqual(len(f.calls), 2)
        self.assertEqual(tuple(p.read_bytes() for p in (f.db, f.origin)), before)

    def test_scope_and_source_failures_are_not_no_conflict(self):
        f = self.fixture()
        result = f.review(mode="reset")
        self.assertEqual((result["status"], result["gaps"], result["conflicts"]),
                         ("UNKNOWN", ["target_outside_mode"], []))
        self.assertNotIn("debug", json.dumps(result))
        self.assertEqual(f.review(target="port/debug")["gaps"], ["target_outside_mode"])
        f.only = {"run"}
        self.assertEqual(f.review(mode="reset"), {"status": "HOLD"})
        for flags, gap in (({"unsingle": True}, "target_lock_unverified"),
                           ({"missing": ("synthetic:sensor-lock",)}, "active_port_coverage_unverified"),
                           ({"missing": ("synthetic:registered-pinmux",)}, "resource_basis_unverified"),
                           ({"missing": ("synthetic:declared-run",)}, "mode_declaration_unverified")):
            with self.subTest(flags=flags):
                result = self.fixture(**flags).review()
                self.assertEqual(result["status"], "UNKNOWN", result)
                self.assertEqual(result["conflicts"], [])
                self.assertIn(gap, result["gaps"])

    def test_default_and_untrusted_request_fields(self):
        f = self.fixture()
        default = LogicalHost(f.db, f.origin, f.pin)
        key = f.wire({"op": "observe"}, default)["observation_id"]
        self.assertEqual(f.wire(dict(op="port-review", observation_id=key, target="port/console", mode="run"),
                                default), {"status": "HOLD"})
        self.assertEqual(f.review(observation_id=key), {"status": "STALE"})
        for fields in (dict(locks=[]), dict(mode=True), dict(target="console"), dict(authority={}),
                       dict(target="port/console/peer"), dict(observation_id=None)):
            self.assertEqual(f.review(**fields)["status"], "ERROR")
        self.assertEqual(f.calls, [])
        f.alter = lambda access: replace(access, workspace=object())
        self.assertEqual(f.review(), {"status": "HOLD"})

    def test_final_withdrawal_and_real_task_rebind(self):
        expired = self.fixture()
        expired.alter = lambda access: access if len(expired.calls) == 1 else None
        self.assertEqual(expired.review(), {"status": "HOLD"})
        self.assertEqual(len(expired.calls), 2)
        move = self.fixture()
        def swap(access):
            if len(move.calls) == 2:
                with move.host.service._workspace(write=True) as writer:
                    task = writer.recover(expected=move.pin)["task"]
                    writer.replace_task(replace(task, generation=task.generation+1), expected=move.pin)
            return access
        move.alter = swap
        self.assertEqual(move.review(), {"status": "HOLD"})
        self.assertNotEqual(move.host.service.show()["pin"], move.pin)

    def test_final_observation_rotation_never_releases(self):
        f = self.fixture()
        def reobserve(access):
            if len(f.calls) == 2:
                f.wire({"op": "observe"})
            return access
        f.alter = reobserve
        self.assertEqual(f.review(), {"status": "STALE"})
        self.assertEqual(f.review(), {"status": "STALE"})
