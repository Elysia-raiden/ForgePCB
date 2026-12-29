import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.project_host import LogicalHost
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_si3_results import CheckScope
from test_configuration_cli import prepare_fixture


class LocalScope(TestCase):
    def test_host_cannot_self_authorize_or_swap_the_observation(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            prepare_fixture(root / "inputs")
            bundle = json.loads((root / "inputs/bundle.json").read_bytes())
            db, origin = root / "store.sqlite", root / "origin"
            pin = ConfigurationService.initialize(db, origin, bundle)["pin"]
            before = db.read_bytes(), origin.read_bytes()
            target = CheckScope("rc", "sample", "run")
            ordinary = LogicalHost(db, origin, pin)
            key = ordinary.request({"op":"observe"})["observation_id"]
            self.assertEqual(ordinary.read_si3(key, target).reason, "si3_authority_unavailable")
            with self.assertRaises(ValueError):
                ordinary.request({"op":"si3", "observation_id":key, "target":"rc"})
            calls = []

            def authorize(ws):
                calls.append(True)
                host.request({"op":"close"})
                raise AssertionError("a callback cannot move this position")

            host = LogicalHost(db, origin, pin, si3_authorize=authorize)
            old = host.request({"op":"observe"})["observation_id"]
            key = host.request({"op":"observe"})["observation_id"]
            self.assertEqual(host.read_si3(old, target).state, "STALE")
            self.assertEqual(host.read_si3(key, None).state, "HOLD")
            self.assertFalse(calls)
            result = host.read_si3(key, target)
            self.assertEqual((result.state, result.rows, result.cut), ("UNVERIFIED", (), None))
            self.assertTrue(calls)
            self.assertFalse(host.closed)
            host.request({"op":"close"})
            self.assertEqual(host.read_si3(key, target).state, "STALE")
            self.assertEqual((db.read_bytes(), origin.read_bytes()), before)
