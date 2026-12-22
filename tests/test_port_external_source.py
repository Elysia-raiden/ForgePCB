"""Synthetic independent owner declarations over actual cold config workspaces."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic_ns
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_object_facts import FactCut, _source, read_fragment
from forgepcb.port_external_source import Declaration, HostObservation, Selection, SourceLocation, read_location
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import LogicalDesign, decode, encode
from forgepcb.transactions import Workspace
from test_configuration_cli import ROOT, prepare_fixture


TARGET = Selection("port/sensor", "SDA", "external/J7/pin2", "receiver_limit")
SIBLING = replace(TARGET, target="port/peer_sensor")
EXTERNAL = "fixture:external-connector"
ALIAS = "fixture:other-original-same-bytes"
UNRELATED = "fixture:irrelevant-external-original"
TEXT = "Independent synthetic interface declaration\nJ7 pin 2 maximum 1800 mV (synthetic)\nNot a PCB reading\n"


def _source_with(reference, revision, text):
    return Source(reference, revision, sha256(text.encode("utf-8")).hexdigest())


def _json(path, value):
    path.write_text(canonical(value), encoding="utf-8")
    return path


class Fixture:
    def __init__(self, test, *, mode="run", shelf=None):
        self.test = test
        temp = TemporaryDirectory(dir=shelf)
        test.addCleanup(temp.cleanup)
        self.area = Path(temp.name)
        self.work = self.area / "workspace"
        self.work.mkdir()
        self.db, self.origin = self.work / "config.sqlite", self.work / "origin"
        self.env = {key: val for key, val in os.environ.items() if not key.startswith(("FORGEPCB_", "PYTHON"))}
        self.env.update(TEMP=str(self.area), TMP=str(self.area))
        originals = self.area / "declared"
        prepare_fixture(originals, lock="USART2")
        self.bundle = json.loads((originals / "bundle.json").read_bytes())
        self.draft = json.loads((originals / "ready.json").read_bytes())
        self.external = _source_with(EXTERNAL, "1", TEXT)
        self.alias = _source_with(ALIAS, "1", TEXT)
        self.ignore = _source_with(UNRELATED, "7", "Another declaration\nDo not leak this original\n")
        self.bundle["task"]["sources"] += [[asdict(src), text] for src, text in (
            (self.external, TEXT), (self.alias, TEXT),
            (self.ignore, "Another declaration\nDo not leak this original\n"))]
        self.mode = mode
        if mode != "run":
            logical = decode(LogicalDesign, self.bundle["logical"])
            stackup = replace(logical.stackup, scope=replace(logical.stackup.scope, mode=mode))
            self.bundle["logical"] = encode(replace(logical, stackup=stackup))
            self.bundle["task"]["mode"] = mode
        req = self.draft["requirements"]
        req["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        req["ports"]["peer_sensor"] = {
            "instances": ["I2C1"], "signals": {"SCL": "PEER_SCL", "SDA": "PEER_SDA"},
            "peer": {"SCL": "od", "SDA": "od"},
        }
        req["modes"]["run"].append("peer_sensor")
        req["modes"]["standby"] = ["debug", "peer_sensor"]
        req["pullups"].update(PEER_SCL=4700, PEER_SDA=4700)
        self.draft["locks"] = {"sensor": "I2C2"}
        self.head = self.cli("init", "--bundle", _json(self.area/"bundle.json", self.bundle))
        self.confirm("initial")
        self.service = ConfigurationService._locate(self.db, self.origin)
        self.cut = self.observe_cut()
        self.workspace_origin = self.origin.read_text(encoding="ascii").strip()

    def raw_cli(self, verb, *args, root=ROOT):
        return subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", verb,
                               "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
                              cwd=root, env=self.env, capture_output=True, timeout=30)

    def cli(self, verb, *args):
        result = self.raw_cli(verb, *args)
        self.test.assertEqual((result.returncode, result.stderr), (0, b""), result.stdout)
        return json.loads(result.stdout)

    def confirm(self, name, *, after_premise_change=False):
        if after_premise_change:
            # Source-only task updates leave the previous confirmation
            # historical. An identical configuration cannot confirm again.
            self.draft["checks"]["spice"] = (
                "AUTO" if self.draft["checks"]["spice"] == "DISABLED" else "DISABLED")
        args = ("--pin", self.head["pin"], "--draft", _json(self.area/(name+".json"), self.draft))
        trial = self.cli("preview", *args)
        self.test.assertTrue(trial["can_confirm"], trial)
        receipt = self.cli("confirm", *args, "--preview-digest", trial["preview_digest"],
                           "--operation-id", name, "--actor", "independent synthetic configuration owner")
        self.head = self.cli("show")
        self.test.assertEqual((receipt["state"], self.head["events"][-1]), ("COMMITTED", receipt["event"]))

    def observe_cut(self):
        head = self.cli("show", "--pin", self.head["pin"])
        self.test.assertEqual(head, self.head)
        return FactCut(head["project_id"], head["pin"], head["revision"], head["generation"],
                       self.mode, head["event_checkpoint"])

    def declare(self, selection=TARGET, *, source=None, lines=(2, 2), cut=None):
        # Models an independent document owner. The selector never tells
        # this holder which request was made or what original it should attest.
        return Declaration(self.workspace_origin, self.cut if cut is None else cut, selection,
                           SourceLocation(self.external if source is None else source, *lines))

    def owner(self, declarations=(), allowed=(), *, cut=None, origin=None, retired=None, expiry=None):
        cut = self.cut if cut is None else cut
        origin = self.workspace_origin if origin is None else origin
        retired = Event() if retired is None else retired
        expiry = monotonic_ns() + 60_000_000_000 if expiry is None else expiry
        return lambda workspace: HostObservation(workspace, origin, cut, declarations, allowed, expiry, retired)

    def stable(self):
        return {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.work.iterdir() if p.is_file()}

    def move_task(self, *, revise_external=False, keep_prior=False):
        task = self.bundle["task"]
        sources = task["sources"]
        updated = _source_with(EXTERNAL, "2", "New independent declaration\nLine two is changed\n")
        if not keep_prior:
            sources = [row for row in sources if row[0]["reference"] != EXTERNAL]
        if revise_external:
            sources = [*sources, [asdict(updated), "New independent declaration\nLine two is changed\n"]]
        self.bundle["task"] = task | {"generation": self.cut.generation + 1, "sources": sources,
                                     "requirements": [["configuration", "Independently advanced fixture premise."]]}
        result = self.cli("replace-task", "--pin", self.cut.pin, "--task",
                          _json(self.area/f"task-{self.cut.generation}.json", self.bundle["task"]))
        self.test.assertEqual(result["state"], "REBOUND")
        self.head = self.cli("show")
        self.test.assertEqual(self.head["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.cut = self.observe_cut()
        return updated


class PortSourceTests(TestCase):
    def unknown(self, reply, first_gap):
        self.assertEqual(reply, dict(state="UNKNOWN", location=None,
                         gaps=(first_gap, "other_external_relations_unverified",
                               "external_constraint_content_not_interpreted")))

    def test_exact_location_not_content_or_permission(self):
        f = Fixture(self)
        link = f.declare()
        sibling_link = f.declare(SIBLING, source=f.ignore)
        # Allow only the first, despite the second matching a real SDA role.
        owner = f.owner((link, sibling_link), (link,))
        before = f.stable()
        value = read_location(f.service, TARGET, observe=owner)
        self.assertEqual(value, {"state": "LOCATED",
                                  "location": {"source": asdict(f.external), "first_line": 2, "last_line": 2},
                                  "gaps": ("other_external_relations_unverified",
                                           "external_constraint_content_not_interpreted")})
        self.assertNotIn("1800", canonical(value))
        self.assertNotIn(ALIAS, canonical(value))
        self.assertNotIn(UNRELATED, canonical(value))
        for request in (SIBLING, replace(TARGET, constraint_kind="termination"),
                        replace(TARGET, external_endpoint="external/J7/pin1")):
            self.unknown(read_location(f.service, request, observe=owner), "external_relation_unverified")
        self.unknown(read_location(f.service, TARGET), "independent_external_metadata_unavailable")
        self.unknown(read_location(f.service, TARGET, observe=f.owner()), "external_relation_unverified")
        self.unknown(read_location(f.service, TARGET, observe=f.owner((link,), ())), "external_relation_unverified")
        self.unknown(read_location(f.service, asdict(TARGET), observe=owner), "external_selection_invalid")
        self.unknown(read_location(f.service, TARGET, observe=f.owner((link,), (replace(
            link, location=SourceLocation(f.alias, 2, 2)),))), "external_relation_unverified")

        for target, role_net in ((TARGET.target, "SDA"), (SIBLING.target, "PEER_SDA")):
            query = f.cli("query", "--pin", f.cut.pin, "--target", target)
            self.assertEqual(query["rows"][target]["assignment"]["signals"]["SDA"]["net"], role_net)
            self.assertNotIn(EXTERNAL, canonical(query))
        facts = f.cli("facts", "--pin", f.cut.pin, "--target", TARGET.target)
        self.assertNotIn(EXTERNAL, canonical(facts))
        # The old fragment reader must not treat new metadata as a selected source.
        plausible_id = _source(TARGET.target, asdict(f.external) | {"locator": None}, "configuration_reference").id
        calls = []

        def would_ask_permission(*_):
            calls.append(1)
            return None

        fragment = read_fragment(f.service, TARGET.target, expected_pin=f.cut.pin, source_id=plausible_id,
                                 first_line=2, last_line=2, authorize=would_ask_permission)
        self.assertEqual((fragment.status, fragment.location, fragment.content, calls),
                         ("UNAVAILABLE", None, None, []))
        self.assertEqual(f.stable(), before)

    def test_coordinates_are_integers_on_both_sides_and_at_delivery(self):
        f = Fixture(self)
        exact = f.declare(lines=(1, 2))
        owner = f.owner((exact,), (exact,))
        before = f.stable()
        self.assertEqual(read_location(f.service, TARGET, observe=owner)["state"], "LOCATED")
        for malformed in (f.declare(lines=(True, 2)), f.declare(lines=(1, 2.0)),
                          replace(exact, cut=replace(f.cut, generation=float(f.cut.generation)))):
            for lane in ("declarations", "metadata_allowed"):
                with self.subTest(lane=lane, malformed=malformed):
                    def changed(w):
                        return replace(owner(w), **{lane: (malformed,)})

                    self.unknown(read_location(f.service, TARGET, observe=changed),
                                 "independent_external_metadata_unavailable")
                    observations = iter((owner, changed))
                    self.unknown(read_location(f.service, TARGET, observe=lambda w: next(observations)(w)),
                                 "external_observation_withdrawn_or_changed")
        self.assertEqual(f.stable(), before)

    def test_current_mode_role_candidate_and_origin(self):
        f = Fixture(self)
        for request in (replace(TARGET, role="MISSING"), replace(TARGET, candidate="SPI1")):
            link = f.declare(request)
            self.unknown(read_location(f.service, request, observe=f.owner((link,), (link,))),
                         "current_port_role_unverified")
        conditional = replace(TARGET, candidate="I2C1")
        link = f.declare(conditional)
        owner = f.owner((link,), (link,))
        self.assertEqual(read_location(f.service, conditional, observe=owner)["state"], "LOCATED")
        for request in (TARGET, replace(TARGET, candidate="I2C2")):
            self.unknown(read_location(f.service, request, observe=owner), "external_relation_unverified")
        for cut in (replace(f.cut, mode="standby"), replace(f.cut, event_checkpoint="f"*64),
                    replace(f.cut, generation=f.cut.generation - 1)):
            wrong = f.declare(cut=cut)
            self.unknown(read_location(f.service, TARGET, observe=f.owner((wrong,), (wrong,), cut=cut)),
                         "external_observation_mismatch")

        parked = Fixture(self, mode="standby")
        old_link = f.declare()
        current_link = parked.declare()
        self.unknown(read_location(parked.service, TARGET, observe=parked.owner(
            (old_link,), (old_link,))), "external_relation_unverified")
        self.unknown(read_location(parked.service, TARGET, observe=parked.owner(
            (current_link,), (current_link,))), "current_port_role_unverified")
        live_sibling = parked.declare(SIBLING)
        self.assertEqual(read_location(parked.service, SIBLING, observe=parked.owner(
            (live_sibling,), (live_sibling,)))["state"], "LOCATED")

    def test_conflict_moved_source_and_exact_identity(self):
        f = Fixture(self)
        link = f.declare()
        conflicting = f.declare(source=f.alias)
        for declarations in ((link, conflicting), (link, link)):
            self.unknown(read_location(f.service, TARGET, observe=f.owner(declarations, (link,))),
                         "external_relation_unverified")
        wrong_source = _source_with(EXTERNAL, "1", "different bytes")
        for bad in (f.declare(source=wrong_source), f.declare(lines=(4, 4)),
                    f.declare(source=replace(f.external, revision="obsolete"))):
            self.unknown(read_location(f.service, TARGET, observe=f.owner((bad,), (bad,))),
                         "current_external_source_unverified")
        stale_owner = f.owner((link,), (link,))
        revised = f.move_task(revise_external=True)
        self.unknown(read_location(f.service, TARGET, observe=stale_owner), "external_observation_mismatch")
        f.confirm("confirmed-at-revised-original", after_premise_change=True)
        f.cut = f.observe_cut()
        misplaced = f.declare()
        self.unknown(read_location(f.service, TARGET, observe=f.owner((misplaced,), (misplaced,))),
                     "current_external_source_unverified")
        exact = f.declare(source=revised)
        self.assertEqual(read_location(f.service, TARGET, observe=f.owner((exact,), (exact,)))["location"],
                         asdict(exact.location))
        f.move_task()
        f.confirm("confirmed-with-withdrawn-reference", after_premise_change=True)
        f.cut = f.observe_cut()
        withdrawn = f.declare()
        # Identical bytes at the alias, but the stated reference is absent.
        self.unknown(read_location(f.service, TARGET, observe=f.owner((withdrawn,), (withdrawn,))),
                     "current_external_source_unverified")

    def test_reference_with_multiple_versions_has_no_current_locator(self):
        f = Fixture(self)
        f.move_task(revise_external=True, keep_prior=True)
        f.confirm("ambiguous-original-reference", after_premise_change=True)
        f.cut = f.observe_cut()
        declaration = f.declare()
        self.unknown(read_location(f.service, TARGET, observe=f.owner((declaration,), (declaration,))),
                     "current_external_source_unverified")

    def test_terminal_disclosure_retirement_and_real_task_advance(self):
        f = Fixture(self)
        link = f.declare()
        grant = f.owner((link,), (link,))
        start = f.stable()
        calls = []

        def withdrawn(w):
            calls.append(1)
            return grant(w) if len(calls) == 1 else replace(grant(w), metadata_allowed=())

        self.unknown(read_location(f.service, TARGET, observe=withdrawn),
                     "external_observation_withdrawn_or_changed")
        self.assertEqual(calls, [1, 1])
        calls.clear()
        self.unknown(read_location(f.service, TARGET, observe=f.owner(
            (link,), (link,), expiry=monotonic_ns()-1)), "independent_external_metadata_unavailable")
        lease = Event()
        owner = f.owner((link,), (link,), retired=lease)
        recover = Workspace.recover

        def retire_during_terminal(w, **kw):
            actual = recover(w, **kw)
            calls.append(actual["pin"])
            if len(calls) == 2:
                lease.set()
            return actual

        with patch.object(Workspace, "recover", retire_during_terminal):
            self.unknown(read_location(f.service, TARGET, observe=owner),
                         "external_observation_withdrawn_or_changed")
        self.assertEqual(calls, [f.cut.pin, f.cut.pin])
        self.assertEqual(f.stable(), start)
        calls.clear()
        after = []

        def advances_at_terminal(w):
            calls.append(1)
            if len(calls) == 2:
                f.move_task()
                after.append(f.stable())
            return grant(w)

        self.unknown(read_location(f.service, TARGET, observe=advances_at_terminal), "external_observation_mismatch")
        self.assertEqual(calls, [1, 1])
        current_only = f.declare()
        self.unknown(read_location(f.service, TARGET, observe=f.owner((current_only,), (current_only,))),
                     "current_port_role_unverified")
        self.assertEqual(after, [f.stable()])
