"""A10: same-cut scoped facts and independent local original permissions."""
from argparse import ArgumentParser
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import context_ledger, rules, verification_queue
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_object_facts import (
    FactCut, FragmentAccess, issue_target, present, read_facts, read_fragment, registered_original_binding,
)
from forgepcb.logical_object_facts_cli import add_facts_arguments, run_facts
from forgepcb.original_index import OriginalGrant
from forgepcb.project import digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from test_configuration_cli import ROOT, prepare_fixture
from test_event_inputs import design


_RAW_A = '{"unsupported":\r\nAUTHORISED-LINE\r\nWITHHELD-SECRET\r\n}'
_RAW_B = "{\nOTHER-SAME-NAMED-SOURCE\nDO-NOT-RETURN\n}"


def _original(name, rev, raw):
    return Source(name, rev, sha256(raw.encode("utf-8")).hexdigest()), raw


def _facts(page, kind):
    return [dict(row.fields) | {"subject": row.subject} for row in page.items if row.kind == kind]


def _text_matches(test, page):
    rendered = present(page, format="text")
    topology = present(page, format="topology")
    decoder = json.JSONDecoder()
    for row in topology["items"]:
        prefix = f"{row['kind']} {row['id']} "
        found, = [line for line in rendered.splitlines() if line.startswith(prefix)]
        tail = found[len(prefix):]
        value, end = decoder.raw_decode(tail)
        test.assertEqual(value, row["subject"])
        tail = tail[end:].lstrip()
        for field_name, value in row["fields"]:
            test.assertTrue(tail.startswith(field_name + "="), found)
            tail = tail[len(field_name) + 1:]
            decoded, end = decoder.raw_decode(tail)
            test.assertEqual(decoded, value)
            tail = tail[end:].lstrip()
        test.assertEqual(tail, "")
    test.assertEqual([json.loads(line[4:]) for line in rendered.splitlines() if line.startswith("gap ")],
                     list(topology["gaps"]))
    test.assertEqual([json.loads(line[5:]) for line in rendered.splitlines() if line.startswith("loss ")],
                     list(topology["losses"]))


class FactsWorkspaceTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        inputs = root / "inputs"
        self.area = root / "workspace"
        self.area.mkdir()
        self.db, self.origin = self.area / "facts.sqlite", self.area / "origin"
        policy, _ = prepare_fixture(inputs)
        bundle = json.loads((inputs / "bundle.json").read_bytes())
        self.draft = json.loads((inputs / "ready.json").read_bytes())
        task = decode(TaskPackage, bundle["task"])
        self.source_a, raw_a = _original("logical:shared-name", "original-a", _RAW_A)
        self.source_b, raw_b = _original("logical:shared-name", "original-b", _RAW_B)
        original = design(title="同名数据对照")
        circuit, = original.circuits
        circuit = replace(circuit, source=self.source_a, locator="lines:2")
        # Both circuits have a part named load and their nets share the same
        # labels. The actual canonical owner scope is distinct.
        other = replace(circuit, id="other", source=self.source_b, locator="lines:2")
        self.logical = replace(original, circuits=(circuit, other))
        catalog = [asdict(rules.Rule(
            ident, "test:1", "not-an-authoritative-filename", rules.Selector(objects=objects), ("run",),
            "logical", "width", "nm", rules.Interval(170, None), check, "validator:1",
            required_inputs=("stackup",), hard=hard)) for ident, check, objects, hard in (
                ("required-width", "timing", ("channel/link", "channel/not-declared"), True),
                ("optional-width", "spice", ("channel/link",), False))]
        catalog.sort(key=lambda row: row["rule_id"])
        plan = dict(format="forgepcb.configuration-plan/1", project_id="demo", domain="logical",
                    mode="run", generation=2, policy=asdict(policy), catalog_sha256=digest([catalog, []]),
                    rules=catalog, execution={key: dict(owner="fixture-no-runtime", priority=1,
                    budget_micros=0, estimate_micros=0) for key in ("timing", "spice")},
                    budget=dict(max_calls=0, max_cost_micros=0))
        plan_proof = _original("forgepcb.configuration-plan", "test-registered", json.dumps(plan))
        self.task = replace(task, sources=task.sources + ((self.source_a, raw_a), (self.source_b, raw_b), plan_proof),
                            locks=task.locks + (("logical", "part/test/load", "target protected"),
                                                ("logical", "part/other/load", "OTHER LOCK CANARY")))
        bundle = json.loads(json.dumps(dict(task=encode(self.task), logical=encode(self.logical))))
        self.initial = ConfigurationService.initialize(self.db, self.origin, bundle)
        self.pin = self.initial["pin"]
        self.service = ConfigurationService.open(self.db, self.origin, expected_pin=self.pin)

    def _variant(self, name, logical, *, task=None):
        area = self.area / name
        area.mkdir()
        parent = json.loads(json.dumps(dict(task=encode(self.task if task is None else task),
                                            logical=encode(logical))))
        snapshot = ConfigurationService.initialize(area / "variant.sqlite", area / "origin", parent)
        service = ConfigurationService.open(area / "variant.sqlite", area / "origin", expected_pin=snapshot["pin"])
        return service, snapshot["pin"]

    def _confirm(self):
        trial = self.service.preview(self.draft, expected_pin=self.pin)
        actual = self.service.confirm(self.draft, expected_pin=self.pin, preview_digest=trial["preview_digest"],
                                      actor="synthetic scoped author", operation_id="facts-config")
        self.assertEqual(actual["state"], "COMMITTED")
        self.pin = self.service.show()["pin"]

    def _files(self):
        return {file.name: (file.read_bytes(), file.stat().st_mtime_ns) for file in self.area.iterdir()}

    def facts(self, target, **kwargs):
        return read_facts(self.service, target, expected_pin=self.pin, **kwargs)

    def test_case_minimal_topology_distinguishes_same_named_parts_and_separate_expectations(self):
        before = self._files()
        page = self.facts("case/test/dc", limit=50)
        self.assertEqual(page.status, "PARTIAL", page.gaps)
        self.assertEqual(page.cut, FactCut("demo", self.pin, "1", 1, "run", self.initial["event_checkpoint"]))
        self.assertIsNone(page.next_page)
        endpoints = _facts(page, "endpoint")
        actual = {(r["subject"], r["terminal"], r["net"]) for r in endpoints if r["namespace"] == "circuit"}
        expected = {(r["subject"], r["terminal"], r["net"]) for r in endpoints if r["namespace"] == "case_expectation"}
        authored = {("part/test/" + part, term, net) for part, term, net in self.logical.cases[0].connections}
        self.assertEqual(actual, authored)
        self.assertEqual(expected, authored)
        self.assertEqual(_facts(page, "lock"),
                         [{"subject": "part/test/load", "authority": "current_task_scope", "reason": "target protected"}])
        wire = json.dumps(present(page), ensure_ascii=False)
        for omitted in ("part/other", "OTHER LOCK CANARY", "original-b", "WITHHELD-SECRET",
                        "pulse_high_us", "initial_mv"):
            self.assertNotIn(omitted, wire)
        _text_matches(self, page)
        no_source = self.facts("title")
        self.assertEqual(no_source.status, "PARTIAL")
        self.assertEqual(_facts(no_source, "source"), [])
        self.assertIn("source_locator_unavailable", no_source.gaps)
        later = self.facts("part/other/load")
        self.assertEqual({x["circuit"] for x in _facts(later, "endpoint")}, {"other"})
        self.assertEqual(self.facts("part/load").status, "HOLD")
        self.assertEqual(self.facts("../logical:shared-name").items, ())
        self.assertEqual(self._files(), before)

    def test_canonical_space_and_literal_identifier_uses_exact_namespace_not_glob(self):
        circuit, _ = self.logical.circuits
        case, = self.logical.cases
        renamed = replace(circuit, id="T 跨域")
        literal = replace(circuit, id="T*? 标记")
        logical = replace(self.logical, circuits=(renamed, literal),
                          cases=(replace(case, circuit=renamed.id), replace(case, circuit=literal.id)))
        keep_locks = tuple(row for row in self.task.locks if not row[1].startswith("part/"))
        service, pin = self._variant("space-literal", logical, task=replace(self.task, locks=keep_locks))
        for owner in (renamed.id, literal.id):
            with self.subTest(owner=owner):
                target = f"case/{owner}/dc"
                self.assertEqual(service.query(target, expected_pin=pin)["status"], "OK")
                page = read_facts(service, target, expected_pin=pin, limit=50)
                self.assertNotEqual(page.status, "HOLD")
                self.assertEqual({row["circuit"] for row in _facts(page, "endpoint")}, {owner})
        probe = read_facts(service, "case/T*/dc", expected_pin=pin)
        self.assertEqual(probe.status, "UNKNOWN")
        self.assertEqual(_facts(probe, "endpoint"), [])
        for invalid in ("case/T\\跨域/dc", "case/../dc", "case//dc", "case/T\n跨域/dc", "case/T\x85跨域/dc",
                        "file/T 跨域/dc", "port/T 跨域"):
            with self.subTest(invalid=invalid):
                rejected = read_facts(service, invalid, expected_pin=pin)
                self.assertEqual((rejected.status, rejected.target, rejected.items), ("HOLD", None, ()))

    def test_case_connection_conflicts_bind_both_originals_and_distinguish_missing_sides(self):
        case, = self.logical.cases
        changed = tuple((owner, port, "mismatch-canary" if (owner, port) == ("load", "p") else net)
                        for owner, port, net in case.connections if (owner, port) != ("src", "n"))
        changed += (("declared-only", "p", "in"),)
        assertion, raw = _original("independent:connection-table", "second", json.dumps(changed))
        variant = replace(self.logical, cases=(replace(case, connections=changed, source=assertion),))
        task = replace(self.task, sources=(*self.task.sources, (assertion, raw)))
        service, pin = self._variant("connection-conflicts", variant, task=task)
        page = read_facts(service, "case/test/dc", expected_pin=pin, limit=50)
        rows = _facts(page, "connection_comparison")
        self.assertEqual(len(rows), 4)
        summary, = (row for row in rows if row["subject"] == "case/test/dc")
        self.assertEqual((summary["status"], summary["differences"], summary["authority"]),
                         ("DECLARATIONS_DIFFER", 3, "logical_declarations_only"))
        by_side = {(row["subject"], row["terminal"]): row for row in rows if "terminal" in row}
        wrong = by_side[("part/test/load", "p")]
        self.assertEqual((wrong["status"], wrong["observed_net"], wrong["expected_net"]),
                         ("NET_MISMATCH", "in", "mismatch-canary"))
        self.assertEqual(by_side[("part/test/src", "n")]["status"], "MISSING_EXPECTED")
        self.assertEqual(by_side[("part/test/declared-only", "p")]["status"], "MISSING_OBSERVED")
        sources = {row.id: dict(row.fields) for row in page.items if row.kind == "source"}
        self.assertEqual(sources[wrong["expected_source_id"]]["sha256"], assertion.sha256)
        self.assertEqual(sources[wrong["observed_source_id"]]["sha256"], self.source_a.sha256)
        self.assertIn("case_connection_net_mismatch:part/test/load/p", page.gaps)
        self.assertIn("case_connection_missing_expected:part/test/src/n", page.gaps)
        self.assertIn("case_connection_missing_observed:part/test/declared-only/p", page.gaps)
        self.assertIn("case_connection_net_mismatch:part/test/load/p",
                      read_facts(service, "case/test/dc", expected_pin=pin, limit=1).gaps)
        _text_matches(self, page)
        # Same artifact cannot establish an independent contrasting expectation.
        unbound = replace(variant, cases=(replace(variant.cases[0], source=self.source_a),))
        service, pin = self._variant("same-connection-source", unbound)
        page = read_facts(service, "case/test/dc", expected_pin=pin, limit=50)
        self.assertIn("case_connection_sources_not_independent", page.gaps)
        not_compared, = _facts(page, "connection_comparison")
        self.assertEqual(not_compared["status"], "NOT_EVALUATED")
        self.assertFalse(any(gap.startswith("case_connection_net_mismatch") for gap in page.gaps))

    def test_text_preserves_single_record_and_topology_original_with_unicode_line_breaks(self):
        title = "含\u2028跨行\u2029与\x85控制\n和\t制表\u202e终"
        service, pin = self._variant("unicode-text", replace(self.logical, title=title))
        page = read_facts(service, "title", expected_pin=pin)
        rendered = present(page, format="text")
        self.assertNotIn("\u2028", rendered)
        self.assertIn("reversible", rendered)
        for escaped in ("\\u2028", "\\u2029", "\\u0085", "\\n", "\\t", "\\u202e"):
            self.assertIn(escaped, rendered)
        row, = (row for row in present(page)["items"] if "title" in dict(row["fields"]))
        self.assertEqual(dict(row["fields"])["title"], title)
        _text_matches(self, page)

    def test_real_configuration_policy_lock_current_compiler_issue_and_known_unknown(self):
        early = self.facts("port/console")
        self.assertEqual((early.status, early.gaps), ("UNKNOWN", ("configuration_not_confirmed",)))
        self._confirm()
        before = self._files()
        with (patch.object(verification_queue.VerificationQueue, "claim", side_effect=AssertionError("dispatch")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("reserve"))):
            port = self.facts("port/console")
            lock, = _facts(port, "lock")
            self.assertEqual((lock["instance"], lock["locator"]), ("USART2", "/locks/console"))
            self.assertEqual({row["namespace"] for row in _facts(port, "endpoint")}, {"configuration"})
            self.assertNotIn("port/sensor", present(port, format="text"))

            check = self.facts("check/timing")
            self.assertEqual(_facts(check, "check")[0]["authority"], "configuration_precheck_only")
            self.assertIn("missing_receipt", check.gaps)
            self.assertIn("current_runtime_receipt_not_read", check.gaps)
            self.assertIn("channel/link", present(check, format="text"))
            unrelated = self.facts("check/not-present")
            self.assertEqual((unrelated.status, _facts(unrelated, "source")), ("UNKNOWN", []))

            report = self.service.show(expected_pin=self.pin)["verification_plan"]
            issue, = report["issues"]
            target = issue_target(issue)
            problem = self.facts(target)
            actual, = _facts(problem, "issue")
            self.assertEqual((actual["reason"], actual["object_id"], actual["blocking"]),
                             ("no_match", "channel/not-declared", True))
            self.assertIn("compiler_issue_is_not_an_accepted_finding", problem.gaps)
            self.assertNotIn("not-an-authoritative-filename", present(problem, format="text"))
            wrong = self.facts(issue_target(issue | {"rule_id": "fake"}))
            self.assertEqual((wrong.status, _facts(wrong, "issue")), ("UNKNOWN", []))
            synthetic = self.facts("finding/" + "e" * 64)
            self.assertEqual(synthetic.gaps, ("independent_accepted_finding_source_not_connected",))
            self.assertEqual(_facts(synthetic, "issue"), [])
        self.assertEqual(self._files(), before)

    def test_pagination_replays_exact_windows_keeps_gaps_and_refuses_skips(self):
        target = "case/test/dc"
        first = self.facts(target, limit=3)
        full = self.facts(target, limit=50)
        self.assertEqual(first.selection_sha256, full.selection_sha256)
        collected = []
        next_page = None
        while True:
            page = self.facts(target, limit=3, page=next_page)
            self.assertEqual((page.start, page.total), (len(collected), len(full.items)))
            self.assertEqual(page.gaps, full.gaps)
            self.assertEqual(page.losses, full.losses)
            _text_matches(self, page)
            collected.extend(page.items)
            if page.next_page is None:
                break
            next_page = asdict(page.next_page)
        self.assertEqual(tuple(collected), full.items)
        self.assertEqual(len({row.id for row in collected}), len(collected))
        tests = [
            self.facts(target, limit=3, page=replace(first.next_page, offset=6)),
            self.facts(target, limit=3, page=replace(first.next_page, offset=True)),
            self.facts(target, limit=6, page=first.next_page),
            self.facts("part/test/load", limit=3, page=first.next_page),
        ]
        with self.service._workspace(write=True) as workspace:
            workspace.replace_task(replace(self.task, generation=2), expected=self.pin)
        tests.append(self.facts(target, limit=3, page=first.next_page))
        new = self.service.show()
        self.pin = new["pin"]
        self.assertEqual(new["revision"], full.cut.revision)
        tests.append(self.facts(target, limit=3, page=first.next_page))
        for held in tests:
            self.assertEqual((held.status, held.items, held.cut, held.next_page), ("HOLD", (), None, None))

    def test_local_authorized_fragment_survives_parse_failure_without_default_exposure(self):
        with self.assertRaises(json.JSONDecodeError):
            json.loads(_RAW_A)
        before = self._files()
        page = self.facts("circuit/test", limit=50)
        basis = FactCut("demo", self.pin, "1", 1, "run", self.initial["event_checkpoint"])
        # The fixture host fixes the intended asset, locator association and
        # object independently; the visible id itself gives no byte rights.
        expected_id = digest(["forgepcb.logical-fact-item/1", "source", "circuit/test",
                              (self.source_a.reference, self.source_a.revision, self.source_a.sha256, "lines:2",
                               "exact_extraction_locator")])
        self.assertIn(expected_id, {row.id for row in page.items if row.kind == "source"})
        self.assertNotIn("AUTHORISED-LINE", present(page, format="text"))
        selected = registered_original_binding(basis, self.source_a)
        hits = []

        def authority(workspace, cut, target, source_id):
            self.assertEqual((cut, target, source_id), (basis, "circuit/test", expected_id))
            self.assertEqual(workspace.recover(expected=self.pin)["pin"], self.pin)
            hits.append(source_id)
            return FragmentAccess(workspace, basis, target, expected_id, OriginalGrant(selected, 2, 2, 1, 100, True))

        request = dict(expected_pin=self.pin, source_id=expected_id, first_line=2, last_line=2)
        self.assertIsNone(read_fragment(self.service, "circuit/test", **request).content)
        data = read_fragment(self.service, "circuit/test", **request, authorize=authority)
        self.assertEqual((data.status, data.content), ("AVAILABLE", b"AUTHORISED-LINE\r\n"))
        self.assertEqual(data.location.binding, selected)
        self.assertEqual(data.location.fragment_sha256, sha256(data.content).hexdigest())
        self.assertEqual(len(hits), 2)
        self.assertNotIn("WITHHELD-SECRET", repr(data))
        for invalid in (replace(selected, revision="wrong"), registered_original_binding(basis, self.source_b),
                        replace(selected, artifact_id="wrong-same-content")):
            def wrong(workspace, cut, target, source_id):
                return FragmentAccess(workspace, cut, target, source_id, OriginalGrant(invalid, 2, 2, 1, 100, True))
            result = read_fragment(self.service, "circuit/test", **request, authorize=wrong)
            self.assertEqual((result.content, result.location), (None, None))
        result = read_fragment(self.service, "circuit/other", **request, authorize=authority)
        self.assertIsNone(result.content)  # same display source name is not the identity
        self.assertEqual(len(hits), 2)

        def revoked(workspace, cut, target, source_id):
            return authority(workspace, cut, target, source_id) if len(hits) == 2 else None

        no = read_fragment(self.service, "circuit/test", **request, authorize=revoked)
        self.assertEqual((no.status, no.content, no.location), ("UNAVAILABLE", None, None))
        self.assertEqual(len(hits), 3)

        def whole(workspace, cut, target, source_id):
            return FragmentAccess(workspace, cut, target, source_id, OriginalGrant(selected, 1, 4, 4, 1000, True))

        result = read_fragment(self.service, "circuit/test", **(request | {"first_line": 1, "last_line": 4}),
                               authorize=whole)
        self.assertIsNone(result.content)
        self.assertEqual(self._files(), before)

    def test_original_permission_range_metadata_only_and_real_workspace_rotation(self):
        page = self.facts("circuit/test", limit=50)
        source_id, = [row.id for row in page.items if row.kind == "source" and row.subject == "circuit/test"]
        selected = registered_original_binding(page.cut, self.source_a)
        base = dict(expected_pin=self.pin, source_id=source_id, first_line=2, last_line=2)

        def location_only(workspace, cut, target, source_id):
            return FragmentAccess(workspace, cut, target, source_id, OriginalGrant(selected, 2, 2, 1, 100, False))

        def outside(workspace, cut, target, source_id):
            return FragmentAccess(workspace, cut, target, source_id, OriginalGrant(selected, 3, 3, 1, 100, True))

        for read in (location_only, outside):
            with self.subTest(read=read.__name__):
                withheld = read_fragment(self.service, "circuit/test", **base, authorize=read)
                self.assertEqual((withheld.content, withheld.location), (None, None))

        calls = []

        def moved(workspace, cut, target, source_id):
            calls.append(cut.pin)
            # A genuine task-only commit interposes after the initial grant.
            if len(calls) == 1:
                with self.service._workspace(write=True) as competing:
                    competing.replace_task(replace(self.task, generation=2), expected=self.pin)
            return FragmentAccess(workspace, cut, target, source_id, OriginalGrant(selected, 2, 2, 1, 100, True))

        changed = read_fragment(self.service, "circuit/test", **base, authorize=moved)
        self.assertEqual((changed.status, changed.content, changed.location), ("UNAVAILABLE", None, None))
        self.assertEqual(calls, [self.pin])
        self.assertEqual(self.service.show()["generation"], 2)

    def test_thin_cli_encodes_same_page_and_refuses_cursor_file_or_bad_json(self):
        parser = ArgumentParser()
        parser.add_argument("--db", type=Path)
        parser.add_argument("--origin", type=Path)
        parser.add_argument("--pin")
        add_facts_arguments(parser)
        args = ["--db", str(self.db), "--origin", str(self.origin), "--pin", self.pin,
                "--target", "part/test/load", "--limit", "2"]
        page = self.facts("part/test/load", limit=2)
        machine = run_facts(parser.parse_args(args))
        text = run_facts(parser.parse_args(args + ["--format", "text"]))
        self.assertEqual(machine, present(page))
        self.assertEqual(text.pop("text"), present(page, format="text"))
        del machine["items"]
        self.assertEqual(text, machine)
        for malformed in ("local-file.json", "null", '{"offset":1,"offset":3}'):
            self.assertEqual(run_facts(parser.parse_args(args+["--page", malformed]))["status"], "HOLD")
        cold = """
import json, sys
from pathlib import Path
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_object_facts import read_facts, present
service = ConfigurationService.open(Path(sys.argv[1]), Path(sys.argv[2]), expected_pin=sys.argv[3])
page = read_facts(service, 'part/test/load', expected_pin=sys.argv[3], limit=2)
print(json.dumps(present(page), ensure_ascii=False))
"""
        opened = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", cold, str(self.db), str(self.origin), self.pin],
                                cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual((opened.returncode, opened.stderr), (0, ""))
        self.assertEqual(json.loads(opened.stdout), json.loads(json.dumps(present(page))))

class CandidateInputTests(TestCase):
    def setUp(self):
        from test_first_configuration import FirstConfigurationTests

        self.fx = FirstConfigurationTests()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.fx.prepare()
        draft = self.fx.f.draft
        preview = self.fx.service.preview(draft, expected_pin=self.fx.pin)
        self.fx.service.confirm(draft, **self.fx.arguments(preview))
        self.service = ConfigurationService.open(self.fx.db, self.fx.origin)
        self.current = self.service.show()

    def inputs(self, check):
        cursor = None
        before = self.fx.files()
        inputs, counts, seen = {}, {}, set()
        while True:
            page = read_facts(self.service, "check/" + check, expected_pin=self.current["pin"],
                              limit=13, page=cursor)
            self.assertEqual(page.status, "PARTIAL", page.gaps)
            self.assertIn("current_runtime_receipt_not_read", page.gaps)
            _text_matches(self, page)
            for row in page.items:
                self.assertNotIn(row.id, seen)
                seen.add(row.id)
                data = dict(row.fields)
                if data.get("assessment") != "auto_candidates":
                    continue
                if row.kind == "coverage":
                    counts[data["scope"]] = data.get("input_root_count")
                    if counts[data["scope"]] == 1:
                        inputs.setdefault(data["scope"], []).append(data["input_root"])
                    else:
                        self.assertNotIn("input_root", data)
                elif row.kind == "relation" and data["relation"] == "candidate_input":
                    self.assertEqual(row.subject, "check/" + check)
                    inputs.setdefault(data["scope"], []).append(data["related"])
            cursor = page.next_page
            if cursor is None:
                break
        self.assertEqual(before, self.fx.files())
        self.assertEqual(len(seen), page.total)
        self.assertEqual(counts, {key: len(rows) for key, rows in inputs.items()})
        return {key: sorted(rows) for key, rows in inputs.items()}

    def test_two_scopes_of_one_check_name_distinguish_their_own_case(self):
        from forgepcb.circuit_evidence import CHECK_ID

        expected = {
            "rules:" + digest([rule, "logical", "run", root, "case"]): [root]
            for rule, root in (("A", "case/test/alpha"), ("B", "case/test/beta"))
        }
        self.assertEqual(self.inputs(CHECK_ID), expected)

    def test_optional_candidate_keeps_all_inputs_without_a_hard_obligation(self):
        key = "rules:" + digest(["O", "logical", "run", "channel/link", "channel"])
        self.assertEqual(self.inputs("opt"), {key: ["channel/link", "stackup"]})

    def test_missing_case_lookup_does_not_borrow_the_other_scope(self):
        from forgepcb import configuration_query
        from forgepcb.circuit_evidence import CHECK_ID

        query = configuration_query.query

        def omit_one(state, *, target):
            if target == "case/test/beta":
                return dict(status="UNKNOWN", gaps=["missing_case"])
            return query(state, target=target)

        with patch.object(configuration_query, "query", omit_one):
            page = read_facts(self.service, "check/" + CHECK_ID, expected_pin=self.current["pin"], limit=50)
        self.assertIn("check_related_object_unavailable", page.gaps)
        self.assertIsNone(page.next_page)
        self.assertEqual([row["input_root_count"] for row in _facts(page, "coverage")
                          if row["assessment"] == "auto_candidates"], [1, 1])
        edge, = [row for row in _facts(page, "coverage") if "input_root" in row]
        self.assertEqual(edge["input_root"], "case/test/alpha")
        self.assertEqual(edge["scope"], "rules:" + digest(["A", "logical", "run", "case/test/alpha", "case"]))


class ReboundCurrentPlanTests(TestCase):
    def test_current_rebound_plan_not_suppressed_by_stale_configuration_and_no_old_lock_upgrade(self):
        from test_configuration_rebinding import ConfigurationRebindingTests

        fixture = ConfigurationRebindingTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.confirm()
        fixture.register(fixture.planning_original(fixture.ws.recover()))
        service = ConfigurationService.open(fixture.db, fixture.anchor)
        initial = service.show()
        self.assertEqual((initial["generation"], initial["configuration_status"]), (3, "HISTORICAL_CONFIRMATION"))

        def assert_current(snapshot):
            pin = snapshot["pin"]
            self.assertEqual(snapshot["verification_plan"]["status"], "PLANNED")
            legacy = service.query("check/timing", expected_pin=pin)
            self.assertEqual((legacy["status"], legacy["rows"]), ("UNKNOWN", {}))
            facts = read_facts(service, "check/timing", expected_pin=pin, limit=50)
            self.assertEqual(facts.status, "PARTIAL")
            self.assertIn("configuration_not_confirmed_for_current_task_revision", facts.gaps)
            self.assertIn("current_runtime_receipt_not_read", facts.gaps)
            self.assertEqual(_facts(facts, "check"), [])  # no upgrade of historic config policy
            obligations = [row for row in _facts(facts, "coverage") if row["assessment"] == "obligations"]
            self.assertTrue(obligations)
            self.assertTrue(all(row["authority"] == "current_registered_plan" for row in obligations))
            self.assertTrue(any(row["association"] == "current_plan_registration" for row in _facts(facts, "source")))
            port = read_facts(service, "port/console", expected_pin=pin)
            self.assertEqual(port.status, "UNKNOWN")
            self.assertEqual(_facts(port, "lock"), [])
            self.assertEqual(_facts(port, "source"), [])
            unknown = read_facts(service, "check/not-present", expected_pin=pin)
            self.assertEqual(unknown.status, "UNKNOWN")
            self.assertEqual(_facts(unknown, "source"), [])
            return facts

        g3 = assert_current(initial)
        changed = fixture.change_value()
        after = service.show(expected_pin=changed["pin"])
        self.assertEqual(after["revision"], "reviewed-82-ohm")
        old = read_facts(service, "check/timing", expected_pin=after["pin"])
        self.assertEqual((old.status, _facts(old, "coverage")), ("UNKNOWN", []))
        self.assertIn("planning_scope_mismatch", old.gaps)
        fixture.register(fixture.planning_original(changed),
                         modify_sources=lambda rows: (row for row in rows if row[0].reference !=
                                                       "forgepcb.configuration-plan"))
        latest = service.show()
        self.assertEqual((latest["generation"], latest["configuration_status"]), (6, "HISTORICAL_CONFIRMATION"))
        g6 = assert_current(latest)
        self.assertNotEqual(g3.selection_sha256, g6.selection_sha256)
        stale = read_facts(service, "check/timing", expected_pin=g3.cut.pin)
        self.assertEqual((stale.status, stale.gaps, stale.items), ("HOLD", ("workspace_pin_mismatch",), ()))
