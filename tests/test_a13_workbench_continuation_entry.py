"""Normal read-only P04 adapter through actual CLI-backed synthetic storage."""
from dataclasses import asdict
import json
import unittest
from unittest.mock import patch

from forgepcb.logical_continuation import Access
from forgepcb import logical_continuation_view as view
from forgepcb.project import canonical
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation_view import DetailRequest, ViewCut
from forgepcb.workbench_continuation_entry import DETAIL_SECTIONS, encode_anchor, parse_selection, read_exact
import test_a08_p04_logical_continuation as existing


class A13ContinuationEntryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = existing.A08P04ContinuationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.ws = self.fixture.ws
        self.snapshot = self.ws.cli("show")
        self.expected = ViewCut(**{name: self.snapshot[name] for name in (
            "project_id", "pin", "revision", "generation", "event_checkpoint")})
        self.service = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=self.snapshot["pin"])

    def test_valid_current_summary_and_on_demand_detail_read_same_real_store(self):
        before = self.ws.snapshot()
        self.assertEqual(DETAIL_SECTIONS, ("goals", "locks", "attention", "targets"))
        observed = []

        def host(workspace):
            observed.append(workspace)
            return self.fixture.authority(workspace, self.snapshot)

        first = read_exact(self.service, self.expected, authorize=host)
        self.assertEqual(first.state, "CURRENT")
        self.assertIn("接口锁 console：USART2", first.text)
        self.assertNotIn(self.fixture.first["event"]["event_id"], first.text)
        self.assertEqual(first.metrics.utf8_bytes, len(first.text.encode("utf-8")))
        number_already = len(observed)
        selected = parse_selection(section="locks", anchor=encode_anchor(first.anchor))
        self.assertEqual(selected, DetailRequest(first.anchor, "locks", 0))
        detail = read_exact(self.service, self.expected, authorize=host, selection=selected)
        self.assertEqual(detail.state, "CURRENT")
        self.assertIn(self.fixture.first["event"]["event_id"], detail.text)
        self.assertEqual(detail.metrics.utf8_bytes, len(detail.text.encode("utf-8")))
        self.assertGreater(len(observed), number_already)
        self.assertIsNot(observed[0], observed[number_already])
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def _workspace_at_revision(self, revision, label):
        bundle = json.loads(self.ws.bundle.read_bytes())
        bundle["logical"]["revision"] = revision
        bundle["logical"]["stackup"]["scope"]["revision"] = revision
        directory = self.ws.authored / label
        directory.mkdir()
        db, origin = directory / "workspace.sqlite", directory / "origin"
        initial = ConfigurationService.initialize(db, origin, bundle)
        service = ConfigurationService.open(db, origin, expected_pin=initial["pin"])
        shown = service.show(expected_pin=initial["pin"])
        expected = ViewCut(**{name: shown[name] for name in (
            "project_id", "pin", "revision", "generation", "event_checkpoint")})
        self.assertEqual(expected.revision, revision)

        def host(store):
            return Access(store, expected.project_id, expected.pin, ("configuration",), ("title",))

        return service, expected, host

    def test_actual_workspace_long_chinese_revision_anchor_round_trips_under_byte_budget(self):
        revision = "工程版次" * 49
        self.assertEqual(len(revision), 196)
        service, expected, host = self._workspace_at_revision(revision, "long-revision")
        original_bytes = service.database_path.read_bytes()
        first = read_exact(service, expected, authorize=host)
        self.assertEqual((first.state, first.anchor.cut.revision), ("CURRENT", revision))
        packed = encode_anchor(first.anchor)
        self.assertLessEqual(len(packed.encode("utf-8")), 2048)
        picked = parse_selection(section="targets", anchor=packed, page=0)
        self.assertEqual(picked, DetailRequest(first.anchor, "targets"))
        expanded = read_exact(service, expected, authorize=host, selection=picked)
        self.assertEqual(expanded.state, "CURRENT")
        self.assertIn("对象 title", expanded.text)
        self.assertEqual(expanded.metrics.utf8_bytes, len(expanded.text.encode("utf-8")))
        self.assertEqual(original_bytes, service.database_path.read_bytes())

    def test_over_budget_actual_anchor_does_not_advertise_nonexistent_detail(self):
        service, expected, host = self._workspace_at_revision("工程版次" * 250, "over-budget-revision")
        report = service.continuation(authorize=host)
        anchor = view.summary(report, expected=expected).anchor
        token = canonical(asdict(anchor))
        self.assertLess(len(token), 2048)  # Only the UTF-8 byte count is over budget.
        self.assertGreater(len(token.encode("utf-8")), 2048)
        with self.assertRaises(ValueError):
            encode_anchor(anchor)
        with self.assertRaises(ValueError):
            parse_selection(section="targets", anchor=token)
        result = read_exact(service, expected, authorize=host)
        self.assertEqual((result.state, result.reason), ("CURRENT", "continuation_detail_anchor_over_budget"))
        self.assertIsNone(result.anchor)
        self.assertEqual(result.sections, ())
        self.assertNotIn("可展开详情", result.text)
        self.assertIn("超过详情传输上限", result.text)
        self.assertEqual(result.metrics.utf8_bytes, len(result.text.encode("utf-8")))
        declined = read_exact(service, expected, authorize=host, selection=DetailRequest(anchor, "targets"))
        self.assertEqual((declined.state, declined.anchor), ("UNVERIFIED", None))

    def test_hostless_entry_is_generic_and_does_not_call_p04(self):
        before = self.ws.snapshot()
        with patch.object(ConfigurationService, "continuation", autospec=True) as operation:
            unavailable = read_exact(self.service, self.expected)
        operation.assert_not_called()
        self.assertEqual((unavailable.state, unavailable.anchor, unavailable.sections), ("UNVERIFIED", None, ()))
        self.assertEqual(unavailable.metrics.utf8_bytes, len(unavailable.text.encode("utf-8")))
        self.assertIsNone(unavailable.metrics.shown_objects)
        self.assertNotIn("USART2", unavailable.text)
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_ordinary_partial_selection_and_unpublished_section_do_not_parse(self):
        report = read_exact(self.service, self.expected,
                            authorize=lambda store: self.fixture.authority(store, self.snapshot))
        token = encode_anchor(report.anchor)
        self.assertIsNone(parse_selection())
        for fields in ({"section": "locks"}, {"anchor": token}, {"page": 1},
                       {"section": "overview", "anchor": token}, {"section": "locks", "anchor": token, "page": -1}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                parse_selection(**fields)
        self.assertEqual(parse_selection(section="targets", anchor=token, page=1),
                         DetailRequest(report.anchor, "targets", 1))
