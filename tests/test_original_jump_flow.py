"""Z05: saved native evidence -> real issue summary -> separately authorized exact line."""

from codecs import BOM_UTF16_BE
from contextlib import contextmanager
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import adapters, events, finding_digest, finding_sources, identity, original_index, source_locator
from forgepcb.event_delta import Anchor
from forgepcb.jlc_adapter import Binding, LOGICAL, StaticJLC, artifact
from forgepcb.project import digest
from forgepcb.receipts import CheckResult, Finding
from forgepcb.verification_queue import Request, VerificationQueue


PROJECT, REV = "合成跨口工程", "saved-r1"
PAGE, BOARD_UUID, UID, PACKAGE = "sheet-1", "pcb-1", "fixture-stable-id", "SYNTH-2"
PCB_KEY, SCH_KEY = "pcb-part", "sch-part"
BOARD_LABEL = r"C:\合成#/甲:byte\同名.eda"
SHEET_LABEL = r"D:\合成#/乙:byte\同名.eda"
BOARD_ID, SHEET_ID = "board-record-original", "sheet-record-original"
TITLE, MARKER = "公开合成页", "本次无权返回的板注记"
NET_A, NET_B = '["sheet-1","wire-a"]', '["sheet-1","wire-b"]'
# The fixture's independent source register pins these schema rows. Never
# derive the grant, component identity, expected line or bytes from a finding.
COMPONENT_LINE, PIN_LINE, OPAQUE_LINE = 2, 7, 9
CHECK = ("observed-endpoint", "fixture-terminal-01")
SUBJECT = "component/fixture-stable-id"
UNKNOWN = finding_sources.Jump("UNKNOWN", "source_unavailable")


def output_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        yield from value
        for child in value.values():
            yield from output_strings(child)
    elif isinstance(value, (tuple, list)):
        for child in value:
            yield from output_strings(child)


def line(kind, key, body, ticket=1, *, end="\r\n"):
    header = {"type": kind}
    if key is not None:
        header.update(id=json.dumps(key) if isinstance(key, list) else key, ticket=ticket)
    return f"{json.dumps(header, ensure_ascii=False)}||{json.dumps(body, ensure_ascii=False)}|{end}"


def attr(parent, name, value, ticket):
    return line("ATTR", f"{parent}-attr-{ticket}", dict(parentId=parent, key=name, value=value), ticket)


def doc(kind, uid):
    return line("DOCHEAD", None, dict(docType=kind, uuid=uid, client="公开合成原件"))


def pad(number, net, ticket):
    return line("PAD_NET", ["PAD_NET", PCB_KEY, number, f"local-{number}"], dict(padNet=net), ticket)


# Separate connection requirement, not reconstructed by changing a PAD_NET
# in the observation or copying the checker/locator's expected answer.
REQUIRED = identity.Snapshot(PROJECT, {PAGE: TITLE}, {NET_A: "approved", NET_B: "return"},
    (identity.Component((), UID, PAGE, "T01", PACKAGE, {"01": identity.Pin(NET_A), "1": identity.Pin(NET_B)}),))


class Capture:
    def __init__(self, *, terminal="return", unreadable=None, note=MARKER, revision=REV):
        pcb_rows = [
            doc("PCB", BOARD_UUID),
            line("COMPONENT", PCB_KEY, {"attrs": {"Unique ID": UID}}),
            attr(PCB_KEY, "Designator", "T01", 2),
            attr(PCB_KEY, "Footprint", PACKAGE, 3),
            line("NET", ["NET", "approved"], {"retLine": True}, 4),
            line("NET", ["NET", "return"], {"retLine": True}, 5),
            pad("01", terminal, 6),
            pad("1", "return", 7),
            line("META", "META", {"title": note}, end=""),
        ]
        if unreadable == "missing":
            del pcb_rows[PIN_LINE - 1]
        elif unreadable == "opaque":
            pcb_rows.insert(OPAQUE_LINE - 1, line("FUTURE_PRIMITIVE", "uninterpreted-entry", {"x": 14}, 8))
        self.pcb_rows = tuple(pcb_rows)
        schematic = "".join((
            doc("SCH_PAGE", PAGE),
            line("META", "META", {"title": TITLE}),
            line("WIRE", "wire-a", {"zIndex": 10}, 2), attr("wire-a", "NET", "approved", 3),
            line("WIRE", "wire-b", {"zIndex": 11}, 4), attr("wire-b", "NET", "return", 5),
            line("COMPONENT", SCH_KEY, {"x": 21, "y": 12}, 6),
            attr(SCH_KEY, "Unique ID", UID, 7), attr(SCH_KEY, "Designator", "T01", 8),
            attr(SCH_KEY, "Footprint", PACKAGE, 9),
        ))
        # Literal independent pin inventory, including the two distinct strings.
        inventory = artifact(json.dumps(dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT,
            revision=revision, components=[dict(native_id=UID, package=PACKAGE, pins=["01", "1"])])).encode(),
            location="independent routing inventory")
        entry = artifact(json.dumps(dict(format="folder", profile=dict(pcbs={BOARD_UUID: {}},
                            sheets={PAGE: {}}))).encode(), location="合成入口.eprj3")
        self.board = artifact(BOM_UTF16_BE + "".join(pcb_rows).encode("utf-16-be"), location=BOARD_LABEL)
        self.sheet = artifact(schematic.encode(), location=SHEET_LABEL)
        self.originals = (entry, self.board, self.sheet, inventory)
        binding = Binding(PROJECT, revision, "4.1.128", tuple((p.location, p.sha256) for p in self.originals[:3]),
                          adapters.Frame((0, 0), (1, 0), (0, 1), "front"),
                          pin_inventory_sha256=inventory.sha256)
        self.obs = adapters.read(StaticJLC(binding, (self.board, self.sheet), inventory), entry, LOGICAL,
                                 project_id=PROJECT, revision=revision)
        self.manifest = source_locator.Manifest(PROJECT, revision, tuple(source_locator.Entry(p.location,
            original_index.OriginalBinding(PROJECT, revision, key, p.sha256))
            for key, p in zip(("entry", BOARD_ID, SHEET_ID, "inventory"), self.originals, strict=True)))
        self.bindings = {e.binding.artifact_id: e.binding for e in self.manifest.entries}

    def expected_bytes(self, row):
        return self.pcb_rows[row - 1].encode("utf-16-be")

    def grant(self, row, *, body=False):
        return original_index.OriginalGrant(self.bindings[BOARD_ID], row, row, 1,
                                            len(self.expected_bytes(row)), body)

    def record(self, kind, key):
        found, = [r for r in self.obs.records if r.kind == kind and r.native_id == key]
        return found

    def pad_record(self, number="01"):
        source_key = json.dumps(["PAD_NET", PCB_KEY, number, f"local-{number}"], separators=(",", ":"))
        return self.record("PAD_NET", source_key)


class ObservedIssue:
    def __init__(self, capture):
        self.capture = capture
        obs = capture.obs
        observed = obs.logical
        if obs.status == "READ":
            # Worker uses actual normalized endpoints, not presentation name,
            # native row locator or hash of the whole source.
            verdict = identity.compare(REQUIRED, observed)
            findings = tuple(Finding("pin-net-contract", ("component/" + delta["native_id"],), "reference",
                                     "wrong net at literal pin " + delta["pin"], "blocking")
                             for delta in verdict["endpoint_changes"])
            stamp = digest(asdict(observed.components[0])["pins"])
            disposition = verdict["status"]
        else:
            assert obs.status == "UNKNOWN" and observed is None and obs.gaps
            stamp = digest(["native-evidence-incomplete", sorted({g.reason for g in obs.gaps})])

        snapshot = events.Snapshot(obs.project_id, obs.revision, "logical",
                                   (events.Fact(SUBJECT, stamp, () if obs.status == "READ" else None),))
        self.queue = VerificationQueue(snapshot, "local read-only synthetic run", namespace="original-jump-flow")
        proof = events.Binding(snapshot, *CHECK, "original-flow/1", (SUBJECT,), self.queue.generation)
        queued = self.queue.request(Request(proof, 1, 0, 0, "local synthetic verifier", "compare expected pin"))
        self.job = queued
        self.receipt = None
        claimed = self.queue.claim()
        if obs.status == "READ":
            assert claimed is not None and claimed.job_id == queued.job_id
            self.receipt = CheckResult(obs.revision, *CHECK, "COMPLETED", disposition,
                                       ("normalized-endpoint-observation",), findings,
                                       input_hash=claimed.request.input_hash)
            assert self.queue.finish(queued.job_id, self.receipt) == "ACCEPTED"
        else:
            # True unknown dependency blocks the real queue. Do not synthesize
            # a signed FAIL or a fake origin for the pending coverage item.
            assert claimed is None and queued.state == "WAITING"
        self.run = finding_sources.RunBinding("separately retained local run", self.queue)

    def page(self):
        return finding_digest.page(self.queue, snapshot=self.queue.snapshot, generation=self.queue.generation, limit=1)

    def queue_state(self):
        q = self.queue
        return (q.snapshot, q.generation, q.get(self.job.job_id), q.archive, q.notifications)

    def bridge(self, item, source):
        origin, = item.scope_origins
        query = finding_sources.FindingScope(Anchor.of(self.queue.snapshot), self.queue.generation,
            item.finding_id, origin, finding_sources.request_fingerprint(self.job.request), self.run.fingerprint,
            finding_sources.receipt_fingerprint(self.receipt))
        manifest = self.capture.manifest
        mapping = finding_sources.Mapping(query, self.capture.obs.scope, source,
                                          self.capture.bindings[BOARD_ID], manifest)
        access = finding_sources.Access(query, mapping.fingerprint, self.run)
        return dict(query=query, mapping=mapping, current_access=access, observation=self.capture.obs)

    def jump(self, bridge, grant, *, body=False, **options):
        return finding_sources.locate(self.queue, self.queue.snapshot, **(bridge | options),
                                      original_access=grant, include_bytes=body)


class OriginalJumpFlowTests(TestCase):
    def no_label_open(self):
        return patch.object(Path, "open", side_effect=AssertionError("原生标签不能当文件路径"))

    @contextmanager
    def original_byte_access(self, *, allowed=(), required=False):
        # Trace the real original-byte attribute, including a plain
        # artifact.raw[0:6] read on an already-held object. Do not replace
        # bytes, the consumer, or an operation's return value. Assert after
        # leaving the boundary so a swallowed producer exception cannot
        # make an unauthorized read invisible.
        allow = {id(source) for source in allowed}
        actual = adapters.Artifact.__getattribute__
        reads = []

        def observe(source, name):
            if name == "raw":
                reads.append(id(source))
            return actual(source, name)

        with patch.object(adapters.Artifact, "__getattribute__", observe):
            yield
        self.assertFalse(any(source not in allow for source in reads),
                         "ungranted original Artifact.raw read")
        if required:
            self.assertTrue(reads, "authorized delivery did not read its actual source")

    def safe_page(self, flow):
        # Fail, do not stub results, if the ordinary summary starts reading
        # originals or attempts the detail path. The production page still runs.
        with (self.original_byte_access(), self.no_label_open(),
              patch.object(adapters.Artifact, "text", side_effect=AssertionError("summary must not decode")),
              patch.object(adapters.Artifact, "sha256", property(
                  lambda _: self.fail("summary must not hash an original"))),
              patch.object(source_locator, "locate", side_effect=AssertionError("summary must not locate")),
              patch.object(original_index, "locate_original", side_effect=AssertionError("summary must not index")),
              patch.object(finding_sources, "locate", side_effect=AssertionError("summary is not navigation"))):
            page = flow.page()
        fields = tuple(output_strings(asdict(page)))
        for blocked in (BOARD_LABEL, SHEET_LABEL, MARKER, BOARD_ID, SHEET_ID, flow.capture.board.sha256,
                        flow.capture.sheet.sha256, "fragment_sha256", "locator"):
            self.assertFalse(any(blocked in value for value in fields), blocked)
        return page

    def assert_exact_delivery(self, capture, result, *, body=True):
        selected = capture.expected_bytes(PIN_LINE)
        self.assertEqual(result, finding_sources.Jump("LOCATED", "verified_original_line",
            finding_sources.Line(BOARD_ID, PIN_LINE, sha256(selected).hexdigest()), selected if body else None))
        display = tuple(output_strings(asdict(result.location)))
        for blocked in (capture.board.sha256, capture.sheet.sha256, BOARD_LABEL, SHEET_LABEL, MARKER, "offset"):
            self.assertFalse(any(blocked in value for value in display), blocked)
        if body:
            self.assertLess(len(result.content), len(capture.board.raw))
            self.assertNotIn(BOM_UTF16_BE, result.content)
            self.assertNotIn(MARKER.encode("utf-16-be"), result.content)
            self.assertIn(b"\x00\r\x00\n", result.content)

    def real_failure(self, capture):
        flow = ObservedIssue(capture)
        self.assertEqual(flow.receipt.verdict, "FAIL")
        failure, = self.safe_page(flow).items
        self.assertEqual((failure.category, failure.state, failure.objects, failure.reason),
                         ("design_failure", "open", (SUBJECT,), "confirmed_violation"))
        self.assertEqual(flow.receipt.findings[0].cause, "wrong net at literal pin 01")
        return flow, failure

    def test_confirmed_terminal_to_summary_then_exact_current_line(self):
        capture = Capture()
        self.assertEqual(capture.obs.status, "READ")
        self.assertEqual(set(capture.obs.logical.components[0].pins), {"01", "1"})
        flow, issue = self.real_failure(capture)
        bridge = flow.bridge(issue, capture.pad_record())
        original = tuple(p.raw for p in capture.originals)
        before = flow.queue_state()
        meta = capture.grant(PIN_LINE)
        with (self.no_label_open(),
              patch.object(source_locator, "locate", wraps=source_locator.locate) as locator,
              patch.object(original_index, "locate_original", wraps=original_index.locate_original) as index):
            with self.original_byte_access(allowed=(capture.board,), required=True):
                header = flow.jump(bridge, meta)
            self.assert_exact_delivery(capture, header, body=False)
            permit = capture.grant(PIN_LINE, body=True)
            with self.original_byte_access(allowed=(capture.board,), required=True):
                opened = flow.jump(bridge, permit, body=True)
            self.assert_exact_delivery(capture, opened)
        self.assertEqual(locator.call_count, 2)
        self.assertEqual(index.call_count, 2)
        for call in locator.call_args_list:
            self.assertIs(call.args[0], capture.obs)
            self.assertEqual(tuple(call.kwargs["grants"]), (BOARD_ID,))
            self.assertNotIn("last", call.kwargs)
        for call in index.call_args_list:
            self.assertIs(call.args[0], capture.board)
            self.assertEqual((call.kwargs["first_line"], call.kwargs["last_line"]), (PIN_LINE, PIN_LINE))
        self.assertEqual((flow.queue_state(), tuple(p.raw for p in capture.originals)), (before, original))

    def test_fixed_terminal_is_not_a_fabricated_finding(self):
        flow = ObservedIssue(Capture(terminal="approved"))
        self.assertEqual(flow.receipt.verdict, "PASS")
        report = self.safe_page(flow)
        self.assertEqual((report.state, report.items, report.omitted, report.next_cursor), ("CURRENT", (), 0, None))

    def test_same_display_file_wrong_artifact_and_same_label_changed_bytes(self):
        capture = Capture()
        flow, issue = self.real_failure(capture)
        bridge = flow.bridge(issue, capture.pad_record())
        grant = capture.grant(PIN_LINE, body=True)
        self.assertEqual(BOARD_LABEL.rsplit("\\", 1)[1], SHEET_LABEL.rsplit("\\", 1)[1])
        wrong = replace(grant, binding=capture.bindings[SHEET_ID])
        with (self.original_byte_access(),
              patch.object(source_locator, "locate", side_effect=AssertionError("wrong artifact cannot locate"))):
            self.assertEqual(flow.jump(bridge, wrong, body=True), UNKNOWN)
        repinned = Capture(note="另一件同标签，权外字段不同")
        self.assertEqual(capture.pad_record(), repinned.pad_record())  # identical actual row descriptor, not enough
        self.assertEqual(capture.obs.logical, repinned.obs.logical)
        self.assertNotEqual(capture.board.sha256, repinned.board.sha256)
        with patch.object(original_index, "locate_original", wraps=original_index.locate_original) as index:
            self.assertEqual(flow.jump(bridge, grant, body=True, observation=repinned.obs), UNKNOWN)
        index.assert_called_once()
        self.assertIs(index.call_args.args[0], repinned.board)
        self.assertEqual(self.safe_page(ObservedIssue(repinned)), self.safe_page(flow))
        fresh_bridge = ObservedIssue(repinned)
        new_item, = self.safe_page(fresh_bridge).items
        self.assert_exact_delivery(repinned, fresh_bridge.jump(fresh_bridge.bridge(new_item, repinned.pad_record()),
                                                               repinned.grant(PIN_LINE, body=True), body=True))

    def test_unknown_primitive_has_coverage_gap_and_only_authorized_opaque_raw_line(self):
        capture = Capture(unreadable="opaque")
        flow = ObservedIssue(capture)
        self.assertIsNone(flow.receipt)
        self.assertEqual(capture.obs.status, "UNKNOWN")
        self.assertEqual({g.reason for g in capture.obs.gaps}, {"unsupported_primitive"})
        item, = self.safe_page(flow).items
        self.assertEqual((item.category, item.reason, item.finding_id, item.scope_origins),
                         ("coverage_gap", "waiting_for_inputs", "", ()))
        opaque, = [r for r in capture.obs.opaque if r.native_id == "uninterpreted-entry"]
        # Coverage item does not create a FindingScope. An independent source
        # viewer can still show this exact observed opaque record, not its meaning.
        with (self.no_label_open(),
              self.original_byte_access(allowed=(capture.board,), required=True)):
            raw_line = source_locator.locate(capture.obs, opaque, manifest=capture.manifest,
                grants={BOARD_ID: capture.grant(OPAQUE_LINE, body=True)}, include_bytes=True)
        self.assertIsNone(raw_line.gap)
        self.assertEqual((raw_line.location.first_line, raw_line.location.last_line, raw_line.content),
                         (OPAQUE_LINE, OPAQUE_LINE, capture.expected_bytes(OPAQUE_LINE)))
        self.assertIsNone(capture.obs.logical)
        with (self.original_byte_access(),
              patch.object(original_index, "locate_original", side_effect=AssertionError("no opaque grant"))):
            denied = source_locator.locate(capture.obs, opaque, manifest=capture.manifest, grants={},
                                           include_bytes=True)
        self.assertEqual(denied, original_index.OriginalResult(gap="not_authorized"))

    def test_missing_pin_diagnostic_cannot_be_used_as_its_same_address_host(self):
        capture = Capture(unreadable="missing")
        flow = ObservedIssue(capture)
        (item,) = self.safe_page(flow).items
        self.assertIsNone(flow.receipt)
        self.assertEqual((capture.obs.status, item.category, item.reason),
                         ("UNKNOWN", "coverage_gap", "waiting_for_inputs"))
        self.assertIsInstance(capture.pad_record("1"), adapters.RecordSource)
        host = capture.record("COMPONENT", PCB_KEY)
        gap, = [g for g in capture.obs.gaps if g.reason == "missing_native_pin" and g.locator == host.locator]
        self.assertEqual(gap.native_id, "01")
        self.assertIsNone(capture.obs.logical)
        grant = {BOARD_ID: capture.grant(COMPONENT_LINE, body=True)}
        with (self.original_byte_access(),
              patch.object(original_index, "locate_original",
                           side_effect=AssertionError("missing-pin gap does not prove a physical row"))):
            result = source_locator.locate(capture.obs, gap, manifest=capture.manifest,
                                           grants=grant, include_bytes=True)
        self.assertEqual(result, original_index.OriginalResult(gap="not_line_locator"))
        with self.original_byte_access(allowed=(capture.board,), required=True):
            explicit_host = source_locator.locate(capture.obs, host, manifest=capture.manifest,
                                                  grants=grant, include_bytes=True)
        self.assertEqual((explicit_host.location.first_line, explicit_host.content),
                         (COMPONENT_LINE, capture.expected_bytes(COMPONENT_LINE)))

    def test_revocation_or_ungranted_bytes_do_not_change_summary_or_read_original(self):
        capture = Capture()
        flow, issue = self.real_failure(capture)
        bridge = flow.bridge(issue, capture.pad_record())
        exact_grant = capture.grant(PIN_LINE, body=True)
        original = self.safe_page(flow)
        self.assert_exact_delivery(capture, flow.jump(bridge, exact_grant, body=True))
        with (self.original_byte_access(),
              patch.object(source_locator, "locate", side_effect=AssertionError("revoked reads stop before locator"))):
            for revoked in (None, capture.grant(PIN_LINE)):
                self.assertEqual(flow.jump(bridge, revoked, body=True), UNKNOWN)
            self.assertEqual(flow.jump(bridge, exact_grant, body=True, current_access=None), UNKNOWN)
        self.assertEqual(self.safe_page(flow), original)

    def test_same_bytes_new_native_revision_are_not_the_old_approved_source(self):
        capture = Capture()
        flow, issue = self.real_failure(capture)
        bridge = flow.bridge(issue, capture.pad_record())
        later = Capture(revision="saved-r2")
        self.assertEqual((capture.board.raw, capture.sheet.raw), (later.board.raw, later.sheet.raw))
        self.assertEqual(capture.pad_record(), later.pad_record())
        with (self.original_byte_access(),
              patch.object(source_locator, "locate", side_effect=AssertionError("other revision cannot locate"))):
            self.assertEqual(flow.jump(bridge, capture.grant(PIN_LINE, body=True),
                                       body=True, observation=later.obs), UNKNOWN)
            stale_page = finding_digest.page(flow.queue, snapshot=replace(flow.queue.snapshot, revision="saved-r2"),
                                             generation=flow.queue.generation, limit=1)
        self.assertEqual(stale_page, finding_digest.Page("UNKNOWN", "snapshot_or_generation_mismatch"))

    def test_fault_injection_replaces_only_line_permission_positive_guard_fails(self):
        capture = Capture()
        flow, issue = self.real_failure(capture)
        bridge = flow.bridge(issue, capture.pad_record())
        self.assert_exact_delivery(capture, flow.jump(bridge, capture.grant(PIN_LINE, body=True), body=True))
        # Fault injection: an already-admitted finding is paired with its
        # adjacent literal "1" grant instead of "01". No product mock.
        altered = capture.grant(PIN_LINE + 1, body=True)
        with self.original_byte_access():
            actual = flow.jump(bridge, altered, body=True)
        self.assertEqual(actual, UNKNOWN)
        with self.assertRaises(AssertionError):
            self.assert_exact_delivery(capture, actual)
        with self.original_byte_access():
            span = source_locator.locate(capture.obs, capture.pad_record(),
                last=capture.pad_record("1"),
                manifest=capture.manifest, grants={BOARD_ID: capture.grant(PIN_LINE, body=True)}, include_bytes=True)
        self.assertEqual(span, original_index.OriginalResult(gap="outside_scope"))
