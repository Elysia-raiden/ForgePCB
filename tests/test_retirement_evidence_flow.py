"""H71/X04: trace real software consumption, not an actual client session.

The local Node substitute supplies authored raw netlist text to the production
export JS and Python. Session lists and runtime marker attestations are
separate, predeclared collector fixtures. Neither production consumer is
mocked; no raw session can authenticate itself or permit another operation.
"""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import shutil
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli, jlc_adapter, nets, project, reopen_lineage as lineage


if __package__:
    from . import test_export_coverage as native_fixture
else:
    import test_export_coverage as native_fixture


NODE = shutil.which("node")
PROJECT = "q71-public-synthetic"
CANDIDATE = "independently-pinned-candidate"
TITLE = "Same user-visible title"
ENTRY = "Board.eprj3"
PAGE = "sch/Core.esch2"
MARK = lineage.Marker("actual-core-sheet", "independent-text-17", "仅测试·运行标记")
EARLY_ID, LATE_ID = "collector-owned-old", "collector-owned-new"
EARLY_RENDERER, LATE_RENDERER = 4319, 6721


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return sha256(value).hexdigest()


def record(header, body):
    return json_bytes(header) + b"||" + json_bytes(body) + b"|\n"


def text_row(uid, value, ticket=1):
    return record(dict(type="TEXT", id=uid, ticket=ticket), dict(x=5, y=3, value=value))


CORE = record({"type": "DOCHEAD"}, {"docType": "SCH_PAGE", "uuid": MARK.page_id, "client": "synthetic"})
AUTHORED = {
    ENTRY: json_bytes({"name": TITLE, "format": "folder",
                       "profile": {"pcbs": {"board": {}}, "sheets": {MARK.page_id: {}}}}),
    "pcb/Board.epcb2": record({"type": "DOCHEAD"}, {"docType": "PCB", "uuid": "board", "client": "synthetic"}),
    PAGE: CORE + text_row(MARK.native_id, MARK.text),
    "local.ecfg": b'["fixture","settings"]|\r\n',
}
NETLIST = json_bytes({"projectId": PROJECT, "version": "2.0.0", "components": {
    "external-index": {"props": {"Unique ID": "uid-c", "Designator": "J7"},
                       "pinInfoMap": {"01": {"number": "01", "net": "N1"},
                                      "1": {"number": "1", "net": "N2"}}},
    "another-index": {"props": {"Unique ID": "uid-z", "Designator": "R9"},
                      "pinInfoMap": {"1": {"number": "1", "net": "N1"},
                                     "2": {"number": "2", "net": "N2"}}},
}}).decode()


def session(uid, entry, renderer, *, title=TITLE, origin="cli"):
    return {"sessionId": uid, "origin": origin, "path": str(entry), "title": title, "renderId": renderer}


def listed(rows, *, wrapped=True):
    return json_bytes({"ok": True, "value": {"sessions": rows} if wrapped else rows})


@unittest.skipUnless(NODE, "需要 Node.js 执行真实导出函数体，不连接真实 EDA")
class RetirementEvidenceFlow(unittest.TestCase):
    def setUp(self):
        adapter = native_fixture.NativeCollectionCoverage()
        adapter.setUp()
        self.addCleanup(adapter.doCleanups)
        self.adapter = adapter
        self.home = adapter.fixture.home.resolve()
        self.source = self.home / "selected-root"
        self.twin = self.home / "other-root"
        self.target = lineage.Target(PROJECT, CANDIDATE, str(self.source / ENTRY), PAGE, MARK)
        self.put(self.source, AUTHORED)
        self.put(self.twin, AUTHORED)
        self.before_row = session(EARLY_ID, self.source / ENTRY, EARLY_RENDERER)
        self.after_row = session(LATE_ID, self.source / ENTRY, LATE_RENDERER)
        self.before_disk = self.collect_disk(self.source, AUTHORED, "pre")
        self.after_disk = self.collect_disk(self.source, AUTHORED, "after")
        self.other_disk = self.collect_disk(self.twin, AUTHORED, "other")
        self.roots_at_rest()

    @staticmethod
    def put(root, data):
        for key, body in data.items():
            dest = root / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)

    def roots_at_rest(self):
        for folder in (self.source, self.twin):
            self.assertEqual(self.adapter.fixture.bytes_at(folder), AUTHORED)
        self.assertFalse((self.source / ENTRY).samefile(self.twin / ENTRY))

    def collect_disk(self, root, authored, tag):
        # Separately known originals, not hashes nominated by review or a
        # current live list. The complete dual export is real in this fixture.
        approved = {name: digest(body) for name, body in authored.items()}
        actual = project.snapshot(root)
        self.assertEqual(actual, approved)
        project.validate(root, actual)
        output = self.home / (tag + ".nets.json")
        options = self.adapter.args({}, {"rawNetlists": {"sch": NETLIST, "pcb": NETLIST}})
        options.project, options.out = root, output
        report = cli.export(options)
        self.assertEqual(report["fingerprint"], digest(json_bytes(approved)))
        self.assertEqual(report["connectivity"], "PASS")
        raw = output.read_bytes()
        sch, pcb, evidence = nets.decode(raw)
        self.assertEqual((sch, evidence["fingerprint"]), (pcb, report["fingerprint"]))
        self.assertEqual(sch["uid-c"].pins, {"01": "N1", "1": "N2"})
        page = jlc_adapter.artifact((root / PAGE).read_bytes(), location=PAGE)
        self.assertEqual(page.sha256, approved[PAGE])
        self.assertEqual(project.snapshot(root), approved)
        return tuple(actual.items()), page, raw, report["fingerprint"]

    def capture(self, row, sequence, disk, *, runtime=MARK, extra_rows=(), wrap=True, renderer=None):
        manifest, page, raw, fingerprint = disk
        listing = listed([row, *extra_rows], wrapped=wrap)
        cap = lineage.Capture(manifest, page, raw, listing)
        pin = lineage.CapturePin(lineage.ListPin(sequence, digest(listing)), row["sessionId"], fingerprint,
                                 digest(raw), runtime, row["renderId"] if renderer is None else renderer)
        return cap, pin

    def prepare(self, *, after_row=None, after_disk=None, runtime=MARK, middle_rows=(),
                early_extra=(), late_extra=(), last_sequence=30):
        before, first = self.capture(self.before_row, 10, self.before_disk, extra_rows=early_extra)
        after, last = self.capture(after_row or self.after_row, last_sequence, after_disk or self.after_disk,
                                   runtime=runtime, extra_rows=late_extra, wrap=False)
        middle = listed(list(middle_rows))
        grant = lineage.Grant(self.target, first, lineage.ListPin(20, digest(middle)), last)
        return before, middle, after, grant

    def review(self, case, authorize=None):
        before, middle, after, grant = case
        release = authorize if authorize is not None else lambda target: grant if target == self.target else None
        result = lineage.review(self.target, before, middle, after, authorize=release)
        self.assertFalse(result.authorizes_write)
        safe = json.dumps(asdict(result), ensure_ascii=False)
        for value in (str(self.home), TITLE, EARLY_ID, LATE_ID, MARK.text, MARK.native_id,
                      grant.saved.fingerprint, grant.saved.listed.sha256, grant.saved.export_sha256):
            self.assertNotIn(value, safe)
        self.roots_at_rest()
        return result

    def test_distinct_continuously_attributed_reopen_and_unrelated_title_or_order(self):
        case = self.prepare()
        opened = self.review(case)
        self.assertEqual((opened.status, opened.lineage, opened.file_bytes, opened.export_bytes),
                         ("REOPENED", "VERIFIED", "UNCHANGED", "UNCHANGED"))
        self.assertEqual((opened.marker, opened.netlist_semantics, opened.reasons), ("VERIFIED", "UNCHANGED", ()))
        # Equal public titles in other sessions and permitted listing
        # container/document order changes do not alter the lineage.
        unrelated = session("other-owned", self.twin / ENTRY, 9001, origin="user")
        renamed_row = self.after_row | {"title": "different descriptive title"}
        misc = self.prepare(after_row=renamed_row, early_extra=(unrelated,), late_extra=(unrelated,),
                            middle_rows=(unrelated,))
        before, retirement, after, g = misc
        # A new, separately pinned list with reversed rows is equivalent,
        # while changing its bytes without re-pinning is not.
        reordered = listed([unrelated, renamed_row], wrapped=False)
        reverse = replace(after, manifest=after.manifest[::-1], session_list=reordered)
        self.assertEqual(self.review((before, retirement, reverse, g)).lineage, "UNKNOWN")
        rebound = replace(g, reopened=replace(g.reopened, listed=lineage.ListPin(30, digest(reordered))))
        self.assertEqual(self.review((before, retirement, reverse, rebound)), opened)

    def test_same_title_and_all_bytes_on_another_root_cannot_certify_the_reopen(self):
        correct = self.prepare()
        another_row = self.after_row | {"path": str(self.twin / ENTRY)}
        bad = self.prepare(after_row=another_row, after_disk=self.other_disk)
        # The actual separate originals and complete sealed bytes match, not
        # merely a chosen file count or a template; decoded pins match too.
        self.assertEqual(correct[2].manifest, bad[2].manifest)
        self.assertEqual(correct[2].export, bad[2].export)
        self.assertEqual(correct[2].page.raw, bad[2].page.raw)
        self.assertEqual(correct[3].reopened.renderer_id, bad[3].reopened.renderer_id)
        self.assertEqual(self.after_row["title"], another_row["title"])
        result = self.review(bad)
        self.assertEqual((result.status, result.lineage), ("BLOCKED", "CONTRADICTED"),
                         "display name and equal bytes cannot stand in for the authorized disk path")
        self.assertEqual((result.file_bytes, result.export_bytes, result.netlist_semantics),
                         ("UNKNOWN", "UNKNOWN", "UNKNOWN"))
        self.assertIn("reopened_session_conflict", result.reasons)
        self.assertEqual(self.review(correct).lineage, "VERIFIED")

    def test_old_listing_residue_or_renderer_reuse_never_becomes_retirement(self):
        reused_renderer = self.after_row | {"renderId": EARLY_RENDERER}
        relocated_old_renderer = session("old-runtime-alias", self.twin / ENTRY, EARLY_RENDERER)
        historical_new_renderer = session("another-historical-owner", self.twin / ENTRY, LATE_RENDERER)
        for candidate in (
            self.prepare(after_row=reused_renderer),
            self.prepare(middle_rows=(self.before_row,)),
            self.prepare(middle_rows=(relocated_old_renderer,)),
            self.prepare(early_extra=(historical_new_renderer,)),
            self.prepare(late_extra=(relocated_old_renderer,)),
        ):
            with self.subTest(variant=candidate[3]):
                result = self.review(candidate)
                self.assertEqual((result.status, result.lineage), ("BLOCKED", "CONTRADICTED"))
                self.assertIn("retirement_conflict", result.reasons)
                self.assertEqual((result.marker, result.file_bytes), ("VERIFIED", "UNCHANGED"))
        a, raw, b, g = self.prepare(middle_rows=(self.before_row,))
        # A stale list row is not proof the process still works; separately
        # dropped after evidence rather than treating that row as a renderer.
        result = self.review((a, raw, None, replace(g, reopened=None)))
        self.assertEqual((result.status, result.lineage, result.marker), ("BLOCKED", "CONTRADICTED", "UNKNOWN"))

    def test_runtime_absence_or_nonunique_observation_does_not_use_saved_marker(self):
        a, raw, b, g = self.prepare(runtime=None)
        self.assertEqual(b.page.raw, AUTHORED[PAGE])  # disk is not the missing witness
        result = self.review((a, raw, b, g))
        self.assertEqual((result.status, result.lineage, result.marker), ("UNKNOWN", "VERIFIED", "UNKNOWN"))
        self.assertIn("reopened_marker_unverified", result.reasons)
        rival = replace(MARK, native_id="other-marker")
        # The production contract has no selection operation for a bag of
        # raw runtime readings. Neither choosing the first nor issuing a new
        # independent runtime observation is part of this consumer.
        competing = (MARK, rival)
        false_unique = self.prepare(runtime=competing)
        self.assertEqual(self.review(false_unique), result)
        self.assertEqual(self.review(self.prepare(runtime=rival)).marker, "MISMATCH")

        data = AUTHORED | {PAGE: AUTHORED[PAGE] + text_row("duplicate", MARK.text, ticket=8)}
        self.put(self.source, data)
        try:
            disk = self.collect_disk(self.source, data, "duplicate")
        finally:
            self.put(self.source, AUTHORED)
        # The retained second save from the authorized root really contained
        # two TEXT identities; the claimed runtime marker cannot select one.
        result = self.review(self.prepare(after_disk=disk))
        self.assertEqual((result.status, result.lineage, result.marker), ("BLOCKED", "VERIFIED", "MISMATCH"))
        self.assertIn("reopened_marker_conflict", result.reasons)

    def test_missing_intermediate_presence_and_revocation_after_reads_hold(self):
        good = self.prepare()
        pre, raw, reopened, grant = good
        missing = self.review((pre, None, reopened, replace(grant, retirement=None)))
        replayed = self.review((pre, raw, reopened, replace(grant, retirement=replace(grant.retirement, sequence=30))))
        for result in (missing, replayed):
            self.assertEqual((result.status, result.lineage, result.marker), ("UNKNOWN", "UNKNOWN", "VERIFIED"))

        neutral = lineage.Report(reasons=("authorization_unavailable",))
        for case in (good, self.prepare(middle_rows=(self.before_row,))):
            with self.subTest(verified_or_contradicted=case[1]):
                deny = self.review(case, authorize=lambda _: None)
                self.assertEqual(deny, neutral)
                checks = iter((case[-1], None))
                with patch.object(lineage, "_marker", wraps=lineage._marker) as marker:
                    got = self.review(case, authorize=lambda _: next(checks))
                self.assertEqual(marker.call_count, 2)  # both true reads happened before withdrawal
                self.assertEqual(got, neutral)
        wrong_target = replace(grant.target, candidate_id="outside-current-permission")
        self.assertEqual(self.review(good, authorize=lambda _: replace(grant, target=wrong_target)), neutral)
