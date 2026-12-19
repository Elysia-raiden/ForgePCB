"""Public synthetic software checks; no client, actual session, or assembly claim."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb import emit, jlc_adapter, nets, project, reopen_lineage as lineage


PROJECT = "public-lineage-example"
ENTRY = "C:/Workspace/active/Board.eprj3"
DECOY = "C:/Workspace/decoy/Board.eprj3"
PAGE = "sch/Core.esch2"
MARK = lineage.Marker("doc:core", "note:7", "run-标记")
SCOPE = lineage.Target(PROJECT, "sample:candidate", ENTRY, PAGE, MARK)


def _sum(raw):
    return sha256(raw).hexdigest()


def _json(obj):
    return project.canonical(obj).encode()


def _line(header, body):
    return (emit.encode(header) + "||" + (emit.encode(body) if body is not None else "") + "|\n").encode()


def _text(uid=MARK.native_id, value=MARK.text, ticket=3, **attrs):
    return _line(dict(type="TEXT", id=uid, ticket=ticket), dict(x=12, y=34, value=value) | attrs)


def _page(table, uuid=MARK.page_id):
    return _line({"type": "DOCHEAD"}, dict(docType="SCH_PAGE", uuid=uuid, client="public")) + table


def _rows(*records, wrapped=True):
    return _json(dict(ok=True, value={"sessions": list(records)} if wrapped else list(records)))


def _session(uid, path=ENTRY, *, origin="cli"):
    return dict(sessionId=uid, origin=origin, path=path, title="Same displayed title")


def _export(fp, *, remote=PROJECT, net="REF", extra=None):
    side = dict(projectId=remote, version="2.0.0", components={
        "arbitrary-index": dict(props={"Unique ID": "u1", "Designator": "J1",
                                      "Value": "CONN", "Footprint": "SYNTH"},
                                pinInfoMap={"01": {"number": "01", "net": net},
                                            "1": {"number": "1", "net": "ALT"}})})
    if extra is not None:
        side["designRule"] = extra
    value = dict(ok=True, value=dict(sch=side, pcb=side))
    return _json(value | {"forgepcb": nets.seal(value, fp, "4.1.128")})


class ReopenLineageTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.index = 0
        self.older = _rows(_session("own:before"))
        self.newer = _rows(_session("own:after"), wrapped=False)
        self.closed = _rows()

    def capture(self, listed, sid, sequence, *, native=None, observed=MARK, cfg=b"raw\r\n",
                net="REF", extra=None, renderer=None):
        self.index += 1
        root = self.root / str(self.index)
        (root / "sch").mkdir(parents=True)
        (root / "Board.eprj3").write_bytes(_json(dict(name="Board", format="folder",
                                           profile=dict(pcbs={"board": {}}, sheets={MARK.page_id: {}}))))
        (root / "board.epcb2").write_bytes(_line({"type":"DOCHEAD"},
                                                  dict(docType="PCB", uuid="board", client="public")))
        (root / "sch/scope.ecfg").write_bytes(cfg)
        (root / PAGE).write_bytes(_page(_text()) if native is None else native)
        manifest = project.snapshot(root)
        project.validate(root, manifest)
        fp = project.digest(manifest)
        export = _export(fp, net=net, extra=extra)
        nets.decode(export)
        page = jlc_adapter.artifact((root / PAGE).read_bytes(), location=PAGE)
        return lineage.Capture(tuple(manifest.items()), page, export, listed), lineage.CapturePin(
            lineage.ListPin(sequence, _sum(listed)), sid, fp, _sum(export), observed,
            sequence + 200 if renderer is None else renderer)

    def setup_pair(self, *, old=None, new=None, middle=None, prior=None, after=None, oid="own:before",
                   nid="own:after", mid_sequence=2, last=3):
        a, pa = self.capture(self.older if old is None else old, oid, 1, **(prior or {}))
        b, pb = self.capture(self.newer if new is None else new, nid, last, **(after or {}))
        c = self.closed if middle is None else middle
        return a, b, c, lineage.Grant(SCOPE, pa, lineage.ListPin(mid_sequence, _sum(c)), pb)

    @staticmethod
    def review(a, b, c, grant):
        return lineage.review(SCOPE, a, c, b, authorize=lambda target: grant if target == SCOPE else None)

    def test_reopen_has_a_distinct_session_before_and_after_the_retirement(self):
        a, b, c, pin = self.setup_pair()
        actual = self.review(a, b, c, pin)
        self.assertEqual(actual.status, "REOPENED")
        self.assertEqual((actual.lineage, actual.file_bytes, actual.export_bytes,
                          actual.netlist_semantics, actual.marker),
                         ("VERIFIED", "UNCHANGED", "UNCHANGED", "UNCHANGED", "VERIFIED"))
        self.assertFalse(actual.authorizes_write)
        self.assertEqual(actual.reasons, ())
        self.assertEqual(self.review(replace(a, manifest=a.manifest[::-1]), b, c, pin), actual)

    def test_a01_saved_mark_and_current_export_cannot_overrule_active_old_session(self):
        saved, reopened, closing, grant = self.setup_pair(middle=_rows(_session("own:before")))
        actual = self.review(saved, None, closing, replace(grant, reopened=None))
        self.assertEqual((actual.status, actual.lineage), ("BLOCKED", "CONTRADICTED"))
        self.assertIn("retirement_conflict", actual.reasons)
        self.assertEqual(actual.marker, "UNKNOWN")
        later_claim = self.review(saved, reopened, closing, grant)
        self.assertEqual((later_claim.status, later_claim.lineage, later_claim.marker),
                         ("BLOCKED", "CONTRADICTED", "VERIFIED"))
        self.assertEqual(later_claim.file_bytes, "UNCHANGED")

    def test_same_display_and_bytes_do_not_bind_a_different_disk_copy(self):
        a, b, c, grant = self.setup_pair(new=_rows(_session("own:after", DECOY)))
        actual = self.review(a, b, c, grant)
        self.assertEqual((actual.status, actual.lineage, actual.file_bytes, actual.netlist_semantics),
                         ("BLOCKED", "CONTRADICTED", "UNKNOWN", "UNKNOWN"))
        self.assertIn("reopened_session_conflict", actual.reasons)
        self.assertNotIn(DECOY, repr(actual))

    def test_save_as_does_not_retire_the_old_window_or_create_new_session(self):
        a, b, c, grant = self.setup_pair(new=_rows(_session("own:before")), nid="own:before")
        self.assertEqual(self.review(a, b, c, grant).status, "BLOCKED")
        for old in (_rows(_session("own:before"), _session("own:after", DECOY)), self.older):
            a, b, c, grant = self.setup_pair(old=old, middle=_rows(_session("own:after", DECOY)))
            with self.subTest(old=old):
                self.assertIn("retirement_conflict", self.review(a, b, c, grant).reasons)
        a, b, c, grant = self.setup_pair(new=_rows(_session("own:after", origin="user")))
        self.assertIn("reopened_session_conflict", self.review(a, b, c, grant).reasons)

    def test_a_new_session_label_does_not_prove_a_new_renderer(self):
        a, b, c, pin = self.setup_pair(after={"renderer": 201})
        self.assertIn("retirement_conflict", self.review(a, b, c, pin).reasons)
        a, b, c, pin = self.setup_pair()
        missing = self.review(a, b, c, replace(pin, reopened=replace(pin.reopened, renderer_id=None)))
        self.assertEqual((missing.status, missing.lineage, missing.marker), ("UNKNOWN", "UNKNOWN", "VERIFIED"))
        wrong = _session("own:after") | {"renderId": 999}
        a, b, c, pin = self.setup_pair(new=_rows(wrong))
        self.assertIn("reopened_session_conflict", self.review(a, b, c, pin).reasons)
        moved = _session("other:alias", DECOY) | {"renderId": 201}
        a, b, c, pin = self.setup_pair(middle=_rows(moved))
        self.assertIn("retirement_conflict", self.review(a, b, c, pin).reasons)

    def test_outside_window_and_listing_order_do_not_affect_the_result(self):
        a, b, c, pin = self.setup_pair()
        expected = self.review(a, b, c, pin)
        unrelated = [_session("other:user", "C:/Workspace/private/Other.eprj3", origin="user"),
                     _session("other:empty", None)]
        a, b, c, pin = self.setup_pair(old=_rows(*unrelated, _session("own:before")),
                                      new=_rows(_session("own:after"), *reversed(unrelated)),
                                      middle=_rows(*unrelated))
        self.assertEqual(self.review(a, b, c, pin), expected)

    def test_proof_missing_late_or_substituted_does_not_prove_absence(self):
        a, b, c, pin = self.setup_pair()
        for wrong in (replace(pin, retirement=None),
                      replace(pin, retirement=replace(pin.retirement, sequence=3)),
                      replace(pin, retirement=replace(pin.retirement, sha256="0"*64)),
                      replace(pin, reopened=None)):
            with self.subTest(wrong=wrong):
                self.assertEqual(self.review(a, b, c, wrong).lineage, "UNKNOWN")
        bad = _json(dict(ok=True, value={}))
        out = self.review(a, b, bad, replace(pin, retirement=replace(pin.retirement, sha256=_sum(bad))))
        self.assertEqual(out.lineage, "UNKNOWN")

    def test_literal_native_and_semantic_differences_are_separate(self):
        a, b, c, pin = self.setup_pair(after={"cfg": b"raw\n"})
        actual = self.review(a, b, c, pin)
        self.assertEqual((actual.status, actual.lineage, actual.file_bytes, actual.export_bytes,
                          actual.netlist_semantics), ("CHANGED", "VERIFIED", "CHANGED", "CHANGED", "UNCHANGED"))
        a, b, c, pin = self.setup_pair(after={"net": "VCC"})
        actual = self.review(a, b, c, pin)
        self.assertEqual((actual.status, actual.file_bytes, actual.netlist_semantics),
                         ("CHANGED", "UNCHANGED", "CHANGED"))
        a, b, c, pin = self.setup_pair()
        formatted = b.export + b"\n"
        pin = replace(pin, reopened=replace(pin.reopened, export_sha256=_sum(formatted)))
        actual = self.review(a, replace(b, export=formatted), c, pin)
        self.assertEqual((actual.status, actual.export_bytes, actual.export_structure, actual.netlist_semantics),
                         ("REOPENED", "CHANGED", "UNCHANGED", "UNCHANGED"))

    def test_opaque_json_changes_are_not_interpreted_as_electrical_or_equivalent(self):
        a, b, c, pin = self.setup_pair(prior={"extra": {"v": True}}, after={"extra": {"v": 1}})
        result = self.review(a, b, c, pin)
        self.assertEqual((result.status, result.export_structure, result.netlist_semantics),
                         ("UNKNOWN", "CHANGED", "UNKNOWN"))
        self.assertIn("netlist_change_outside_verified_projection", result.reasons)
        # The same unknown rule alongside a known exact pin/net change does
        # not mask the independent electrical difference.
        a, b, c, pin = self.setup_pair(prior={"extra": {"v": True}},
                                       after={"extra": {"v": 1}, "net": "VCC"})
        self.assertEqual(self.review(a, b, c, pin).netlist_semantics, "CHANGED")

    def test_reindexing_container_slots_uses_the_existing_stable_uid_projection(self):
        a, b, c, pin = self.setup_pair()
        value = json.loads(b.export)
        for name in ("sch", "pcb"):
            rows = value["value"][name]["components"]
            value["value"][name]["components"] = {"different-slot": rows["arbitrary-index"]}
        value["forgepcb"] = nets.seal(value, pin.reopened.fingerprint, "4.1.128")
        moved = _json(value)
        self.assertEqual(nets.decode(a.export)[:2], nets.decode(moved)[:2])
        pinned = replace(pin, reopened=replace(pin.reopened, export_sha256=_sum(moved)))
        r = self.review(a, replace(b, export=moved), c, pinned)
        self.assertEqual((r.status, r.export_bytes, r.export_structure, r.netlist_semantics),
                         ("REOPENED", "CHANGED", "CHANGED", "UNCHANGED"))
        # Similar shape and unchanged count cannot excuse swapping the
        # unrelated literal keys "01" and "1" on the same stable object.
        for name in ("sch", "pcb"):
            pins = value["value"][name]["components"]["different-slot"]["pinInfoMap"]
            pins["01"]["net"], pins["1"]["net"] = pins["1"]["net"], pins["01"]["net"]
        value["forgepcb"] = nets.seal(value, pin.reopened.fingerprint, "4.1.128")
        swapped = _json(value)
        pinned = replace(pin, reopened=replace(pin.reopened, export_sha256=_sum(swapped)))
        r = self.review(a, replace(b, export=swapped), c, pinned)
        self.assertEqual((r.status, r.export_structure, r.netlist_semantics),
                         ("CHANGED", "CHANGED", "CHANGED"))

    def test_unknown_pin_metadata_is_compared_by_uid_not_producer_slot(self):
        a, b, c, pin = self.setup_pair()

        def make(capture, evidence, slot, opaque):
            payload = json.loads(capture.export)
            for side in ("sch", "pcb"):
                row, = payload["value"][side]["components"].values()
                row["pinInfoMap"]["01"]["unreviewed"] = opaque
                payload["value"][side]["components"] = {slot: row}
            payload["forgepcb"] = nets.seal(payload, evidence.fingerprint, "4.1.128")
            raw = _json(payload)
            return replace(capture, export=raw), replace(evidence, export_sha256=_sum(raw))

        a, saved = make(a, pin.saved, "before-index", "v1")
        same, same_pin = make(b, pin.reopened, "after-index", "v1")
        diff, diff_pin = make(b, pin.reopened, "after-index", "v2")
        unchanged = self.review(a, same, c, replace(pin, saved=saved, reopened=same_pin))
        unknown = self.review(a, diff, c, replace(pin, saved=saved, reopened=diff_pin))
        self.assertEqual((unchanged.export_structure, unchanged.netlist_semantics), ("CHANGED", "UNCHANGED"))
        self.assertEqual((unknown.export_structure, unknown.netlist_semantics), ("CHANGED", "UNKNOWN"))

    def test_wrong_export_original_scope_version_or_manifest_is_not_usable(self):
        a, b, c, pin = self.setup_pair(after={"cfg": b"next"})
        unsealed = _json({"ok": True, "value": {}})
        for payload in (a.export, _export(pin.reopened.fingerprint, remote="other"), unsealed):
            isolated = replace(pin, reopened=replace(pin.reopened, export_sha256=_sum(payload)))
            outcome = self.review(a, replace(b, export=payload), c, isolated)
            self.assertNotEqual(outcome.status, "REOPENED")
            self.assertEqual(outcome.netlist_semantics, "UNKNOWN")
        self.assertIn("reopened_manifest_conflict", self.review(a, replace(b, manifest=a.manifest), c, pin).reasons)
        self.assertIn("reopened_export_unverified", self.review(a, replace(b, export=b.export+b" "), c, pin).reasons)

    def test_marker_must_be_independently_observed_in_same_native_page_and_generation(self):
        for raw in (_page(_text(value="another note")), _page(_text(uid="note:other")),
                    _page(_text(), uuid="another:page"), _page(_text() + _text(uid="duplicate")),
                    _page(_line(dict(type="TEXT", id=MARK.native_id, ticket=1), None) + _text())):
            with self.subTest(disk_marker=raw):
                a, b, c, pin = self.setup_pair(after={"native": raw})
                self.assertEqual(self.review(a, b, c, pin).marker, "MISMATCH")
        a, b, c, pin = self.setup_pair(after={"observed": None})
        self.assertEqual(self.review(a, b, c, pin).marker, "UNKNOWN")
        library = _line({"type": "DOCHEAD"}, dict(docType="SYMBOL", uuid="not:page")) + _text()
        a, b, c, pin = self.setup_pair(after={"native": library + _page(_text(uid="unrelated", value="other"))})
        self.assertEqual(self.review(a, b, c, pin).marker, "MISMATCH")
        a, b, c, pin = self.setup_pair(after={"native": _page(_text() + _text())})
        self.assertEqual(self.review(a, b, c, pin).marker, "UNKNOWN")

    def test_denied_or_withdrawn_audience_gets_same_neutral_result(self):
        a, b, c, pin = self.setup_pair(middle=_rows(_session("own:before")))
        deny = lineage.review(SCOPE, None, None, None, authorize=lambda _: None)
        self.assertEqual(deny, lineage.review(SCOPE, a, c, b, authorize=lambda _: None))
        answers = iter((pin, None))
        self.assertEqual(deny, lineage.review(SCOPE, a, c, b, authorize=lambda _: next(answers)))
        self.assertEqual(deny, lineage.review(SCOPE, a, c, b,
                                               authorize=lambda _: replace(pin, target=replace(SCOPE, candidate_id="peer"))))
