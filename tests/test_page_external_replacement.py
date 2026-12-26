"""Private first blocker on a jointly read planned external Value row."""
from dataclasses import asdict, replace
from hashlib import sha256
import io
import json
import os
from unittest import TestCase
from unittest.mock import patch

from forgepcb import identity, identity_history, project_host, value_change
import test_client_values
from test_page_external_binding import Owner
from test_saved_symbol_pins import _line
from test_value_change import ChangeTests, attr


class ReplacementTests(TestCase):
    def setUp(self):
        self.case = ChangeTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def prepare(self, after=None, *, before=None, options=None):
        old, new = attr("test-old"), attr("test-new")
        self.case.prepare(dict(after=old if before is None else before),
                          dict(options or {}) | {"after": new if after is None else after})
        plan = value_change.PageAttribute(16, *(r.replace("\n", os.linesep).encode() for r in (old, new)))
        source = value_change.PageExternalSource("page.esch2", "v")
        grant = value_change.PageExternalGrant(replace(self.case.scope, attribute=plan), source, source)
        return value_change.PageExternalSample(grant, self.case.left.raw, self.case.right.raw)

    def bind(self, owner):
        case = self.case
        return value_change.bind_page_external_replacement(case.host, case.previous,
            case.left.history, case.right.history, sample=owner.sample)

    def assert_review(self, state, cause, side=None, **kwargs):
        result = self.bind(Owner(self.prepare(**kwargs)))()
        self.assertEqual((result.status, result.first_blocker, result.side), (state, cause, side))
        self.assertEqual((result.authorizes_write, result.actual_save, result.effective_value),
                         (False, "UNVERIFIED", "UNVERIFIED"))
        self.assertNotIn("test-new", json.dumps(asdict(result)))
        self.assertNotIn(self.case.scope.after.head.digest, repr(result))

    def test_exact_originals_match_only_as_read_only_reference(self):
        data = self.prepare()
        old = self.case.bind(current=lambda: data.authorization.pair)
        legacy = old()
        self.assertEqual(legacy["attribute_review"], {"differences": []})
        self.assertFalse(legacy["authorizes_write"])
        before = self.case.path.read_bytes()
        result = self.bind(Owner(data))()
        self.assertEqual(asdict(result), dict(status="REFERENCE_ONLY", first_blocker=None, side=None,
                                             authorizes_write=False, actual_save="UNVERIFIED", effective_value="UNVERIFIED"))
        self.assertEqual(old(), legacy)
        self.assertEqual(self.case.path.read_bytes(), before)
        out = io.StringIO()
        project_host.serve(self.case.host, [json.dumps({"op":"page-external-replacement",
                           "observation_id":self.case.host.key})], out)
        self.assertEqual(json.loads(out.getvalue()), {"status":"ERROR", "reason":"invalid_request_or_unavailable_input"})

    def test_same_literal_renumbered_or_ticket_switched_never_matches_exact_plan(self):
        self.assert_review("BLOCKED", "RECORD_ID_CHANGED", "after", after=attr("test-old", "renumbered"))
        self.assert_review("BLOCKED", "RECORD_TICKET_CHANGED", "after",
                           after=attr("test-new").replace('"ticket": 1', '"ticket": 5'))
        self.assert_review("UNKNOWN", "RECORD_TICKET_UNVERIFIED", "after",
                           after=attr("test-new").replace('"ticket": 1', '"ticket": 0'))
        self.assert_review("BLOCKED", "EXACT_RECORD_MISMATCH", "after", after=attr("test-old"))
        self.assert_review("BLOCKED", "EXACT_RECORD_MISMATCH", "before", before=attr("wrong-old"))

    def test_inline_duplicate_and_unresolved_same_domain_links_fail_closed(self):
        coexist = _line("COMPONENT", "c", attrs={"Value": "coexisting"}, partId="A")
        self.assert_review("BLOCKED", "INLINE_VALUE_COEXISTS", "after", options=dict(component=coexist))
        self.assert_review("UNKNOWN", "DUPLICATE_EXTERNAL_VALUE", "after",
                           after=attr("test-new") + attr("test-new", "second-value"))
        self.assert_review("UNKNOWN", "EXTERNAL_LITERAL_UNVERIFIED", "after", after=attr(None))
        original = test_client_values.ValueTests.prepare
        calls = []

        def alter(side, **opts):
            calls.append(1)
            if len(calls) == 2:
                lines = side.original.splitlines(keepends=True)
                match, = (i for i, row in enumerate(lines) if '"key": "Symbol"' in row and '"parentId": "c"' in row)
                lines[match] = lines[match].replace('||{', '||{"docType":"PCB",', 1)
                side.original = "".join(lines)
            return original(side, **opts)

        with patch.object(test_client_values.ValueTests, "prepare", alter):
            data = self.prepare()
        result = self.bind(Owner(data))()
        self.assertEqual((result.status, result.first_blocker, result.side),
                         ("UNKNOWN", "SAME_DOMAIN_REFERENCE_UNVERIFIED", "after"))

    def test_protected_board_and_reference_only_board_changes_are_not_exact(self):
        board = _line("ATTR", "board-value", parentId="placed", key="Value", value="other")
        self.assert_review("BLOCKED", "PROTECTED_FILE_CHANGED", options=dict(board=board))
        self.assert_review("BLOCKED", "NON_TARGET_BOARD_REFERENCE_CHANGED", options=dict(board_value="2k"))

    def peer_sample(self, *, page_drift=False, states=None, reencode=False, target_page=False, missing_peer=False,
                    wrong_peer_local=False, duplicate_peer=False):
        def peer(value):
            return (_line("COMPONENT", "peer-page", attrs={}, partId="A")
                    + _line("ATTR", "peer-page-id", key="Unique ID", value="peer", parentId="peer-page")
                    + _line("ATTR", "peer-page-ref", key="Designator", value="R2", parentId="peer-page")
                    + _line("ATTR", "peer-page-value", key="Value", value=value, parentId="peer-page"))

        duplicate = (_line("COMPONENT", "foreign-peer", attrs={}, partId="A")
                     + _line("ATTR", "foreign-peer-uid", key="Unique ID", value="peer", parentId="foreign-peer"))
        native = self.prepare(attr("test-new") + peer("74 Ω" if page_drift else "73 Ω")
                              + (duplicate if duplicate_peer else ""),
                              before=attr("test-old") + peer("73 Ω"))
        case = self.case
        case.left.data = replace(case.left.data, components=case.left.data.components + (
            identity.Component((), "peer", "page", "R2", "shared", {"1": identity.Pin("n1"), "2": identity.Pin("n2")}),))
        case.left.anchor(case.left.data)
        case.right.history, _ = case.left.history.advance(
            identity_history.Revision("next", 2, case.left.history.head, case.left.data))
        raw, targets = [], []
        for version, (side, sample, initial, parent) in enumerate((
                (case.left, native.before, case.scope.before, None),
                (case.right, native.after, case.scope.after, case.left.history.head))):
            exports = []
            for role, text in enumerate(sample[:2]):
                table = json.loads(text)
                props = {"Unique ID":"peer", "Designator":"R2", "Device":"device", "Footprint":"shared"}
                value = states[version][role] if states is not None else "73 Ω"
                if value is not ...:
                    props["Value"] = value
                if not (missing_peer and version == 1 and role == 1):
                    table["components"]["row-peer"] = dict(props=props, pinInfoMap={
                        "1":{"number":"1","net":"net1"}, "2":{"number":"2","net":"net2"}})
                if target_page and version == 1 and role == 0:
                    next(row["props"] for row in table["components"].values()
                         if row["props"]["Unique ID"] == "code")["Value"] = "test-new"
                if reencode and version == 1:
                    table["components"] = dict(reversed(tuple(table["components"].items())))
                    exports.append(json.dumps(table, indent=2).encode())
                else:
                    exports.append(json.dumps(table).encode())
            reply = json.loads(sample[2])
            reply["value"]["text"] = exports[0].decode()
            peer_local = "absent-instance" if wrong_peer_local and version == 1 else "peer-page"
            reply["value"]["rows"].append(dict(uid="peer", ref="R2", id=peer_local, sub="A",
                                       symbol=dict(uuid="s"), device=dict(uuid="device"), footprint=dict(uuid="shared")))
            exports.append(json.dumps(reply).encode())
            raw.append(tuple(exports))
            hashes = tuple(sha256(blob).hexdigest() for blob in exports)
            bound = {r["native_id"]:r["persistent_id"] for r in side.history.bindings(side.history.head)}
            targets.append(replace(initial, scope=replace(initial.scope, hashes=hashes[:2], page_reply_sha256=hashes[2]),
                                   head=side.history.head, parent=parent, persistent_id=bound["code"]))
        return replace(native, before=raw[0], after=raw[1], authorization=replace(native.authorization,
                       pair=replace(native.authorization.pair, before=targets[0], after=targets[1])))

    def test_other_arm_independently_mapped_cannot_be_hidden_in_exact_target_row(self):
        data = self.peer_sample(page_drift=True)
        result = self.bind(Owner(data))()
        self.assertEqual((result.status, result.first_blocker), ("BLOCKED", "COLLATERAL_PAGE_CHANGE"))

    def test_peer_value_drift_is_checked_per_version_and_side(self):
        for values, blocker in (
            (("75 Ω", "73 Ω"), "PEER_SCHEMATIC_DECLARATION_CHANGED"),
            (("73 Ω", "75 Ω"), "PEER_BOARD_DECLARATION_CHANGED"),
            (("75 Ω", "75 Ω"), "PEER_SCHEMATIC_DECLARATION_CHANGED"),
        ):
            with self.subTest(values=values):
                data = self.peer_sample(states=(("73 Ω", "73 Ω"), values))
                result = self.bind(Owner(data))()
                self.assertEqual((result.status, result.first_blocker), ("BLOCKED", blocker))
                self.assertNotIn("75 Ω", repr(result))

    def test_peer_absence_null_empty_and_literal_are_not_interchangeable(self):
        states = (..., None, "", "73 Ω")
        for before, after in zip(states, states[1:] + states[:1]):
            with self.subTest(before=before, after=after):
                data = self.peer_sample(states=((before, "73 Ω"), (after, "73 Ω")))
                result = self.bind(Owner(data))()
                self.assertEqual((result.status, result.first_blocker),
                                 ("BLOCKED", "PEER_SCHEMATIC_DECLARATION_CHANGED"))

    def test_peer_sort_and_encoding_or_expected_target_page_export_do_not_block(self):
        for kw in (dict(reencode=True), dict(target_page=True), dict(reencode=True, target_page=True)):
            with self.subTest(kw=kw):
                data = self.peer_sample(**kw)
                result = self.bind(Owner(data))()
                self.assertEqual((result.status, result.first_blocker), ("REFERENCE_ONLY", None))
        result = self.bind(Owner(self.peer_sample(missing_peer=True)))()
        self.assertEqual((result.status, result.first_blocker, result.side),
                         ("UNKNOWN", "SAME_DOMAIN_REFERENCE_UNVERIFIED", "after"))

    def test_peer_reply_needs_unique_actual_saved_page_ownership(self):
        for variant in (dict(wrong_peer_local=True), dict(duplicate_peer=True)):
            with self.subTest(variant=variant):
                data = self.peer_sample(**variant)
                result = self.bind(Owner(data))()
                self.assertEqual((result.status, result.first_blocker, result.side),
                                 ("UNKNOWN", "SAME_DOMAIN_REFERENCE_UNVERIFIED", "after"))

    def test_wrong_parent_plan_and_missing_client_originals_stay_unknown(self):
        data = self.prepare()
        wrong = replace(data.authorization.pair, after=replace(data.authorization.pair.after, parent=None))
        bad = replace(data, authorization=replace(data.authorization, pair=wrong))
        for rejected in (bad, replace(data, authorization=replace(data.authorization,
                                  after=value_change.PageExternalSource("page.esch2", "wrong-record")))):
            result = self.bind(Owner(rejected))()
            self.assertEqual((result.status, result.first_blocker), ("UNKNOWN", "PAIR_OR_PLAN_UNVERIFIED"))
        malformed = replace(data, after=data.after[:2] + (data.after[2] + b" ",))
        result = self.bind(Owner(malformed))()
        self.assertEqual((result.status, result.first_blocker, result.side),
                         ("UNKNOWN", "CLIENT_ORIGINAL_UNVERIFIED", "after"))

    def test_late_joint_revocation_or_new_original_suppresses_prepared_diagnostic(self):
        data = self.prepare(attr("test-new") + attr("test-new", "second-value"))
        probe = Owner(data)
        self.assertEqual(self.bind(probe)().first_blocker, "DUPLICATE_EXTERNAL_VALUE")
        final_sample = probe.samples
        for change in (None, replace(data, before=data.before[:2] + (data.before[2] + b" ",))):
            owner = Owner(data)
            read = self.bind(owner)
            owner.before_sample = lambda: owner.publish(change) if owner.samples == final_sample else None
            result = read()
            self.assertEqual((result.status, result.first_blocker, result.side),
                             ("UNKNOWN", "JOINT_SAMPLE_OR_CUT_UNVERIFIED", None))
            owner.publish(data)
            self.assertEqual(read(), result)
