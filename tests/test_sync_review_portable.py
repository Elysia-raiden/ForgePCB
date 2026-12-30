"""Portable, in-memory evidence for one independently attested Value sync."""
from copy import deepcopy
from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
import json
import unittest

from forgepcb.board_netlists import BoardPair
from forgepcb.native_board_selection import Chain, Document, Pin, Rejected
from forgepcb.sync_review import Export, review_value_sync


PROJECT = "synthetic-review-project"
UID = "synthetic-target"
PEER = "synthetic-peer"
OLD, NEW = "8200", "10000"


def wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def digest(value):
    return sha256(value).hexdigest()


def row(kind, body):
    return wire({"type": kind}) + b"||" + wire(body) + b"|\n"


def inputs():
    left, right = (Chain(*(f"{i:016x}" for i in range(n, n + 4))) for n in (1, 17))
    profile = {name: {} for name in ("boards", "schematics", "sheets", "pcbs")}
    docs, members = [], {}
    for name, chain in (("main", left), ("aux", right)):
        labels = tuple(f"{name} {suffix}" for suffix in ("board", "logic", "sheet", "layout"))
        profile["boards"][chain.board] = {"uuid": chain.board, "title": labels[0]}
        profile["schematics"][chain.sch] = {"uuid": chain.sch, "name": labels[1], "board": chain.board}
        profile["sheets"][chain.page] = {"uuid": chain.page, "title": labels[2], "schematic_uuid": chain.sch}
        profile["pcbs"][chain.pcb] = {"uuid": chain.pcb, "title": labels[3], "board": chain.board}
        for role, ident, parent, label, suffix, dtype, prop in (
            ("page", chain.page, chain.sch, labels[2], "esch2", "SCH_PAGE", "schematic"),
            ("pcb", chain.pcb, chain.board, labels[3], "epcb2", "PCB", "board"),
        ):
            path = f"{role}/{name}.{suffix}"
            content = (
                row("DOCHEAD", {"docType": dtype, "uuid": ident})
                + row("META", {"title": label, prop: parent})
            )
            members[path] = content
            docs.append(Document(role, ident, label, parent, path, digest(content)))
    entry = "review-synthetic.eprj3"
    members[entry] = wire({"format": "folder", "profile": profile, "default_sheet": right.page})
    pin = Pin(
        left, entry, digest(members[entry]),
        tuple(sorted((uid, item["title"]) for uid, item in profile["boards"].items())),
        tuple(sorted((uid, item["name"], item["board"]) for uid, item in profile["schematics"].items())),
        tuple(docs),
    )
    return pin, right, members


def enet(value, role):
    def part(uid, ref, value, pins, **properties):
        return {
            "props": {"Unique ID": uid, "Designator": ref, "Footprint": "fixture-0603",
                      "Value": value, **properties},
            "pinInfoMap": {number: {"number": number, "net": net} for number, net in pins},
        }

    return {
        "version": "2.0.0",
        "projectId": PROJECT,
        "exportRole": role,
        "components": {
            UID: part(UID, "R1", value, (("01", "source"), ("1", "sense"))),
            PEER: part(PEER, "R2", "5600", (("01", "sense"), ("1", "return")),
                       **{"Manufacturer Part": "fixture-peer", "Channel ID": None}),
        },
    }


class ReviewValueSyncTests(unittest.TestCase):
    def setUp(self):
        self.pin, self.other_board, self.members = inputs()
        self.sch = enet(NEW, "schematic")
        self.before_pcb = enet(OLD, "pcb")
        self.after_pcb = enet(NEW, "pcb")

    def captured(self, pcb, *, pin=None, sch=None):
        originals = wire(self.sch if sch is None else sch), wire(pcb)
        session = "synthetic-holder-session"
        reg = BoardPair(self.pin if pin is None else pin, session, PROJECT, *map(digest, originals))
        return Export(reg, self.members.copy(), session, originals)

    def check(self, *, before=None, after=None, pin=None, requested=None, limit=8):
        first = self.captured(self.before_pcb if before is None else before)
        second = self.captured(self.after_pcb if after is None else after, pin=pin)
        member_hashes = [dict((name, digest(raw)) for name, raw in item.members.items())
                         for item in (first, second)]
        result = review_value_sync(
            first, second, requested=self.pin.request if requested is None else requested,
            uid=UID, previous=OLD, expected=NEW, limit=limit,
        )
        self.assertEqual(member_hashes, [{n: digest(b) for n, b in e.members.items()} for e in (first, second)])
        self.assertEqual(
            tuple(result[name] for name in ("disk_protection", "engineering_approval", "authorizes_write",
                                            "authorizes_release")),
            ("UNVERIFIED", False, False, False),
        )
        return result

    def test_only_requested_value_is_reference_only(self):
        self.assertEqual(self.check(), {
            "status": "REFERENCE_ONLY", "reasons": [], "target_value_matched": True,
            "scope": "literal_export_delta_only", "approval_binding": "UNVERIFIED",
            "causal_link": "UNVERIFIED", "requested_change": {"uid": UID, "previous": OLD, "expected": NEW},
            "unexpected_property_count": 0, "sample": [], "omitted": 0,
            "disk_protection": "UNVERIFIED", "engineering_approval": False,
            "authorizes_write": False, "authorizes_release": False,
        })

    def test_unrequested_add_remove_and_modify_are_separate(self):
        props = self.after_pcb["components"][PEER]["props"]
        props["Added fixture field"] = "introduced"
        del props["Manufacturer Part"]
        props["Footprint"] = "fixture-0805"
        report = self.check()
        self.assertEqual((report["status"], report["target_value_matched"]), ("BLOCKED", True))
        self.assertEqual(report["reasons"], ["unrequested_properties"])
        self.assertEqual((report["unexpected_property_count"], report["omitted"]), (3, 0))
        self.assertEqual(report["sample"], [
            {"uid": PEER, "field": "Added fixture field", "change": "added"},
            {"uid": PEER, "field": "Footprint", "change": "modified"},
            {"uid": PEER, "field": "Manufacturer Part", "change": "removed"},
        ])

    def test_absent_is_not_null_in_either_direction(self):
        for change in ("added", "removed"):
            with self.subTest(change=change):
                prev, post = deepcopy(self.before_pcb), deepcopy(self.after_pcb)
                subject = prev if change == "added" else post
                del subject["components"][PEER]["props"]["Channel ID"]
                result = self.check(before=prev, after=post)
                self.assertEqual((result["status"], result["reasons"]), ("BLOCKED", ["unrequested_properties"]))
                self.assertEqual(result["sample"], [{"uid": PEER, "field": "Channel ID", "change": change}])

    def test_target_null_cannot_stand_for_requested_literal(self):
        self.after_pcb["components"][UID]["props"]["Value"] = None
        report = self.check()
        self.assertEqual((report["status"], report["target_value_matched"]), ("BLOCKED", False))
        self.assertIn("target_value_mismatch", report["reasons"])

    def test_target_reference_rename_is_not_value_only(self):
        self.after_pcb["components"][UID]["props"]["Designator"] = "R11"
        report = self.check()
        self.assertEqual((report["status"], report["target_value_matched"]), ("BLOCKED", True))
        self.assertIn("target_reference_changed", report["reasons"])
        self.assertIn("pair_connectivity_mismatch", report["reasons"])

    def test_other_valid_board_cannot_replace_after_attestation(self):
        with self.assertRaisesRegex(Rejected, "request_pin_mismatch"):
            self.check(pin=replace(self.pin, request=self.other_board))
        with self.assertRaisesRegex(Rejected, "request_pin_mismatch"):
            self.check(requested=self.other_board)

    def test_missing_literal_pin_preserves_the_other_distinct_pin(self):
        del self.after_pcb["components"][UID]["pinInfoMap"]["01"]
        report = self.check()
        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("pair_connectivity_mismatch", report["reasons"])
        self.assertIn("component_structure_changed", report["reasons"])

    def test_missing_pin_map_fails_as_invalid_input(self):
        # A malformed registered payload is invalid input, rather than a missing
        # table field raising an internal structural lookup to the caller.
        del self.after_pcb["components"][UID]["pinInfoMap"]
        with self.assertRaises(ValueError):
            self.check()

    def test_pin_renumber_and_pin_network_change_both_block(self):
        for change in ("renumber", "net"):
            with self.subTest(change=change):
                post = deepcopy(self.after_pcb)
                pins = post["components"][UID]["pinInfoMap"]
                if change == "renumber":
                    pins["001"] = pins.pop("01")
                    pins["001"]["number"] = "001"
                else:
                    pins["01"]["net"] = "different-source"
                result = self.check(after=post)
                self.assertEqual((result["status"], result["target_value_matched"]), ("BLOCKED", True))
                self.assertEqual(set(result["reasons"]), {"component_structure_changed", "pair_connectivity_mismatch"})

    def test_limit_zero_suppresses_preview_only(self):
        self.after_pcb["components"][PEER]["props"]["Footprint"] = "fixture-0805"
        self.after_pcb["components"][UID]["props"]["Device"] = "different-fixture"
        zero, one, full = (self.check(limit=n) for n in (0, 1, 8))
        for report, seen in zip((zero, one, full), (0, 1, 2), strict=True):
            self.assertEqual((report["status"], report["reasons"]), ("BLOCKED", ["unrequested_properties"]))
            self.assertEqual((report["unexpected_property_count"], len(report["sample"]), report["omitted"]),
                             (2, seen, 2 - seen))
        self.assertEqual(one["sample"], full["sample"][:1])

    def test_no_change_does_not_credit_requested_sync(self):
        for already_synced in (False, True):
            with self.subTest(already_synced=already_synced):
                pcb = self.after_pcb if already_synced else self.before_pcb
                report = self.check(before=pcb, after=pcb)
                self.assertEqual((report["status"], report["target_value_matched"]), ("BLOCKED", False))
                self.assertEqual(report["reasons"], ["target_value_mismatch"])


    def test_non_export_wrapper_is_rejected_at_public_boundary(self):
        first = self.captured(self.before_pcb)
        second = self.captured(self.after_pcb)
        for before, after in (({"registration": first.registration}, second), (first, [])):
            with self.subTest(before_type=type(before), after_type=type(after)):
                with self.assertRaisesRegex(ValueError, "^expected a registered export$"):
                    review_value_sync(before, after, requested=self.pin.request,
                                      uid=UID, previous=OLD, expected=NEW)

    def test_malformed_upper_level_netlist_shapes_are_controlled_errors(self):
        wrong_components = self.after_pcb | {"components": []}
        wrong_part = deepcopy(self.after_pcb)
        wrong_part["components"][UID] = []
        wrong_props = deepcopy(self.after_pcb)
        wrong_props["components"][UID]["props"] = []
        wrong_pins = deepcopy(self.after_pcb)
        wrong_pins["components"][UID]["pinInfoMap"] = []
        for name, malformed in (
            ("document", []), ("components", wrong_components), ("component", wrong_part),
            ("props", wrong_props), ("pinInfoMap", wrong_pins),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(
                ValueError, "^invalid registered netlist structure$"
            ):
                self.check(after=malformed)

    def test_missing_target_identity_fields_are_controlled_errors(self):
        for name in ("Unique ID", "Designator"):
            with self.subTest(name=name):
                post = deepcopy(self.after_pcb)
                del post["components"][UID]["props"][name]
                with self.assertRaisesRegex(ValueError, "^invalid registered netlist structure$"):
                    self.check(after=post)

    def test_missing_target_component_does_not_borrow_existing_peer(self):
        post = deepcopy(self.after_pcb)
        del post["components"][UID]
        with self.assertRaisesRegex(ValueError, "^target UID missing$"):
            self.check(after=post)

    def test_missing_target_value_is_a_literal_mismatch_not_a_shape_error(self):
        del self.after_pcb["components"][UID]["props"]["Value"]
        report = self.check()
        self.assertEqual((report["status"], report["target_value_matched"]), ("BLOCKED", False))
        self.assertEqual(report["reasons"], ["target_value_mismatch"])


NEAR_A = b"1.0000000000000000000"
NEAR_B = b"1.0000000000000000001"
MISSING = object()


def peer_props(data):
    return data["components"][PEER]["props"]


def raw_json(data, location, key, token):
    """Insert a literal JSON token before any binary64 conversion."""
    if token is MISSING:
        location.pop(key, None)
        return wire(data)
    marker = wire("synthetic-independent-json-token")
    location[key] = "synthetic-independent-json-token"
    data_bytes = wire(data)
    if data_bytes.count(marker) != 1:
        raise AssertionError("fixture must contain exactly one raw-token slot")
    result = data_bytes.replace(marker, token, 1)
    json.loads(result, parse_float=Decimal)
    return result


def literal(token, field="AuxPrecision", *, value):
    data = enet(value, "pcb")
    return raw_json(data, peer_props(data), field, token)


class SyncReviewPrecisionTests(unittest.TestCase):
    def setUp(self):
        self.pin, _, self.members = inputs()
        self.sch_raw = wire(enet(NEW, "schematic"))

    def captured(self, pcb_raw):
        originals = self.sch_raw, pcb_raw
        session = "synthetic-precision-holder"
        pair = BoardPair(self.pin, session, PROJECT, *map(digest, originals))
        return Export(pair, self.members.copy(), session, originals)

    def review(self, before_raw, after_raw, *, limit=8):
        report = review_value_sync(
            self.captured(before_raw), self.captured(after_raw),
            requested=self.pin.request, uid=UID, previous=OLD, expected=NEW, limit=limit,
        )
        self.assertTrue(report["target_value_matched"])
        self.assertFalse(report["engineering_approval"])
        self.assertFalse(report["authorizes_write"])
        self.assertFalse(report["authorizes_release"])
        self.assertEqual(report["disk_protection"], "UNVERIFIED")
        return report

    def property_change(self, before, after, change="modified", field="AuxPrecision"):
        report = self.review(literal(before, field, value=OLD), literal(after, field, value=NEW))
        self.assertEqual(report["status"], "BLOCKED")
        self.assertEqual(report["reasons"], ["unrequested_properties"])
        self.assertEqual(report["unexpected_property_count"], 1)
        self.assertEqual(report["sample"], [{"uid": PEER, "field": field, "change": change}])
        self.assertEqual(report["omitted"], 0)

    def test_neighboring_fractional_values_do_not_round_into_clean_delta(self):
        self.assertNotEqual(Decimal(NEAR_A.decode()), Decimal(NEAR_B.decode()))
        self.assertEqual(float(NEAR_A), float(NEAR_B), "negative control requires binary64 collision")
        self.property_change(NEAR_A, NEAR_B)

    def test_nested_decimal_change_counts_as_one_changed_property(self):
        def inner(token):
            return b'{"taps":[1,{"coefficient":' + token + b',"enabled":true}]}'

        self.property_change(inner(NEAR_A), inner(NEAR_B))

    def test_decimal_inside_pcb_metadata_is_not_silently_discarded(self):
        before, after = enet(OLD, "pcb"), enet(NEW, "pcb")
        report = self.review(
            raw_json(before, before, "fixtureScale", NEAR_A),
            raw_json(after, after, "fixtureScale", NEAR_B),
        )
        self.assertEqual(report["status"], "BLOCKED")
        self.assertEqual(report["reasons"], ["pcb_metadata_changed"])
        self.assertEqual(report["unexpected_property_count"], 0)

    def test_decimal_inside_pin_metadata_changes_structure_without_topology(self):
        def pin_table(data):
            return data["components"][PEER]["pinInfoMap"]["01"]

        before, after = enet(OLD, "pcb"), enet(NEW, "pcb")
        report = self.review(
            raw_json(before, pin_table(before), "fixtureScale", NEAR_A),
            raw_json(after, pin_table(after), "fixtureScale", NEAR_B),
        )
        self.assertEqual(report["status"], "BLOCKED")
        self.assertEqual(report["reasons"], ["component_structure_changed"])
        self.assertEqual(report["unexpected_property_count"], 0)

    def test_booleans_are_not_integers(self):
        for before, after in ((b"false", b"0"), (b"1", b"true"), (b'"false"', b"false")):
            with self.subTest(before=before, after=after):
                self.property_change(before, after)

    def test_missing_and_explicit_null_are_added_or_removed(self):
        self.property_change(MISSING, b"null", "added")
        self.property_change(b"null", MISSING, "removed")

    def test_large_adjacent_integers_stay_distinct(self):
        self.property_change(b"9007199254740992", b"9007199254740993")

    def test_integer_and_decimal_representations_stay_distinct(self):
        self.property_change(b"1", b"1.0")

    def test_equal_mathematical_values_with_different_exponent_spellings_are_distinct(self):
        self.assertEqual(Decimal("1e0"), Decimal("1.0"))
        self.property_change(b"1e0", b"1.0")

    def test_negative_integer_zero_is_distinct_from_positive_zero(self):
        self.assertEqual(Decimal("-0"), Decimal("0"))
        self.property_change(b"-0", b"0")

    def test_array_order_is_significant(self):
        self.property_change(b'[1,2,{"weight":3}]', b'[2,1,{"weight":3}]')

    def test_identical_numeric_tokens_ignore_object_key_order(self):
        before = b'{"terms":[true,{"weight":' + NEAR_B + b',"mode":null}],"offset":2}'
        after = b'{"offset":2,"terms":[true,{"mode":null,"weight":' + NEAR_B + b'}]}'
        report = self.review(literal(before, value=OLD), literal(after, value=NEW))
        self.assertEqual(
            tuple(report[key] for key in ("status", "reasons", "unexpected_property_count", "sample", "omitted")),
            ("REFERENCE_ONLY", [], 0, [], 0),
        )

    def test_limit_caps_preview_without_hiding_decimal_change_at_tail(self):
        before, after = enet(OLD, "pcb"), enet(NEW, "pcb")
        names = [f"FixtureNumber{i:02d}" for i in range(44)]
        peer_props(before).update(dict.fromkeys(names, 1))
        peer_props(after).update(dict.fromkeys(names, 2))
        last = "FixturePrecisionTail"
        pre = raw_json(before, peer_props(before), last, NEAR_A)
        post = raw_json(after, peer_props(after), last, NEAR_B)
        expected = [{"uid": PEER, "field": name, "change": "modified"} for name in (*names, last)]
        for limit in (0, 1, 8, 32):
            with self.subTest(limit=limit):
                report = self.review(pre, post, limit=limit)
                self.assertEqual(report["status"], "BLOCKED")
                self.assertEqual(report["reasons"], ["unrequested_properties"])
                self.assertEqual(report["unexpected_property_count"], 45)
                self.assertEqual(report["sample"], expected[:limit])
                self.assertEqual(report["omitted"], 45 - limit)
