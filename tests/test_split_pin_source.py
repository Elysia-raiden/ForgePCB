"""Portable synthetic coverage for the same-carrier split-pin package."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb.split_pin import BoardScope, BoundBoard, DirectEntity, PcbEntity
from forgepcb.split_pin_source import (
    LocalObject, PagePin, RetainedSources, SavedCarrier, SectionPin, SourceError,
    partition_from_saved, read_split_sources,
)


def uid(n):
    return f"{n:032x}"


def row(kind, key, data, ticket=1):
    head = {"type": kind, "ticket": ticket}
    if key is not None:
        head["id"] = key
    return (json.dumps(head, separators=(",", ":")) + "||"
            + json.dumps(data, separators=(",", ":")) + "|\n").encode()


def doc(kind, id, *rows):
    return row("DOCHEAD", None, {"docType": kind, "uuid": id, "client": "fixture"}) + b"".join(rows)


def attr(id, owner, key, value, **also):
    return row("ATTR", id, {"parentId": owner, "key": key, "value": value, **also})


class Fixture:
    def __init__(self):
        self.s = BoardScope("synthetic-cut", uid(1), uid(2), uid(3))
        self.pages = (uid(4), uid(5), uid(6))
        self.bound = BoundBoard(self.s, self.pages)
        self.uid, self.device, self.symbol = "physical", uid(7), uid(8)
        self.direct = DirectEntity(self.s, self.uid, self.device, self.symbol, ("1", "01", "A"))
        self.pcb = PcbEntity(self.s, self.uid, self.device, ("A", "01", "1"))
        self.wanted = tuple(LocalObject(page, "component") for page in self.pages[:2])
        self.symbol_records = (
            row("META", "META", {"docType": 2}),
            row("PART", "a", {"title": "alpha"}),
            row("PART", "b", {"title": "beta"}),
            row("PIN", "pa", {"partId": "a"}),
            attr("na", "pa", "Pin Number", "01", partId="a"),
            row("PIN", "pb", {"partId": "a"}),
            attr("nb", "pb", "Pin Number", "1", partId="a"),
            row("PIN", "pc", {"partId": "b"}),
            attr("nc", "pc", "Pin Number", "A", partId="b"),
        )
        self.symbol_raw = doc("SYMBOL", self.symbol, *self.symbol_records)
        self.device_raw = doc("DEVICE", self.device, row("META", "META", {"attributes": {"Symbol": self.symbol}}))
        pairs = tuple(self.make_carrier(i) for i in range(3))
        self.retained = RetainedSources(self.s, tuple(r[0] for r in pairs))
        self.carriers = tuple(r[1] for r in pairs)

    def make_carrier(self, i, *, symbol=None, device=None, have_symbol=True, extra=()):
        # Assemble the independent pin expectations from the synthetic byte
        # segments; do not call the implementation to compute expected fields.
        rel, page = f"pages/{i}.esch2", self.pages[i]
        head = (row("META", "META", {"schematic": self.s.schematic}),)
        anchors = []
        if i != 2:
            u = "a" if i == 0 else "b"
            body = head + (row("COMPONENT", "component", {"partId": u, "attrs": {}}),
                           attr("cu", "component", "Unique ID", self.uid),
                           attr("cd", "component", "Device", self.device),
                           attr("cs", "component", "Symbol", self.symbol))
            device = self.device_raw if device is None else device
            symbol = self.symbol_raw if symbol is None else symbol
            pieces = (("DEVICE", self.device, device),)
            if have_symbol:
                pieces += (("SYMBOL", self.symbol, symbol),)
        else:
            pieces = ()
            body = head
        n = 1
        for role, uuid, raw in pieces:
            stop = n + raw.count(b"\n") - 1
            anchors.append(SectionPin(role, uuid, n, stop, sha256(raw).hexdigest()))
            n = stop + 1
        raw = b"".join(r[2] for r in pieces) + doc("SCH_PAGE", page, *body, *extra)
        return PagePin(rel, page, sha256(raw).hexdigest(), tuple(anchors)), SavedCarrier(rel, raw)

    def with_carrier(self, i, pair):
        p, c = pair
        return replace(self.retained, pages=self.retained.pages[:i] + (p,) + self.retained.pages[i+1:]), (
            self.carriers[:i] + (c,) + self.carriers[i+1:])

    def read(self, retained=None, carriers=None):
        return read_split_sources(self.bound, retained or self.retained, carriers or self.carriers,
                                  uid=self.uid, requested=self.wanted)


class SourceFixtureTests(TestCase):
    def test_package_entry_derives_original_atom_and_literal_number(self):
        x = Fixture()
        partition, evidence = partition_from_saved(x.bound, x.retained, x.carriers, uid=x.uid,
                                                    requested=x.wanted, direct=x.direct, pcb=x.pcb)
        self.assertEqual([(u.page, u.unit, [(p.atom, p.number) for p in u.pins]) for u in partition.units],
                         [(uid(4), "a", [("pa", "01"), ("pb", "1")]), (uid(5), "b", [("pc", "A")])])
        self.assertEqual([(w.carrier, w.component_line, w.device_meta_line, w.symbol_meta_line) for w in evidence],
                         [("pages/0.esch2", 15, 2, 4), ("pages/1.esch2", 15, 2, 4)])
        self.assertEqual(x.read().witnesses, evidence)

    def test_unchanged_page_pin_rejects_modified_carrier(self):
        x = Fixture()
        bad = replace(x.carriers[0], data=x.carriers[0].data+b"\n")
        with self.assertRaisesRegex(SourceError, "^retained_page_digest_mismatch$"):
            x.read(carriers=(bad,)+x.carriers[1:])

    def test_refreshing_page_pin_cannot_replace_attested_symbol(self):
        x = Fixture()
        # Body change leaves section lines stable but changes its original digest.
        replacement = doc("SYMBOL", x.symbol, *x.symbol_records[:-1],
                          attr("nc", "pc", "Pin Number", "B", partId="b"))
        p, c = x.make_carrier(0, symbol=replacement)
        retained, carriers = x.with_carrier(0, (replace(p, embedded=x.retained.pages[0].embedded), c))
        with self.assertRaisesRegex(SourceError, "^same_carrier_section_pin_mismatch$"):
            x.read(retained,carriers)

    def test_missing_page_local_symbol_cannot_borrow_other_page(self):
        x = Fixture()
        retained, carriers = x.with_carrier(0,x.make_carrier(0,have_symbol=False))
        with self.assertRaisesRegex(SourceError, "^missing_same_carrier_attested_symbol_or_device$"):
            x.read(retained,carriers)

    def test_same_page_device_meta_mismatch_is_not_shadowed(self):
        x = Fixture()
        bad = doc("DEVICE", x.device, row("META", "META", {"attributes": {"Symbol": uid(9)}}))
        retained, carriers = x.with_carrier(0,x.make_carrier(0,device=bad))
        with self.assertRaisesRegex(SourceError, "^local_device_symbol_relation_mismatch$"):
            x.read(retained,carriers)

    def test_pin_number_must_belong_to_its_native_atom_unit(self):
        x = Fixture()
        bad = doc("SYMBOL", x.symbol, *x.symbol_records[:-1],
                  attr("nc", "pc", "Pin Number", "A", partId="a"))
        retained, carriers = x.with_carrier(0,x.make_carrier(0,symbol=bad))
        with self.assertRaisesRegex(SourceError, "^pin_number_unit_mismatch$"):
            x.read(retained,carriers)

    def test_extra_uid_on_another_bound_page_cannot_be_ignored(self):
        x = Fixture()
        extra = (row("COMPONENT","other",{"partId":"b","attrs":{}}),attr("uc","other","Unique ID",x.uid))
        retained, carriers = x.with_carrier(2,x.make_carrier(2,extra=extra))
        with self.assertRaisesRegex(SourceError, "^saved_uid_placement_set_mismatch$"):
            x.read(retained,carriers)

    def test_full_page_set_and_original_cut_are_required(self):
        x = Fixture()
        with self.assertRaisesRegex(SourceError, "^retained_carrier_set_mismatch$"):
            x.read(replace(x.retained,pages=x.retained.pages[:-1]),x.carriers[:-1])
        with self.assertRaisesRegex(SourceError, "^retained_cut_scope_mismatch$"):
            x.read(replace(x.retained,scope=replace(x.s,cut="unrelated-cut")))
