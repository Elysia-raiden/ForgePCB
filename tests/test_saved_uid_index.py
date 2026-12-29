"""Synthetic scope checks for the pure saved schematic UID index."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb.native_files import ExpectedNativeFile
from forgepcb.saved_uid_index import PageRegistration, SavedUidIndexError, build_saved_uid_index


def row(kind, key, data, ticket=1):
    header = {"type": kind, "ticket": ticket}
    if key is not None:
        header["id"] = key
    tail = "" if data is None else json.dumps(data, ensure_ascii=False)
    return f"{json.dumps(header)}||{tail}|\n"


def doc(uuid, *rows, kind="SCH_PAGE"):
    return (row("DOCHEAD", None, {"client": "writer", "uuid": uuid, "docType": kind})
            + "".join(rows)).encode("utf-8")


def part(key="e1", **attrs):
    return row("COMPONENT", key, {"attrs": attrs, "x": 0, "y": 0})


def attr(rid, parent, key, value, **scope):
    return row("ATTR", rid, dict(parentId=parent, key=key, value=value, **scope))


def scope(path, uuid, raw, owners=("e1",)):
    return PageRegistration(ExpectedNativeFile(path, "SCHEMATIC", uuid, sha256(raw).hexdigest()), owners)


P1, P2 = "sch/reference-a.esch2", "sch/reference-b.esch2"


class SavedUidIndexTests(TestCase):
    def build(self, *rows):
        pins = tuple(scope(row[0], row[1], row[2], row[3] if len(row) == 4 else ("e1",))
                     for row in rows)
        return build_saved_uid_index(pins, tuple((p[0], p[2]) for p in rows))

    def rejects(self, reason, *rows):
        with self.assertRaisesRegex(SavedUidIndexError, f"^{reason}$"):
            self.build(*rows)

    def test_local_ids_can_repeat_but_uid_root_binding_is_order_independent(self):
        a = doc("a", part(), attr("r", "e1", "Unique ID", "01"),
                attr("c", "e1", "Channel ID", "$3e7"), row("META", "META", {"zIndex": 7}))
        b = doc("b", part(**{"Unique ID": "1", "Channel ID": "$3e7"}))
        result = self.build((P1, "a", a), (P2, "b", b))
        self.assertEqual(result, self.build((P2, "b", b), (P1, "a", a)))
        self.assertEqual([(t.uid, t.page_uuid, t.component_id, t.component_line, t.uid_line, t.uid_source)
                          for t in result],
                         [("01", "a", "e1", 2, 3, "ATTR"), ("1", "b", "e1", 2, 2, "COMPONENT.attrs")])

    def test_channel_and_page_order_literals_cannot_supply_uid_or_change_scope(self):
        raw = doc("leaf", part(), attr("a", "e1", "Unique ID", "u"),
                  attr("c", "e1", "Channel ID", "$88e7"), row("META", "META", {"zIndex": 42}))
        changed = raw.replace(b"$88e7", b"$1e8").replace(b"42", b"10", 1)
        left, = self.build((P1, "leaf", raw))
        right, = self.build((P1, "leaf", changed))
        self.assertEqual(replace(left, source_sha256=right.source_sha256), right)
        no_claim = doc("leaf", part(**{"Channel ID": "$1e1"}))
        self.rejects("missing_uid", (P1, "leaf", no_claim))

    def test_missing_empty_bad_and_ambiguous_uids_fail_closed(self):
        for value in ("", " ", None, 3, False, "x "):
            with self.subTest(value=value):
                self.rejects("empty_or_invalid_uid", (P1, "a", doc("a", part(**{"Unique ID": value}))))
        self.rejects("missing_uid", (P1, "a", doc("a", part())))
        malformed = attr("broken", "e1", ["Unique ID"], "u")
        self.rejects("invalid_attribute_key", (P1, "a", doc("a", part(), malformed)))
        for repeats in (
            (part(**{"Unique ID": "u"}), attr("r", "e1", "Unique ID", "u")),
            (part(**{"Unique ID": "u"}), attr("r", "e1", "Unique ID", "changed")),
            (part(), attr("a", "e1", "Unique ID", "u"), attr("b", "e1", "Unique ID", "u")),
        ):
            self.rejects("ambiguous_uid_declaration", (P1, "a", doc("a", *repeats)))

    def test_duplicate_uid_within_and_across_pages_even_with_duplicate_local_atom(self):
        self.rejects("duplicate_uid", (P1, "a", doc("a", part(**{"Unique ID": "u"}),
                     part("e2", **{"Unique ID": "u"})), ("e1", "e2")))
        a = doc("a", part(**{"Unique ID": "u"}))
        b = doc("b", part(**{"Unique ID": "u"}))
        self.rejects("duplicate_uid", (P1, "a", a), (P2, "b", b))

    def test_scope_rejects_same_page_wrong_header_missing_file_and_stale_digest(self):
        a = doc("a", part(**{"Unique ID": "u"}))
        b = doc("a", part(**{"Unique ID": "v"}))
        self.rejects("ambiguous_page_scope", (P1, "a", a), (P2, "a", b))
        self.rejects("saved_page_role_or_uuid_mismatch", (P1, "wrong", a))
        self.rejects("saved_page_role_or_uuid_mismatch", (P1, "a", doc("a", kind="PCB")))
        self.rejects("ambiguous_document_scope", (P1, "a", a + doc("second", part())))
        with self.assertRaisesRegex(SavedUidIndexError, "^saved_page_set_mismatch$"):
            build_saved_uid_index((scope(P1, "a", a), scope(P2, "b", b)), ((P1, a),))
        with self.assertRaisesRegex(SavedUidIndexError, "^saved_page_digest_mismatch$"):
            build_saved_uid_index((scope(P1, "a", a),), ((P1, b),))
        with self.assertRaisesRegex(SavedUidIndexError, "^ambiguous_page_scope$"):
            build_saved_uid_index((scope(P1, "a", a), scope(P1.upper(), "b", b)), ((P1, a), (P1.upper(), b)))

    def test_embedded_uid_cannot_bind_local_owner_or_supply_missing_target(self):
        prefix = doc("symbol-root", part(**{"Unique ID": "u"}), kind="SYMBOL")
        self.rejects("missing_uid", (P1, "a", prefix + doc("a", part())))
        orig = prefix + doc("a", part(**{"Unique ID": "v"}))
        result, = self.build((P1, "a", orig))
        self.assertEqual((result.uid, result.page_uuid, result.component_line), ("v", "a", 4))

    def test_dangling_or_cross_page_uid_attribute_does_not_link_another_page(self):
        a = doc("a", part("e1", **{"Unique ID": "u"}), attr("r", "e2", "Unique ID", "v"))
        b = doc("b", part("e2", **{"Unique ID": "w"}))
        self.rejects("unscoped_uid_declaration", (P1, "a", a), (P2, "b", b, ("e2",)))
        self.rejects("unscoped_uid_declaration", (P1, "a", doc("a", part(),
                            attr("r", "e1", "Unique ID", "u", pageUuid="other"))))

    def test_no_registration_guess_and_empty_outside_roster_does_not_claim_identity(self):
        seed = part(**{"Unique ID": "u"})
        for unproved in (part("graphics", **{"Unique ID": ""}), part("frame")):
            self.rejects("missing_exclusion_link", (P1, "a", doc("a", seed, unproved)))
        library = doc("outline-symbol", row("META", "META", {"docType": 20}), kind="SYMBOL")
        library += doc("outline-device", row("META", "META", {
            "attributes": {"Symbol": "outline-symbol", "Footprint": ""}}), kind="DEVICE")
        good = library + doc("a", seed, part("graphics", **{"Unique ID": "", "Device": "outline-device",
                                                            "Symbol": "outline-symbol"}))
        self.assertEqual(len(self.build((P1, "a", good))), 1)
        self.rejects("empty_or_invalid_uid", (P1, "a", good, ("e1", "graphics")))
        self.rejects("registered_component_missing", (P1, "a", good, ("not_found",)))
        self.rejects("invalid_component_roster", (P1, "a", good, ("e1", "e1")))
        for extra in (part("other", **{"Unique ID": "else"}), part("other", Designator="R15"),
                      part("other", **{"Convert to PCB": "yes"})):
            self.rejects("unregistered_component_claim", (P1, "a", doc("a", seed, extra)))

    def test_type_collisions_tombstones_and_history_do_not_select_a_winner(self):
        for extra in (row("COMPONENT", "e1", None, 2), row("COMPONENT", "e1", {"attrs": {"Unique ID": "v"}}, 2),
                      row("WIRE", "e1", {"x": 0}, 2)):
            self.rejects("saved_page_history_or_ambiguity", (P1, "a", doc("a", part(**{"Unique ID": "u"}), extra)))
        before_doc = row("COMPONENT", "lost", {"attrs": {"Unique ID": "x"}}).encode("utf-8")
        self.rejects("unverified_native_record", (P1, "a", before_doc + doc("a", part(**{"Unique ID": "u"}))))


class UnregisteredPhysicalUidTests(TestCase):
    def indexed(self, raw):
        pin = scope(P1, "sheet", raw, ("seed",))
        return build_saved_uid_index((pin,), ((P1, raw),))

    def sheet(self, *extra):
        return doc("sheet", part("seed", **{"Unique ID": "registered"}), *extra)

    def test_direct_footprint_claims_outside_roster_are_refused(self):
        for label, extra in (
            ("component attrs", (part("unlisted", **{"Unique ID": "", "Footprint": "package-key"}),)),
            ("page ATTR", (part("unlisted", **{"Unique ID": ""}),
                          attr("fd", "unlisted", "Footprint", "package-key"))),
            ("component body", (row("COMPONENT", "unlisted", {"attrs": {"Unique ID": ""},
                                                                "footprint": "package-key"}),)),
            ("coexisting blank and positive", (part("unlisted", **{"Unique ID": "", "Footprint": ""}),
                                                 attr("fd", "unlisted", "Footprint", "package-key"))),
        ):
            with self.subTest(claim_source=label):
                with self.assertRaisesRegex(SavedUidIndexError, "^unregistered_footprint$"):
                    self.indexed(self.sheet(*extra))

    def device_case(self, footprint, *, symbol_type):
        symbol = doc("symbol-witness", row("META", "META", {"title": "synthetic witness", "docType": symbol_type}),
                     kind="SYMBOL")
        device = doc("device-witness", row("META", "META", {"title": "synthetic witness", "attributes": {
            "Symbol": "symbol-witness", "Footprint": footprint}}), kind="DEVICE")
        # No Footprint on the instance or its ATTR rows. Its actual, page-local
        # Device binding is not a filename/position/Channel inference.
        page = self.sheet(part("unlisted", **{"Unique ID": "", "Symbol": "symbol-witness"}),
                          attr("bind-device", "unlisted", "Device", "device-witness"))
        return symbol + device + page

    def test_explicit_no_footprint_frame_is_not_a_physical_claim(self):
        indexed = self.indexed(self.device_case("", symbol_type=20))
        self.assertEqual([item.uid for item in indexed], ["registered"])

    def test_device_backed_footprint_of_unregistered_uidless_instance_is_not_silent(self):
        # A body/ATTR Footprint guard alone cannot see a physical package
        # carried by this exact embedded DEVICE document.
        with self.assertRaises(SavedUidIndexError):
            self.indexed(self.device_case("physical-package-key", symbol_type=2))


class ExclusionEvidenceTests(TestCase):
    @staticmethod
    def library(doc_type=20, symbol_link="symbol-pin", footprint="", repeat_meta=False):
        sm = row("META", "META", {"title": "label not a grant", "docType": doc_type})
        dm = row("META", "META", {"attributes": {"Symbol": symbol_link, "Footprint": footprint}})
        if repeat_meta:
            dm += row("META", "SECOND_META", {"attributes": {"Symbol": symbol_link, "Footprint": footprint}}, 2)
        return doc("symbol-pin", sm, kind="SYMBOL") + doc("device-pin", dm, kind="DEVICE")

    @staticmethod
    def page(uuid="sheet-B", extra=(), link=True):
        seed = part("seed", **{"Unique ID": "uid-"+uuid})
        excluded = part("excluded", **{"Unique ID": "", "Symbol": "symbol-pin"})
        device = (attr("local-device", "excluded", "Device", "device-pin"),) if link else ()
        return doc(uuid, seed, excluded, *device, *extra)

    def indexed(self, raw):
        return build_saved_uid_index((scope(P1, "sheet-B", raw, ("seed",)),), ((P1, raw),))

    def test_each_admitted_exact_symbol_kind_requires_matching_same_carrier_document(self):
        for doc_type in (18, 20, 22):
            with self.subTest(doc_type=doc_type):
                self.assertEqual([row.uid for row in self.indexed(self.library(doc_type)+self.page())], ["uid-sheet-B"])
        for library in (self.library(2), self.library(True), self.library("20"),
                        self.library(symbol_link="other-symbol"), self.library(footprint="real-package")):
            with self.subTest(library=library), self.assertRaises(SavedUidIndexError):
                self.indexed(library+self.page())

    def test_matching_device_and_symbol_cannot_be_borrowed_from_another_carrier(self):
        a = self.library() + doc("sheet-A", part("seed", **{"Unique ID": "uid-sheet-A"}))
        b = self.page()
        with self.assertRaises(SavedUidIndexError):
            build_saved_uid_index((scope(P1,"sheet-A",a,("seed",)),scope(P2,"sheet-B",b,("seed",))), ((P1,a),(P2,b)))

    def test_repeated_equal_meta_and_repeated_equal_device_claim_both_refused(self):
        with self.assertRaises(SavedUidIndexError):
            self.indexed(self.library(repeat_meta=True)+self.page())
        duplicate = attr("duplicate-device", "excluded", "Device", "device-pin")
        with self.assertRaises(SavedUidIndexError):
            self.indexed(self.library()+self.page(extra=(duplicate,)))

    def test_explicit_foreign_page_on_exclusion_device_attr_is_not_local_proof(self):
        foreign = attr("foreign-device", "excluded", "Device", "device-pin", pageUuid="sheet-A")
        with self.assertRaises(SavedUidIndexError):
            self.indexed(self.library()+self.page(extra=(foreign,),link=False))


class ExclusionR4GuardTests(TestCase):
    # Use the predecessor's fixture grammar, not its test discovery methods.
    library = staticmethod(ExclusionEvidenceTests.library)
    page = staticmethod(ExclusionEvidenceTests.page)
    indexed = ExclusionEvidenceTests.indexed

    def test_foreign_symbol_attribute_cannot_prove_local_exclusion(self):
        source = doc("sheet-B", part("seed", **{"Unique ID": "present"}),
                     part("excluded", **{"Unique ID": "", "Device": "device-pin"}),
                     attr("foreign-symbol", "excluded", "Symbol", "symbol-pin", documentUuid="sheet-A"))
        with self.assertRaisesRegex(SavedUidIndexError, "^unscoped_exclusion_claim$"):
            self.indexed(self.library()+source)

    def test_missing_value_is_not_an_explicit_empty_exclusion_claim(self):
        for field in ("Footprint", "Designator", "Convert to PCB", "Reuse Block", "Unique ID"):
            with self.subTest(field=field):
                no_value = row("ATTR", "missing-value", {"parentId": "excluded", "key": field})
                exclude = part("excluded", **{"Device": "device-pin", "Symbol": "symbol-pin"})
                original = doc("sheet-B", part("seed", **{"Unique ID": "present"}), exclude, no_value)
                with self.assertRaisesRegex(SavedUidIndexError, "^unscoped_exclusion_claim$"):
                    self.indexed(self.library()+original)
                empty_value = attr("explicit-value", "excluded", field, "")
                original = doc("sheet-B", part("seed", **{"Unique ID": "present"}), exclude, empty_value)
                self.assertEqual([r.uid for r in self.indexed(self.library()+original)], ["present"])

    def test_symbol_footprint_cannot_be_hidden_behind_empty_device_footprint(self):
        physical_declarations = (
            {"Footprint": "package-key"},
            {"attributes": {"Footprint": "package-key"}},
            {"attributes": ["not-a-metadata-map"]},
        )
        for metadata in physical_declarations:
            with self.subTest(metadata=metadata):
                sm = doc("symbol-pin", row("META", "META", {"docType":20, **metadata}), kind="SYMBOL")
                dm = doc("device-pin", row("META", "META", {"attributes": {"Symbol":"symbol-pin", "Footprint":""}}),
                         kind="DEVICE")
                with self.assertRaisesRegex(SavedUidIndexError, "^unverified_nonphysical_component$"):
                    self.indexed(sm+dm+self.page())
