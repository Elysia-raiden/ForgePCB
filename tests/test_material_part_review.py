"""Same-cut materials evidence through real ProjectHost and synthetic test bytes."""
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import client_netlists, client_part
import test_client_part as retained
from test_client_netlists import export, PinOwner
from test_saved_symbol_pins import _definition, _head, _line


BASE_VALUE = "1.25kΩ"
OVERRIDE_VALUE = "7.91kΩ"
OLD_SUPPLIER = "SYNTH-OLD-SUPPLIER--NOT-ORDERABLE"
OLD_MPN = "SYNTH-OLD-MPN--NOT-ORDERABLE"
NEW_SUPPLIER = "SYNTH-NEW-SUPPLIER--NOT-ORDERABLE"
NEW_MPN = "SYNTH-NEW-MPN--NOT-ORDERABLE"
OMIT = object()


def wire(data):
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


class MaterialHarness:
    """Reuse the existing saved-document/holder fixture, not its test cases."""

    def __init__(self, owner):
        self.base = retained.PartTests()
        self.base.setUp()
        owner.addCleanup(self.base.doCleanups)
        self.host = self.base.host
        self.reads = 0
        self.grant = None

    def setup_case(self, *, value=OVERRIDE_VALUE, board_supplier=..., board_mpn=...,
                   export_supplier=..., export_mpn=..., extended=True, missing_bound_reply=False,
                   reader=None, pin_capture=False, page_value=..., board_device_version="v1"):
        if page_value is ...:
            page_value = value
        base = self.base
        device = _head("DEVICE", "device") + _line(
            "META", "META", source="synthetic-embedded-catalogue",
            attributes={"Symbol": "s", "Footprint": "shared", "Value": BASE_VALUE,
                        "Supplier Part": OLD_SUPPLIER, "Manufacturer Part": OLD_MPN},
        )
        page = base.instance
        if page_value != BASE_VALUE:
            page += _line("ATTR", "v", parentId="c", key="Value", value=page_value)
        instance = {"Unique ID": "code"}
        for key, declared in (("Value", value if value != BASE_VALUE else ...),
                              ("Supplier Part", board_supplier), ("Manufacturer Part", board_mpn)):
            if declared is not ...:
                instance[key] = declared
        placement = (
            _line("COMPONENT", "placed", attrs=instance)
            + _line("ATTR", "ref", parentId="placed", key="Designator", value="R1")
            + _line("ATTR", "dev", parentId="placed", key="Device", value="device")
            + _line("ATTR", "fp", parentId="placed", key="Footprint", value="shared")
        )
        base.side.sheet.write_text(_definition() + device + page, encoding="utf-8")
        board_device = device.replace(_head("DEVICE", "device"), _head("DEVICE", "device", board_device_version), 1)
        base.side.board.write_text(base.side.pcb + placement + _definition() + board_device, encoding="utf-8")

        def props(role, supplier, mpn):
            def augment(data, row, pins):
                data["fixtureExportRole"] = role
                row["Symbol"] = "s"
                for key, value in (("Supplier Part", supplier), ("Manufacturer Part", mpn)):
                    if value is not OMIT:
                        row[key] = value
            return augment

        supplier = OLD_SUPPLIER if board_supplier is ... else board_supplier
        mpn = OLD_MPN if board_mpn is ... else board_mpn
        pair = (
            export("device", value=page_value, extra=props("schematic", OLD_SUPPLIER, OLD_MPN)),
            export("device", value=value, extra=props("pcb", supplier if export_supplier is ... else export_supplier,
                                                     mpn if export_mpn is ... else export_mpn)),
        )
        focus = {"doc": "page", "project": "runtime", "tab": "page@runtime"}
        reply = wire({"ok": True, "value": {
            "project": "runtime", "tab": focus["tab"], "text": pair[0].decode("utf-8"),
            "before": focus, "after": focus.copy(), "rows": [{
                "uid": "code", "ref": "R1", "id": "c", "sub": "A", "device": {"uuid": "device"},
                "symbol": {"uuid": "s"}, "footprint": {"uuid": "shared"},
            }],
        }})
        observation = self.host.request({"op": "observe"})
        self.scope = client_netlists.Scope(
            observation["observation_id"], observation["fingerprint"], "board", "page", "runtime",
            tuple(sha256(raw).hexdigest() for raw in pair),
            sha256(reply).hexdigest() if extended else None,
        )
        self.raw = pair + ((reply,) if extended and not missing_bound_reply else ())
        self.grant = self.scope
        self.reads = 0
        self.owner = PinOwner(self.scope, self.raw) if pin_capture else None

        def read():
            self.reads += 1
            return self.raw if reader is None else reader(self)

        self.host.bind_client_netlists(self.scope, current=lambda: self.grant, read=read,
                                       pin_capture=self.owner.sample if self.owner else None)
        return self

    def query(self, **params):
        return self.base.query(**params)


class MaterialEvidenceTests(TestCase):
    def setUp(self):
        self.fixture = MaterialHarness(self)

    def query_reference(self, **kwargs):
        result = self.fixture.setup_case(**kwargs).query()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["native_state"], "HOLD")
        self.assertEqual(result["connectivity"], "UNVERIFIED")
        self.assertFalse(result["engineering_approval"])
        self.assertIsNone(result["selected_library"])
        self.assertNotIn(OLD_SUPPLIER, json.dumps(result))
        self.assertNotIn(OLD_MPN, json.dumps(result))
        return result["part_review"]

    def test_authorized_same_value_reaches_same_cut_part_review(self):
        part = self.query_reference(value=BASE_VALUE)
        self.assertEqual(part["value_sources"]["board"]["definition"], "SAME_AS_EXPORT")
        self.assertEqual(part["value_sources"]["page"]["definition"], "SAME_AS_EXPORT")
        self.assertEqual(part["effective_part"], "UNVERIFIED")
        self.assertIn("component_line", part["device_references"]["board"])
        self.assertNotIn("material_review", part)

    @staticmethod
    def warning(supplier, manufacturer="SAME_AS_DEFINITION"):
        return {"state": "REVIEW", "reason": "value_differs_from_device",
                "supplier_part": supplier, "manufacturer_part": manufacturer,
                "procurement_identity": "UNVERIFIED"}

    def test_unchanged_catalogue_identity_with_value_override_reaches_review(self):
        part = self.query_reference()
        self.assertEqual(part["value_sources"]["board"]["inline"], "SAME_AS_EXPORT")
        self.assertEqual(part["value_sources"]["board"]["definition"], "DIFFERS_FROM_EXPORT")
        self.assertEqual(part["value_sources"]["page"]["external"], "SAME_AS_EXPORT")
        self.assertEqual(part["value_sources"]["page"]["definition"], "DIFFERS_FROM_EXPORT")
        self.assertEqual(part["value_sources"]["effective_value"], "UNVERIFIED")
        same = self.warning("SAME_AS_DEFINITION")
        self.assertEqual(part["material_review"], {"page": same, "board": same})

    def test_empty_supplier_and_retained_manufacturer_part_remain_bounded(self):
        part = self.query_reference(board_supplier="")
        self.assertEqual(part["value_sources"]["board"]["inline"], "SAME_AS_EXPORT")
        self.assertEqual(part["value_sources"]["board"]["definition"], "DIFFERS_FROM_EXPORT")
        self.assertEqual(part["library_provenance"], "UNVERIFIED")
        self.assertEqual(part["material_review"], {"page": self.warning("SAME_AS_DEFINITION"),
                                                   "board": self.warning("EMPTY")})

    def test_board_only_value_disagreement_only_reports_board(self):
        part = self.query_reference(board_supplier="", page_value=BASE_VALUE)
        self.assertEqual(part["material_review"], {"board": self.warning("EMPTY")})

    def test_missing_explicit_empty_and_null_export_are_distinct(self):
        for literal, state in ((OMIT, "MISSING"), ("", "EMPTY"), (None, "NULL")):
            with self.subTest(state=state):
                part = self.query_reference(export_supplier=literal)
                self.assertEqual(part["material_review"]["board"], self.warning(state))

    def test_changed_explicit_identity_is_not_verified(self):
        part = self.query_reference(board_supplier=NEW_SUPPLIER, board_mpn=NEW_MPN)
        self.assertEqual(part["material_review"]["board"],
                         self.warning("DIFFERS_FROM_DEFINITION", "DIFFERS_FROM_DEFINITION"))
        self.assertNotIn(NEW_SUPPLIER, json.dumps(part))
        self.assertNotIn(NEW_MPN, json.dumps(part))

    def test_stale_export_is_not_evidence_of_changing_saved_empty(self):
        part = self.query_reference(board_supplier="", export_supplier=OLD_SUPPLIER)
        # R1 compares the exported literal. A matching exported old number
        # does not resolve the separately preserved empty saved declaration.
        self.assertEqual(part["material_review"]["board"], self.warning("SAME_AS_DEFINITION"))

    def assert_unverified_without_payload(self, result):
        scope = self.fixture.scope
        self.assertEqual(result, {"status": "UNVERIFIED", "observation_id": scope.observation_id,
                                  "fingerprint": scope.fingerprint})

    def test_mismatched_saved_device_version_cannot_publish_material(self):
        self.fixture.setup_case(board_supplier="", board_device_version="v2")
        self.assert_unverified_without_payload(self.fixture.query())

    def test_missing_optional_page_reply_does_not_disclose_any_part_review(self):
        self.fixture.setup_case(extended=False, board_supplier="")
        result = self.fixture.query()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertNotIn("part_review", result)
        self.assertFalse(result["engineering_approval"])

    def test_missing_bytes_for_bound_third_reply_fail_closed(self):
        self.fixture.setup_case(missing_bound_reply=True, board_supplier="")
        result = self.fixture.query()
        self.assert_unverified_without_payload(result)

    def test_caller_cannot_claim_material_authority_or_select_wrong_document(self):
        self.fixture.setup_case(board_supplier="")
        for params, status in (({"page_reply_sha256": "a" * 64}, "ERROR"),
                               ({"document": "foreign-board"}, "UNVERIFIED")):
            with self.subTest(params=params):
                result = self.fixture.query(**params)
                self.assertEqual(result["status"], status)
                self.assertNotIn("part_review", result)
        self.assertEqual(self.fixture.reads, 0)

    def test_revocation_after_computing_part_review_suppresses_public_result(self):
        self.fixture.setup_case(board_supplier="")
        compare = client_part.compare
        reached = []

        def revoke(*args, **kwargs):
            part = compare(*args, **kwargs)
            reached.append(part["device_references"]["board"]["component_line"])
            self.fixture.grant = None
            return part

        with patch.object(client_part, "compare", revoke):
            self.assertEqual(self.fixture.query(), {"status": "STALE"})
        self.assertEqual(len(reached), 1)

    def test_final_joint_capture_withdrawal_suppresses_public_result(self):
        self.fixture.setup_case(board_supplier="", pin_capture=True)
        owner = self.fixture.owner
        before = self.fixture.query(pin_view="summary")
        self.assertEqual(before["status"], "REFERENCE_ONLY")
        self.assertIn("part_review", before)
        owner.samples = 0

        def late():
            if owner.samples == 2:
                owner.publish(None)

        owner.before_sample = late
        self.assertEqual(self.fixture.query(pin_view="summary"), {"status": "STALE"})
        self.assertEqual(owner.samples, 2)
