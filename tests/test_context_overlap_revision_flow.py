"""Z18: authorized public synthetic preflight bytes and independent fact identities."""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import context_budget as budget, context_overlap as overlap
from forgepcb.constraints import scaled_integer
from forgepcb.events import Fact, Snapshot
from forgepcb.source_checks import Source


PROJECT, READER = "public-synthetic-length-coupon", "held-auditor"
# This is the local serializer's public query shape. It does not call an API,
# reserve anything, or require a model/tokenizer.
TARGET = budget.Target("api", "external_api", "synthetic-recipient", "no-network-fixture", "1")
PURPOSE = "audit two preflight occurrences"
TEXT_PREFIX = "核对公开尺寸 "


@dataclass(frozen=True)
class Measured:
    identity: str
    object_id: str
    artifact: str
    source: Source
    locator: str
    length_nm: int


def original(identifier, raw):
    return Source("synthetic:independent-" + identifier, "original-1", sha256(raw).hexdigest())


A = Measured("left-gap", "fixture-pin-left", "witness-original-left",
             original("left", b"independent left entry tolerance 1000000 nm"), "left:1", 1_000_000)
B = Measured("right-gap", "fixture-connector-right", "witness-original-right",
             original("right", b"independent right connector datum 1000000 nm"), "right:1", 1_000_000)
BASE = Snapshot(PROJECT, "r1", "native", tuple(
    Fact(item.object_id, f"{item.identity}:{item.length_nm}:nm", ()) for item in (A, B)))


def expected_json(value):
    # Independent wire accounting: UTF-8 bytes of the known compact JSON
    # representation, not overlap.Fact measurements or character length.
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def expected_wire(amount, unit):
    row = {"text": TEXT_PREFIX + amount + " " + unit}
    body = {"role": "api", "fragments": [row]}
    return expected_json(body), expected_json(row)


def evaluate(key, order, measured=A, *, snapshot=BASE, amount="1", unit="mm"):
    if (snapshot.index()[measured.object_id].value_ref != f"{measured.identity}:{measured.length_nm}:nm"
            or scaled_integer(amount, unit) != measured.length_nm):
        raise ValueError("the local display is not the independently observed engineering fact")
    scope = budget.Scope(PROJECT, snapshot.revision, snapshot.fingerprint, "authorized-local-selector")
    fact, obj = measured.identity, measured.object_id
    fragment = budget.Fragment(fact, scope, (obj,), "query", "public", measured.source,
                               measured.locator, TEXT_PREFIX + amount + " " + unit, True, "complete", unit=unit)
    # Historical allowed input and current audit selection are explicit. No
    # permission is derived from matching payloads, transport headers or hash.
    ask = budget.Request(scope, TARGET, (obj,), (fact,), (fact,), True, 0)
    approved = budget.Grant(scope, TARGET, (obj,), (fact,), ("public",), max_bytes=2048, max_cost_micros=0)
    checked = budget.assess(ask, approved, (fragment,))
    if not checked.admitted or checked.payload is None or checked.input_tokens is not None:
        raise AssertionError("expected the ordinary unmetered authorized synthetic preflight")
    capture = overlap.Capture(key, ask, approved, (fragment,), checked, PURPOSE)
    independent_index = overlap.Selection((fact,), (obj,), (fact,), ("public",))
    held = overlap.Permit(key, capture.fingerprint(), order, "present-" + key, scope, TARGET, PURPOSE,
                          (obj,), (fact,), ("public",), (overlap.Origin(
                              fact, measured.artifact, measured.source),), independent_index)
    return capture, held


class Offered:
    """Only the independently authorized current materials exist in this view."""
    def __init__(self, *entries):
        self._captures = {capture.key: capture for capture, _ in entries}
        self._permissions = {permit.key: permit for _, permit in entries}
        self.opened = []

    def current(self):
        return overlap.Authority(PROJECT, READER, tuple(self._permissions.values()))

    def load(self, permit):
        self.opened.append(permit.key)
        if permit != self._permissions.get(permit.key):
            raise AssertionError("the loader can only serve its exact current scope")
        return self._captures[permit.key]

    def compare(self, *keys):
        return overlap.compare(overlap.Query(PROJECT, READER, keys), current=self.current, load=self.load)


class ContextOverlapRevisionFlow(TestCase):
    def assert_bytes(self, capture, amount="1", unit="mm"):
        page, row = expected_wire(amount, unit)
        payload = capture.assessment.payload
        self.assertEqual(payload.encode("utf-8"), page)
        self.assertLess(len(payload), len(page), "public Chinese text uses more UTF-8 bytes than characters")
        self.assertIsNone(capture.assessment.input_tokens)
        return len(page), len(row)

    def test_equal_full_preflight_bytes_can_represent_two_independent_facts(self):
        prior = evaluate("prior", 1, A)
        current = evaluate("current", 2, B)
        page, row = self.assert_bytes(prior[0])
        self.assertEqual(self.assert_bytes(current[0]), (page, row))
        self.assertEqual(prior[0].assessment.payload, current[0].assessment.payload)
        self.assertEqual(prior[0].assessment.input_hash, current[0].assessment.input_hash)
        self.assertNotEqual(prior[1].origins[0].artifact, current[1].origins[0].artifact)
        self.assertNotEqual(prior[1].origins[0].source, current[1].origins[0].source)
        result = Offered(prior, current).compare("prior", "current")
        self.assertEqual(result.pages, (overlap.Page("prior", page), overlap.Page("current", page)))
        self.assertEqual(result.facts, (overlap.Fact("prior", A.identity, "FIRST_OBSERVED", row),
                                        overlap.Fact("current", B.identity, "FIRST_OBSERVED", row)))
        self.assertEqual(result.status, "OBSERVED")
        self.assertEqual(result.transfer_and_charge, "NOT_VERIFIED")

    def test_same_fact_with_exact_unit_conversion_changes_bytes_not_length_or_identity(self):
        prior = evaluate("prior", 1)
        current = evaluate("current", 2, amount="1000", unit="um")
        self.assertEqual(scaled_integer("1", "mm"), scaled_integer("1000", "um"))
        self.assertEqual(scaled_integer("1000", "um"), A.length_nm)
        self.assertEqual(prior[1].origins, current[1].origins)
        self.assertEqual(prior[1].scope, current[1].scope)
        p0, r0 = self.assert_bytes(prior[0])
        p1, r1 = self.assert_bytes(current[0], "1000", "um")
        self.assertEqual((p1 - p0, r1 - r0), (3, 3))
        result = Offered(prior, current).compare("prior", "current")
        self.assertEqual(result.pages, (overlap.Page("prior", p0), overlap.Page("current", p1)))
        self.assertEqual(result.facts[-1], overlap.Fact("current", A.identity, "REREAD", r1,
                                                        "prior", ("row_changed",), 3, None))
        self.assertEqual(result.transfer_and_charge, "NOT_VERIFIED")

    def test_same_fact_same_version_retrieval_is_a_repeated_row_not_actual_transfer(self):
        with patch.object(budget, "assess", wraps=budget.assess) as actual_preflight:
            prior = evaluate("prior", 1)
            current = evaluate("current", 2)
            self.assertEqual(actual_preflight.call_count, 2)
            archive = Offered(prior, current)
            result = archive.compare("current", "prior")
        self.assertEqual(actual_preflight.call_count, 4)  # two genuine captures and two genuine audit replays
        self.assertEqual(archive.opened, ["current", "prior"])
        self.assertIsNot(prior[0].assessment, current[0].assessment)
        self.assertEqual(self.assert_bytes(prior[0]), self.assert_bytes(current[0]))
        page, row = self.assert_bytes(current[0])
        self.assertEqual(result.pages, (overlap.Page("prior", page), overlap.Page("current", page)))
        self.assertEqual(result.facts[-1], overlap.Fact("current", A.identity, "REPEATED", row,
                                                        "prior", (), 0, row))
        self.assertLess(result.facts[-1].repeated_row_bytes, page)
        self.assertEqual(result.transfer_and_charge, "NOT_VERIFIED")
        text = expected_json(asdict(result)).decode("utf-8")
        for detail in (A.source.reference, A.source.sha256, A.locator, TEXT_PREFIX):
            self.assertNotIn(detail, text)

    def test_currently_offered_single_side_is_not_compared_with_an_unprovided_side(self):
        # Only the allowed side is materialized at all in this provider.
        # "prior"/"current" are explicit public handles, not source objects.
        for handle, order in (("prior", 1), ("current", 2)):
            with self.subTest(visible=handle):
                only = evaluate(handle, order)
                page, row = self.assert_bytes(only[0])
                visible = Offered(only)
                with patch.object(budget, "assess", wraps=budget.assess) as replay:
                    result = visible.compare("prior", "current")
                self.assertEqual(visible.opened, [handle])
                self.assertEqual(replay.call_count, 1)
                self.assertEqual(result, overlap.Report("INCOMPLETE", (overlap.Page(handle, page),),
                         (overlap.Fact(handle, A.identity, "FIRST_OBSERVED", row),)))
                self.assertIsNone(result.facts[0].repeated_row_bytes)
                self.assertIsNone(result.facts[0].comparable_row_delta)
                self.assertEqual(result.transfer_and_charge, "NOT_VERIFIED")

    def test_new_exact_revision_with_same_visible_bytes_is_not_same_version_retrieval(self):
        following = replace(BASE, revision="r2")
        self.assertEqual(BASE.facts, following.facts)
        self.assertNotEqual(BASE.fingerprint, following.fingerprint)
        old, newer = (evaluate("prior", 1), evaluate("current", 2, snapshot=following))
        self.assertEqual(old[0].assessment.payload, newer[0].assessment.payload)
        self.assertEqual(old[1].origins, newer[1].origins)
        _, row = self.assert_bytes(newer[0])
        result = Offered(old, newer).compare("prior", "current")
        self.assertEqual(result.facts[-1], overlap.Fact("current", A.identity, "REREAD", row,
                                                        "prior", ("version_changed",), 0, None))
        self.assertEqual(result.transfer_and_charge, "NOT_VERIFIED")
