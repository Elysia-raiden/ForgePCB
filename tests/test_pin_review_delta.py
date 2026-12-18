"""真实 source_checks 的前后库核实；原件、断言、库和权限均为合成。"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from json import dumps
from unittest import TestCase
from unittest.mock import patch

from forgepcb import pin_review_delta as delta, resources, source_checks as checks
from test_selection import ASSERTION, LIB, PIN_ASSERTION, PIN_REVIEW, RAW, REVIEW


_REV2_RAW = b"Independent release B, P2: pin1 x I2C SDA; pin2 y I2C SCL; pin3 z UART TX."
_REV2_SOURCE = checks.Source("https://example.invalid/manual-b", "2", sha256(_REV2_RAW).hexdigest())
# 独立手工抄录的期望起点；外部钉值不从候选库或其变化计算。
_REV2_PINS = replace(PIN_ASSERTION, source=_REV2_SOURCE, revision="r2", locator="p.4 diagram",
                     version="review-2", lineage=("alternate-physical-manual-review",))
_REV2_MUX = replace(ASSERTION, source=_REV2_SOURCE, revision="r2", locator="p.4 diagram",
                    version="review-2", lineage=("alternate-function-manual-review",))
_REV2_PIN_REVIEW = checks.LibraryPinoutReview(
    _REV2_RAW, _REV2_PINS, "ea67e4ae8c5c9bffb4f8695e07baa6bc519f60867894b9004a7f3ab5eb9f8471",
    "lib-2", ("importer-v2",), False)
_REV2_MUX_REVIEW = checks.LibraryReview(
    _REV2_RAW, _REV2_MUX, "dabc46176ac8cef2b22c917b8a238efeec392e914eaf3dd204e2c0f7fdf198f3",
    "lib-2", ("importer-v2",), False)


def reviewed(**changes):
    return delta.LibraryVersion(**(dict(revision="r1", scope="group-A", library=deepcopy(LIB),
                                        pinout=PIN_REVIEW, functions=REVIEW) | changes))


def renamed_source(**changes):
    lib = deepcopy(LIB)
    lib["source"] = dict(url=_REV2_SOURCE.reference, revision=_REV2_SOURCE.revision,
                         sha256=_REV2_SOURCE.sha256, pinout="p.4 diagram")
    return reviewed(**(dict(revision="r2", library=lib, pinout=_REV2_PIN_REVIEW,
                            functions=_REV2_MUX_REVIEW) | changes))


def reverse_keys(value):
    if type(value) is dict:
        return {key: reverse_keys(item) for key, item in reversed(tuple(value.items()))}
    return value


class PinReviewDeltaTests(TestCase):
    def test_canonical_key_reorder_preserves_both_independently_rechecked_domains(self):
        start = reviewed()
        before = deepcopy(start)
        with (patch.object(checks, "verify_library_pinout", wraps=checks.verify_library_pinout) as pins,
              patch.object(checks, "verify_library", wraps=checks.verify_library) as mux,
              patch.object(resources, "solve") as solve):
            result = delta.explain(start, reviewed(library=reverse_keys(start.library)))
            self.assertEqual((pins.call_count, mux.call_count), (2, 2))
            solve.assert_not_called()
        self.assertEqual(start, before)
        for domain in ("pinout", "functions"):
            row = result[domain]
            self.assertEqual(row["disposition"], "UNCHANGED_VERIFIED")
            self.assertEqual((row["observed_changes"], row["binding_changes"]), ((), ()))
            self.assertEqual(row["current"]["verdict"], "PASS")
            self.assertEqual(row["current"]["binding"]["scope"], "group-A")
        self.assertEqual(result["previous_library_digest"], result["current_library_digest"])
        self.assertFalse(result["issues_receipt"])
        self.assertFalse(result["authorizes_reuse"])
        self.assertNotIn(RAW.decode(), dumps(result))

    def test_same_physical_pins_do_not_cover_new_alternate_function_or_missing_review(self):
        start = reviewed()
        lib = deepcopy(start.library)
        lib["functions"]["UART"]["TX"] = ["z", 2, "out"]
        result = delta.explain(start, reviewed(library=lib))
        self.assertEqual(result["pinout"]["disposition"], "UNCHANGED_VERIFIED")
        self.assertEqual(result["pinout"]["observed_changes"], ())
        mux = result["functions"]
        self.assertEqual(mux["disposition"], "CONFIRMED_VIOLATION")
        expected = dict(pad="3", gpio="z", af=1, drive="out")
        actual = expected | {"af": 2}
        self.assertEqual(mux["observed_changes"], (dict(field="mux:UART.TX", before=expected, after=actual),))
        self.assertEqual(mux["current"]["findings"],
                         (dict(cause="mux:UART.TX", severity="blocking", expected=expected, observed=actual),))
        self.assertEqual(mux["physical_dependency_changes"], ())
        unknown = delta.explain(start, reviewed(library=lib, functions=None))
        self.assertEqual(unknown["pinout"]["current"]["verdict"], "PASS")
        self.assertEqual(unknown["functions"]["disposition"], "REVIEW_REQUIRED")
        self.assertEqual(unknown["functions"]["current"]["verdict"], "UNKNOWN")
        self.assertEqual(unknown["functions"]["current"]["findings"], ())
        self.assertIn("independent_assertion_missing", unknown["functions"]["current"]["binding_gaps"])

    def test_swap_sda_scl_is_located_without_pinout_to_mux_scope_promotion(self):
        lib = deepcopy(LIB)
        roles = lib["functions"]["I2C"]
        roles["SCL"], roles["SDA"] = roles["SDA"], roles["SCL"]
        result = delta.explain(reviewed(), reviewed(library=lib))
        self.assertEqual(result["pinout"]["current"]["verdict"], "PASS")
        self.assertEqual(result["pinout"]["observed_changes"], ())
        mux = result["functions"]
        self.assertEqual({r["field"] for r in mux["observed_changes"]}, {"mux:I2C.SCL", "mux:I2C.SDA"})
        self.assertEqual({r["cause"] for r in mux["current"]["findings"]}, {"mux:I2C.SCL", "mux:I2C.SDA"})
        self.assertEqual(mux["current"]["verdict"], "FAIL")

    def test_swapped_physical_alias_is_distinct_from_changed_function_and_keeps_exact_pin_strings(self):
        # An independently checked diagram uses both physical labels "01" and "1".
        raw = b"Separate P03 diagram: 01 x, 1 y, 3 z."
        src = checks.Source("https://example.invalid/physical-only", "P03", sha256(raw).hexdigest())
        declared = checks.LibraryAssertion(src, "r3", "group-A", "diagram-7", "table P03", ("diagram-reader",),
                                          "X-A", "P2", (("01", ("x",)), ("1", ("y",)), ("3", ("z",))), (), True)
        pin_review = checks.LibraryPinoutReview(raw, declared, declared.fingerprint, "physical-import",
                                               ("dataset-normalizer",), False)
        lib = deepcopy(LIB)
        lib.update(source=dict(url=src.reference, revision=src.revision, sha256=src.sha256, pinout="table P03"),
                   pads={"01": ["x"], "1": ["y"], "3": ["z"]})
        prior = reviewed(library=lib, revision="r3", pinout=pin_review, functions=None)
        swapped = deepcopy(lib)
        swapped["pads"]["01"], swapped["pads"]["1"] = swapped["pads"]["1"], swapped["pads"]["01"]
        result = delta.explain(prior, replace(prior, library=swapped))
        self.assertEqual(result["pinout"]["previous"]["verdict"], "PASS")
        self.assertEqual(result["pinout"]["current"]["verdict"], "FAIL")
        changes = (dict(field="pad:01", before=("x",), after=("y",)),
                   dict(field="pad:1", before=("y",), after=("x",)))
        self.assertEqual(result["pinout"]["observed_changes"], changes)
        self.assertEqual([r["cause"] for r in result["pinout"]["current"]["findings"]], ["pin:01", "pin:1"])
        self.assertEqual(result["functions"]["physical_dependency_changes"], changes)
        self.assertEqual(result["functions"]["current"]["verdict"], "UNKNOWN")

    def test_new_source_same_semantics_requires_currently_bound_original_and_external_digest(self):
        stale_version = renamed_source(pinout=PIN_REVIEW, functions=REVIEW)
        obsolete = delta.explain(reviewed(), stale_version)
        for domain in ("pinout", "functions"):
            result = obsolete[domain]
            self.assertEqual(result["observed_changes"], ())
            self.assertEqual(result["disposition"], "REVIEW_REQUIRED")
            self.assertEqual((result["current"]["reported_verdict"], result["current"]["verdict"]), ("STALE", "UNKNOWN"))
            self.assertIn("review_revision_mismatch", result["current"]["binding_gaps"])
            self.assertIn("source_locator_mismatch", result["current"]["binding_gaps"])
            self.assertIn("independent_source_mismatch", result["current"]["binding_gaps"])
            self.assertIn("independent_original_digest_mismatch", result["current"]["binding_gaps"])

        half_updated = renamed_source(functions=replace(_REV2_MUX_REVIEW, reviewed_hash=REVIEW.reviewed_hash))
        report = delta.explain(reviewed(), half_updated)
        self.assertEqual(report["pinout"]["disposition"], "CURRENT_INDEPENDENT_REVIEW")
        self.assertEqual(report["functions"]["disposition"], "REVIEW_REQUIRED")
        self.assertIn("assertion_digest_mismatch", report["functions"]["current"]["binding_gaps"])
        fresh = delta.explain(reviewed(), renamed_source())
        for domain in ("pinout", "functions"):
            result = fresh[domain]
            self.assertEqual(result["disposition"], "CURRENT_INDEPENDENT_REVIEW")
            self.assertEqual(result["observed_changes"], ())
            self.assertEqual(result["current"]["binding_gaps"], ())
            self.assertEqual(result["current"]["binding"]["source"]["revision"], "2")
            self.assertIn("artifact_sha256", {row["field"] for row in result["binding_changes"]})
            self.assertIn("reviewed_hash", {row["field"] for row in result["binding_changes"]})
        self.assertFalse(fresh["issues_receipt"])

    def test_withdrawn_source_wrong_scope_and_no_evidence_do_not_inherit_original_pass(self):
        withdrawn = reviewed(pinout=replace(PIN_REVIEW, withdrawn=True), functions=replace(REVIEW, withdrawn=True))
        incorrect = reviewed(scope="other-candidate")
        absent = reviewed(pinout=None, functions=None)
        for candidate, reason in ((withdrawn, "independent_source_withdrawn"),
                                  (incorrect, "review_scope_mismatch"),
                                  (absent, "external_review_digest_missing")):
            with self.subTest(reason=reason):
                outcome = delta.explain(reviewed(), candidate)
                for domain in ("pinout", "functions"):
                    result = outcome[domain]
                    self.assertEqual(result["previous"]["verdict"], "PASS")
                    self.assertEqual(result["disposition"], "REVIEW_REQUIRED")
                    self.assertEqual(result["current"]["verdict"], "UNKNOWN")
                    self.assertEqual(result["observed_changes"], ())
                    self.assertEqual(result["current"]["compared"], ())
                    self.assertIn(reason, result["current"]["binding_gaps"])
        with self.assertRaises(ValueError):
            reviewed(pinout=checks.verify_library("r1", "group-A", library=LIB, review=REVIEW)["receipt"])

    def test_parser_unknown_is_not_a_mass_removal_and_partial_scope_keeps_confirmed_violation(self):
        lib = deepcopy(LIB)
        lib["functions"]["UART"]["TX"] = ["z", 99, "out"]
        unknown = delta.explain(reviewed(), reviewed(library=lib))
        self.assertEqual(unknown["pinout"]["current"]["verdict"], "PASS")
        self.assertIsNone(unknown["functions"]["observed_changes"])
        self.assertIn("library_observation_unavailable", unknown["functions"]["current"]["binding_gaps"])
        self.assertEqual(unknown["functions"]["disposition"], "REVIEW_REQUIRED")

        partial = replace(ASSERTION, complete=False, functions=ASSERTION.functions[:1])
        signed_stub = replace(REVIEW, assertion=partial, reviewed_hash=partial.fingerprint)
        bad = deepcopy(LIB)
        role, = partial.functions
        bad["functions"][role[0]][role[1]][1] = 9
        result = delta.explain(reviewed(), reviewed(library=bad, functions=signed_stub))
        self.assertEqual(result["functions"]["disposition"], "CONFIRMED_VIOLATION")
        self.assertEqual(result["functions"]["current"]["coverage"], "INCOMPLETE")
        self.assertEqual(result["functions"]["current"]["findings"][0]["cause"], "mux:" + role[0] + "." + role[1])
