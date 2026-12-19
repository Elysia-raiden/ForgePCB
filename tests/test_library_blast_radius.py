"""Real independent pin-review and static logical instance impact controls."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import adapters, jlc_adapter, library_blast_radius as blast, pin_review_delta, project, source_checks

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


PROJECT = "public library change fixture"
REVISION = "reviewed current saved edition"
SCOPE = "catalog transition permitted area"
MODEL = "Q-PART-A7"
PACKAGE = "P2"
TARGETS = ("approved-a", "approved-b", "different-suffix", "same-name-other-catalog")
PINS = ("01", "1", "3")
LIBSCOPE = "supplier family review scope"


def edition(revision, *, change=None, valid_new_af=1, partial=False):
    raw = f"Independent package table {revision}: 01 x; 1 y; 3 z; 3 TX AF{valid_new_af}.".encode()
    source = source_checks.Source("https://example.invalid/private-source-ref", revision, sha256(raw).hexdigest())
    physical = (("01",("x",)), ("1",("y",)), ("3",("z",)))
    mux = (("BUS","DATA","01","x",0,"od"), ("BUS","CLOCK","1","y",0,"od"), ("UART","TX","3","z",valid_new_af,"out"))
    independent_pin = source_checks.LibraryAssertion(
        source, revision, LIBSCOPE, "manual-pins", "private-diagram-line", ("independent-physical",),
        MODEL, PACKAGE, physical, (), True)
    independent_mux = replace(independent_pin, version="manual-functions", lineage=("independent-mux",),
                              functions=mux[:1] if partial else mux, complete=not partial)
    pinout = source_checks.LibraryPinoutReview(raw, independent_pin, independent_pin.fingerprint,
                                               "cad-import", ("library-normalizer",), False)
    functions = source_checks.LibraryReview(raw, independent_mux, independent_mux.fingerprint,
                                           "cad-import", ("library-normalizer",), False)

    # This candidate is prepared separately from the two assertions above.
    candidate = dict(device=MODEL, package=PACKAGE, supply_mv=[2700,3600],
                     source=dict(url=source.reference, revision=revision, sha256=source.sha256, pinout="private-diagram-line"),
                     pads={"01":["x"], "1":["y"], "3":["z"]},
                     functions={"BUS":{"DATA":["x",0,"od"], "CLOCK":["y",0,"od"]},
                                "UART":{"TX":["z",valid_new_af,"out"]}})
    if change == "swap":
        candidate["pads"]["01"], candidate["pads"]["1"] = candidate["pads"]["1"], candidate["pads"]["01"]
    if change == "wrong-mux":
        candidate["functions"]["BUS"]["DATA"][1] = 5
    if change == "missing-mux-shape":
        candidate["functions"]["BUS"]["DATA"][1] = 99
    identity = blast.Edition("independent-catalog", MODEL, PACKAGE, revision, LIBSCOPE, project.digest(candidate))
    return (pin_review_delta.LibraryVersion(revision, LIBSCOPE, candidate, pinout, functions),
            blast.Review(identity, independent_pin.fingerprint, independent_mux.fingerprint, True))


def observed(*, reorder=False, hidden=True, revision=REVISION, replace_a=False):
    entry = jlc_adapter.artifact(json.dumps(dict(format="folder", profile=dict(pcbs={"b":{}}, sheets={"p":{}}))).encode(),
                                location="manifest.eprj3")
    board = [native.doc("PCB", "b"), native.row("NET", ["NET", "$3"], {"retLine":True}, 4)]
    page = [native.doc("SCH_PAGE", "p"), native.row("WIRE", "stable-wire", {"zIndex":2}, 5),
            native.attr("stable-wire", "NET", "$3", 6)]
    inventory = []
    for i, id in enumerate(("A", "B", "C", "D", "E") if hidden else ("A", "B", "C", "D")):
        uid = "replacement-uid" if id == "A" and replace_a else "uid-" + id
        name = f"same-board-role-{10-i if reorder else i}"
        if id == "E":
            name = "not-authorized-renamed-hidden" if reorder else "not-authorized-hidden"
        pcb_host, sch_host = "pcb-" + id, "sch-" + id
        page += [native.row("COMPONENT", sch_host, {"x":5, "y":5}, 7),
                 native.attr(sch_host, "Unique ID", uid, 8),
                 native.attr(sch_host, "Designator", name, 9),
                 native.attr(sch_host, "Footprint", PACKAGE, 10)]
        board += [native.row("COMPONENT", pcb_host, {"attrs":{"Unique ID":uid}}, 7),
                  native.attr(pcb_host, "Designator", name, 9), native.attr(pcb_host, "Footprint", PACKAGE, 10)]
        board += [native.row("PAD_NET", ["PAD_NET", pcb_host, p, "pad-"+p], {"padNet":"$3"}, 11) for p in PINS]
        inventory.append(dict(native_id=uid, package=PACKAGE, pins=list(reversed(PINS)) if reorder else list(PINS)))
    if reorder:
        board[1:] = reversed(board[1:])
        page[1:] = reversed(page[1:])
        inventory.reverse()
    pin_inventory = jlc_adapter.artifact(json.dumps(dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT,
                                                        revision=revision, components=inventory)).encode(),
                                         location="independent-pin-inventory")
    docs = (jlc_adapter.artifact("".join(board).encode(), location="original-native-board.epcb2"),
            jlc_adapter.artifact("".join(page).encode(), location="original-native-page.esch2"))
    binding = jlc_adapter.Binding(PROJECT, revision, "4.1.128", tuple((x.location, x.sha256) for x in (entry,*docs)),
                                  adapters.Frame((0,0),(1,0),(0,1),"front"), pin_inventory_sha256=pin_inventory.sha256)
    return adapters.read(jlc_adapter.StaticJLC(binding, docs, pin_inventory), entry, jlc_adapter.LOGICAL,
                         project_id=PROJECT, revision=revision)


class BlastRadiusTests(unittest.TestCase):
    def fixture(self, *, change=None, af=1, partial=False, reorder=False, hidden=True, replace_a=False):
        before, left = edition("old-release")
        after, right = edition("new-release", change=change, valid_new_af=af, partial=partial)
        obs = observed(reorder=reorder, hidden=hidden, replace_a=replace_a)
        self.assertEqual(obs.status, "READ")
        # Independent catalog/use index: a same-footprint different suffix
        # and a completely independent entry with identical model string.
        variants = (left.edition, right.edition, replace(left.edition, model="Q-PART-A7-T"),
                    replace(left.edition, library_id="private-other-catalog"))
        selected = {key:blast.Use(PROJECT, REVISION, SCOPE, key, (), "uid-"+id, e, PINS)
                    for key, id, e in zip(TARGETS, "ABCD", variants, strict=True)}
        pinned = {key:blast.use_fingerprint(value) for key,value in selected.items()}
        # The privileged read holder supplies only current scoped locators;
        # rows are still verified against independent UID/package and pins.
        positions = {key:i for i,key in enumerate(TARGETS)}
        access = blast.Access(PROJECT, REVISION, SCOPE, obs, TARGETS, positions, pinned, left, right)
        return (before, after), dict(observation=obs, index=selected, access=access)

    def audit(self, versions, args):
        result = blast.audit(*versions, **args)
        self.assertFalse(result["authorizes_reuse"])
        self.assertIn("actual_mux_use", result["not_covered"])
        serialized = json.dumps(result, ensure_ascii=False)
        for text in ("private-source-ref", "private-diagram-line", "original-native-board", "not-authorized-",
                     MODEL, "independent-catalog", PROJECT, REVISION, "uid-"):
            self.assertNotIn(text, serialized)
        return result, {r["object_id"]:r for r in result["instances"]}

    def test_function_only_review_for_multiple_instances_not_similar_suffix_or_isolated_same_name(self):
        pair, setup = self.fixture(af=2)
        retained = deepcopy(pair)
        with (patch.object(pin_review_delta, "explain", wraps=pin_review_delta.explain) as explained,
              patch.object(source_checks, "verify_library", wraps=source_checks.verify_library) as functions,
              patch.object(source_checks, "verify_library_pinout", wraps=source_checks.verify_library_pinout) as pins):
            result, rows = self.audit(pair, setup)
        self.assertEqual((explained.call_count, functions.call_count, pins.call_count), (1,2,2))
        self.assertEqual(pair, retained)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        for id in TARGETS[:2]:
            self.assertEqual(rows[id]["domains"]["pinout"]["status"], "NO_OBSERVED_CHANGE")
            self.assertEqual(rows[id]["domains"]["functions"]["reasons"],
                             (dict(code="independently_compared_change", pins=("3",)),))
        for id in TARGETS[2:]:
            self.assertEqual(rows[id]["status"], "OUTSIDE_REVIEWED_TRANSITION")
            self.assertNotIn("domains", rows[id])

    def test_exact_01_1_swap_survives_lost_function_coverage(self):
        pair, args = self.fixture(change="swap")
        opts = replace(args["access"], after=replace(args["access"].after, functions_review_sha256=None))
        result, rows = self.audit(pair, args | {"access":opts})
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        for id in TARGETS[:2]:
            domains = rows[id]["domains"]
            self.assertEqual(domains["functions"]["status"], "UNKNOWN")
            self.assertEqual(domains["pinout"]["reasons"],
                             (dict(code="independently_compared_change", pins=("01","1")),
                              dict(code="current_independent_violation", pins=("01","1"))))

    def test_partial_function_review_keeps_its_local_violation_but_does_not_claim_other_pins(self):
        pair, args = self.fixture(change="wrong-mux", partial=True)
        _, rows = self.audit(pair, args)
        self.assertEqual(rows["approved-a"]["domains"]["functions"], {
            "status":"REVIEW_REQUIRED", "coverage":"INCOMPLETE",
            "reasons":(dict(code="independently_compared_change", pins=("01",)),
                       dict(code="current_independent_violation", pins=("01",))),
        })
        bad, broken = self.fixture(change="missing-mux-shape")
        _, rows = self.audit(bad, broken)
        self.assertEqual(rows["approved-a"]["domains"]["pinout"]["status"], "NO_OBSERVED_CHANGE")
        self.assertEqual(rows["approved-a"]["domains"]["functions"]["status"], "UNKNOWN")

    def test_no_component_mapping_or_same_count_wrong_pin_inventory_cannot_inherit(self):
        pair, args = self.fixture(af=2)
        index = args["index"].copy()
        del index["approved-a"]
        empty, rows = self.audit(pair, args | {"index":index})
        self.assertEqual((empty["status"], rows["approved-a"]["status"], rows["approved-b"]["status"]),
                         ("REVIEW_REQUIRED","UNKNOWN","REVIEW_REQUIRED"))
        substituted = replace(args["index"]["approved-a"], pins=("1","02","3"))
        permits = dict(args["access"].use_sha256) | {"approved-a":blast.use_fingerprint(substituted)}
        _, rows = self.audit(pair, args | {"index":index | {"approved-a":substituted},
                                         "access":replace(args["access"], use_sha256=permits)})
        self.assertEqual(rows["approved-a"]["reason"], "current_exact_library_use_unproved")
        changed, opts = self.fixture(af=2, replace_a=True)
        _, rows = self.audit(changed, opts)
        self.assertEqual((rows["approved-a"]["status"], rows["approved-b"]["status"]), ("UNKNOWN","REVIEW_REQUIRED"))

    def test_authorized_projection_is_unchanged_by_hidden_input_and_reordering(self):
        pair, original = self.fixture(af=2, hidden=True)
        expected, _ = self.audit(pair, original)
        for hidden in (False, True):
            pair, given = self.fixture(af=2, hidden=hidden, reorder=True)
            index = dict(reversed(tuple(given["index"].items()))) | {"not-authorized-row":object()}
            access = given["access"]
            permuted = replace(access, targets=access.targets[::-1],
                               positions=access.positions | {"not-authorized-row":-99},
                               use_sha256=access.use_sha256 | {"not-authorized-row":object()})
            actual, _ = self.audit(pair, given | {"index":index, "access":permuted})
            self.assertEqual(expected, actual)

    def test_wrong_edition_digest_stale_domain_and_revoked_access_never_adopt_old_result(self):
        (old, new), args = self.fixture(af=2)
        stale = replace(new, functions=old.functions)
        _, rows = self.audit((old,stale), args)
        self.assertEqual(rows["approved-a"]["domains"]["functions"]["status"], "UNKNOWN")
        forged = deepcopy(new.library)
        forged["functions"]["UART"]["TX"][1] = 4
        with patch.object(pin_review_delta, "explain", side_effect=AssertionError("bad edition")) as call:
            _, rows = self.audit((old,replace(new,library=forged)), args)
        self.assertFalse(call.called)
        self.assertEqual(rows["approved-b"]["status"], "UNKNOWN")
        withdrawn = replace(new, pinout=replace(new.pinout, withdrawn=True))
        _, rows = self.audit((old,withdrawn), args)
        self.assertEqual(rows["approved-a"]["domains"]["pinout"]["status"], "UNKNOWN")
        self.assertEqual(rows["approved-a"]["domains"]["functions"]["status"], "REVIEW_REQUIRED")

        for opts in (args | {"observation":observed(revision="other-edition")},
                     args | {"access":None},
                     args | {"access":replace(args["access"], after=None)}):
            with patch.object(pin_review_delta, "explain", side_effect=AssertionError("no current grant")) as called:
                result, _ = self.audit((old,new), opts)
            self.assertFalse(called.called)
            self.assertEqual(result["status"], "UNKNOWN")

    def test_real_current_violation_survives_missing_and_revoked_whole_prior_without_claiming_change(self):
        (old, new), args = self.fixture(change="swap")
        native_version = args["access"]
        with patch.object(pin_review_delta, "explain", side_effect=AssertionError("no true prior")) as e:
            _, missing = self.audit((None, new), args)
        self.assertFalse(e.called)
        denied = replace(native_version, before=replace(native_version.before, read_allowed=False))
        canonical = project.canonical
        def only_authorized(data):
            if type(data) is dict:
                self.assertNotEqual(data.get("source", {}).get("revision"), "old-release")
            return canonical(data)
        with patch.object(project, "canonical", side_effect=only_authorized):
            _, revoked = self.audit((old, new), args | {"access":denied})
        self.assertEqual(missing, revoked)
        invalid = replace(old, library=old.library | {"supply_mv":object()})
        _, malformed = self.audit((invalid, new), args)
        self.assertEqual(missing, malformed)
        pinout = missing["approved-b"]["domains"]["pinout"]
        self.assertEqual(pinout, dict(status="REVIEW_REQUIRED", coverage="INCOMPLETE",
                                     reasons=(dict(code="current_independent_violation", pins=("01","1")),)))

        no_current = replace(native_version, after=replace(native_version.after, read_allowed=False))
        _, unavailable = self.audit((old, new), args | {"access":no_current})
        self.assertEqual(unavailable["approved-b"]["status"], "UNKNOWN")
        self.assertNotIn("domains", unavailable["approved-b"])

    def test_only_exact_current_library_scope_even_with_same_visible_package_and_pin_numbers(self):
        pair, args = self.fixture()
        baseline, rows = self.audit(pair, args)
        self.assertEqual(baseline["status"], "NO_OBSERVED_CHANGE")
        self.assertEqual(rows["approved-a"]["domains"]["functions"]["coverage"], "COMPLETE")
        a = args["index"]["approved-a"]
        other_scope = replace(a, project_scope="other permitted region")
        pins = args["access"].use_sha256 | {"approved-a":blast.use_fingerprint(other_scope)}
        _, denied = self.audit(pair, args | {"index":args["index"] | {"approved-a":other_scope},
                                             "access":replace(args["access"], use_sha256=pins)})
        self.assertEqual(denied["approved-a"]["status"], "UNKNOWN")

    def test_even_peer_library_bytes_cannot_be_laundered_as_independent_review(self):
        (old,new), args = self.fixture(af=2)
        self_artifact = project.canonical(old.library).encode()
        self_assertion = replace(new.functions.assertion, source=replace(new.functions.assertion.source,
                                                                        sha256=sha256(self_artifact).hexdigest()))
        review = replace(new.functions, artifact=self_artifact, assertion=self_assertion,
                         reviewed_hash=self_assertion.fingerprint)
        requested = replace(new, functions=review)
        authority = replace(args["access"], after=replace(args["access"].after, functions_review_sha256=review.reviewed_hash))
        with patch.object(pin_review_delta, "explain", wraps=pin_review_delta.explain) as body:
            _, rows = self.audit((old,requested), args | {"access":authority})
        self.assertIsNone(body.call_args.args[1].functions)
        self.assertEqual(rows["approved-a"]["domains"]["functions"]["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
