"""Same captured PCB scope over the original published mixed pad fixture."""

import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import board, native_file_endpoint_pad_compare as comparison, native_file_endpoints
from forgepcb import native_file_pads, pcb_preflight
import test_a24_native_file_pads as prior
import test_pcb_preflight as raw


class A25NativeEndpointPadCompareTests(TestCase):
    def setUp(self):
        self.scene = prior.CapturedPadTests()
        self.addCleanup(self.scene.doCleanups)
        self.scene.setUp()

    def capture(self, *, saved_ids=True, library_first=True, edit=None):
        root, files = self.scene.make_files(saved_ids=saved_ids, library_first=library_first)
        if edit is not None:
            raw.edit(files.pcb, "PCB", "p-b", edit)
        snapshot, pin = self.scene.capture(root, files)
        return files, snapshot, pin

    def link(self, rows, *, owner=raw.PAD_OWNER, pin="01"):
        entry, = [(i, row) for i, row in enumerate(rows)
                  if row[0]["type"] == "PAD_NET" and json.loads(row[0]["id"])[:3] == ["PAD_NET", owner, pin]]
        return entry

    def test_original_mixed_saved_endpoint_and_embedded_pad_readers_match_with_pinned_uid(self):
        for library_first in (False, True):
            with self.subTest(library_first=library_first):
                files, snapshot, fingerprint = self.capture(library_first=library_first)
                before = files.pcb.read_bytes()
                with (patch.object(Path, "open", side_effect=AssertionError("file reopened")),
                      patch.object(pcb_preflight, "_read", side_effect=AssertionError("board reopened"))):
                    embedded = native_file_pads.inspect(snapshot)
                    endpoint = native_file_endpoints.read_saved_pcb_endpoints(snapshot)
                    result = comparison.compare(snapshot, embedded)
                self.assertEqual(result["state"], "MATCH", result)
                self.assertEqual(result["observed_fingerprint"], fingerprint)
                self.assertEqual(result["counts"], dict(saved=8, embedded=8, common=8, matched=8,
                    mismatched=0, unverified=0, saved_only=0, embedded_only=0))
                self.assertEqual(result["issues"], ())
                self.assertIn("independent_netlists", result["outside_scope"])
                rows = {row["pin"]: row for row in endpoint["items"] if row["owner_id"] == raw.PAD_OWNER}
                self.assertEqual([(rows[number]["uid"], rows[number]["local_pad_id"], rows[number]["pcb_pad_net"])
                                  for number in ("01", "1")], [("uid-b", "e6", "B"), ("uid-b", "e8", "A")])
                for number in ("01", "1"):
                    key = board.normalized(json.dumps(["PAD_NET", raw.PAD_OWNER, number, rows[number]["local_pad_id"]]))
                    self.assertEqual(rows[number]["pad_net_source"]["line"], raw.location(files.pcb, "p-b", key))
                    self.assertEqual(rows[number]["component_source"]["object_id"], raw.PAD_OWNER)
                self.assertEqual(result["matched_example"]["embedded_pad"]["pad_source"]["kind"], "PAD")
                self.assertNotIn("pad_source", result["matched_example"]["saved_endpoint"])
                self.assertEqual(files.pcb.read_bytes(), before)

    def test_explicit_empty_net_remains_literal_and_does_not_hide_distinct_string_pin(self):
        def empty(rows):
            index, (head, body) = self.link(rows)
            rows[index] = head, body | {"padNet": ""}

        _, snapshot, _ = self.capture(edit=empty)
        embedded = native_file_pads.inspect(snapshot)
        endpoint = native_file_endpoints.read_saved_pcb_endpoints(snapshot)
        result = comparison.compare(snapshot, embedded)
        self.assertEqual((result["state"], result["counts"]["matched"]), ("MATCH", 8), result)
        for rows in (endpoint["items"], embedded["assignments"]["items"]):
            pins = {row["pin"]: (row["local_pad_id"], row["pcb_pad_net"]) for row in rows
                    if row["owner_id"] == raw.PAD_OWNER}
            self.assertEqual((pins["01"], pins["1"]), (("e6", ""), ("e8", "A")))

    def test_local_identity_missing_is_not_endpoint_match_even_if_all_links_match_by_count(self):
        _, snapshot, _ = self.capture(saved_ids=False)
        embedded = native_file_pads.inspect(snapshot)
        got = comparison.compare(snapshot, embedded)
        self.assertEqual((embedded["assignments"]["state"], len(embedded["assignments"]["items"])), ("OBSERVED", 8))
        self.assertEqual((got["state"], got["counts"]["common"], got["counts"]["matched"]), ("UNVERIFIED", 8, 0))
        self.assertIn("saved_endpoint_uid_inventory_unverified", {row["reason"] for row in got["issues"]})
        self.assertIsNone(got["matched_example"])

    def test_swapped_local_key_and_duplicate_live_pin_do_not_certify_common_coverage(self):
        def change(rows, *, duplicate):
            index, (head, body) = self.link(rows)
            key = json.dumps(["PAD_NET", raw.PAD_OWNER, "01", "e8"])
            replacement = dict(head, id=key), body
            if duplicate:
                rows.append(replacement)
            else:
                rows[index] = replacement

        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                _, snapshot, _ = self.capture(edit=lambda rows: change(rows, duplicate=duplicate))
                embedded = native_file_pads.inspect(snapshot)
                result = comparison.compare(snapshot, embedded)
                self.assertEqual((embedded["assignments"]["state"], result["state"],
                                  result["counts"]["matched"]), ("UNVERIFIED", "UNVERIFIED", 0))
                reasons = {row["reason"] for row in result["issues"]}
                self.assertIn("PAD_NET_OWNER", reasons)
                if duplicate:
                    self.assertIn("duplicate_saved_endpoint_key", reasons)
                    observed = native_file_endpoints.read_saved_pcb_endpoints(snapshot)
                    candidates = [row["local_pad_id"] for row in observed["items"]
                                  if row["owner_id"] == raw.PAD_OWNER and row["pin"] == "01"]
                    self.assertEqual((observed["state"], candidates), ("UNVERIFIED", ["e6", "e8"]))

    def test_other_saved_uid_at_same_display_ref_does_not_bind_the_old_projected_cut(self):
        _, old, _ = self.capture()
        old_projection = native_file_pads.inspect(old)

        def different_uid(rows):
            index, (head, attrs) = next((i, (head, body)) for i, (head, body) in enumerate(rows)
                                       if head["type"] == "ATTR" and body["parentId"] == raw.PAD_OWNER
                                       and body["key"] == "Unique ID")
            rows[index] = head, attrs | {"value": "new-saved-uid-at-same-ref"}

        _, current, _ = self.capture(edit=different_uid)
        fresh = native_file_pads.inspect(current)
        old_pin, = [row for row in old_projection["assignments"]["items"] if row["owner_id"] == raw.PAD_OWNER
                    and row["pin"] == "01"]
        current_pin, = [row for row in fresh["assignments"]["items"] if row["owner_id"] == raw.PAD_OWNER
                        and row["pin"] == "01"]
        self.assertEqual(old_pin["designator"], current_pin["designator"])
        self.assertNotEqual(old_pin["uid"], current_pin["uid"])
        held = comparison.compare(current, old_projection)
        self.assertEqual((held["state"], held["counts"]["matched"]), ("UNVERIFIED", 0))
        self.assertIn("embedded_endpoint_cut_unverified", {row["reason"] for row in held["issues"]})
        self.assertEqual(comparison.compare(current, fresh)["state"], "MATCH")

    def test_existing_fragments_without_embedded_pad_coverage_are_unverified(self):
        from test_a22_native_files_entry import NativeFilesFixture

        holder = raw.PCBPreflightTests()
        self.addCleanup(holder.doCleanups)
        holder.setUp()
        flat = NativeFilesFixture(holder.scratch / "published-flat-static-fragment")
        from forgepcb import native_files
        _, snapshot = native_files._inspect(flat.files, expected=flat.retained)
        observed = native_file_endpoints.read_saved_pcb_endpoints(snapshot)
        self.assertEqual(observed["state"], "READ")
        result = comparison.compare(snapshot, native_file_pads.inspect(snapshot))
        self.assertEqual((result["state"], result["counts"]["saved"], result["counts"]["embedded"],
                          result["counts"]["common"], result["matched_example"]), ("UNVERIFIED", 2, 0, 0, None))

    def test_corroborated_comparator_disagreement_survives_one_unrelated_omission(self):
        # Boundary-only contrast: right projection values are deliberately
        # changed after two genuine same-file readers run. This does not
        # claim that the saved board itself has a physical disagreement.
        _, snapshot, _ = self.capture()
        right = native_file_pads.inspect(snapshot)
        rows = right["assignments"]["items"]
        changed = (raw.PAD_OWNER, "01")
        omitted = next((row["owner_id"], row["pin"]) for row in rows if row["owner_id"] != raw.PAD_OWNER)
        switched = [row | {"pcb_pad_net": "$boundary-only-disagreement"}
                    if (row["owner_id"], row["pin"]) == changed else row for row in rows]
        complete = right | {"assignments": right["assignments"] | {"items": switched}}
        proved = comparison.compare(snapshot, complete)
        self.assertEqual((proved["state"], proved["counts"]["mismatched"]), ("MISMATCH", 1))
        partial = complete | {"assignments": complete["assignments"] | {
            "items": [row for row in switched if (row["owner_id"], row["pin"]) != omitted]}}
        got = comparison.compare(snapshot, partial)
        self.assertEqual((got["state"], got["counts"]["common"], got["counts"]["matched"],
                          got["counts"]["mismatched"], got["counts"]["saved_only"]), ("MISMATCH", 7, 6, 1, 1))
        wrong, = [issue for issue in got["issues"] if issue["state"] == "MISMATCH"]
        missing, = [issue for issue in got["issues"] if issue["reason"] == "embedded_endpoint_coverage_missing"]
        self.assertEqual((wrong["owner_id"], wrong["pin"], wrong["field"]), (*changed, "pcb_pad_net"))
        self.assertEqual((missing["owner_id"], missing["pin"]), omitted)

    def test_duplicate_pin_and_local_groups_quarantine_all_participants_in_either_order(self):
        # Add only comparator-boundary faults to real current projection rows.
        # Independent corroboration on another owner must stay reportable.
        _, snapshot, _ = self.capture()
        right = native_file_pads.inspect(snapshot)
        rows = right["assignments"]["items"]
        pair = {row["pin"]: row for row in rows if row["owner_id"] == raw.PAD_OWNER}
        first, second = pair["01"], pair["1"]
        outsider = next(row for row in rows if row["owner_id"] != raw.PAD_OWNER)
        mixed = [row | {"pcb_pad_net": "$different-owner-proof"} if row is outsider else row for row in rows]
        for inserted, total in (
            (mixed + [first | {"pcb_pad_net": "$duplicate-must-not-win"}], 7),
            ([row if row is not second else row | {"local_pad_id": first["local_pad_id"],
                                                    "pad_source": first["pad_source"]}
              for row in mixed], 6),
        ):
            for order in (inserted, inserted[::-1]):
                with self.subTest(expected_common=total, reversed=order is not inserted):
                    projected = right | {"assignments": right["assignments"] | {"items": order}}
                    result = comparison.compare(snapshot, projected)
                    self.assertEqual((result["state"], result["counts"]["common"],
                                      result["counts"]["mismatched"]), ("MISMATCH", total, 1))
                    actual, = [row for row in result["issues"] if row["state"] == "MISMATCH"]
                    self.assertEqual((actual["owner_id"], actual["pin"]), (outsider["owner_id"], outsider["pin"]))
                    self.assertIn("duplicate_embedded_endpoint_key", {row["reason"] for row in result["issues"]})
        duplicate_only = right | {"assignments": right["assignments"] | {
            "items": [first | {"pcb_pad_net": "$duplicate-must-not-win"}, *rows]}}
        result = comparison.compare(snapshot, duplicate_only)
        self.assertEqual((result["state"], result["counts"]["mismatched"], result["counts"]["matched"]),
                         ("UNVERIFIED", 0, 7))

    def test_association_gap_from_actual_location_blocks_only_its_proven_owner(self):
        _, snapshot, _ = self.capture()
        right = native_file_pads.inspect(snapshot)
        rows = right["assignments"]["items"]
        blocked = next(row for row in rows if row["owner_id"] != raw.PAD_OWNER)
        rewritten = [row | {"pcb_pad_net": "$boundary-only-net"}
                     if row["owner_id"] == raw.PAD_OWNER and row["pin"] == "01" else row for row in rows]
        gap = dict(scope="assignments", code="partial_assignment_fixture",
                   location=blocked["component_source"], blocks_scope=True)
        projected = right | {"assignments": right["assignments"] | {"items": rewritten},
                             "gaps": [*right["gaps"], gap]}
        result = comparison.compare(snapshot, projected)
        blocked_count = sum(row["owner_id"] == blocked["owner_id"] for row in rows)
        self.assertEqual((result["state"], result["counts"]["common"], result["counts"]["mismatched"]),
                         ("MISMATCH", len(rows) - blocked_count, 1))
        self.assertIn("partial_assignment_fixture", {row["reason"] for row in result["issues"]})
        global_gap = dict(gap, location={"path": snapshot.pcb.relative_path, "line": None})
        withheld = comparison.compare(snapshot, projected | {"gaps": [*right["gaps"], global_gap]})
        self.assertEqual((withheld["state"], withheld["counts"]["mismatched"]), ("UNVERIFIED", 0))

    def test_witnessed_partial_association_keeps_only_other_original_comparisons(self):
        from dataclasses import asdict

        _, full_snapshot, _ = self.capture()
        full = native_file_pads.inspect(full_snapshot)

        def remove_link(rows):
            index, _ = self.link(rows)
            del rows[index]

        _, snapshot, fingerprint = self.capture(edit=remove_link)
        path, document = snapshot.pcb.relative_path, snapshot.pcb.document_id
        origins = pcb_preflight._Origins(snapshot.pcb.data, path)
        affected, neighbor = (next(row for row in full["assignments"]["items"]
                                   if row["owner_id"] == raw.PAD_OWNER and row["pin"] == pin)
                              for pin in ("01", "1"))
        # Shape-only boundary test for the separate partial producer. Retain
        # only still-present rows and resolve *every* locator in this capture.
        rows = [row | {key: asdict(origins.on(row[key]["document"], row[key]["object_id"]))
                       for key in ("component_source", "pad_net_source", "pad_source", "footprint_source")}
                for row in full["assignments"]["items"] if row is not affected]
        missing = dict(code="PAD_NET_COVERAGE", state="UNVERIFIED", owner_id=raw.PAD_OWNER, pin="01",
                       location=asdict(origins.on(document, raw.PAD_OWNER)),
                       related=[asdict(origins.on(affected["footprint"], affected["local_pad_id"]))])
        assignments = dict(state="UNVERIFIED", items=rows, issues=[missing])
        projected = full | {"assignments": assignments, "observed_fingerprint": fingerprint}
        got = comparison.compare(snapshot, projected)
        self.assertEqual((got["state"], got["counts"]["common"], got["counts"]["matched"]),
                         ("UNVERIFIED", 7, 7), got)
        gap, = got["issues"]
        self.assertEqual((gap["reason"], gap["owner_id"], gap["pin"], gap["file"], gap["line"],
                          gap["related_locator"]),
                         ("PAD_NET_COVERAGE", raw.PAD_OWNER, "01", path, missing["location"]["line"],
                          missing["related"][0]))

        def alter(row):
            if (row["owner_id"], row["pin"]) == (neighbor["owner_id"], neighbor["pin"]):
                return row | {"pcb_pad_net": "$boundary-only-sibling-comparison"}
            return row

        disagreement = assignments | {"items": [alter(row) for row in rows]}
        proof = comparison.compare(snapshot, projected | {"assignments": disagreement})
        self.assertEqual((proof["state"], proof["counts"]["matched"], proof["counts"]["mismatched"]),
                         ("MISMATCH", 6, 1), proof)
        bad_related = asdict(origins.on(neighbor["footprint"], neighbor["local_pad_id"]))
        other_component = next(row["component_source"] for row in rows if row["owner_id"] != raw.PAD_OWNER)
        for bad in ([], [missing | {"related": [bad_related]}], [missing | {"location": other_component}]):
            with self.subTest(unproved=bad):
                no_proof = projected | {"assignments": disagreement | {"issues": bad}}
                held = comparison.compare(snapshot, no_proof)
                self.assertEqual((held["state"], held["counts"]["matched"], held["counts"]["mismatched"],
                                  held["matched_example"]), ("UNVERIFIED", 0, 0, None))
        # A same-cut projection cannot allege "missing" for an active raw
        # PAD_NET, even with the correct original component and footprint PAD.
        still_saved = full | {"assignments": assignments | {
            "items": [alter(row) for row in full["assignments"]["items"] if row is not affected],
            "issues": [missing | {"location": affected["component_source"], "related": [affected["pad_source"]]}]}}
        rejected = comparison.compare(full_snapshot, still_saved)
        self.assertEqual((rejected["state"], rejected["counts"]["matched"], rejected["counts"]["mismatched"]),
                         ("UNVERIFIED", 0, 0))
