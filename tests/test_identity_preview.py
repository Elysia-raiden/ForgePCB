"""Actual public JLC read -> immutable history -> identity migration preview."""
from dataclasses import replace
import json
import unittest

from forgepcb import identity, identity_history as history, identity_preview
from forgepcb.jlc_adapter import LOGICAL

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


def _case(version, *, uid=native.UID, ref="U01", package="PKG-8", title="第一 张", net="A", move=False,
          assigned=(("01", "e7", "A"), ("1", "e8", "B")), expected_pins=("01", "1"), reorder=False):
    items = list(native.files(ref=ref, title=title, net=net, move=move))
    # Build the native counterfactual from two independently named wires and
    # literal native string-number/pad-key assignments, not from preview output.
    for i, a in enumerate(items[1:], 1):
        raw = a.raw
        if uid != native.UID:
            raw = raw.replace(native.UID.encode(), uid.encode())
        if package != "PKG-8":
            raw = raw.replace(b"PKG-8", package.encode())
        if i == 1:
            for index, (number, local) in enumerate((("01", "e7"), ("1", "e8")), 13):
                old = native.row("PAD_NET", ["PAD_NET", native.PCB_ID, number, local],
                                 dict(padNet=net), index).encode()
                assert old in raw
                raw = raw.replace(old, b"")
            raw += native.row("NET", ["NET", "B"], dict(retLine=True), 20).encode()
            raw += b"".join(native.row("PAD_NET", ["PAD_NET", native.PCB_ID, number, local],
                                      dict(padNet=net if name == "A" else name), ticket).encode()
                            for ticket, (number, local, name) in enumerate(assigned, 30))
        if i == 2:
            raw += (native.row("WIRE", "wire-B", dict(zIndex=11), 23)
                    + native.attr("wire-B", "NET", "B", 24)).encode()
        if reorder:
            h, *rows = raw.splitlines(keepends=True)
            raw = h + b"".join(reversed(rows))
        items[i] = replace(a, raw=raw)
    expected = native.expected_pins(version, components=[dict(native_id=uid, package=package, pins=list(expected_pins))])
    observation = native.observe(tuple(items), LOGICAL, revision=version, pins=expected)
    return observation, tuple(items), expected


def _read(version, **values):
    obs, _, _ = _case(version, **values)
    if obs.status != "READ":
        raise AssertionError((obs.reason, obs.gaps))
    return obs


def _two(version, first, second):
    _, raw, _ = _case(version, uid=first)
    pcb, page = raw[1:]
    extra_pcb = (native.row("COMPONENT", "separate-component", dict(layerId=2, attrs={"Unique ID": second}), 100)
                 + native.attr("separate-component", "Designator", "U02", 101)
                 + native.attr("separate-component", "Footprint", "PKG-8", 102)
                 + native.row("PAD_NET", ["PAD_NET", "separate-component", "01", "e7"], dict(padNet="A"), 103)
                 + native.row("PAD_NET", ["PAD_NET", "separate-component", "1", "e8"], dict(padNet="B"), 104))
    extra_sch = (native.row("COMPONENT", "separate-symbol", dict(x=20, y=20), 112)
                 + native.attr("separate-symbol", "Unique ID", second, 113)
                 + native.attr("separate-symbol", "Designator", "U02", 114)
                 + native.attr("separate-symbol", "Footprint", "PKG-8", 115))
    expected = native.expected_pins(version, components=[dict(native_id=uid, package="PKG-8", pins=["01", "1"])
                                                        for uid in (first, second)])
    items = (raw[0], replace(pcb, raw=pcb.raw+extra_pcb.encode()), replace(page, raw=page.raw+extra_sch.encode()))
    result = native.observe(items, LOGICAL, revision=version, pins=expected)
    if result.status != "READ":
        raise AssertionError(result.gaps)
    return result


def _root(old):
    return history.History.bootstrap(history.Revision(old.revision, 1, None, old.logical))


def _revision(h, new):
    return history.Revision(new.revision, h.head.generation+1, h.head, new.logical)


def _edge(revision, before, after):
    return history.Migration(revision.parent, revision.fingerprint(), (), before, after,
                             "independent synthetic attestation")


class IdentityPreviewTests(unittest.TestCase):
    def test_display_ref_page_move_net_name_and_native_reorder_are_separate(self):
        old = _read("r1")
        new = _read("r2", ref="F12", title="新 显示名", net="A renamed", move=True, reorder=True)
        h = _root(old)
        result = self.checked(old, new, h)
        self.assertEqual((result["status"], result["pairwise_status"], result["logical_status"]), ("PASS", "PASS", "PASS"))
        self.assertEqual({row["kind"] for row in result["display_changes"]}, {"ref", "net", "page"})
        self.assertEqual([(row["before"], row["after"]) for row in result["page_moves"]], [("p", "added")])
        self.assertEqual([row["page_id"] for row in result["added_pages"]], ["added"])
        mapped, = result["mappings"]
        self.assertEqual(mapped["persistent_id"], h.bindings(h.head)[0]["persistent_id"])
        self.assertEqual(mapped["before_source"]["schematic_component"]["locator"].split(":")[0], "页 p.esch2")
        self.assertEqual(mapped["after_source"]["schematic_component"]["locator"].split(":")[0], "页 added.esch2")
        self.assertNotEqual(mapped["before_source"]["pcb_component"]["locator"], mapped["after_source"]["pcb_component"]["locator"])
        for key in ("endpoint_changes", "package_changes", "native_pad_binding_changes", "blockers"):
            self.assertFalse(result[key], key)

    def checked(self, old, new, h, *, candidate=None, proofs=(), expected=None):
        saved, actual = h.dumps(), h.head
        bytes_before = tuple(a.raw for o in (old, new) for a in (o.artifact, *o.related))
        out = identity_preview.preview(old, new, history=h, expected_parent=actual if expected is None else expected,
                                       candidate=_revision(h, new) if candidate is None else candidate,
                                       trusted_migrations=proofs)
        self.assertEqual((h.dumps(), h.head), (saved, actual))
        self.assertEqual(tuple(a.raw for o in (old, new) for a in (o.artifact, *o.related)), bytes_before)
        self.assertFalse(out["ledger_written"])
        self.assertFalse(out["write_authorized"])
        self.assertNotIn("head", out)
        return out

    def test_equal_count_pin_net_swap_preserves_01_versus_1_and_locations(self):
        old = _read("r1")
        new = _read("r2", assigned=(("01", "e8", "B"), ("1", "e7", "A")), reorder=True)
        result = self.checked(old, new, _root(old))
        self.assertEqual((result["status"], result["pairwise_status"]), ("FAIL", "FAIL"))
        self.assertEqual([p["pin"] for p in result["endpoint_changes"]], ["01", "1"])
        self.assertFalse(result["display_changes"])
        self.assertFalse(result["package_changes"])
        for p in result["endpoint_changes"]:
            for side, observation in (("before", old), ("after", new)):
                row = p[side + "_source"]["pad"]
                kind, owner, number, local = json.loads(row["native_id"])
                self.assertEqual((kind, owner, number, local), ("PAD_NET", native.PCB_ID, p["pin"], row["local_pad_id"]))
                artifact = next(a for a in observation.related if row["locator"].startswith(a.location+":"))
                line = artifact.text().splitlines()[int(row["locator"].rsplit(":", 1)[1])-1]
                self.assertEqual(json.loads(json.loads(line.partition("||")[0])["id"]), [kind, owner, number, local])
            self.assertNotEqual(p["before"]["net_id"], p["after"]["net_id"])
            self.assertNotEqual(p["before_source"]["schematic_wire"], p["after_source"]["schematic_wire"])

    def test_same_net_pin_number_swap_is_native_difference_not_proved_physical_equivalence(self):
        old = _read("r1", assigned=(("01", "e7", "A"), ("1", "e8", "A")))
        new = _read("r2", assigned=(("01", "e8", "A"), ("1", "e7", "A")))
        result = self.checked(old, new, _root(old))
        self.assertEqual((result["status"], result["pairwise_status"], result["logical_status"]), ("UNKNOWN", "PASS", "PASS"))
        self.assertFalse(result["endpoint_changes"])
        self.assertEqual([row["pin"] for row in result["native_pad_binding_changes"]], ["01", "1"])
        self.assertIn({"code": "native_pad_binding_changed"}, result["blockers"])
        reused = _read("r2", assigned=(("01", "e7", "A"), ("1", "e7", "A")))
        blocked = self.checked(old, reused, _root(old))
        self.assertEqual(blocked["blockers"][0]["code"], "unverified_native_locator")
        self.assertFalse(blocked["mappings"])

    def test_package_change_and_unpaired_possible_replacement_do_not_read_as_cosmetic_change(self):
        old = _read("r1")
        h = _root(old)
        changed = self.checked(old, _read("r2", package="OTHER-8"), h)
        self.assertEqual(changed["status"], "FAIL")
        item, = changed["package_changes"]
        self.assertEqual((item["before"], item["after"]), ("PKG-8", "OTHER-8"))
        self.assertFalse(changed["display_changes"])
        substitute = self.checked(old, _read("r2", uid="new-object-1", package="OTHER-8"), h)
        self.assertEqual(substitute["status"], "UNKNOWN")
        self.assertEqual([item["native_id"] for item in substitute["unpaired_before"]], [native.UID])
        self.assertEqual([item["native_id"] for item in substitute["unpaired_after"]], ["new-object-1"])
        self.assertFalse(substitute["mappings"])

    def test_compare_signature_is_not_a_parent_and_history_reused_uid_needs_exact_proof(self):
        old = _read("r1")
        changed_id = _read("r2", uid="new-object-1", ref="U2")
        h1 = _root(old)
        r2 = _revision(h1, changed_id)
        self.assertEqual(identity.compare(old.logical, changed_id.logical)["status"], "PASS")
        for unverified in (identity_preview.preview(old, changed_id), self.checked(old, changed_id, h1)):
            self.assertEqual(unverified["status"], "UNKNOWN")
            self.assertFalse(unverified["mappings"])
        candidate, = self.checked(old, changed_id, h1)["candidates"]
        self.assertEqual((candidate["basis"], candidate["after_ids"], candidate["unique"]),
                         ("package_endpoints", ["new-object-1"], True))
        proof2 = _edge(r2, native.UID, "new-object-1")
        passed = self.checked(old, changed_id, h1, proofs=(proof2,))
        self.assertEqual(passed["mappings"][0]["basis"], "trusted_migration")
        h2, _ = h1.advance(r2, trusted_migrations=(proof2,))  # independent accepted fixture state
        back = _read("r3", uid=native.UID, ref="U3")
        r3 = _revision(h2, back)
        missing = self.checked(changed_id, back, h2)
        self.assertIn("historical_native_reuse", {row["basis"] for row in missing["ambiguities"]})
        self.assertFalse(missing["mappings"])
        scope = self.checked(changed_id, back, h2, proofs=(proof2,))
        self.assertIn("migration_scope", {row["basis"] for row in scope["ambiguities"]})
        proof3 = _edge(r3, "new-object-1", native.UID)
        ok = self.checked(changed_id, back, h2, proofs=(proof3,))
        self.assertEqual(ok["status"], "PASS")
        self.assertEqual(ok["mappings"][0]["persistent_id"], passed["mappings"][0]["persistent_id"])

    def test_exact_renamed_string_pin_has_absence_on_correct_side_with_original_locations(self):
        old = _read("r1")
        new = _read("r2", assigned=(("001", "e7", "A"), ("1", "e8", "B")), expected_pins=("001", "1"))
        out = self.checked(old, new, _root(old))
        self.assertEqual(out["status"], "FAIL")
        added, removed = out["endpoint_changes"]
        self.assertEqual((added["pin"], removed["pin"]), ("001", "01"))
        self.assertIsNone(added["before_source"]["pad"])
        self.assertIsNone(removed["after_source"]["pad"])
        self.assertEqual(added["after_source"]["pad"]["local_pad_id"], "e7")
        self.assertEqual(removed["before_source"]["pad"]["local_pad_id"], "e7")
        self.assertEqual(removed["after_source"]["pcb_component"]["native_id"], native.PCB_ID)

    def test_ambiguous_equal_endpoint_candidates_from_real_native_observations_stay_unpaired(self):
        old, new = _two("r1", "old-1", "old-2"), _two("r2", "new-1", "new-2")
        result = self.checked(old, new, _root(old))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertFalse(result["mappings"])
        self.assertIn({"code": "ambiguous_identity"}, result["blockers"])
        self.assertEqual({row["basis"] for row in result["ambiguities"]}, {"package_endpoints"})
        for row in result["candidates"]:
            self.assertFalse(row["unique"])
            self.assertEqual(row["after_ids"], ["new-1", "new-2"])
            self.assertEqual(len({r["pcb_component"]["locator"] for r in row["after_sources"]}), 2)

    def test_duplicate_uid_raw_locator_and_wrong_parent_never_become_confirmed_migration(self):
        old = _read("r1")
        new, raw, pins = _case("r2")
        dup = (native.row("COMPONENT", "also-claims", dict(x=1, y=2), 60)
               + native.attr("also-claims", "Unique ID", native.UID, 61)
               + native.attr("also-claims", "Designator", "U55", 62)
               + native.attr("also-claims", "Footprint", "PKG-8", 63)).encode()
        corrupt = (*raw[:2], replace(raw[2], raw=raw[2].raw+dup))
        impossible = native.observe(corrupt, LOGICAL, revision="r2", pins=pins)
        self.assertEqual(impossible.status, "UNKNOWN")
        self.assertFalse(identity_preview.preview(old, impossible)["mappings"])
        h = _root(old)
        also = replace(new.logical, components=new.logical.components*2)
        duplicate = self.checked(old, replace(new, logical=also), h)
        self.assertEqual(duplicate["blockers"][0]["code"], "duplicate_identity_claim")
        self.assertFalse(duplicate["mappings"])
        damaged = replace(new, records=tuple(x for x in new.records if x.kind != "PAD_NET"))
        self.assertEqual(self.checked(old, damaged, h)["blockers"][0]["code"], "unverified_native_locator")
        bad_inventory = native.expected_pins("r2", components=[dict(native_id=native.UID, package="PKG-8",
                                                                      pins=["1", "001"])])
        forged = replace(new, related=(*new.related[:-1], bad_inventory))
        self.assertEqual(self.checked(old, forged, h)["blockers"][0]["code"], "unverified_native_locator")
        wrong = replace(h.head, digest="0"*64)
        self.assertEqual(self.checked(old, new, h, expected=wrong)["blockers"][0]["code"], "current_parent_required")
        changed_base = _read("r1", ref="substitute")
        self.assertEqual(self.checked(changed_base, new, h)["blockers"][0]["code"], "parent_observation_mismatch")
        changed_target = _read("r2", ref="substitute")
        self.assertEqual(self.checked(old, new, h, candidate=_revision(h, changed_target))["blockers"][0]["code"],
                         "candidate_observation_mismatch")
        self.assertEqual(self.checked(old, new, h, candidate=replace(_revision(h, new), parent=None))["blockers"][0]["code"],
                         "current_parent_required")
