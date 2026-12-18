"""Read actual public synthetic adapter observations before scoped impact review."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import adapters, opaque_impact as impact

if __package__:
    from . import test_adapters as synthetic
    from . import test_jlc_adapter as jlc
    from . import test_source_locator as native
else:
    import test_adapters as synthetic
    import test_jlc_adapter as jlc
    import test_source_locator as native


def region(observation, name):
    return replace(observation.scope, region=name)


def permission(observation, scope=None, action="modify", *, sources=()):
    # Represents the fixture's trusted issuer, after the actual upstream read.
    # A caller's Request does not supply or create this reference/capability.
    return impact.ReadGrant(observation, observation.project_id, observation.revision, observation.scope,
                            observation.scope if scope is None else scope, action, sources)


def selected(report):
    return {row["token"]: row for row in report["items"]}


class OpaqueImpactTests(TestCase):
    def plan(self, requests, grants=None):
        report = impact.review(tuple(requests), current_access=None if grants is None else tuple(grants))
        self.assertFalse(report["authorizes_write"])
        self.assertIn("physical_connectivity", report["unverified"])
        self.assertNotIn('"count"', json.dumps(report))
        self.assertNotIn('"locator"', json.dumps(report))
        self.assertNotIn('"content"', json.dumps(report))
        return selected(report)

    def test_real_composite_reports_local_library_influence_separately_from_board_and_disjoint_region(self):
        second = native.head("DEVICE", "hidden-device-uuid") + native.record(
            "META", "META", {"attributes": {"Value": "sensitive-hidden-material"}})
        obs, _, _, _ = native.setup(board_text=second + native.pcb(), board_label="secret/source/path:first")
        self.assertEqual(obs.status, "READ")
        owned, hidden = sorted(obs.opaque, key=lambda r: int(r.locator.rsplit(":", 1)[1]))[::-1]
        self.assertEqual((owned.native_id, hidden.native_id), ("META", "META"))  # different real source lines
        library, disjoint = region(obs, "device-library"), region(obs, "east")
        requests = [impact.Request("board", obs, obs.scope), impact.Request("library", obs, library),
                    impact.Request("other", obs, disjoint)]
        grants = [permission(obs), permission(obs, library, sources=(impact.SourceAccess("review-device", owned),)),
                  permission(obs, disjoint)]
        stock = adapters.mutation_blockers(obs, "modify")
        with (patch.object(adapters, "mutation_blockers", wraps=adapters.mutation_blockers) as actual,
              patch.object(adapters.Artifact, "text", side_effect=AssertionError("not a second read")),
              patch.object(adapters.Artifact, "sha256", property(lambda _: self.fail("not a byte digest")))):
            rows = self.plan(requests, grants)
        self.assertEqual(actual.call_count, 3)
        self.assertTrue(all(c.args[0] is obs for c in actual.call_args_list))
        self.assertEqual((rows["board"]["status"], rows["board"]["blockers"]), ("NO_OBSERVED_INFLUENCE", stock))
        self.assertEqual(rows["library"]["status"], "NEEDS_EVIDENCE")
        self.assertIn("unsupported_influence", rows["library"]["blockers"])
        self.assertEqual(rows["library"]["sources"],
                         ({"token": "review-device", "kind": "OPAQUE", "request": "verify_native_influence"},))
        self.assertEqual(rows["other"]["status"], "UNKNOWN")
        self.assertIn("unverified_region_coverage", rows["other"]["blockers"])
        self.assertNotIn("unsupported_influence", rows["other"]["blockers"])
        view = json.dumps(rows, ensure_ascii=False)
        for secret in (owned.locator, hidden.locator, "secret/source/path:first", "sensitive-hidden-material",
                       "hidden-device-uuid", "META"):
            self.assertNotIn(secret, view)

    def test_real_unknown_arc_applies_to_all_admitted_regions_and_hidden_multiplicity_is_not_returned(self):
        arc = native.record("ARC", "hidden-arc", {"layerId": 11, "shape": ["ARC", 1, 2, 3]})
        unsupported = native.record("UNREVIEWED", "also-hidden", {"text": "do not disclose"})
        views = [native.setup(board_text=native.pcb(extra))[0] for extra in (arc, arc + unsupported)]
        self.assertTrue(all(o.status == "UNKNOWN" for o in views))
        self.assertGreater(len(views[-1].gaps), len(views[0].gaps))
        self.assertGreater(len(views[-1].opaque), len(views[0].opaque))
        last, results = None, []
        for obs in views:
            west, east = region(obs, "west"), region(obs, "east")
            arc_fact = next(o for o in obs.opaque if o.native_id == "hidden-arc")
            self.assertIsNone(arc_fact.affected_regions)
            requests = [impact.Request("east", obs, east), impact.Request("west", obs, west)]
            granted = [permission(obs, west, sources=(impact.SourceAccess("explain-arc", arc_fact),)),
                       permission(obs, east)]
            last = self.plan(requests, granted)
            results.append(last)
            self.assertTrue(all(row["status"] == "NEEDS_EVIDENCE" for row in last.values()))
            self.assertTrue(all("unsupported_influence" in row["blockers"] and
                                "unresolved_native_gap" in row["blockers"] for row in last.values()))
            self.assertEqual(last["east"]["sources"], ())
            self.assertEqual(last["west"]["sources"][0]["token"], "explain-arc")
        self.assertEqual(*results)
        self.assertNotIn("also-hidden", json.dumps(last))
        self.assertNotIn("hidden-arc", json.dumps(last))

    def test_real_missing_artifact_gap_is_not_a_regional_disjointness_proof_or_a_line_grant(self):
        obs = native.setup(drop_sheet=True)[0]
        missing = next(row for row in obs.gaps if row.reason == "missing_artifact")
        elsewhere = region(obs, "strictly-other")
        left, right = impact.Request("source", obs, obs.scope), impact.Request("other", obs, elsewhere)
        granted = [permission(obs, sources=(impact.SourceAccess("need-artifact", missing),)),
                   permission(obs, elsewhere)]
        result = self.plan([left, right], granted)
        self.assertEqual(result["source"]["sources"],
                         ({"token": "need-artifact", "kind": "GAP", "request": "confirm_missing_native_evidence"},))
        self.assertEqual(result["other"]["status"], "NEEDS_EVIDENCE")
        self.assertEqual(result["other"]["sources"], ())
        self.assertNotIn(missing.locator, json.dumps(result, ensure_ascii=False))

    def test_same_native_project_version_and_file_can_supply_two_domains_without_leakage(self):
        observations = jlc.files()
        raw = observations[1]
        pin = jlc.row("PAD_NET", ["PAD_NET", jlc.PCB_ID, "1", "e8"], dict(padNet="$3"), 14)
        self.assertIn(pin, raw.text())
        without = (observations[0], jlc.artifact(raw.text().replace(pin, "").encode(), location=raw.location),
                   *observations[2:])
        geometry = jlc.observe(without, jlc.GEOMETRY)
        logic = jlc.observe(without, jlc.LOGICAL)
        self.assertEqual((geometry.status, logic.status), ("READ", "UNKNOWN"))
        self.assertEqual((geometry.project_id, geometry.revision, geometry.artifact),
                         (logic.project_id, logic.revision, logic.artifact))
        gap = next(row for row in logic.gaps if row.reason == "missing_native_pin")
        scope_cross = adapters.Scope("logical", geometry.scope.region, geometry.scope.mode)
        result = self.plan([impact.Request("pcb", geometry, geometry.scope), impact.Request("logic", logic, logic.scope),
                            impact.Request("cross", geometry, scope_cross)],
                           [permission(geometry), permission(geometry, scope_cross),
                            permission(logic, sources=(impact.SourceAccess("pin-inventory-needed", gap),))])
        self.assertEqual((result["pcb"]["status"], result["logic"]["status"], result["cross"]["status"]),
                         ("NO_OBSERVED_INFLUENCE", "NEEDS_EVIDENCE", "UNKNOWN"))
        self.assertEqual(result["pcb"]["sources"], ())
        self.assertEqual(result["cross"]["blockers"], ("scope_unavailable",))
        self.assertEqual(result["logic"]["sources"][0]["token"], "pin-inventory-needed")
        self.assertNotIn(gap.locator, json.dumps(result, ensure_ascii=False))

    def test_stale_replaced_same_name_and_missing_grant_have_the_same_unavailable_shape(self):
        before, _, _, _ = native.setup(board_label="common-nickname")
        next_board = native.pcb().replace('"x": 4', '"x": 9')
        after, _, _, _ = native.setup(board_label="common-nickname", revision="new-edition", board_text=next_board)
        altered_same_label = native.setup(board_label="common-nickname", board_text=next_board)[0]
        self.assertEqual(before.related[0].location, altered_same_label.related[0].location)
        self.assertNotEqual(before.related[0].sha256, altered_same_label.related[0].sha256)
        legit = permission(before)
        request = impact.Request("user-window", before, before.scope)
        expected = self.plan([request])["user-window"]
        self.assertEqual(self.plan([request], [legit, legit])["user-window"], expected)
        for suspect in (after, altered_same_label, replace(before), None):
            with self.subTest(replacement=suspect is before), patch.object(
                    adapters, "mutation_blockers", side_effect=AssertionError("not an authorized capture")):
                changed = replace(request, observation=suspect)
                self.assertEqual(self.plan([changed], [legit])["user-window"], expected)
        for grant in (replace(legit, revision=after.revision),
                      replace(legit, project_id="different authorized project"),
                      replace(legit, read_scope=region(before, "another original scope")),
                      replace(legit, action="generate")):
            with self.subTest(grant=grant):
                self.assertEqual(self.plan([request], [grant])["user-window"], expected)
        fresh = replace(request, observation=after)
        self.assertEqual(self.plan([fresh], [permission(after)])["user-window"]["status"], "NO_OBSERVED_INFLUENCE")
        # Even an exact artifact hold does not make a stale upstream read usable.
        artifacts = jlc.files()
        stale = jlc.observe(artifacts, binding=jlc.bind(jlc.files(title="expected new title")))
        self.assertEqual(stale.status, "STALE")
        self.assertEqual(self.plan([replace(request, observation=stale, scope=stale.scope)],
                                   [permission(stale)])["user-window"], expected)

    def test_explicit_adapter_regions_are_literal_not_geometric_guesses(self):
        payload = synthetic.data()
        source = synthetic.GEOMETRY.region
        payload["opaque"] = [{"id": "source-one", "kind": "arc", "locator": "hidden-world-a:34",
                              "regions": [source, "span-b"]}]
        artifact = synthetic.pack(payload)
        obs = synthetic.obtain(synthetic.SyntheticAdapter(), artifact)
        self.assertEqual(obs.status, "UNKNOWN")
        self.assertEqual(obs.gaps, ())
        alternate, disjoint = region(obs, "span-b"), region(obs, "span-b:2")
        requests = (impact.Request("primary", obs, obs.scope), impact.Request("alternate", obs, alternate),
                    impact.Request("disjoint", obs, disjoint))
        proof = impact.SourceAccess("evidence-a", obs.opaque[0])
        grants = (permission(obs, sources=(proof,)), permission(obs, alternate, sources=(proof,)),
                  permission(obs, disjoint, sources=(proof,)))
        out = self.plan(requests, grants)
        self.assertEqual(out, self.plan(requests[::-1], grants[::-1]))
        self.assertEqual((out["primary"]["status"], out["alternate"]["status"], out["disjoint"]["status"]),
                         ("NEEDS_EVIDENCE", "NEEDS_EVIDENCE", "UNKNOWN"))
        self.assertEqual(out["alternate"]["sources"][0]["token"], "evidence-a")
        self.assertEqual(out["disjoint"]["sources"], ())
        self.assertNotIn("unsupported_influence", out["disjoint"]["blockers"])
        self.assertNotIn("incomplete_or_stale_observation", out["disjoint"]["blockers"])


    def test_declared_mutation_capability_and_no_influence_still_never_authorize_action(self):
        payload = synthetic.data()
        payload["outline"] = [["0", "0"], ["4", "0"], ["4", "4"], ["0", "4"]]
        payload["holes"] = []
        adapter = synthetic.SyntheticAdapter(tuple(adapters.Capability(action, synthetic.GEOMETRY, "fixture")
                                                     for action in ("read", "readback", "modify")))
        obs = synthetic.obtain(adapter, synthetic.pack(payload))
        self.assertEqual(obs.status, "READ")
        row = self.plan([impact.Request("zone", obs, obs.scope)], [permission(obs)])["zone"]
        self.assertEqual((row["status"], row["blockers"]), ("NO_OBSERVED_INFLUENCE", ("read_only_adapter_port",)))
        self.assertEqual(adapter.calls, [("read", obs.scope)])
