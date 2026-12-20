"""The existing local PCB fixture does not claim stable component identity."""
from unittest import TestCase

import test_a24_native_files_pads_cli as existing


class A25PadIdentityCliTests(TestCase):
    def setUp(self):
        self.fixture = existing.A24EmbeddedPadsCliTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_cold_local_match_discloses_unverified_identity_with_original_component_rows(self):
        code, body = self.fixture.run_cli("--require", "embedded-pads")
        domain, = body["strict"]["domains"]
        self.assertEqual((code, domain["state"], domain["association_count"]), (0, "MATCH", 8))
        self.assertTrue(all(row["uid"] is None for row in domain["associations_preview"]))
        identity = domain.get("component_identity", {})
        self.assertEqual((identity.get("state"), identity.get("blocking")), ("UNVERIFIED", False))
        self.assertEqual(identity["source_gap"]["reason"], "SAVED_COMPONENT_IDENTITY_UNVERIFIED")
        self.assertEqual(identity["source_gap"]["file"], "pcb/generated.epcb2")
        self.assertEqual(identity["unverified_owners"], len(identity["owners"]) + identity["owners_omitted"])
        self.assertGreater(identity["unverified_owners"], 0)
        self.assertEqual(len({item["owner_id"] for item in identity["owners"]}), len(identity["owners"]))
        for item in identity["owners"]:
            self.assertEqual(item["component_source"]["kind"], "COMPONENT")
            self.assertEqual(item["component_source"]["path"], "pcb/generated.epcb2")
            self.assertGreater(item["component_source"]["line"], 0)
        self.assertEqual(body["strict"]["summary"]["total"], 0)
        self.assertIsNone(body["strict"]["summary"]["first"])

    def test_identity_advisory_does_not_replace_a_required_domain_issue(self):
        results = []
        for choice in (("saved-poses", "embedded-pads"), ("embedded-pads", "saved-poses")):
            flags = [arg for domain in choice for arg in ("--require", domain)]
            code, body = self.fixture.run_cli(*flags)
            domains = {row["domain"]: row for row in body["strict"]["domains"]}
            self.assertEqual((code, body["strict"]["state"], domains["embedded-pads"]["state"]),
                             (1, "UNVERIFIED", "MATCH"))
            first = body["strict"]["summary"]["first"]
            self.assertEqual(first["domain"], "saved-poses")
            results.append((first, domains["embedded-pads"].get("component_identity")))
        self.assertEqual(results[0], results[1])
        self.assertIsNotNone(results[0][1])
