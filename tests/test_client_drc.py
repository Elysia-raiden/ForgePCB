"""Retained client checks cannot be issued, edited or rebound by a JSON request."""
from dataclasses import replace
from hashlib import sha256
import io
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import client_drc, project_host
import test_placement_binding as fixture


class ClientCheckTests(TestCase):
    def setUp(self):
        self.side = fixture.PlacementBindingTests()
        self.addCleanup(self.side.doCleanups)
        self.side.setUp()
        self.host = self.side.host
        self.pin = self.side.scope
        self.groups = ("Spacing", "Netlist")
        self.make()

    def make(self, count=0, alter=lambda a, b, c: None):
        prior = dict(state="notChecked", totalCount=0, failedItems=0, violations=[])
        rows = [dict(errorType="Netlist", explanation="not for disclosure") for _ in range(count)]
        final = dict(state="failed" if count else "passed", checkedAt=42, totalCount=count,
                     failedItems=0, violations=rows)
        groups = [dict(name="Spacing", count=0), dict(name="Netlist", count=count)]
        run = dict(state="RETURNED", start=38, end=47, result=dict(final, groups=groups))
        alter(prior, run, final)
        self.parts = tuple(json.dumps(dict(ok=True, value=x)).encode() for x in (prior, run, final))
        self.scope = client_drc.Scope(self.pin.observation_id, self.pin.fingerprint, "board", self.groups,
                                      tuple(sha256(x).hexdigest() for x in self.parts))

    def bind(self, provider=None):
        self.host.bind_client_drc(self.scope, current=provider or (lambda: self.scope), read=lambda: self.parts)

    def query(self, **kwargs):
        msg = dict(op="client-drc", observation_id=self.host.key, document="board") | kwargs
        sink = io.StringIO()
        project_host.serve(self.host, [json.dumps(msg)], sink)
        return json.loads(sink.getvalue())

    def test_clean_is_client_evidence_only(self):
        self.assertEqual(self.query()["status"], "UNVERIFIED")
        self.bind()
        for data in ({"file": "later"}, {"scope": {}}, {"passed": True}, {"source": "override"}):
            self.assertEqual(self.query(**data)["status"], "ERROR")
        self.assertEqual(self.query(document="other")["status"], "UNVERIFIED")
        result = self.query()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["client_state"], "passed")
        self.assertEqual(result["total_count"], 0)
        self.assertEqual(result["checked_at"], 42)
        self.assertFalse(result["engineering_approval"])
        self.assertEqual(result["native_state"], self.host.native_state)
        self.host.request({"op": "observe"})
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_zero_failed_items_does_not_override_a_real_violation(self):
        self.make(1)
        self.bind()
        result = self.query()
        self.assertEqual(result["client_state"], "failed")
        self.assertEqual(result["total_count"], 1)
        self.assertEqual(result["groups"], {"Spacing": 0, "Netlist": 1})
        self.assertNotIn("not for disclosure", str(result))

    def test_no_pass_when_a_witness_is_missing_or_inconsistent(self):
        for edit in (
            lambda a, b, c: b["result"]["groups"].pop(),
            lambda a, b, c: b["result"]["groups"][0].update(name="Netlist"),
            lambda a, b, c: b["result"]["groups"][1].update(count=1),
            lambda a, b, c: b["result"]["groups"][0].update(count=False),
            lambda a, b, c: a.update(state="passed"),
            lambda a, b, c: a.update(totalCount=False),
            lambda a, b, c: b.update(start=43),
            lambda a, b, c: c.update(checkedAt=41),
            lambda a, b, c: c.update(totalCount=False),
            lambda a, b, c: c.update(failedItems=1),
            lambda a, b, c: b.update(state="ERROR"),
        ):
            self.make(alter=edit)
            self.assertIsNone(client_drc.summarize(self.scope, self.parts))

    def test_wrong_source_fingerprint_and_revocation(self):
        original = self.scope
        self.scope = replace(original, fingerprint="0" * 64)
        with self.assertRaises(ValueError):
            self.bind()
        self.scope = original
        self.bind()
        self.parts = self.parts[:-1] + (self.parts[-1] + b" ",)
        self.assertNotIn("client_state", self.query())
        self.scope = None
        self.assertNotIn("client_state", self.query())

    def test_revoked_during_summary_no_fields_returned(self):
        self.bind()
        real = client_drc.summarize

        def revoke(*args):
            result = real(*args)
            self.scope = None
            return result

        with patch.object(client_drc, "summarize", revoke):
            self.assertEqual(self.query(), {"status": "STALE"})

    def test_root_must_still_own_the_observation_when_binding(self):
        self.host.root = self.host.root.parent
        with self.assertRaises(ValueError):
            self.bind()

    def test_changed_project_never_reads_old_client_check(self):
        other = fixture.PlacementBindingTests()
        self.addCleanup(other.doCleanups)
        other.setUp()
        self.host.bind_client_drc(self.scope, current=lambda: self.scope,
                                  read=lambda: self.fail("old project"))
        self.host.root = other.host.root
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertIsNone(self.host.key)

    def test_revocation_during_final_file_check_retires_the_report(self):
        self.make(1)
        samples = []

        def authority():
            samples.append(self.scope)
            return self.scope

        self.bind(authority)
        original = project_host._Cut.current

        def confirm(cut):
            # Retire after the owner preflight, while confirming the saved files.
            if len(samples) == 3:
                self.scope = None
            return original(cut)

        with patch.object(project_host._Cut, "current", confirm):
            result = self.query()
        self.assertIsNone(self.scope)
        self.assertEqual(result, {"status": "STALE"})
        self.assertIsNone(self.host.key)

    def test_board_edit_before_final_owner_sample_returns(self):
        samples = []

        def owner():
            samples.append(self.scope)
            if len(samples) == 4:
                with self.side.board.open("ab") as out:
                    out.write(b"\n")
            return self.scope

        self.bind(owner)
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertIsNone(self.host.key)

    def test_reobserve_during_file_corroboration_cannot_reuse_the_report(self):
        self.make(1)
        samples = []

        def owner():
            samples.append(self.scope)
            return self.scope

        self.bind(owner)
        original = project_host._Cut.current
        renewed = []

        def confirm(cut):
            valid = original(cut)
            if len(samples) == 4 and not renewed:
                renewed.append(True)
                self.side.load()
            return valid

        with patch.object(project_host._Cut, "current", confirm):
            result = self.query()
        self.assertTrue(renewed)
        self.assertEqual(result, {"status": "STALE"})

    def test_no_read_for_another_board(self):
        self.host.bind_client_drc(self.scope, current=lambda: self.scope, read=lambda: self.fail("read"))
        self.assertEqual(self.query(document="wrong")["status"], "UNVERIFIED")

    def test_observation_retired_inside_last_witness_does_not_disclose(self):
        reads = []

        def change():
            reads.append(True)
            if len(reads) == 3:
                self.side.board.write_bytes(b"changed")
            return self.scope

        self.bind(change)
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertEqual(len(reads), 3)

    def test_scope_for_wrong_document_and_original_swaps_rejected(self):
        original = self.scope
        self.scope = replace(original, document="another")
        with self.assertRaises(ValueError):
            self.bind()
        self.scope = original
        self.bind()
        self.parts = self.parts[::-1]
        self.assertNotIn("client_state", self.query())

    def test_count_and_observed_groups_must_agree_for_failed_checks(self):
        self.make(1, alter=lambda a, b, c: b["result"]["groups"].reverse())
        self.assertEqual(client_drc.summarize(self.scope, self.parts)["client_state"], "failed")
        self.make(1, alter=lambda a, b, c: c["violations"][0].update(errorType="Spacing"))
        self.assertIsNone(client_drc.summarize(self.scope, self.parts))
