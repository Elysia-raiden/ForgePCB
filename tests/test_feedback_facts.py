"""Hosted and ordinary config facts on actual logical workspaces."""
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from io import StringIO
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from forgepcb.__main__ import main
from forgepcb.feedback_facts import FeedbackAccess
from forgepcb.logical_object_facts import present, read_facts
from forgepcb.transactions import Workspace
from test_configuration_cli import ROOT
import test_feedback_nominal as fixture


class FeedbackFactsTests(unittest.TestCase):
    open_pair = fixture.FeedbackNominalTests.open_pair

    def prepare(self, upper=31250, *, missing=False):
        doc = fixture.source_doc(upper)
        doc["private_note"] = "unrelated-original"
        if missing:
            del doc["bom"]["01"]
        self.service, self.pin, self.binding, self.review = self.open_pair(upper, doc)
        self.args = ["config", "facts", "--db", str(self.service.database_path),
                     "--origin", str(self.service.origin_path), "--pin", self.pin]
        self.calls = []
        self.decision = "private-host-version"

    def authorize(self, workspace, cut, target):
        self.calls.append((workspace, cut, target))
        return FeedbackAccess(workspace, cut, target, self.decision, self.binding, self.review)

    def invoke(self, *options, code=0, target="part/fb/01", host=None, feedback=True):
        out = StringIO()
        with redirect_stdout(out):
            result = main(self.args + ["--target", target, *options] + (["--feedback"] if feedback else []),
                          feedback_authorize=host)
        self.assertEqual(result, code, out.getvalue())
        for token in ("unrelated-original", "private-host-version", "part/test/load", "topology_sha256"):
            self.assertNotIn(token, out.getvalue())
        return json.loads(out.getvalue())

    def test_feedback_from_either_arm_or_circuit_without_broadening_ordinary_facts(self):
        self.prepare()
        def snapshot():
            return [(p.read_bytes(), p.stat().st_mtime_ns) for p in
                    (self.service.database_path, self.service.origin_path)]
        before = snapshot()
        ordinary = self.invoke(feedback=False, host=self.authorize)
        self.assertEqual(self.calls, [])
        self.assertEqual(ordinary, json.loads(json.dumps(present(
            read_facts(self.service, "part/fb/01", expected_pin=self.pin)))))
        for target in ("part/fb/01", "part/fb/1", "circuit/fb"):
            view = self.invoke(target=target, host=self.authorize)
            self.assertEqual(len(view["items"]), 3)
            summary, upper, lower = (dict(row["fields"]) for row in view["items"])
            self.assertEqual((summary["nominal_mv"], summary["margin_mv"]), ("3300", "50"))
            self.assertEqual((summary["sense_pin"], summary["load_pin"]), ("01", "1"))
            self.assertEqual((upper["role"], upper["ohm"], lower["role"], lower["ohm"]),
                             ("upper", 31250, "lower", 10000))
            self.assertEqual(lower["board_pointer"], "/pcb/components/b~0b/props/Value")
            self.assertEqual(view["cut"]["pin"], self.pin)
            self.assertEqual(self.calls[-2], self.calls[-1])
            text = self.invoke("--format", "text", target=target, host=self.authorize)
            self.assertEqual(text["selection_sha256"], view["selection_sha256"])
            self.assertIn('nominal_mv="3300"', text["text"])
        self.assertEqual(len(self.calls), 12)
        self.assertEqual(snapshot(), before)

    def test_missing_permissions_and_wrong_identity_return_no_partials(self):
        self.prepare()
        plain = subprocess.run([sys.executable, "-B", "-m", "forgepcb", *self.args,
                                "--target", "circuit/fb", "--feedback"], cwd=ROOT, capture_output=True,
                               timeout=30)
        self.assertEqual(plain.returncode, 1, plain.stderr)
        self.assertEqual(json.loads(plain.stdout)["items"], [])
        for request in [dict(host=None), dict(host=self.authorize, target="part/test/load"),
                        dict(host=self.authorize, target="circuit/test"),
                        dict(host=self.authorize, target="part/fb/001"),
                        dict(host=lambda *a: replace(self.authorize(*a), workspace=object())),
                        dict(host=lambda *a: replace(self.authorize(*a), target="circuit/fb"))]:
            view = self.invoke(**request, code=1)
            self.assertEqual((view["status"], view["items"], view["cut"]), ("HOLD", [], None))

    def test_recheck_revocation_and_change_discard_the_entire_result(self):
        self.prepare()
        for change in ("revoke", "renew", "different", "exception"):
            self.calls.clear()
            def authorize(*args):
                access = self.authorize(*args)
                if len(self.calls) == 1:
                    return access
                if change == "exception":
                    raise ValueError("unrelated-original")
                if change == "renew":
                    return replace(access, decision_revision="renewed")
                if change == "different":
                    return replace(access, review=replace(self.review, approved=1))
                return None
            result = self.invoke("--format", "text", host=authorize, code=1)
            self.assertEqual(len(self.calls), 2)
            self.assertEqual((result["status"], result["cut"]), ("HOLD", None))
            self.assertNotIn("3300", result["text"])

    def test_pages_do_not_survive_regrant_target_change_or_mode_change(self):
        self.prepare()
        first = self.invoke("--limit", "1", host=self.authorize)
        options = ("--limit", "1", "--page", json.dumps(first["next_page"]))
        self.assertEqual(self.invoke(*options, host=self.authorize)["start"], 1)
        self.assertEqual(self.invoke(*options, host=self.authorize, target="part/fb/1", code=1)["items"], [])
        self.assertEqual(self.invoke(*options, feedback=False, code=1)["items"], [])
        self.decision = "grant-next"
        self.assertEqual(self.invoke(*options, host=self.authorize, code=1)["items"], [])

    def test_new_tail_even_during_final_grant_discards_all_rows(self):
        self.prepare()

        def move(workspace, cut, target):
            grant = self.authorize(workspace, cut, target)
            if len(self.calls) == 2:
                with self.service._workspace(write=True) as other:
                    task = other.recover(expected=cut.pin)["task"]
                    other.replace_task(replace(task, generation=task.generation + 1), expected=cut.pin)
            return grant

        changed = self.invoke(host=move, code=1)
        self.assertEqual((changed["status"], changed["items"], changed["cut"]), ("HOLD", [], None))
        self.assertNotEqual(self.service.show()["pin"], self.pin)
        self.calls.clear()
        self.assertEqual(self.invoke(host=self.authorize, code=1)["items"], [])
        self.assertEqual(self.calls, [])

    def test_revocation_during_final_workspace_recovery_discards_the_page(self):
        self.prepare()
        for mode in ("topology", "text"):
            with self.subTest(mode=mode):
                self.calls.clear()
                revoked = []
                recover = Workspace.recover

                def observe(workspace, *args, **kwargs):
                    if self.calls and workspace is self.calls[0][0]:
                        revoked.append(True)
                    return recover(workspace, *args, **kwargs)

                def authorize(*args):
                    grant = self.authorize(*args)
                    return None if revoked else grant

                with patch.object(Workspace, "recover", observe):
                    result = self.invoke("--format", mode, host=authorize, code=1)
                self.assertEqual(revoked, [True])
                self.assertEqual((result["status"], result["cut"]), ("HOLD", None))
                self.assertFalse(result.get("items"))
                self.assertNotIn("3300", result.get("text", ""))

    def test_anchor_changed_by_final_grant_withholds_the_page(self):
        self.prepare()

        def move(*args):
            grant = self.authorize(*args)
            if len(self.calls) == 2:
                self.service.origin_path.write_text("0" * 64, encoding="ascii")
            return grant

        result = self.invoke(host=move, code=1)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual((result["status"], result["items"], result["cut"]), ("HOLD", [], None))

    def test_nonpassing_results_are_not_successful_reads(self):
        for upper, missing, verdict in ((3120, False, "FAIL"), (3120, True, "FAIL"), (31250, True, "UNKNOWN")):
            self.prepare(upper, missing=missing)
            result = self.invoke(host=self.authorize, code=1)
            self.assertEqual(result["status"], verdict)
            self.assertEqual(bool(result["gaps"]), missing)
            for row in result["items"]:
                self.assertEqual(dict(row["fields"])["nominal_verdict"], verdict)
                self.assertEqual(dict(row["fields"])["scope"], "ideal_nominal_setpoint_only")
