"""P02-03：合成独立签发、失效与零披露，无原生文件、私库或外部目标。"""
from dataclasses import asdict, replace
import unittest

from forgepcb.placement_review import Rect
from forgepcb.project import canonical
from forgepcb.task_context import Origin, RelationFact, Window, select
from forgepcb.task_context_original import Location, OriginalRequest

from test_task_context import access, approved_access, fixture, keys_for, prepared, source


class SelectionApprovalTests(unittest.TestCase):
    def setUp(self):
        capture, a, b, g = fixture()
        self.occupy = RelationFact("constraint/relevant", source("SYNTHETIC_PRIVATE_ORIGIN"),
                                   "SYNTHETIC_PRIVATE_LOCATOR", ("corridor/neck",),
                                   ("top",), Rect(34, 4, 36, 6))
        _, v, _ = prepared(capture)
        original = OriginalRequest(v, "private-artifact", "board", source("raw").sha256,
                                   Location("SYNTHETIC_PRIVATE_RAW", "board", 0, 1))
        self.capture = replace(capture, relations=(*capture.relations, self.occupy),
                               origins=(Origin(self.occupy.key, original),))
        self.task, self.v, self.stamp = prepared(
            self.capture, window=Window("board-top", ("top",), Rect(0, 1, 11, 10)))
        self.scope = access(self.v, self.task.selector,
                            keys_for(capture, a, b, g) | {self.occupy.key})
        self.auth = approved_access(self.task, self.capture, self.v, self.stamp, self.scope)

    def changed(self, row):
        return replace(self.capture, relations=(*self.capture.relations[:-1], row))

    def query(self, capture, grant, *, exact=None, pages=1, cursor=None, now=2):
        _, _, stamp = capture.prepare(self.v.mode)
        return select(self.task, capture=capture, current=self.v, expected_capture=exact or stamp,
                      access=grant, now=now, limit=pages, cursor=cursor)

    def fresh(self, capture, scope=None):
        return approved_access(self.task, capture, self.v, capture.prepare(self.v.mode)[2],
                               self.scope if scope is None else scope, issuance="rechecked")

    def assert_closed(self, value, reason):
        self.assertEqual(value, dict(status="DENIED", reason=reason, entries=[], writes=0,
                                     write_authorized=False))
        self.assertNotIn("SYNTHETIC_PRIVATE", canonical(value))

    def test_geometry_relation_origin_and_gap_revisions_require_new_issuance(self):
        initial = self.query(self.capture, self.auth)
        self.assertEqual(initial["status"], "CONTEXT")
        self.assertTrue(initial["next_cursor"])
        different_origin = replace(self.capture, origins=(replace(
            self.capture.origins[0], request=replace(self.capture.origins[0].request,
                                                     location=Location("synthetic-other", "board", 2, 3))),))
        for label, candidate in (
                ("geometry", self.changed(replace(self.occupy, bounds=Rect(30, 1, 39, 7)))),
                ("relation", self.changed(replace(self.occupy, depends_on=()))),
                ("origin", different_origin),
                ("source", self.changed(replace(self.occupy, source=source("synthetic-other-source")))),
                ("coverage", self.changed(replace(self.occupy, depends_on=None)))):
            with self.subTest(label=label):
                self.assertEqual(candidate.prepare("run")[1], self.v)
                self.assert_closed(self.query(candidate, self.auth), "selection_authorization_stale")
                self.assert_closed(self.query(candidate, self.auth, exact=self.stamp), "capture_binding")
                renewed = self.fresh(candidate)
                current = self.query(candidate, renewed, pages=50)
                self.assertIn(current["status"], {"CONTEXT", "UNKNOWN"})
                self.assertEqual(current["writes"], 0)
                self.assert_closed(self.query(candidate, renewed, cursor=initial["next_cursor"]),
                                   "cursor_binding")
                forged = replace(self.auth, approval=renewed.approval)
                self.assert_closed(self.query(candidate, forged), "selection_authorization_binding")

    def test_no_authority_half_binding_revocation_expiry_and_reordering(self):
        for incomplete in (self.scope, replace(self.auth, approval=None),
                           replace(self.auth, authorization_sha256=None)):
            result = self.query(self.capture, incomplete)
            self.assertTrue(result["reason"].startswith("selection_authorization_"))
            self.assert_closed(result, result["reason"])
        self.assert_closed(self.query(self.capture, replace(self.auth, withdrawn=True)), "inactive_read_grant")
        revoked = replace(self.auth.approval, withdrawn=True)
        self.assert_closed(self.query(self.capture, replace(self.auth, approval=revoked,
                                                           authorization_sha256=revoked.fingerprint)),
                           "selection_authorization_inactive")
        mark = replace(self.auth.approval, expires=3)
        short = replace(self.auth, approval=mark, authorization_sha256=mark.fingerprint)
        self.assertEqual(self.query(self.capture, short, now=2)["status"], "CONTEXT")
        self.assert_closed(self.query(self.capture, short, now=3), "selection_authorization_inactive")
        for field in ("objects", "facts"):
            cut = tuple(key for key in getattr(self.auth.grant, field) if key != self.occupy.key)
            half = replace(self.auth, grant=replace(self.auth.grant, **{field: cut}))
            self.assert_closed(self.query(self.capture, half), "selection_authorization_scope")
        reissued = self.fresh(self.capture)
        old_cursor = self.query(self.capture, self.auth)["next_cursor"]
        self.assert_closed(self.query(self.capture, reissued, cursor=old_cursor), "cursor_binding")

    def test_old_approval_survives_unrelated_noise_order_and_page_size(self):
        outside = replace(self.occupy, key="constraint/outside", depends_on=("corridor/unrelated",))
        inactive = replace(self.occupy, key="constraint/inactive", mode="sleep")
        noisy = replace(self.capture, relations=(*tuple(reversed(self.capture.relations)), outside, inactive),
                        routes=tuple(reversed(self.capture.routes)))
        first = self.query(self.capture, self.auth)
        wanted = self.query(self.capture, self.auth, pages=50)
        self.assertEqual(self.query(noisy, self.auth, pages=50), wanted)
        self.assertEqual(self.query(noisy, self.auth, pages=3)["dependency_digest"], first["dependency_digest"])
        reordered = replace(self.auth, grant=replace(self.auth.grant,
                            objects=self.auth.grant.objects[::-1], facts=self.auth.grant.facts[::-1]))
        self.assertEqual(self.query(noisy, reordered, cursor=first["next_cursor"])["status"], "CONTEXT")
        self.assertNotIn("constraint/inactive", canonical(wanted))
        self.assertNotIn("constraint/outside", canonical(wanted))

    def test_same_anonymous_gap_is_not_same_private_selection(self):
        scope = replace(self.scope, grant=replace(self.scope.grant,
                        facts=tuple(k for k in self.scope.grant.facts if k != self.occupy.key)))
        approval = self.fresh(self.capture, scope)
        old = self.query(self.capture, approval, pages=50)
        self.assertEqual(old["counts"]["reasons"], {"read_scope_gap": 1})
        self.assertNotIn("SYNTHETIC_PRIVATE", canonical(old))
        other = self.changed(replace(self.occupy, source=source("OTHER_PRIVATE_SOURCE")))
        self.assert_closed(self.query(other, approval), "selection_authorization_stale")
        accepted = self.query(other, self.fresh(other, scope), pages=50)
        self.assertEqual(accepted, old)
        self.assertNotIn("OTHER_PRIVATE_SOURCE", canonical(accepted))

    def test_approved_output_is_read_only_not_original_authority(self):
        result = self.query(self.capture, self.auth, pages=50)
        selected = next(row for row in result["entries"] if row["object_id"] == self.occupy.key)
        self.assertEqual(selected["source"], asdict(self.occupy.source))
        self.assertEqual(selected["original"]["location"]["key"], "SYNTHETIC_PRIVATE_RAW")
        self.assertEqual(result["writes"], 0)
        self.assertFalse(result["write_authorized"])
