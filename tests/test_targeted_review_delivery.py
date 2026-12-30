"""R5 synthetic tests for the reopen snapshot and post-verdict callback delivery."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from forgepcb.targeted_persistence import core, sync_handoff
from test_targeted_same_read_r5 import SameRead


class ReviewDeliveryTests(unittest.TestCase):
    def test_valid_final_disk_is_evaluated_before_hook_without_late_witnesses(self):
        f=SameRead()
        order=[]

        class MarkFinalDisk(dict):
            def items(self):
                order.append("final-disk-evaluated")
                return super().items()

        final=f.s.by("DISK_AFTER_REOPEN_CLOSE")
        final["payload"]=MarkFinalDisk(final["payload"])

        def reviewer(snapshot):
            self.assertTrue(order)
            self.assertTrue(all(step=="final-disk-evaluated" for step in order))
            order.append("callback")
            for marker in ("REOPEN_CLOSED","DISK_AFTER_REOPEN_CLOSE"):
                self.assertNotIn(marker,snapshot.phase_witnesses)
            return sync_handoff.review(snapshot,f.held)

        result=f.s.run(review_value=reviewer)
        self.assertEqual(order[-1],"callback")
        self.assertEqual(order.count("callback"),1)
        self.assertEqual(result["stages"]["second_close"]["status"],"PASS")
        self.assertEqual(result["product_value_sync_review"]["status"],"BLOCKED")

    def test_bad_close_is_decided_before_callback_even_if_inputs_then_change(self):
        f=SameRead()
        order=[]
        closed=f.s.by("REOPEN_CLOSED")

        class MarkBadClose(dict):
            def __eq__(self,other):
                order.append("bad-close-evaluated")
                return super().__eq__(other)

        closed["payload"]=MarkBadClose(closed["payload"],status="not-closed")

        def reviewer(snapshot):
            self.assertEqual(order,["bad-close-evaluated"])
            order.append("callback")
            closed["payload"]["status"]="closed"
            self.assertNotIn("REOPEN_CLOSED",snapshot.phase_witnesses)
            return sync_handoff.review(snapshot,f.held)

        result=f.s.run(review_value=reviewer)
        self.assertEqual(order,["bad-close-evaluated","callback"])
        self.assertEqual(result["stages"]["reopen"]["status"],"PASS")
        self.assertEqual(result["first_issue"],
                         {"stage":"second_close","reason":"SECOND_CLOSE_NOT_NORMAL_OR_WRONG_SESSION"})
        self.assertEqual(result["product_value_sync_review"]["status"],"BLOCKED")
        self.assertTrue(result["no_product_or_hardware_release"])

    def test_reopen_snapshot_detaches_metadata_before_close_without_rereading_bytes(self):
        f=SameRead()
        cut=f.s.by("AFTER")["payload"]["files"]
        entry=f.held.after_pin.entry
        mtime=cut[entry]["mtime_ns"]
        closed=f.s.by("REOPEN_CLOSED")

        class ChangeSourceAfterSnapshot(dict):
            def __eq__(self,other):
                # Non-protected entry mtime is not a disk-content check.
                cut[entry]["mtime_ns"]=mtime+999
                return super().__eq__(other)
        closed["payload"]=ChangeSourceAfterSnapshot(closed["payload"])

        def reviewer(snapshot):
            self.assertEqual(cut[entry]["mtime_ns"],mtime+999)
            self.assertEqual(snapshot.closed_inventory[entry]["mtime_ns"],mtime)
            self.assertIs(snapshot.closed_archive[entry],f.s.closed[entry])
            for k,raw in snapshot.native.items():
                self.assertIs(raw,f.s.raw[k])
            return sync_handoff.review(snapshot,f.held)

        result=f.s.run(review_value=reviewer)
        self.assertEqual(result["stages"]["second_close"]["status"],"PASS")
        self.assertEqual(result["product_value_sync_review"]["status"],"BLOCKED")

    def test_unavailable_final_close_retains_the_independent_reopen_review(self):
        f=SameRead()
        with patch.object(sync_handoff,"review",wraps=sync_handoff.review) as called:
            r=f.s.run(withheld_events=("REOPEN_CLOSED",),review_value=lambda req: sync_handoff.review(req,f.held))
        self.assertEqual(r["first_issue"],{"stage":"second_close","reason":"MISSING_EVENT","event":"REOPEN_CLOSED"})
        self.assertEqual(r["product_value_sync_review"]["status"],"BLOCKED")
        called.assert_called_once()

    def test_sealing_reopen_snapshot_failure_does_not_deliver_unsealed_callback(self):
        f=SameRead()
        with patch.object(core,"ValueReviewRequest",side_effect=RuntimeError("synthetic private failure detail")), \
             patch.object(sync_handoff,"review") as called:
            result=f.s.run(review_value=lambda req:sync_handoff.review(req,f.held))
        self.assertEqual(result["stages"]["second_close"]["status"],"PASS")
        self.assertEqual(result["product_value_sync_review"],
                         {"status":"HOLD","reason":"VALUE_REVIEW_SNAPSHOT_FAILED","error_type":"RuntimeError"})
        called.assert_not_called()

    def test_unsealable_callback_response_cannot_alter_persistence(self):
        f=SameRead()
        class Unsealable:
            def __deepcopy__(self,memo):
                raise RuntimeError("synthetic private callback result")
        calls=[]
        def reviewer(_snapshot):
            calls.append(1)
            return {"status":"REFERENCE_ONLY","extra":Unsealable()}
        result=f.s.run(review_value=reviewer)
        self.assertEqual(calls,[1])
        self.assertEqual(result["stages"]["second_close"]["status"],"PASS")
        self.assertEqual(result["product_value_sync_review"],
                         {"status":"REJECT","reason":"VALUE_REVIEW_NOT_ADMITTED","error_type":"RuntimeError"})


if __name__=="__main__":
    unittest.main(verbosity=2)
