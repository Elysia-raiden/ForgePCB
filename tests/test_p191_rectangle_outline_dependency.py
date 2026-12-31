"""P191: preserve an explicitly refused outline and the independent copper dependency."""
import unittest
from unittest.mock import patch
from forgepcb import native_file_consumers as consumers, native_file_pads as pads

class RectangleOutlineDependencyTests(unittest.TestCase):
    def reject(self, blocker, response, *, outline=( "board_outline/source.json", b"held")):
        with patch.object(consumers, "_retained_outline", return_value=(None,blocker)), patch.object(
                pads,"inspect",return_value=response) as inspect:
            got=consumers.project_embedded_pads(object(),raw=b"evidence",outline=outline,
                         compare=tuple(response.get("comparisons",{})))
            self.assertIs(got,response)
            self.assertIsNone(inspect.call_args.kwargs["outline"])
            return got

    def issue(self, code, **extra):
        return dict(state="UNVERIFIED", code=code, **extra)

    def test_rejected_known_scope_only_removes_derived_missing_in_both_domains(self):
        blocker=self.issue("board_outline_evidence_scope_unverified",input="evidence")
        missing=self.issue("INDEPENDENT_OUTLINE_MISSING",scope="board_frame")
        dependency=self.issue("BOUND_BOARD_FRAME_REQUIRED",location={"path":"saved.epcb2","line":1,"object_id":"board"})
        local=self.issue("PAD_NET_COVERAGE",scope="assignments",location={"path":"saved.epcb2","line":18})
        data=dict(comparisons={"board_frame":dict(state="UNVERIFIED",issues=[missing]),
                              "rectangular_copper":dict(state="UNVERIFIED",issues=[missing,dependency,local],coverage={"checked":0})})
        got=self.reject(blocker,data)["comparisons"]
        self.assertEqual(got["board_frame"]["issues"],(blocker,))
        self.assertEqual(got["rectangular_copper"]["issues"],(blocker,dict(dependency,frame_cause=blocker["code"]),local))
        self.assertEqual(got["rectangular_copper"]["coverage"],{"checked":0})
        self.assertNotIn("frame_cause",dependency)

    def test_actual_binding_failure_is_the_distinct_cause(self):
        blocker=self.issue("independent_board_outline_binding_required", input="board_outline",file="board_outline/source.json")
        missing=self.issue("INDEPENDENT_OUTLINE_MISSING",scope="board_frame")
        dep=self.issue("BOUND_BOARD_FRAME_REQUIRED",location={"line":2,"path":"x.epcb2"})
        result=dict(comparisons={"rectangular_copper":dict(state="UNVERIFIED",issues=[missing,dep])})
        self.assertEqual(self.reject(blocker,result)["comparisons"]["rectangular_copper"]["issues"],
                         (blocker,dict(dep,frame_cause=blocker["code"])))

    def test_existing_cause_and_other_scope_never_erased_or_rewritten(self):
        blocker=self.issue("board_outline_evidence_scope_unverified",input="evidence")
        dep=self.issue("BOUND_BOARD_FRAME_REQUIRED",frame_cause="BOARD_OUTLINE_DIMENSIONS_MISMATCH",
                       location={"path":"board.epcb2","line":8})
        other=self.issue("INDEPENDENT_OUTLINE_MISSING",scope="other_role")
        hard=dict(state="MISMATCH",code="BOARD_OUTLINE_DIMENSIONS_MISMATCH")
        data=dict(comparisons={"rectangular_copper":dict(state="UNVERIFIED",issues=[dep,other]),
                               "board_frame":dict(state="MISMATCH",issues=[hard])})
        got=self.reject(blocker,data)["comparisons"]
        self.assertEqual(got["rectangular_copper"]["issues"],(blocker,dep,other))
        self.assertEqual(got["board_frame"]["issues"],[hard])

    def test_true_absence_and_unselected_keep_exact_original(self):
        missing=self.issue("INDEPENDENT_OUTLINE_MISSING",scope="board_frame")
        dep=self.issue("BOUND_BOARD_FRAME_REQUIRED",location={"path":"board.epcb2","line":1})
        old=dict(comparisons={"rectangular_copper":dict(state="UNVERIFIED",issues=[missing,dep])})
        got=self.reject(None,old,outline=None)
        self.assertEqual(got["comparisons"]["rectangular_copper"]["issues"],[missing,dep])
        result=dict(assignments=dict(state="OBSERVED",items=[]))
        self.assertEqual(self.reject(self.issue("board_outline_evidence_scope_unverified"),result),result)
