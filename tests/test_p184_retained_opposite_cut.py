"""A new isolated proof: unknown side never inherits opposite-cut protection."""
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb import board, native_file_residual_intent as intent
import a28_residual_fixture as fx
import test_pcb_preflight as raw

FIELDS=("uid","pin","owner_id","local_pad_id","pcb_pad_net","purpose")
ROSTER=(
    ("uid-01","01","local:uid-01","e6","GND","OTHER"),
    ("uid-1","1","local:uid-1","e6","GND","PROTECTED"),
    ("uid-1","007","local:uid-1","e8","B","RESERVED"),
    ("uid-b","01","local:uid-b","e6","B","TESTPOINT"),
    ("uid-b","1","local:uid-b","e8","A","ACTIVE"),
    ("uid-b","2","local:uid-b","e9","GND","OTHER"),
    ("uid-d","1","local:uid-d","e6","A","ACTIVE"),
    ("uid-d","02","local:uid-d","e8","A","ACTIVE"),
)
TARGET=board.normalized(json.dumps(["PAD_NET","local:uid-1","007","e8"]))
OTHER=board.normalized(json.dumps(["PAD_NET","local:uid-b","01","e6"]))

class P184OppositeCutTests(unittest.TestCase):
    def test_real_independent_saved_cuts(self):
        scene=fx.ResidualFixture(self)
        for arm in ("missing-current","missing-parent","unknown-lock","new-uid","unbound-opposite","not-retained","hard-other"):
            with self.subTest(arm=arm):
                a=scene.make(arm+"-old",retired=False,middle=True)
                b=scene.make(arm+"-new",retired=False,middle=True,metadata_revision=True,library_first=False)
                missing=a if arm=="missing-parent" else b
                known=b if missing is a else a
                raw.edit(missing.files.pcb,"PCB",fx.PCB,lambda rows: rows.__setitem__(slice(None),[
                    (h,v) for h,v in rows if h.get("id") is None or board.normalized(h["id"])!=TARGET]))
                if arm=="unknown-lock":
                    raw.edit(known.files.pcb,"PCB",fx.PCB,lambda rows: next(v for h,v in rows
                        if h.get("id")=="local:uid-1").pop("locked"))
                if arm=="new-uid":
                    raw.edit(missing.files.pcb,"PCB",fx.PCB,lambda rows: next(v for h,v in rows
                        if h.get("id")=="local:uid-1:saved-id").update(value="p184-new-uid"))
                if arm=="unbound-opposite":
                    raw.edit(known.files.pcb,"PCB",fx.PCB,lambda rows: rows.__setitem__(slice(None),[
                        (h,v) for h,v in rows if h.get("id") is None or board.normalized(h["id"])!=OTHER]))
                p=scene.repin(a.root,a.files,arm+"-old").capture()
                c=scene.repin(b.root,b.files,arm+"-new").capture()
                def roster():
                    return [dict(zip(FIELDS,r,strict=True),reason="independent material purpose") for r in ROSTER]
                parent,current=roster(),roster()
                if arm=="new-uid":
                    for row in current[1:3]: row["uid"]="p184-new-uid"
                if arm=="not-retained": parent[2]["purpose"]="ACTIVE"
                if arm=="hard-other": current[3]["pcb_pad_net"]="GND"
                decl=dict(format=intent.INTENT_FORMAT,scope=intent.SCOPE,source_id="p184-independent-test",
                    project_id=fx.PROJECT,mode=fx.MODE,variant=fx.VARIANT,parent_revision=p.matched_identity.revision,
                    parent_fingerprint=p.observed_fingerprint,current_revision=c.matched_identity.revision,
                    current_fingerprint=c.observed_fingerprint,parent=dict(pcb_document_id=fx.PCB,terminals=parent),
                    current=dict(pcb_document_id=fx.PCB,terminals=current),retirements=[])
                payload=json.dumps(decl).encode()
                held=intent.PinnedResidualIntent(decl["source_id"],"held/p184-role.json",payload,sha256(payload).hexdigest(),
                    fx.PROJECT,fx.MODE,fx.VARIANT,p.matched_identity.revision,p.observed_fingerprint,
                    c.matched_identity.revision,c.observed_fingerprint)
                bound,report=intent.read_terminal_change(p,c,supplied=held)
                self.assertIsNone(bound)
                self.assertEqual(report["state"],"MISMATCH" if arm=="hard-other" else "UNVERIFIED")
                side="parent" if arm=="missing-parent" else "current"
                issue,=[i for i in report["issues"] if i["cut"]==side and
                    i["code"]=="RESIDUAL_TERMINAL_DECLARED_PRESENCE_UNVERIFIED" and i["related"]["pin"]=="007"]
                self.assertIsNone(issue["line"])
                self.assertEqual(report["changes"],())
                if arm in ("missing-current","missing-parent","hard-other"):
                    witness=issue["related_locator"]
                    opposite=c if missing is a else p
                    self.assertEqual(witness["cut"],"current" if missing is a else "parent")
                    self.assertEqual(witness["revision"],opposite.matched_identity.revision)
                    self.assertEqual(witness["native_fingerprint"],opposite.observed_fingerprint)
                    self.assertEqual(witness["purpose"],"RESERVED")
                    self.assertIs(witness["locked"],False)
                    self.assertEqual(witness["identity"],issue["related"])
                    self.assertEqual(witness["location"]["line"],raw.location(known.files.pcb,fx.PCB,TARGET))
                    self.assertEqual(witness["location"]["object_id"],TARGET)
                    self.assertEqual(witness["expected_location"]["json_pointer"],"/"+witness["cut"]+"/terminals/2")
                else:
                    self.assertNotIn("related_locator",issue)
                if arm=="hard-other":
                    self.assertIn("RESIDUAL_TERMINAL_NET_MEMBERSHIP_MISMATCH",[i["code"] for i in report["issues"]])
