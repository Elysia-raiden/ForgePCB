"""Portable synthetic from_capture checks; no editor, paths, or real capture needed."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest

from forgepcb.live_page_sample import ReadScope, from_capture


def dump(doc):
    return json.dumps(doc,ensure_ascii=False,separators=(",",":")).encode("utf-8")


def pair():
    ctx=ReadScope("sid","project","schematic","page","independent-tab","item")
    text="A🙂"
    head=dump({"type":"DOCHEAD"}).decode()+"||"+dump({"docType":"SCH_PAGE","uuid":ctx.page}).decode()+"|"
    line=dump({"type":"TEXT","id":ctx.target}).decode()+"||"+dump({"value":text}).decode()+"|"
    source=f"{head}\n{line}\n"
    focus={"fields":{"documentType":1,"uuid":ctx.page,"parentProjectUuid":ctx.project,"tabId":ctx.tab}}
    doc={"ok":True,"value":{"captureId":"context-nonce","project":{"fields":{"uuid":ctx.project}},
         "page":{"fields":{"uuid":ctx.page,"parentSchematicUuid":ctx.schematic}},
         "object":{"type":"Text","id":ctx.target,"content":text},"activeBefore":focus,"activeAfter":deepcopy(focus),
         "documentSource":{"status":"complete","api":"SYS_FileManager.getDocumentSource","source":source,
                           "utf8Bytes":len(source.encode("utf-8"))}}}
    return ctx,doc


class FromCaptureTests(unittest.TestCase):
    def setUp(self): self.ctx,self.doc=pair()

    def read(self,doc=None,session=None,capture="context-nonce"):
        return from_capture(dump(self.doc if doc is None else doc),expected=self.ctx,
                            session=self.ctx.session if session is None else session,capture_id=capture)

    def test_utf8_size_and_digest_are_source_bytes(self):
        s=self.doc["value"]["documentSource"]["source"]
        self.assertNotEqual(len(s),len(s.encode("utf-8")))
        result=self.read()
        self.assertEqual((result.page,result.target),(self.ctx.page,self.ctx.target))
        self.assertEqual(result.capture_digest,sha256(s.encode("utf-8")).hexdigest())

    def test_before_and_after_each_require_correct_focus_and_doc_type(self):
        for arm in ("activeBefore","activeAfter"):
            for field,wrong in (("tabId","other-tab"),("uuid","wrong-page"),("parentProjectUuid","other-project"),
                                ("documentType",True),("documentType",2)):
                with self.subTest(arm=arm,field=field,wrong=wrong):
                    d=deepcopy(self.doc); d["value"][arm]["fields"][field]=wrong
                    with self.assertRaisesRegex(ValueError,"focus mismatch"): self.read(d)

    def test_identity_and_external_nonce_and_sid(self):
        for section,key in (("project","uuid"),("page","uuid"),("page","parentSchematicUuid")):
            d=deepcopy(self.doc); d["value"][section]["fields"][key]="alien"
            with self.assertRaisesRegex(ValueError,"capture identity mismatch"): self.read(d)
        with self.assertRaisesRegex(ValueError,"capture identity mismatch"): self.read(capture="next-nonce")
        with self.assertRaisesRegex(ValueError,"invalid capture scope"): self.read(session="another-sid")

    def test_wrong_declared_counts_or_incomplete_technique_fail(self):
        d=deepcopy(self.doc); source=d["value"]["documentSource"]
        source["utf8Bytes"]=len(source["source"])
        with self.assertRaisesRegex(ValueError,"source size mismatch"): self.read(d)
        source["utf8Bytes"]=False
        with self.assertRaisesRegex(ValueError,"incomplete source"): self.read(d)
        source["utf8Bytes"]=len(source["source"].encode("utf-8"))
        source["status"]="carrier_budget_exceeded"
        with self.assertRaisesRegex(ValueError,"incomplete source"): self.read(d)

    def test_object_claim_must_match_source_text(self):
        d=deepcopy(self.doc); d["value"]["object"]["content"]="other"
        with self.assertRaisesRegex(ValueError,"text mismatch"): self.read(d)

    def test_duplicate_capture_key_is_not_json_last_wins(self):
        blob=dump(self.doc).replace(b'"captureId":"context-nonce"',b'"captureId":"old","captureId":"context-nonce"')
        with self.assertRaises(ValueError):
            from_capture(blob,expected=self.ctx,session=self.ctx.session,capture_id="context-nonce")
