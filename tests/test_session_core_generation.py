import json
import unittest
from forgepcb.session_core import Authority, Cut
from forgepcb.live_page_sample import ReadScope


class Generation(unittest.TestCase):
    def test_generation(self):
        a = Authority()
        cut = Cut("client","session","project","page","target","epoch","revision")
        link = object()
        scope = ReadScope("session","project","sch","page","tab","target")
        def begin():
            return a.begin_baseline(link,cut,"operator",scope)
        def raw(n):
            focus = dict(fields=dict(documentType=1, uuid="page", parentProjectUuid="project", tabId="tab"))
            source = '{"type":"DOCHEAD"}||{"uuid":"page","docType":"SCH_PAGE"}|\n{"type":"TEXT","id":"target"}||{"value":"v"}'
            return json.dumps(dict(ok=True,value=dict(captureId=n,activeBefore=focus,activeAfter=focus,
                page=dict(fields=dict(uuid="page",parentSchematicUuid="sch")),project=dict(fields=dict(uuid="project")),
                object=dict(type="Text",id="target",content="v"),
                documentSource=dict(api="SYS_FileManager.getDocumentSource",status="complete",
                                    source=source,utf8Bytes=len(source))))).encode()
        self.assertIsNone(begin())
        a.advance(cut)
        old=begin()
        a.advance(cut)
        self.assertIsNone(a.finish_baseline(link,old,"session",raw(old)))
        current=begin()
        self.assertIsNone(a.finish_baseline(link,current,"session",raw(old)))
        self.assertIsNone(a.finish_baseline(link,current,"session",raw(current)))
        fresh=begin()
        grant, watcher=a.finish_baseline(link,fresh,"session",raw(fresh))
        self.assertIsNone(a.finish_baseline(link,fresh,"session",raw(fresh)))
        watcher.observe(None)
        self.assertFalse(a.revoke(grant))
