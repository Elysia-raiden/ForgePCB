import json
from pathlib import Path
import tempfile
import unittest
from forgepcb import board, routing
from test_routes import row, document, track, rule

class HeaderSeparator(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'synthetic.epcb2'
        self.rules=Path(self.tmp.name)/'rules.json'
        self.spec={'version':1,'layers':4,'rules':[rule(min='9mil')]}
        self.rules.write_text(json.dumps(self.spec),encoding='utf-8')
        self.stack=document('a')
        for z,(layer,role) in enumerate(((1,'TOP'),(16,'SIGNAL'),(15,'SIGNAL'),(2,'BOTTOM'))):
            self.stack+=row(json.dumps(['LAYER',layer]),'LAYER',{'layerType':role,'use':True})
            self.stack+=row(json.dumps(['LAYER_PHYS',layer]),'LAYER_PHYS',{'zIndex':z})
    def load(self,text):
        self.path.write_text(text,encoding='utf-8')
        return board.load(self.path)
    def escaped(self,line):
        # Test construction knows the literal encoded header; no production parser reused.
        head,kind,data,ticket=self.current
        return json.dumps({'type':kind,'ticket':ticket,'id':head},ensure_ascii=True).replace('|','\\u007c')+'||'+json.dumps(data)+'|\n'
    def test_equivalent_spellings_and_reports(self):
        for key in ('A||B','A||||B','A"||B','A\\||B','A\\"||B','中文||管',' A||B '):
            data=track('N||M',5);self.current=(key,'LINE',data,1)
            literal=row(key,'LINE',data);escaped=self.escaped(literal)
            a=self.load(self.stack+literal)
            self.assertEqual((a.traces[0].key,a.traces[0].line,a.traces[0].width_nm),(key,10,127000))
            first=routing.check(self.path,self.rules,5)
            b=self.load(self.stack+escaped)
            self.assertEqual(a,b);self.assertEqual(routing.audit(b,self.spec,5),first)
            self.assertEqual(first['status'],'FAIL');self.assertEqual(first['violations'],{'too_narrow':1})
    def test_same_identity_ticket_conflict_and_tombstone(self):
        low=row('A||B','LINE',track('N||M',5))
        self.current=('A||B','LINE',track('N||M',12),2)
        high=self.escaped('')
        a=self.load(self.stack+low+high)
        self.assertEqual([(x.key,x.line,x.width_nm) for x in a.traces],[('A||B',11,304800)])
        self.assertEqual(routing.audit(a,self.spec)['status'],'PASS')
        self.current=('A||B','LINE',track('N||M',5),1)
        self.assertEqual(len(self.load(self.stack+low+self.escaped('')).traces),1)
        with self.assertRaisesRegex(ValueError,'第 11 行相同版本内容冲突'):
            self.load(self.stack+low+row('A||B','LINE',track('N||M',12)))
        text=self.stack+low+row('other','LINE',track('OK',12))+row('A||B','LINE',None,3)
        self.assertEqual([x.key for x in self.load(text).traces],['other'])
    def test_raw_body_equivalence_still_conflicts(self):
        x=row('A||B','LINE',track('N||M',5))
        with self.assertRaisesRegex(ValueError,'相同版本内容冲突'):
            self.load(self.stack+x+x.replace('"width": 5','"width":5'))
    def test_payload_and_eof(self):
        x=row('A||B','LINE',track('N||M',5))
        self.assertEqual(self.load(self.stack+x),self.load(self.stack+x[:-2]))
        with self.assertRaises(ValueError):self.load(self.stack+x[:-3])
        with self.assertRaises(ValueError):self.load(self.stack+x.replace('||{"layerId"','||||{"layerId"'))
    def test_bad_headers_and_duplicate_keys(self):
        for text in ('{"type":"LINE","id":"A||B"|{}|\n','{"type":"LINE","id":"A||B}\n',
                     '{"type":"LINE","type":"LINE","id":"A||B","ticket":1}||{}|\n',
                     '{"type":"LINE","id":"A||B","ticket":1} {}|\n'):
            with self.subTest(text=text),self.assertRaises(ValueError):self.load(self.stack+text)
    def test_ordinary_state_and_first_separator(self):
        for name in ('pend','revoke'):
            x=row('A||B','LINE',track('N||M',5)).replace('"ticket": 1','"ticket": 1, "'+name+'": false')
            with self.assertRaisesRegex(ValueError,'第 10 行涉及不支持'):self.load(self.stack+x)
        x=row('A||B','LINE',track('N||M',5))
        with self.assertRaises(ValueError):self.load(self.stack+x.rstrip('\n')+'||{}|\n')
