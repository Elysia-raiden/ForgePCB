"""Reject unsupported PCB document-head collaboration state, not metadata."""
import json
from pathlib import Path
import tempfile
import unittest
from forgepcb import board,routing
from test_routes import row,document,track,rule

VALUES=(True,False,None,0,'',[],{})


def header(client='b',uid='abc',doc_type='PCB',flags=None,metadata=None):
    body={'docType':doc_type,'uuid':uid,'client':client}
    if metadata:body.update(metadata)
    line=row(None,'DOCHEAD',body)
    if flags:
        left,tail=line.split('||',1);head=json.loads(left);head.update(flags)
        line=json.dumps(head)+'||'+tail
    return line


def stack():
    text=document('a')
    for z,(layer,role) in enumerate(((1,'TOP'),(16,'SIGNAL'),(15,'SIGNAL'),(2,'BOTTOM'))):
        text+=row(json.dumps(['LAYER',layer]),'LAYER',{'layerType':role,'use':True})
        text+=row(json.dumps(['LAYER_PHYS',layer]),'LAYER_PHYS',{'zIndex':z})
    return text


def old():
    return stack()+row('a','LINE',track('A',5))


def high():
    return row('a','LINE',track('A',12),2)


SPEC={'version':1,'layers':4,'rules':[rule(min='9mil')]}


class DocheadState(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'synthetic.epcb2';self.rules=Path(tmp.name)/'rules.json'
        self.rules.write_text(json.dumps(SPEC),encoding='utf-8')

    def write(self,text):
        self.path.write_text(text,encoding='utf-8');return self.path

    def checks(self,text,limit=5):
        self.write(text)
        left=routing.audit(board.load(self.path),SPEC,limit)
        self.assertEqual(routing.check(self.path,self.rules,limit),left)
        return left

    def reject(self,text,line):
        for entry in ('records','load','check'):
            self.write(text)
            with self.subTest(entry=entry),self.assertRaisesRegex(ValueError,f'^第 {line} 行涉及不支持的协同或文档删除状态$'):
                if entry=='records':list(board.records(self.path))
                elif entry=='load':board.load(self.path)
                else:routing.check(self.path,self.rules,5)

    def test_dochead_key_presence_first_followup_and_empty_tail(self):
        for key in ('pend','revoke'):
            for index,value in enumerate(VALUES):
                marked=header(flags={key:value})
                for position in ('first','followup','empty-tail'):
                    text=(marked+''.join(stack().splitlines(keepends=True)[1:])+high() if position=='first'
                          else old()+marked+(high() if position=='followup' else '\n'))
                    with self.subTest(key=key,value=index,position=position):
                        self.reject(text,1 if position=='first' else 11)

    def test_both_keys_present_rejected_not_interpreted(self):
        self.reject(old()+header(flags={'pend':False,'revoke':None})+high(),11)

    def test_no_flag_restores_real_new_winner_and_original_failure(self):
        self.assertEqual(self.checks(old())['status'],'FAIL')
        text=old()+header()+high()
        self.assertEqual(self.checks(text)['status'],'PASS')
        self.assertEqual([(t.key,t.line,t.width_nm) for t in board.load(self.path).traces],[('a',12,304800)])
        for limit in (0,1,5):self.assertEqual(self.checks(text,limit)['status'],'PASS')

    def test_metadata_flags_and_nonpcb_isolation_are_not_head_state(self):
        text=old()+header(metadata={'pend':True,'revoke':False})+high()
        self.assertEqual(self.checks(text)['status'],'PASS')
        foreign=header(uid='other',doc_type='SCH',flags={'pend':True,'revoke':False})
        ignored=row('a','LINE',track('A',99),99)
        left,tail=ignored.split('||',1);head=json.loads(left);head['revoke']=True
        text=old()+foreign+json.dumps(head)+'||'+tail+header()+high()
        self.assertEqual(self.checks(text)['status'],'PASS')
        self.assertEqual(board.load(self.path).traces[0].line,14)

    def test_dochead_validation_precedence_before_flags(self):
        cases=[
            (dict(doc_type=None),'docType 缺少有效字符串'),
            (dict(uid=''),'uuid 缺少有效字符串'),
            (dict(client=None),'client 缺少有效字符串'),
            (dict(uid='other',client=None),'不支持多个 PCB 文档')]
        for args,message in cases:
            with self.subTest(args=args),self.assertRaisesRegex(ValueError,'^'+message+'$'):
                list(board.records(self.write(old()+header(flags={'pend':True},**args)+high())))
        for missing in ('uuid','client'):
            h=header(flags={'revoke':True});left,tail=h.split('||',1);body=json.loads(tail[:-2]);del body[missing]
            text=old()+left+'||'+json.dumps(body)+'|\n'+high()
            with self.subTest(missing=missing),self.assertRaises(KeyError) as raised:list(board.records(self.write(text)))
            self.assertEqual(raised.exception.args,(missing,))

    def test_existing_ordinary_and_earlier_errors_keep_actual_lines(self):
        marked=high();left,tail=marked.split('||',1);head=json.loads(left);head['pend']=False
        self.reject(old()+header()+json.dumps(head)+'||'+tail,12)
        text=stack()+row('a','LINE',track('A',5))[:-2]+'\n'+header(flags={'pend':True})
        with self.assertRaisesRegex(ValueError,'^第 10 行记录不完整$'):list(board.records(self.write(text)))
        text=old()+row('a','LINE',track('A',6))+header(flags={'revoke':True})
        with self.assertRaisesRegex(ValueError,'^第 11 行相同版本内容冲突$'):list(board.records(self.write(text)))
