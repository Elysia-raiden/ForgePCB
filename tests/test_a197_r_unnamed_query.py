"""Unbound in-memory netlists; no disk cache, project operations or CLI."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch
from forgepcb import index, nets


def raw(rows):
    components={str(i):{"props":{"Unique ID":uid,"Designator":ref},"pinInfoMap":{pin:{"number":pin,"net":name} for pin,name in pins.items()}} for i,(uid,ref,pins) in enumerate(rows)}
    side={"version":"2.0.0","projectId":"test","components":components}
    return {"ok":True,"value":{"sch":deepcopy(side),"pcb":deepcopy(side)}}


def content(rows):
    return json.dumps(raw(rows),ensure_ascii=False,separators=(",",":")).encode()


def cases():
    return {
        "single":[("X","U1",{"01":""})],
        "all":[("X","U1",{"01":"","1":""}),("Y","R1",{"01":"","1":""})],
        "mixed":[("X","U1",{"01":"","1":"GND"}),("Y","R1",{"01":"","1":"GND"})],
        "literal":[("X","U1",{"01":" ","1":"0","2":"GND ","3":"中文","NC":""}),("Y","R1",{"01":" ","1":"0","2":"GND ","3":"中文","NC":""})]}


def inspect(data,name,offset=0,limit=5):
    return index.inspect(data,name,offset,limit,root=None,cache=None)


class UnnamedQuery(unittest.TestCase):
    def test_empty_query_never_creates_common_net_at_any_page(self):
        for label,rows in cases().items():
            data=content(rows)
            for offset in (0,1,5):
                for limit in (0,1,5):
                    with self.subTest(case=label,offset=offset,limit=limit),self.assertRaisesRegex(ValueError,"^未找到指定网络$"):
                        inspect(data,"",offset,limit)

    def test_named_exact_queries_and_pagination_remain(self):
        all_cases=cases()
        for label,name,pin in (("mixed","GND","1"),("literal"," ","01"),("literal","0","1"),("literal","GND ","2"),("literal","中文","3")):
            data=content(all_cases[label]);ends=[("R1",pin),("U1",pin)]
            for offset in (0,1,5):
                for limit in (0,1,5):
                    expected=dict(net=name,count=2,offset=offset,endpoints=ends[offset:offset+limit],connectivity="PASS",index="OFF",binding="UNBOUND")
                    with self.subTest(case=label,name=name,offset=offset,limit=limit):self.assertEqual(inspect(data,name,offset,limit),expected)
        for name in ("GND","gnd","GND  "):
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,"^未找到指定网络$"):inspect(content(all_cases['literal']),name)

    def test_invalid_input_precedes_unmatched_name(self):
        bad_project=raw(cases()['mixed']);bad_project['value']['pcb']['projectId']='other'
        duplicate=raw([('X','U1',{'01':''}),('X','R1',{'1':''})])
        bad_ok=raw(cases()['single']);bad_ok['ok']=False
        for doc,message in ((bad_project,'原理图与 PCB 不属于同一工程'),(duplicate,'器件身份重复'),(bad_ok,'原生网表导出未成功')):
            with self.subTest(message=message),self.assertRaisesRegex(ValueError,message):inspect(json.dumps(doc).encode(),'')
        with self.assertRaisesRegex(ValueError,'JSON 键重复'):inspect(b'{"ok":true,"ok":true}','')

    def test_guard_still_runs_after_decode_before_empty_result(self):
        with patch.object(index,'guard',side_effect=ValueError('guard-sentinel')) as guard:
            with self.assertRaisesRegex(ValueError,'^guard-sentinel$'):inspect(content(cases()['single']),'')
            guard.assert_called_once_with(None,None)
        with patch.object(index,'guard',side_effect=AssertionError('must not run')) as guard:
            with self.assertRaisesRegex(ValueError,'原生网表导出未成功'):inspect(b'{"ok":false}','')
            guard.assert_not_called()

    def test_schematic_membership_and_audit_remain_independent(self):
        doc=raw(cases()['mixed']);doc['value']['pcb']['components']['0']['pinInfoMap']['01']['net']='PCB-only'
        data=json.dumps(doc).encode()
        self.assertEqual(inspect(data,'GND'),dict(net='GND',count=2,offset=0,endpoints=[('R1','1'),('U1','1')],connectivity='FAIL',index='OFF',binding='UNBOUND'))
        with self.assertRaisesRegex(ValueError,'^未找到指定网络$'):inspect(data,'PCB-only')
        sch,pcb,_=nets.decode(data)
        self.assertEqual(nets.stats(sch),dict(parts=2,pins=4,unnamed=2,nets=1))
        self.assertNotIn('',nets.groups(sch).values())
