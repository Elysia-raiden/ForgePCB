"""In-memory literal export inputs; do not import CLI-bearing public tests."""
from collections import Counter, defaultdict
import json
import unittest
from forgepcb import nets


def parts(rows):
    components = {}
    for uid, ref, pins in rows:
        components[uid] = {"props":{"Unique ID":uid,"Designator":ref},
                           "pinInfoMap":{key:{"number":key,"net":net} for key,net in pins.items()}}
    side={"version":"2.0.0","projectId":"A193-public-synthetic","components":components}
    raw={"ok":True,"value":{"sch":side,"pcb":side}}
    content=json.dumps(raw,ensure_ascii=False,separators=(",",":")).encode()
    sch,pcb,evidence=nets.decode(content)
    assert evidence is None and sch==pcb
    return sch,content


def two(first="A",second="B"):
    return [("X","U1",{"01":first,"1":second}),("Y","R1",{"01":first,"1":second})]


def examples():
    a=two()
    four_ba=[("pin",[r,p,l,n]) for r in ("R1","U1") for p,l,n in (("01","A","B"),("1","B","A"))]
    four_bc=[("pin",[r,p,l,n]) for r in ("R1","U1") for p,l,n in (("01","A","B"),("1","B","C"))]
    yield "swap",a,two("B","A"),four_ba
    yield "chain",a,two("B","C"),four_bc
    yield "pure",a,two("C","B"),[("net_rename",["A","C"])]
    yield "independent",a,two("C","D"),[("net_rename",["A","C"]),("net_rename",["B","D"])]
    yield "three-ring",[(u,r,{"01":"A","1":"B","2":"C"}) for u,r,_ in a],[(u,r,{"01":"B","1":"C","2":"A"}) for u,r,_ in a],[('pin',[r,p,l,n]) for r in ('R1','U1') for p,l,n in (('01','A','B'),('1','B','C'),('2','C','A'))]
    yield "mixed",a+[("Z","C1",{"1":"D"})],two("B","A")+[("Z","C1",{"1":"E"})],[("net_rename",["D","E"])]+four_ba
    single=[("X","U1",{"01":"A","1":"K"}),("Y","R1",{"01":"B","1":"B"})]
    yield "old-name-reused-split",single,[("X","U1",{"01":"C","1":"K"}),("Y","R1",{"01":"A","1":"D"})],[('pin',['R1','01','B','A']),('pin',['R1','1','B','D']),('pin',['U1','01','A','C'])]
    yield "old-name-reused-deletion",single,[("X","U1",{"01":"C","1":"K"}),("Y","R1",{"01":"A"})],[('pin',['R1','01','B','A']),('pin',['R1','1','B',None]),('pin',['U1','01','A','C'])]
    yield "unchanged",a,a,[]
    yield "current-ref",a,[("X","U9",{"01":"B","1":"A"}),("Y","R1",{"01":"B","1":"A"})],four_ba[:2]+[("ref_rename",["U1","U9"])]+[("pin",["U9",p,l,n]) for p,l,n in (("01","A","B"),("1","B","A"))]


def expected_report(a,b,expected,limit):
    counts=Counter(k for k,_ in expected)
    sample=defaultdict(list)
    for kind,detail in expected:
        if len(sample[kind])<limit:
            sample[kind].append(detail)
    return {"before":nets.stats(a),"after":nets.stats(b),"counts":dict(counts),"sample":dict(sample),"omitted":sum(max(0,n-limit) for n in counts.values())}


class CompetingLabels(unittest.TestCase):
    def test_frozen_cases_all_fields_and_limits(self):
        for name,left,right,expected in examples():
            a,_=parts(left);b,_=parts(right)
            for limit in (0,1,5):
                with self.subTest(case=name,limit=limit):
                    self.assertEqual(list(nets.changes(a,b)),expected)
                    report=expected_report(a,b,expected,limit)
                    self.assertEqual(nets.compare(a,b,limit),report)
                    check=report|{"connectivity":"FAIL" if expected else "PASS","properties":"MATCH"}
                    self.assertEqual(nets.check(a,b,limit),check)

    def test_old_nonrename_semantics(self):
        left=[("X","U1",{"01":"","1":"A"}),("Y","R1",{"1":"B"})]
        right=[("X","U1",{"01":"N","1":"A"}),("Z","C1",{"1":"B"})]
        a,_=parts(left);b,_=parts(right)
        self.assertEqual(list(nets.changes(a,b)),[("removed","R1"),("added","C1"),("pin",["U1","01","","N"])])
        b["X"].attrs["Add into BOM"]=True
        a["X"].attrs["Add into BOM"]=1
        self.assertEqual(nets.check(a,b)["properties"],"REVIEW")
