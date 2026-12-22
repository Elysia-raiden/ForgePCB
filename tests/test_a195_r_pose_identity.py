"""Read synthetic TSV/netlist bytes through the actual identity mapper."""
import json
from pathlib import Path
import tempfile
import unittest
from forgepcb import placement

HEADER="Designator\tMid X\tMid Y\tLayer\tRotation\n"


def source(rows):
    # Each row is (literal UID, current ref, x, y, side, angle).
    components={str(i):{"props":{"Unique ID":uid,"Designator":ref},"pinInfoMap":{"01":{"number":"01","net":"N"}}} for i,(uid,ref,*_) in enumerate(rows)}
    side={"projectId":"test","version":"2.0.0","components":components}
    nets=json.dumps({"ok":True,"value":{"sch":side,"pcb":side}},separators=(",",":"),ensure_ascii=False).encode()
    tsv=(HEADER+"".join("\t".join((ref,*pose))+"\n" for uid,ref,*pose in rows)).encode()
    return tsv,nets


def read(rows,by_uid=True):
    tsv,netlist=source(rows)
    with tempfile.TemporaryDirectory() as directory:
        p=Path(directory);(p/"positions.tsv").write_bytes(tsv);(p/"nets.json").write_bytes(netlist)
        return placement.read(p/"positions.tsv",p/"nets.json" if by_uid else None)


def pose(ref,x=1000000,y=0,side="B",angle=90000):
    return dict(ref=ref,x_nm=x,y_nm=y,layer=side,rotation_mdeg=angle)


def replacement(uid):
    return [(uid,"U1","1mm","0nm","B","90")]


def mixed():
    old=[("z-old","U1","1mm","0nm","B","90"),("shared","U2","0nm","0nm","T","0"),("stable","U3","0nm","0nm","T","0")]
    new=[("stable","U3","2mm","0nm","T","0"),("shared","U20","0nm","0nm","B","0"),("a-new","U1","1mm","0nm","B","90")]
    return old,new


def change(uid,fields,before,after):
    return dict(fields=fields,before=before,after=after,object_id=uid)


def mixed_expected(reverse=False):
    a=pose("U1");s0=pose("U2",0,0,"T",0);s1=pose("U20",0,0,"B",0);t0=pose("U3",0,0,"T",0);t1=pose("U3",2000000,0,"T",0)
    if not reverse:
        return [change("a-new",["added"],None,a),change("z-old",["removed"],a,None),change("shared",["ref","layer"],s0,s1),change("stable",["x_nm"],t0,t1)]
    return [change("a-new",["removed"],a,None),change("z-old",["added"],None,a),change("shared",["ref","layer"],s1,s0),change("stable",["x_nm"],t1,t0)]


def report(before,after,changes,limit=5,offset=0,by_uid=True):
    return dict(identity="Unique ID" if by_uid else "Designator",frame="native",before=before,after=after,count=len(changes),offset=offset,changes=changes[offset:offset+limit])


class PoseIdentity(unittest.TestCase):
    def test_same_ref_replacements_and_reverse_have_literal_ids(self):
        old=read(replacement("X"));a=pose("U1")
        for uid in ("Y","Z"):
            new=read(replacement(uid))
            with self.subTest(uid=uid):
                wanted=[change("X",["removed"],a,None),change(uid,["added"],None,a)]
                self.assertEqual(placement.compare(old,new,by_uid=True),report(1,1,wanted))
                reverse=[change("X",["added"],None,a),change(uid,["removed"],a,None)]
                self.assertEqual(placement.compare(new,old,by_uid=True),report(1,1,reverse))
        self.assertEqual(placement.compare(old,read(replacement("X")),by_uid=True),report(1,1,[]))

    def test_mixed_changes_pagination_and_real_common_keys(self):
        left,right=mixed()
        for reverse in (False,True):
            a,b=(read(right),read(left)) if reverse else (read(left),read(right))
            wanted=mixed_expected(reverse)
            for limit in (0,1,5):
                for offset in (0,1,2,4,5):
                    with self.subTest(reverse=reverse,limit=limit,offset=offset):
                        got=placement.compare(a,b,limit=limit,offset=offset,by_uid=True)
                        self.assertEqual(got,report(3,3,wanted,limit,offset))
                        for c in got['changes']:
                            self.assertNotIn('object_id',c['fields'])
                            for p in (c['before'],c['after']):
                                if p:self.assertNotIn('object_id',p)

    def test_default_ref_mode_has_no_new_fields_or_identity_inference(self):
        self.assertEqual(placement.compare(read(replacement("X"),False),read(replacement("Y"),False)),report(1,1,[],by_uid=False))
        left,right=mixed();a=pose("U1");s0=pose("U2",0,0,"T",0);s1=pose("U20",0,0,"B",0);t0=pose("U3",0,0,"T",0);t1=pose("U3",2000000,0,"T",0)
        changes=[dict(fields=["removed"],before=s0,after=None),dict(fields=["added"],before=None,after=s1),dict(fields=["x_nm"],before=t0,after=t1)]
        self.assertEqual(placement.compare(read(left,False),read(right,False)),report(3,3,changes,by_uid=False))
