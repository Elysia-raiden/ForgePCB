"""Default continuous termination: boolean pad dimensions are not physical sizes."""
import unittest
from forgepcb import clearance, grid

BOARD=dict(width=500,height=400,layers=2)
OLD_RECT="仅支持顶层矩形贴片焊盘"
OLD_SIZE="焊盘尺寸或板边净距无效"

def geometry(a=30,b=None,axis="width"):
    ll=[]
    for i,v in enumerate((a,) if b is None else (a,b)):
        at=[100+i*100,100] if axis=="width" else [100,100+i*100]
        p=dict(num=str(i),net="A",layer=1,hole=None,boardAt=at,width=30,height=20)
        p[axis]=v
        ll.append(p)
    return dict(units={"pcb":"mil"},footprints=[dict(ref="U",pads=ll)])

def verify(g,mode=False,connected=False):
    p=g["footprints"][0]["pads"] if connected else []
    lines=[dict(net="A",layer=1,width=8,points=[p[0]["boardAt"],p[1]["boardAt"]])] if connected else []
    return clearance.verify(BOARD,g,lines,[],grid.Rules(),two_sided_smd=mode)

class PadBooleanExtent(unittest.TestCase):
    def test_single_boolean_default_and_precheck(self):
        for axis in ("width","height"):
            for v in (True,False):
                g=geometry(v,axis=axis)
                with self.subTest(axis=axis,value=v,entry="default"),self.assertRaisesRegex(ValueError,"^"+OLD_RECT+"$"):
                    verify(g)
                for mode in (False,True):
                    with self.subTest(axis=axis,value=v,precheck=mode),self.assertRaisesRegex(ValueError,"^"+OLD_SIZE+"$"):
                        clearance.validate_pads(BOARD,g["footprints"],grid.Rules(),two_sided_smd=mode)
                with self.subTest(axis=axis,value=v,entry="dual"),self.assertRaisesRegex(ValueError,"^"+OLD_SIZE+"$"):
                    verify(g,True)

    def test_connected_first_and_last_boolean_rejected(self):
        for axis in ("width","height"):
            for a,b in ((True,True),(True,1),(1,True),(False,1),(1,False)):
                g=geometry(a,b,axis)
                with self.subTest(axis=axis,a=a,b=b),self.assertRaisesRegex(ValueError,"^"+OLD_RECT+"$"):
                    verify(g,connected=True)
                with self.subTest(axis=axis,a=a,b=b,dual=True),self.assertRaisesRegex(ValueError,"^"+OLD_SIZE+"$"):
                    verify(g,True,connected=True)

    def test_exact_numbers_and_positive_fraction_restore_whole_report(self):
        for axis in ("width","height"):
            for a,b,gap in ((1,1,99),(1.0,1,99),(.5,.5,99.5),(30,30,70)):
                g=geometry(a,b,axis)
                expected=dict(objects=3,min_checked_gap_mil=gap,status="PASS")
                for mode in (False,True):
                    with self.subTest(axis=axis,a=a,b=b,mode=mode):
                        self.assertIsNone(clearance.validate_pads(BOARD,g["footprints"],grid.Rules(),two_sided_smd=mode))
                        self.assertEqual(verify(g,mode,connected=True),expected)

    def test_old_first_errors_and_empty_footprints(self):
        for v in (0,-1):
            with self.subTest(v=v),self.assertRaisesRegex(ValueError,"^"+OLD_RECT+"$"):
                verify(geometry(v))
        g=geometry(True);p=g["footprints"][0]["pads"][0];p["height"]=None
        with self.assertRaisesRegex(TypeError,"not supported"):
            verify(g)
        p["net"]=""
        with self.assertRaisesRegex(ValueError,"^焊盘网络须为非空白文本$"):
            verify(g)
        p["net"]="A";p["layer"]=2
        with self.assertRaisesRegex(ValueError,"^"+OLD_RECT+"$"):
            verify(g)
        for g in (dict(footprints=[]),dict(footprints=[dict(ref="U",pads=[])])):
            self.assertEqual(verify(g),dict(objects=0,min_checked_gap_mil=None,status="PASS"))
