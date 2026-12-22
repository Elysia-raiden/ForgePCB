"""Dimension precondition only; actual typed floats and grid.Rules in memory."""
from copy import deepcopy
from dataclasses import replace
import sys
import unittest
from forgepcb import clearance,grid

BOARD=dict(width=500,height=400,layers=2)
EMPTY={'footprints':[]}
MAX_FLOAT=float.fromhex('0x1.fffffffffffffp+1023')
INVALID=(('true',True),('false',False),('zero',0),('negative',-1),('nan',float('nan')),('inf',float('inf')),('negative-inf',float('-inf')),('none',None),('string','1'),('overflow-int',1<<2048))


def geometry(x=100,y=100,x2=140):
    return {'units':{'pcb':'mil'},'footprints':[{'ref':'U','pads':[
        {'num':str(i),'net':n,'layer':1,'hole':None,'boardAt':[a,y],'width':30,'height':30}
        for i,(n,a) in enumerate((('A',x),('B',x2)))]}]}


def j_cases():
    for label,field,value,x,x2 in (
        ('negative-clearance','clearance',-1,100,125),
        ('nan-clearance','clearance',float('nan'),100,125),
        ('negative-edge','edge',-10,10,120),
        ('nan-edge','edge',float('nan'),10,120),
        ('nan-width','width',float('nan'),100,600)):
        b=deepcopy(BOARD);r=grid.Rules()
        if field=='width':b['width']=value
        else:r=replace(r,**{field:value})
        yield label,b,geometry(x=x,x2=x2),r


def verify(board=BOARD,g=EMPTY,r=None,mode=False,vias=()):
    return clearance.verify(board,g,[],list(vias),grid.Rules() if r is None else r,two_sided_smd=mode)


class DimensionGate(unittest.TestCase):
    def test_j_five_actual_false_passes_rejected_same_message(self):
        for label,b,g,r in j_cases():
            for mode in (False,True):
                with self.subTest(case=label,mode=mode),self.assertRaisesRegex(ValueError,'^板框或布线规则尺寸无效$'):
                    verify(b,g,r,mode)

    def test_default_positive_dimension_matrix_and_nonnegative_rule_matrix(self):
        for field in ('width','height','diameter','drill','edge','clearance'):
            for label,value in INVALID:
                if field in ('edge','clearance') and label=='zero':continue
                b=deepcopy(BOARD);r=grid.Rules()
                if field in ('width','height'):b[field]=value
                else:r=replace(r,**{field:value})
                with self.subTest(field=field,value=label),self.assertRaisesRegex(ValueError,'^板框或布线规则尺寸无效$'):
                    verify(b,EMPTY,r)
        for b in (None,[],{},dict(height=400),dict(width=500)):
            with self.subTest(board=b),self.assertRaisesRegex(ValueError,'^板框或布线规则尺寸无效$'):verify(b)

    def test_drill_must_be_strictly_smaller(self):
        for diameter,drill in ((26,26),(26,27)):
            with self.subTest(diameter=diameter,drill=drill),self.assertRaisesRegex(ValueError,'^板框或布线规则尺寸无效$'):
                verify(r=grid.Rules(diameter=diameter,drill=drill))

    def test_finite_bounds_positive_values_and_zero_rules_remain_legal(self):
        wanted=dict(objects=0,min_checked_gap_mil=None,status='PASS')
        for value in (1,0.5,MAX_FLOAT,int(MAX_FLOAT)):
            for field in ('width','height'):
                b=dict(width=500,height=400);b[field]=value
                self.assertEqual(verify(b),wanted)
        for r in (grid.Rules(diameter=0.5,drill=0.25,edge=0,clearance=0),grid.Rules(diameter=MAX_FLOAT,drill=MAX_FLOAT/2)):
            self.assertEqual(verify(r=r),wanted)
        self.assertEqual(verify(dict(width=500,height=400),{'footprints':[]}),wanted)
        for mode in (False,True):
            self.assertEqual(verify(BOARD,geometry(x2=131),grid.Rules(clearance=0),mode),dict(objects=2,min_checked_gap_mil=1,status='PASS'))
            self.assertEqual(verify(BOARD,geometry(x2=140),grid.Rules(clearance=10),mode),dict(objects=2,min_checked_gap_mil=10,status='PASS'))

    def test_two_sided_original_units_capability_and_layers_precedence(self):
        b=dict(BOARD,width=float('nan'));bad={'footprints':[]}
        with self.assertRaisesRegex(ValueError,'^仅支持 mil 几何$'):verify(b,bad,mode=True)
        with self.assertRaisesRegex(ValueError,'^双面贴片能力须显式为布尔值$'):verify(b,geometry(),mode=1)
        with self.assertRaisesRegex(ValueError,'^板框或布线规则尺寸无效$'):verify(dict(BOARD,layers=True),geometry(),mode=True)

    def test_valid_original_geometry_first_errors_unchanged(self):
        with self.assertRaisesRegex(ValueError,'^U.0 板边净距或坐标异常$'):verify(BOARD,geometry(x=10,x2=120))
        with self.assertRaisesRegex(ValueError,'^焊盘尺寸或板边净距无效$'):verify(BOARD,geometry(x=10,x2=120),mode=True)
        with self.assertRaisesRegex(ValueError,'^U.0/U.1 净距不足：0.0000 mil$'):verify(BOARD,geometry(x2=125))
        with self.assertRaisesRegex(ValueError,'^过孔规格错误$'):
            verify(vias=[dict(net='A',at=[200,100],diameter=26,drill=13)])
