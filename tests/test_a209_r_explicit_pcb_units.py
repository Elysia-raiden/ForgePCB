"""Explicit PCB-unit declaration only; no conversions, search or routing."""
from copy import deepcopy
import unittest
from forgepcb import clearance,grid

BOARD=dict(width=500,height=400,layers=2)
BAD_UNITS=('mm','um',None,'',' ','MIL','Mil',' mil ',False,True,0,1,[],{})
MISSING=object()


def geometry(empty=False,pcb=MISSING,extra=False,omit_units=False):
    g={'footprints':[] if empty else [{'ref':'U','pads':[
        {'num':str(i),'net':net,'layer':1,'hole':None,'boardAt':[x,100],'width':30,'height':30}
        for i,(net,x) in enumerate((('A',100),('B',140)))]}]}
    if not omit_units:
        g['units']={'schematic':'mm','other':'um'} if extra else {}
        if pcb is not MISSING:g['units']['pcb']=deepcopy(pcb)
    return g


def verify(g,mode=False,board=BOARD):
    return clearance.verify(board,g,[],[],grid.Rules(),two_sided_smd=mode)


class ExplicitPcbUnits(unittest.TestCase):
    def test_explicit_unsupported_values_rejected_for_empty_and_populated(self):
        for number,value in enumerate(BAD_UNITS):
            for empty in (False,True):
                for extra in (False,True):
                    for mode in (False,True):
                        with self.subTest(id=number,empty=empty,extra=extra,mode=mode),self.assertRaisesRegex(ValueError,'^仅支持 mil 几何$'):
                            verify(geometry(empty,value,extra),mode)

    def test_literal_mil_with_extra_domains_keeps_full_results(self):
        for extra in (False,True):
            for mode in (False,True):
                self.assertEqual(verify(geometry(pcb='mil',extra=extra),mode),dict(objects=2,min_checked_gap_mil=10,status='PASS'))
            self.assertEqual(verify(geometry(True,'mil',extra)),dict(objects=0,min_checked_gap_mil=None,status='PASS'))

    def test_default_missing_keys_remain_legacy_paths_not_unit_proof(self):
        for empty in (False,True):
            for omit,extra in ((True,False),(False,False),(False,True)):
                g=geometry(empty,extra=extra,omit_units=omit)
                self.assertEqual(verify(g),dict(objects=0 if empty else 2,min_checked_gap_mil=None if empty else 10,status='PASS'))
                with self.assertRaisesRegex(ValueError,'^仅支持 mil 几何$'):verify(g,True)

    def test_dimension_error_precedes_default_explicit_units_but_not_double(self):
        bad=dict(BOARD,width=0);g=geometry(pcb='mm')
        with self.assertRaisesRegex(ValueError,'^板框或布线规则尺寸无效$'):verify(g,board=bad)
        with self.assertRaisesRegex(ValueError,'^仅支持 mil 几何$'):verify(g,True,bad)

    def test_double_capability_order_stays_unit_then_bool(self):
        with self.assertRaisesRegex(ValueError,'^仅支持 mil 几何$'):verify(geometry(pcb='mm'),1)
        with self.assertRaisesRegex(ValueError,'^双面贴片能力须显式为布尔值$'):verify(geometry(pcb='mil'),1)

    def test_explicit_unit_error_before_object_net_and_restore(self):
        for mode in (False,True):
            g=geometry(pcb='um');g['footprints'][0]['pads'][0]['net']=''
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'^仅支持 mil 几何$'):verify(g,mode)
            g['units']['pcb']='mil'
            message='焊盘层、孔或网络不受支持' if mode else '焊盘网络须为非空白文本'
            with self.assertRaisesRegex(ValueError,'^'+message+'$'):verify(g,mode)
