"""Reject unsupported explicit pad shapes; never solve circles or run routing."""
from copy import deepcopy
import unittest
from forgepcb import clearance,grid

BOARD=dict(width=500,height=400,layers=2)
MISSING=object()
UNSUPPORTED=(('circle','circle'),('oval','oval'),('none',None),('empty',''),('false',False),('true',True),('zero',0),('float',1.0),('list',[]),('dict',{}),('mixed-case','Rect'),('leading-space',' rect'))


def inputs(shape=MISSING,with_line=True):
    p=dict(num='01',net='A',layer=1,hole=None,boardAt=[100,100],width=30,height=30)
    if shape is not MISSING:p['shape']=deepcopy(shape)
    g=dict(units={'pcb':'mil'},footprints=[dict(ref='U',pads=[p])])
    tracks=[dict(net='A',points=[[115,115],[200,115]],layer=1,width=10)] if with_line else []
    return g,tracks,[]


def verify(data,mode=False):
    g,t,v=data
    return clearance.verify(BOARD,g,t,v,grid.Rules(),two_sided_smd=mode)


class PadShape(unittest.TestCase):
    def test_unsupported_single_pad_and_corner_input_rejected(self):
        self.assertGreater(15**2+15**2,(15+5)**2)
        for label,shape in UNSUPPORTED:
            for with_line in (False,True):
                for mode in (False,True):
                    message='双面模式仅支持带脚号的轴对齐矩形贴片焊盘' if mode else '仅支持顶层矩形贴片焊盘'
                    with self.subTest(shape=label,line=with_line,mode=mode),self.assertRaisesRegex(ValueError,'^'+message+'$'):
                        verify(inputs(shape,with_line),mode)

    def test_missing_rect_and_RECT_keep_original_complete_results(self):
        for shape in (MISSING,'rect','RECT'):
            for mode in (False,True):
                for with_line in (False,True):
                    with self.subTest(shape=shape,mode=mode,line=with_line):
                        self.assertEqual(verify(inputs(shape,with_line),mode),dict(objects=2 if with_line else 1,min_checked_gap_mil=None,status='PASS'))

    def test_name_error_precedes_unsupported_shape(self):
        for value in ('',None,True,[],{}):
            data=inputs('circle');data[0]['footprints'][0]['pads'][0]['net']=value
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,'^焊盘网络须为非空白文本$'):
                verify(data)
            with self.assertRaisesRegex(ValueError,'^焊盘层、孔或网络不受支持$'):verify(data,True)

    def test_valid_rectangle_real_connection_then_withdrawal(self):
        for shape in (MISSING,'rect','RECT'):
            for mode in (False,True):
                data=inputs(shape)
                self.assertEqual(verify(data,mode),dict(objects=2,min_checked_gap_mil=None,status='PASS'))
                data[1][0]['points'][0]=[121,115]
                with self.assertRaisesRegex(ValueError,'^A 存在断路或孤立铜段$'):verify(data,mode)
                data=inputs(shape);p=deepcopy(data[0]['footprints'][0]['pads'][0]);p['num']='1';p['boardAt']=[300,100]
                data[0]['footprints'][0]['pads'].append(p);data[1][0]['points']=[[100,100],[300,100]]
                self.assertEqual(verify(data,mode),dict(objects=3,min_checked_gap_mil=170,status='PASS'))
                data[1].clear()
                with self.assertRaisesRegex(ValueError,'^A 存在断路或孤立铜段$'):verify(data,mode)

    def test_existing_layer_hole_size_and_bottom_capability_keep_messages(self):
        for key,value in (('layer',2),('hole',1),('width',0)):
            data=inputs('rect',False);data[0]['footprints'][0]['pads'][0][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'^仅支持顶层矩形贴片焊盘$'):verify(data)
        data=inputs('RECT',False);data[0]['footprints'][0]['pads'][0]['layer']=2
        self.assertEqual(verify(data,True),dict(objects=1,min_checked_gap_mil=None,status='PASS'))
