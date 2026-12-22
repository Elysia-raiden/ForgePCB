"""Copper net admission only; in-memory, no route/search or template imports."""
from copy import deepcopy
import unittest
from forgepcb import clearance,grid

BOARD=dict(width=500,height=400,layers=2)
MISSING=object()
INVALID=(('', ''),('spaces','   '),('none',None),('true',True),('false',False),('zero',0),('one',1),('float',1.0),('list',[]),('dict',{}),('missing',MISSING))
MESSAGES=dict(pad='焊盘网络须为非空白文本',track='线段网络须为非空白文本',via='过孔网络须为非空白文本')


def pad(net='A',x=100,y=100,num='0'):
    return dict(num=num,net=net,layer=1,hole=None,boardAt=[x,y],width=30,height=30)


def geometry(pads):
    return dict(units={'pcb':'mil'},footprints=[dict(ref='U',pads=pads)] if pads else [])


def track(net='A'):
    return dict(net=net,points=[[100,100],[300,100]],layer=1,width=10)


def via(net='A'):
    return dict(net=net,at=[200,100],diameter=26,drill=12)


def setnet(obj,value):
    if value is MISSING:obj.pop('net',None)
    else:obj['net']=deepcopy(value)


def joined(value='A'):
    g=geometry([pad(),pad(x=300,num='1')]);tracks=[track()];vias=[via()]
    for obj in g['footprints'][0]['pads']+tracks+vias:setnet(obj,value)
    return g,tracks,vias


def isolated(kind,value,mode=False):
    if kind=='pad':
        obj=pad();setnet(obj,value);return geometry([obj]),[],[]
    remote=geometry([pad('P',400,300)]) if mode else geometry([])
    if kind=='track':
        obj=track();setnet(obj,value);return remote,[obj],[]
    obj=via();setnet(obj,value);return remote,[],[obj]


def verify(inputs,mode=False,clearance_value=10):
    g,t,v=inputs
    return clearance.verify(BOARD,g,t,v,grid.Rules(clearance=clearance_value),two_sided_smd=mode)


class CopperNet(unittest.TestCase):
    def test_j_whole_four_object_groups_reject_at_net_admission(self):
        for label,value in INVALID:
            with self.subTest(value=label),self.assertRaisesRegex(ValueError,'^'+MESSAGES['pad']+'$'):
                verify(joined(value))

    def test_each_isolated_invalid_class_uses_valueerror(self):
        for kind in ('pad','track','via'):
            for label,value in INVALID:
                with self.subTest(kind=kind,value=label),self.assertRaisesRegex(ValueError,'^'+MESSAGES[kind]+'$'):
                    verify(isolated(kind,value))

    def test_two_sided_existing_rejection_messages_unchanged(self):
        old=dict(pad='焊盘层、孔或网络不受支持',track='线段坐标、尺寸或层错误',via='仅支持标准贯通孔')
        for kind in ('pad','track','via'):
            for label,value in INVALID:
                with self.subTest(kind=kind,value=label),self.assertRaisesRegex(ValueError,'^'+old[kind]+'$'):
                    verify(isolated(kind,value,True),True)

    def test_valid_literal_names_and_geometry_are_not_rewritten(self):
        for name in ('A','中文/01','0',' A ','A ','a'):
            for mode in (False,True):
                with self.subTest(name=name,mode=mode):
                    self.assertEqual(verify(joined(name),mode),dict(objects=4,min_checked_gap_mil=72,status='PASS'))
        for mode in (False,True):
            g=geometry([pad('P',400,300)]) if mode else geometry([])
            a=track('A');b=track('A ')
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'^走线0/走线1 净距不足：-10.0000 mil$'):
                verify((g,[a,b],[]),mode)

    def test_valid_inputs_keep_original_first_errors(self):
        inputs=joined();inputs[0]['footprints'][0]['pads'][0]['boardAt']=[20,100]
        with self.assertRaisesRegex(ValueError,'^U.0 板边净距或坐标异常$'):verify(inputs)
        with self.assertRaisesRegex(ValueError,'^焊盘尺寸或板边净距无效$'):verify(inputs,True)
        inputs=joined();inputs[1][0]['width']=0
        with self.assertRaisesRegex(ValueError,'^线段尺寸或层错误$'):verify(inputs)

    def test_valid_literal_nets_still_obey_zero_threshold_clearance(self):
        for mode in (False, True):
            with self.subTest(mode=mode):
                g = geometry([pad("A"), pad("B", 130, num="1")])
                with self.assertRaisesRegex(ValueError, "净距不足"):
                    verify((g, [], []), mode, 0)
                g = geometry([pad("A"), pad("B", 131, num="1")])
                self.assertEqual(verify((g, [], []), mode, 0),
                                 dict(objects=2, min_checked_gap_mil=1, status="PASS"))
