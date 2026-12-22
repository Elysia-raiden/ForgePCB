"""Default track layer/width domain; actual floats, no route/search calls."""
from copy import deepcopy
import unittest
from forgepcb import clearance,grid

BOARD=dict(width=500,height=400,layers=2)
BAD_LAYERS=(('true',True),('false',False),('float-one',1.0),('float-two',2.0),('string','1'),('none',None),('list',[]),('dict',{}))
BAD_WIDTHS=(('true',True),('false',False),('none',None),('string','10'),('list',[]),('dict',{}),('nan',float('nan')),('inf',float('inf')),('minus-inf',float('-inf')),('overflow-int',1<<2048))


def inputs(pads=True,layer=1,width=10):
    g={'units':{'pcb':'mil'},'footprints':[{'ref':'U','pads':[
        {'num':str(i),'net':'A','layer':1,'hole':None,'boardAt':[x,100],'width':30,'height':30}
        for i,x in enumerate((100,200))]}] if pads else []}
    return g,[dict(net='A',points=[[100,100],[200,100]],layer=deepcopy(layer),width=deepcopy(width))],[]


def verify(data,mode=False,board=BOARD):
    g,t,v=data
    return clearance.verify(board,g,t,v,grid.Rules(),two_sided_smd=mode)


class TrackDomain(unittest.TestCase):
    def test_invalid_default_layer_and_width_both_object_counts(self):
        for pads in (False,True):
            for label,layer in BAD_LAYERS:
                with self.subTest(pads=pads,layer=label),self.assertRaisesRegex(ValueError,'^线段尺寸或层错误$'):
                    verify(inputs(pads,layer=layer))
            for label,width in BAD_WIDTHS:
                with self.subTest(pads=pads,width=label),self.assertRaisesRegex(ValueError,'^线段尺寸或层错误$'):
                    verify(inputs(pads,width=width))

    def test_original_double_sided_domain_errors_unchanged(self):
        for label,layer in BAD_LAYERS:
            with self.subTest(layer=label),self.assertRaisesRegex(ValueError,'^线段坐标、尺寸或层错误$'):
                verify(inputs(layer=layer),True)
        for label,width in BAD_WIDTHS:
            with self.subTest(width=label),self.assertRaisesRegex(ValueError,'^线段坐标、尺寸或层错误$'):
                verify(inputs(width=width),True)

    def test_valid_types_original_enumeration_width_and_zero_length(self):
        for width in (10,1,0.5):
            self.assertEqual(verify(inputs(width=width)),dict(objects=3,min_checked_gap_mil=70,status='PASS'))
            self.assertEqual(verify(inputs(False,width=width)),dict(objects=1,min_checked_gap_mil=None,status='PASS'))
        self.assertEqual(verify(inputs(False,layer=2)),dict(objects=1,min_checked_gap_mil=None,status='PASS'))
        with self.assertRaisesRegex(ValueError,'^A 存在断路或孤立铜段$'):verify(inputs(layer=2))
        for layer,width in ((3,10),(1,0),(1,-1)):
            with self.assertRaisesRegex(ValueError,'^线段尺寸或层错误$'):verify(inputs(layer=layer,width=width))
        data=inputs();data[1][0]['points'][1]=[100,100]
        with self.assertRaisesRegex(ValueError,'^线段尺寸或层错误$'):verify(data)

    def test_missing_keys_and_existing_short_circuit_errors_preserved(self):
        for key in ('points','layer','width'):
            data=inputs();del data[1][0][key]
            with self.subTest(missing=key),self.assertRaises(KeyError) as raised:verify(data)
            self.assertEqual(raised.exception.args,(key,))
        for key in ('points','width'):
            data=inputs(layer=True);del data[1][0][key]
            with self.subTest(missing=key,badlayer=True),self.assertRaises(KeyError) as raised:verify(data)
            self.assertEqual(raised.exception.args,(key,))
        for absent in (('points','layer'),('points','width'),('layer','width'),('points','layer','width')):
            data=inputs()
            for key in absent:del data[1][0][key]
            first='points' if 'points' in absent else 'layer'
            with self.subTest(missing=absent),self.assertRaises(KeyError) as raised:verify(data)
            self.assertEqual(raised.exception.args,(first,))
        data=inputs()
        for key in ('net','points','layer','width'):del data[1][0][key]
        with self.assertRaisesRegex(ValueError,'^线段网络须为非空白文本$'):verify(data)
        data=inputs(layer=3);del data[1][0]['width']
        with self.assertRaisesRegex(ValueError,'^线段尺寸或层错误$'):verify(data)
        data=inputs();data[1][0]['points'][1]=[100,100];del data[1][0]['layer']
        with self.assertRaisesRegex(ValueError,'^线段尺寸或层错误$'):verify(data)

    def test_malformed_points_unpack_precedes_new_track_domain(self):
        for value,kind,message in (
                ([[100,100]],ValueError,'not enough values to unpack'),
                ([[100,100],[200,100],[300,100]],ValueError,'too many values to unpack'),
                (None,TypeError,'cannot unpack non-iterable NoneType object')):
            data=inputs(layer=True,width=True);data[1][0]['points']=value
            with self.subTest(points=value),self.assertRaisesRegex(kind,message):verify(data)

    def test_prior_name_dimensions_and_pad_shape_errors_remain_first(self):
        data=inputs(layer=True,width=True);del data[1][0]['net']
        with self.assertRaisesRegex(ValueError,'^线段网络须为非空白文本$'):verify(data)
        data=inputs(layer=True,width=True)
        with self.assertRaisesRegex(ValueError,'^板框或布线规则尺寸无效$'):verify(data,board=dict(BOARD,width=0))
        data[0]['footprints'][0]['pads'][0]['shape']='circle'
        with self.assertRaisesRegex(ValueError,'^仅支持顶层矩形贴片焊盘$'):verify(data)

    def test_extra_fields_are_not_a_new_default_schema(self):
        data=inputs();data[1][0]['extra']='retained'
        self.assertEqual(verify(data),dict(objects=3,min_checked_gap_mil=70,status='PASS'))
        with self.assertRaisesRegex(ValueError,'^线段坐标、尺寸或层错误$'):verify(data,True)
