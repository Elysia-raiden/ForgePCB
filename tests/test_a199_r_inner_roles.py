"""Static enabled copper stack roles; synthetic template files only."""
import json
from pathlib import Path
import tempfile
import unittest
from forgepcb import board,routing
from test_routes import row,document,track,rule

BASE=[(1,'TOP'),(16,'SIGNAL'),(15,'SIGNAL'),(2,'BOTTOM')]


def stack(layers=BASE,missing=None):
    text=document('a')
    for z,(layer,role) in enumerate(layers):
        text+=row(json.dumps(['LAYER',layer]),'LAYER',{'layerType':role,'use':True})
        if layer!=missing:text+=row(json.dumps(['LAYER_PHYS',layer]),'LAYER_PHYS',{'zIndex':z})
    return text


def override(layer,role,use=True):
    return row(json.dumps(['LAYER',layer]),'LAYER',{'layerType':role,'use':use},2)


def lines(layers=BASE,inner=True):
    return row('a','LINE',track('A',layer=layers[0][0]))+(row('b','LINE',track('B',layer=layers[1][0])) if inner else '')


def spec(count,b_rule=True):
    return {'version':1,'layers':count,'rules':[rule(min='10mil')]+([rule('b',['B'],allow=[2])] if b_rule else [])}


class InnerRoles(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'synthetic.epcb2'

    def load(self,text):
        self.path.write_text(text,encoding='utf-8')
        return board.load(self.path)

    def audit(self,text,count=4,b_rule=True):
        return routing.audit(self.load(text),spec(count,b_rule))

    def test_inner_top_and_bottom_rejected_at_original_guard(self):
        for role in ('TOP','BOTTOM'):
            for inner in (True,False):
                text=stack()+override(16,role)+lines(inner=inner)
                with self.subTest(role=role,inner_line=inner),self.assertRaisesRegex(ValueError,'^叠层上下表面无法确认$'):
                    self.audit(text,b_rule=inner)

    def test_legal_two_three_and_mixed_inner_stacks(self):
        layouts=[[(1,'TOP'),(2,'BOTTOM')],[(1,'TOP'),(16,'SIGNAL'),(2,'BOTTOM')],[(1,'TOP'),(16,'PLANE'),(2,'BOTTOM')],[(1,'TOP'),(16,'SIGNAL'),(15,'PLANE'),(2,'BOTTOM')],[(1,'TOP'),(16,'PLANE'),(15,'SIGNAL'),(42,'PLANE'),(2,'BOTTOM')]]
        for layers in layouts:
            with self.subTest(layers=layers):
                text=stack(layers)+lines(layers)
                self.assertEqual(self.load(text).copper,[n for n,_ in layers])
                self.assertEqual(self.audit(text,len(layers))['status'],'PASS')
        for role in ('SIGNAL','PLANE'):
            self.assertEqual(self.audit(stack()+override(16,role)+lines())['status'],'PASS')

    def test_multiple_extra_surfaces_rejected_without_inner_lines(self):
        text=stack()+override(16,'TOP')+override(15,'BOTTOM')+lines(inner=False)
        with self.assertRaisesRegex(ValueError,'^叠层上下表面无法确认$'):self.load(text)

    def test_existing_completeness_and_unique_order_errors_precede_role_guard(self):
        duplicate=stack()+override(16,'TOP')+row(json.dumps(['LAYER_PHYS',15]),'LAYER_PHYS',{'zIndex':1},2)+lines()
        missing=stack(missing=15)+override(16,'BOTTOM')+lines()
        for text in (duplicate,missing):
            with self.subTest(text=text),self.assertRaisesRegex(ValueError,'^物理铜层缺失或层序不唯一$'):self.load(text)

    def test_disabled_inner_surface_does_not_join_enabled_copper(self):
        for role in ('TOP','BOTTOM'):
            base=stack()+override(16,role,use=False)
            self.assertEqual(self.load(base+lines(inner=False)).copper,[1,15,2])
            self.assertEqual(self.audit(base+lines(inner=False),3,False)['status'],'PASS')
            loaded=self.load(base+lines());self.assertEqual(loaded.copper,[1,15,2]);self.assertEqual(len(loaded.unsupported),1)
            self.assertEqual(routing.audit(loaded,spec(3,False))['status'],'UNKNOWN')

    def test_old_terminal_surface_errors_stay(self):
        for layer,role in ((1,'SIGNAL'),(2,'PLANE')):
            with self.subTest(layer=layer),self.assertRaisesRegex(ValueError,'^叠层上下表面无法确认$'):
                self.load(stack()+override(layer,role)+lines())
