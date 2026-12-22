"""Continuous geometry only; never run search or routing generation."""
import unittest
from forgepcb import clearance,grid

BOARD=dict(width=500,height=400,layers=2)


def geometry(*pads):
    return dict(units={'pcb':'mil'},footprints=[dict(ref='U',pads=[
        dict(num=str(i),net=net,layer=1,hole=None,boardAt=[x,y],width=w,height=h)
        for i,(net,x,y,w,h) in enumerate(pads)])])


def squares(x,net='B'):
    return geometry(('A',100,100,30,30),(net,x,100,30,30))


def line(net,a,b,layer=1):
    return dict(net=net,points=[a,b],layer=layer,width=10)


def verify(g,tracks=(),clear=0,mode=False):
    return clearance.verify(BOARD,g,list(tracks),[],grid.Rules(clearance=clear),two_sided_smd=mode)


class ZeroGap(unittest.TestCase):
    def test_original_rect_overlap_touch_and_nonzero_controls(self):
        for mode in (False,True):
            for x in (125,130):
                with self.subTest(mode=mode,x=x),self.assertRaisesRegex(ValueError,r'^U\.0/U\.1 净距不足：0\.0000 mil$'):
                    verify(squares(x),mode=mode)
            for x,gap in ((131,1),(140,10)):
                with self.subTest(mode=mode,x=x):
                    self.assertEqual(verify(squares(x),mode=mode),dict(objects=2,min_checked_gap_mil=gap,status='PASS'))

    def test_containment_crossing_and_corner_reject_same_pair(self):
        layouts=[
            geometry(('A',100,100,30,30),('B',100,100,10,10)),
            geometry(('A',100,100,60,10),('B',100,100,10,60)),
            geometry(('A',100,100,30,30),('B',130,130,30,30))]
        for mode in (False,True):
            for i,g in enumerate(layouts):
                with self.subTest(mode=mode,shape=i),self.assertRaisesRegex(ValueError,r'^U\.0/U\.1 净距不足：0\.0000 mil$'):
                    verify(g,mode=mode)

    def test_positive_threshold_equality_remains_legal(self):
        for mode in (False,True):
            self.assertEqual(verify(squares(140),clear=10,mode=mode),dict(objects=2,min_checked_gap_mil=10,status='PASS'))
            with self.assertRaisesRegex(ValueError,r'^U\.0/U\.1 净距不足：9\.0000 mil$'):
                verify(squares(139),clear=10,mode=mode)

    def test_same_net_independent_pads_reject_as_clearance_before_disconnection(self):
        for mode in (False,True):
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,r'^U\.0/U\.1 净距不足：0\.0000 mil$'):
                verify(squares(125,net='A'),mode=mode)

    def test_negative_gap_and_layer_mask_preserve_old_paths(self):
        remote=geometry(('P',400,300,30,30))
        for mode in (False,True):
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,r'^走线0/走线1 净距不足：-5\.0000 mil$'):
                verify(remote,[line('A',(100,100),(200,100)),line('B',(100,105),(200,105))],mode=mode)
        empty=dict(units={'pcb':'mil'},footprints=[])
        self.assertEqual(verify(empty,[line('A',(100,100),(200,100)),line('B',(100,100),(200,100),2)]),dict(objects=2,min_checked_gap_mil=None,status='PASS'))
        two=geometry(('A',100,100,30,30),('B',100,100,30,30))
        two['footprints'][0]['pads'][1]['layer']=2
        self.assertEqual(verify(two,mode=True),dict(objects=2,min_checked_gap_mil=None,status='PASS'))

    def test_same_net_track_attachment_is_not_a_required_clearance_pair(self):
        g=squares(200,net='A');tracks=[line('A',(100,100),(200,100))]
        for mode in (False,True):
            self.assertEqual(verify(g,tracks,mode=mode),dict(objects=3,min_checked_gap_mil=70,status='PASS'))
            with self.assertRaisesRegex(ValueError,'^A 存在断路或孤立铜段$'):verify(g,mode=mode)
