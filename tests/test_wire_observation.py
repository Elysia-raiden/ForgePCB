from dataclasses import replace
from decimal import Decimal
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import _wire_observation as wire, terminals


def saved(*rows, path='native/same.esch2', uuid='example-page'):
    # A companion document makes absolute locator checks exercise real offsets.
    records = [('DOCHEAD', None, dict(docType='DEVICE', uuid='catalog')),
               ('META', None, dict(attributes={})),
               ('DOCHEAD', None, dict(docType='SCH_PAGE', uuid=uuid)),
               ('CANVAS', 'CANVAS', dict(originX=12, originY=18, yAxisDirection='up')), *rows]
    parts = []
    for i, (kind, uid, b) in enumerate(records, 1):
        header = dict(type=kind,ticket=i)
        if uid is not None:
            header['id'] = uid
        parts.append(json.dumps(header) + '||' + (b if type(b) is str else json.dumps(b)) + '|')
    raw = ('\r\n'.join(parts) + '\r\n').encode()
    cut = terminals._page(terminals.PageBinding(1, path, uuid, ()), raw, ())
    return cut, raw


def line(id_, group, a, b, **extra):
    return ('LINE', id_, dict(lineGroup=group, startX=a[0], startY=a[1], endX=b[0], endY=b[1], **extra))


def end(report, id_, side):
    return next(e for e in report.ends if e.ref.line.id == id_ and e.ref.side == side)


def ids(values):
    return tuple(ref.line.id for ref in values)


class WireObservationTests(TestCase):
    def test_endpoint_contacts_are_geometric_and_keep_all_source_locators(self):
        cut, raw = saved(('WIRE', 'w1', {}), ('WIRE', 'w2', {}),
                         line('a', 'w1', (0,0),(4,0), strokeStyle=None),
                         line('b', 'w1', (4,0),(4,3)), line('t', 'w2', (2,0),(2,3)),
                         line('c', 'w2', (4,0),(7,0)),
                         ('JUNCTION','explicit',dict(x=2,y=0)),
                         ('ATTR','n1',dict(parentId='w1',key='NET',value='S',x=1,y=1)),
                         ('ATTR','n2',dict(parentId='w2',key='NET',value='S')))
        obs = wire.observe(cut, raw)
        self.assertEqual(obs.connectivity, 'UNKNOWN')
        self.assertEqual(obs.canvas_origin, wire.point(12,18))
        self.assertEqual(len(obs.ends), 8)
        joint = end(obs,'a','end')
        self.assertEqual((joint.ref.line.line,joint.ref.line.locator,joint.ref.line.cut.uuid),
                         (7,'native/same.esch2:7','example-page'))
        self.assertEqual(joint.ref.line.cut.sha256, cut.sha256)
        self.assertEqual(joint.point,wire.point(4,0))
        self.assertEqual(ids(joint.coincident_ends),('b','c'))
        self.assertEqual(ids(joint.same_wire_neighbors),('b',))
        t = end(obs,'t','start')
        self.assertEqual(t.coincident_ends,())
        self.assertEqual(tuple(x.id for x in t.on_interiors),('a',))
        self.assertEqual([(j.source.id,j.point) for j in obs.junctions], [('explicit',wire.point(2,0))])
        self.assertEqual([(r.owner.id,r.literal) for r in obs.labels],[('w1','S'),('w2','S')])
        self.assertEqual(obs.labels[0].text_point, wire.point(1,1))
        self.assertIsNone(obs.labels[0].owner_point)

    def test_exact_decimal_distinguishes_points_identical_in_float(self):
        cut, raw = saved(('WIRE','w',{}), line('a','w',(0,0),(4,0)),
                         ('LINE','b','{"lineGroup":"w","startX":4.00000000000000001,'
                         '"startY":0,"endX":4.00000000000000001,"endY":3}'))
        self.assertEqual(next(row for row in cut.rows if row.id == 'b').body['startX'], 4.0)
        obs = wire.observe(cut, raw)
        self.assertEqual(end(obs,'b','start').point,wire.point(Decimal('4.00000000000000001'),0))
        self.assertFalse(end(obs,'a','end').coincident_ends)
        with self.assertRaises(ValueError):
            wire.point(0.1, 1)

    def test_uncertain_scope_axis_owner_or_coordinates_do_not_supply_neighbors(self):
        cut, raw = saved(('WIRE','w',{}), line('supported','w',(0,0),(4,0)),
                         line('wrong-axis','w',(0,0),(0,3),yAxisDirection='down'),
                         line('foreign','unresolved',(0,0),(3,0)),
                         line('shape','w',(0,0),(0,3),possibleSpline=True),
                         line('degenerate','w',(0,0),(0,0)),
                         line('bool','w',(0,False),(0,3)),
                         ('JUNCTION','bad-junction',dict(x=1,y=2,groupId='scoped')),
                         ('NET_LABEL','unknown-native-label',dict(x=0,y=0,text='N')))
        obs = wire.observe(cut,raw)
        self.assertEqual(end(obs,'supported','start').coincident_ends,())
        for name in ('wrong-axis','foreign','shape','degenerate','bool'):
            self.assertIsNone(end(obs,name,'start').coincident_ends)
        self.assertIsNone(end(obs,'bool','start').point)
        self.assertEqual(end(obs,'shape','start').point,wire.point(0,0))
        self.assertIsNone(obs.junctions[0].point)
        self.assertEqual(obs.labels,())
        self.assertIn('UNVERIFIED_STANDALONE_LABEL_RECORD',{g.code for g in obs.gaps})
        self.assertEqual(obs.connectivity,'UNKNOWN')

    def test_global_annotation_text_and_component_point_are_separate(self):
        cut, raw = saved(('WIRE','w',{}), line('a','w',(0,0),(1,0)),
                         ('COMPONENT','marker',dict(x=1,y=0)),
                         ('ATTR','global',dict(parentId='marker',key='Global Net Name',value='P',x=10,y=15)),
                         ('ATTR','blank',dict(parentId='w',key='NET',value='')),
                         ('ATTR','unlinked',dict(parentId='missing',key='NET',value='P')),
                         ('ATTR','nc',dict(parentId='marker-lib',key='NO_CONNECT',value='yes')))
        obs = wire.observe(cut,raw)
        label, blank, unknown = obs.labels
        self.assertEqual((label.owner.id,label.text_point,label.owner_point),
                         ('marker',wire.point(10,15),wire.point(1,0)))
        self.assertEqual(blank.literal,'')
        self.assertIsNone(unknown.owner)
        self.assertNotIn('nc',{lab.source.id for lab in obs.labels})
        self.assertEqual(obs.junctions,())
        self.assertEqual(end(obs,'a','end').coincident_ends,())

    def test_wrong_digest_scope_or_incomplete_lines_cannot_be_reused(self):
        cut, raw = saved(('WIRE','w',{}),line('a','w',(0,0),(1,0)))
        for bad, body in ((cut,raw+b' '),(replace(cut,uuid='stale'),raw),
                          (replace(cut,rows=cut.rows[:-1]),raw),(replace(cut,path='../same.esch2'),raw)):
            with self.subTest(case=bad.uuid, path=bad.path, length=len(bad.rows)), self.assertRaises(ValueError):
                wire.observe(bad,body)
        other, ob = saved(('WIRE','w',{}),line('a','w',(0,0),(1,0)),path='another.esch2',uuid='other')
        self.assertNotEqual(wire.observe(other,ob).ends[0].ref.line.cut,wire.observe(cut,raw).ends[0].ref.line.cut)

    def test_bounded_comparison_is_not_empty_complete_result(self):
        cut, raw = saved(('WIRE','w',{}),line('a','w',(0,0),(1,0)),line('b','w',(1,0),(2,0)))
        with patch.object(wire,'_RELATION_LIMIT',1):
            obs = wire.observe(cut,raw)
        self.assertEqual(len(obs.ends),4)
        self.assertTrue(all(e.coincident_ends is None for e in obs.ends))
        self.assertIn('GEOMETRIC_RELATION_LIMIT',{g.code for g in obs.gaps})
