"""Saved-reference proof exercised via actual assembly/RC parsers, no live archive."""

import json
import unittest

from forgepcb import assembly_window_contract as window, rc_bracketed_endpoint as rc
from test_assembly_window_contract import wire
from test_rc_bracketed_endpoint_portable import (
    ALTERNATE_FLAG_SYMBOL, GROUND_DEVICE, GROUND_FLAG, GROUND_SYMBOL, synthetic_cut,
)
from test_rc_bracketed_topology import _patch, _rebind


def _page(data):
    return next(d.path for d in data['registration'].inventory.documents if d.uid==data['held'].requested.page)


def _insert_page_row(raw, kind, key, body):
    rows=raw.splitlines(keepends=True)
    start=next(i for i,s in enumerate(rows) if json.loads(s.partition(b'||')[0])['type']=='LINE')
    rows.insert(start,wire(dict(type=kind,ticket=177,id=key))+b'||'+wire(body)+b'|\n')
    return b''.join(rows)


def _patch_marker_device_meta(raw, change):
    inside=False
    rows=[]
    found=0
    for original in raw.splitlines(keepends=True):
        header,_,raw_body=original.partition(b'||')
        h=json.loads(header); b=json.loads(raw_body.rstrip().removesuffix(b'|'))
        if h['type']=='DOCHEAD':
            inside=(b.get('docType'),b.get('uuid'))==('DEVICE',GROUND_DEVICE)
        elif inside and h['type']=='META':
            change(b)
            original=header+b'||'+wire(b)+b'|\n'
            found+=1
        rows.append(original)
    if found!=1:
        raise AssertionError(f'synthetic flag definition matched {found} Device META rows')
    return b''.join(rows)


class SchematicReferenceLegs(unittest.TestCase):
    def _outer(self, data):
        got=window.review_single_window(data['held'],data['registration'],files=data['files'],
                                         artifacts=data['artifacts'],journal=data['journal'])
        self.assertEqual(got['status'],'REFERENCE_ONLY')

    def _denied(self,data,reason):
        self._outer(data)
        out=rc.review_bracketed_rc(**data)
        self.assertEqual((out['status'],out.get('reason')),('UNVERIFIED',reason),out)
        self.assertFalse({'endpoints','saved_reference_legs','actual_calculation'} & out.keys())

    def _change(self,data,record,mutate,reason):
        path=_page(data)
        modified=_patch(data['files'][path],lambda h,_:h.get('id')==record,mutate)
        self._denied(_rebind(data,path,modified),reason)

    def test_reference_pin_own_geometry_named_normal_and_colocated_ground_forms(self):
        refs=('R708','C300','U22')
        for point_ground in (False,True):
            with self.subTest(point_ground=point_ground):
                data=synthetic_cut(seed=87,refs=refs,point_ground=point_ground)
                out=rc.review_bracketed_rc(**data)
                self.assertEqual(out['status'],'REFERENCE_ONLY',out)
                legs=out['saved_reference_legs']
                self.assertEqual(set(legs),set(refs[:2]))
                for ref,uid,net,point,kind in (
                      (refs[0],data['selection'].resistor_uid,'OFFSET',(16,61),'LOCAL_NAMED_WIRE_CONTACT'),
                      (refs[1],data['selection'].capacitor_uid,'GND',(49,43),
                       'COLOCATED_NET_FLAG_PIN' if point_ground else 'LOCAL_NAMED_WIRE_CONTACT')):
                    row=legs[ref]
                    self.assertEqual((row['uid'],row['pin'],row['pcb']['net']),(uid,'1',net))
                    item=row['schematic']
                    self.assertEqual((item['net'],item['point'],item['symbol_pin'],item['evidence']),
                                     (net,point,'terminal-1',kind))
                    self.assertGreater(item['net_attr_line'],0)
                markers=legs[refs[1]]['schematic']['markers']
                self.assertEqual(markers,[dict(owner=GROUND_FLAG,symbol_pin='synth-pin-flag',kind='NET_FLAG',
                                               name_line=None)] if point_ground else [])
                self.assertEqual(out['actual_calculation']['status'],'MISSING_EVIDENCE')
                self.assertEqual(out['physical_load'],'UNVERIFIED')
                self.assertFalse(out['engineering_approval'])

    def test_wrong_missing_or_nonlocal_owned_net_is_not_borrowed(self):
        for label,wrong in (('fixture-offset-leg/NET','GND'),('fixture-ground-leg/NET','OFFSET')):
            with self.subTest(label=label):
                self._change(synthetic_cut(),label,lambda b:b.update(value=wrong),'SAVED_SCH_REFERENCE_NET_UNVERIFIED')
        self._change(synthetic_cut(),'fixture-offset-leg/NET',lambda b:b.update(key='Graphic Text'),
                     'SAVED_SCH_REFERENCE_NET_UNVERIFIED')
        self._change(synthetic_cut(),'fixture-ground-leg/NET',lambda b:b.update(partitionId='foreign-owner'),
                     'SAVED_SCH_REFERENCE_NET_UNVERIFIED')

    def test_regular_offset_line_and_pin_each_must_reach_the_actual_tip(self):
        data=synthetic_cut()
        self._change(data,'fixture-offset-leg-segment',lambda b:b.update(endX=15),
                     'SAVED_SCH_REFERENCE_WIRE_UNVERIFIED')
        self._change(data,'fixture-offset-leg-segment',lambda b:b.update(yAxisDirection='down'),
                     'SAVED_SCH_REFERENCE_WIRE_UNVERIFIED')
        path=_page(data)
        changed=_patch(data['files'][path],
            lambda h,b:h['type']=='PIN' and h['id']=='terminal-1' and b.get('partId')=='resistor-unit',
            lambda b:b.update(x=-6))
        self._denied(_rebind(data,path,changed),'SAVED_SCH_REFERENCE_WIRE_UNVERIFIED')

    def test_point_carrier_requires_independent_local_ground_flag_tip(self):
        self._denied(synthetic_cut(point_ground=True,ground_marker=False),'SAVED_SCH_REFERENCE_POINT_MARKER_UNVERIFIED')
        data=synthetic_cut(point_ground=True)
        self._change(data,'synth-pin-flag',lambda b:b.update(x=1),'SAVED_SCH_REFERENCE_POINT_MARKER_UNVERIFIED')
        path=_page(data)
        raw=data['files'][path]
        altered=_insert_page_row(raw,'ATTR','fixture-conflicting-ground',
            dict(parentId='fixture-ground-flag',key='Global Net Name',value='OFFSET',yAxisDirection='up'))
        self._denied(_rebind(data,path,altered),'SAVED_SCH_REFERENCE_NET_UNVERIFIED')

    def test_second_group_crossing_reference_tip_does_not_supply_a_second_authority(self):
        data=synthetic_cut()
        path=_page(data)
        raw=data['files'][path]
        with_owner=_insert_page_row(raw,'WIRE','fixture-crossing-wire',{})
        with_crossing=_insert_page_row(with_owner,'LINE','other-wire-crossing',
            dict(lineGroup='fixture-crossing-wire',startX=16,startY=55,endX=16,endY=65,yAxisDirection='up'))
        self._denied(_rebind(data,path,with_crossing),'SAVED_SCH_REFERENCE_WIRE_UNVERIFIED')

    def test_device_meta_name_is_not_a_substitute_for_global_net_name(self):
        data=synthetic_cut(point_ground=True)
        path=_page(data); raw=data['files'][path]
        for label in ('wrong','absent'):
            with self.subTest(global_net_name=label):
                def edit(meta):
                    # Name continues to read GND, even in the negative arm.
                    attrs=meta['attributes']
                    self.assertEqual(attrs['Name'],'GND')
                    if label=='wrong':
                        attrs['Global Net Name']='OFFSET'
                    else:
                        del attrs['Global Net Name']
                self._denied(_rebind(data,path,_patch_marker_device_meta(raw,edit)),
                             'SAVED_SCH_REFERENCE_NET_UNVERIFIED')

    def test_coincident_alternate_symbol_does_not_replace_the_bound_device_symbol(self):
        data=synthetic_cut(point_ground=True)
        path=_page(data); raw=data['files'][path]
        point_gap='SAVED_SCH_REFERENCE_POINT_MARKER_UNVERIFIED'
        def change_meta(meta):
            self.assertEqual(meta['attributes']['Symbol'],GROUND_SYMBOL)
            meta['attributes']['Symbol']=ALTERNATE_FLAG_SYMBOL
        with self.subTest(wrong_side='Device META'):
            self._denied(_rebind(data,path,_patch_marker_device_meta(raw,change_meta)),point_gap)
        with self.subTest(wrong_side='saved instance Symbol'):
            self._change(data,GROUND_FLAG+'/Symbol',lambda b:b.update(value=ALTERNATE_FLAG_SYMBOL),point_gap)

    def test_flag_device_link_and_definition_must_belong_to_the_local_owner(self):
        data=synthetic_cut(point_ground=True)
        point_gap='SAVED_SCH_REFERENCE_POINT_MARKER_UNVERIFIED'
        with self.subTest(device_link='missing'):
            self._change(data,GROUND_FLAG+'/Device',lambda b:b.update(key='Decorative Label'),point_gap)
        with self.subTest(device_link='foreign'):
            self._change(data,GROUND_FLAG+'/Device',lambda b:b.update(partitionId='unowned-partition'),point_gap)
        with self.subTest(device_meta='foreign'):
            path=_page(data); raw=data['files'][path]
            mutated=_patch_marker_device_meta(raw,lambda meta:meta.update(partitionId='unowned-partition'))
            self._denied(_rebind(data,path,mutated),point_gap)

    def test_explicit_instance_global_net_name_can_corroborate_but_cannot_supply_device_meta(self):
        data=synthetic_cut(point_ground=True)
        path=_page(data); raw=data['files'][path]
        with_name=_insert_page_row(raw,'ATTR','fixture-local-explicit-ground',
            dict(parentId=GROUND_FLAG,key='Global Net Name',value='GND',yAxisDirection='up'))
        positive=_rebind(data,path,with_name)
        out=rc.review_bracketed_rc(**positive)
        self.assertEqual(out['status'],'REFERENCE_ONLY',out)
        marker=out['saved_reference_legs']['C51']['schematic']['markers'][0]
        self.assertEqual(marker['owner'],GROUND_FLAG)
        self.assertIsInstance(marker['name_line'],int)
        without_meta_name=_patch_marker_device_meta(with_name,lambda meta:meta['attributes'].pop('Global Net Name'))
        self._denied(_rebind(data,path,without_meta_name),'SAVED_SCH_REFERENCE_NET_UNVERIFIED')


if __name__ == '__main__':
    unittest.main()
