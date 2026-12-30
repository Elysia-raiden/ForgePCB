"""Portable saved topology probes through the public synthetic closed-window fixture."""

from dataclasses import replace
import json
import unittest

from forgepcb import assembly_cut as cut, assembly_window_contract as aw, rc_bracketed_endpoint as rc
from test_assembly_window_contract import bind, digest, wire
from test_rc_bracketed_endpoint_portable import synthetic_cut


def _patch(raw, select, change):
    edited = []
    changes = 0
    for original in raw.splitlines(keepends=True):
        header, _, row = original.partition(b'||')
        fields = json.loads(header)
        body = json.loads(row.rstrip().removesuffix(b'|'))
        if select(fields,body):
            change(body)
            original = header + b'||' + wire(body) + b'|\n'
            changes += 1
        edited.append(original)
    if changes != 1:
        raise AssertionError(f'synthetic fixture change matched {changes} records')
    return b''.join(edited)


def _rebind(inputs,path,new):
    files = inputs['files'] | {path:new}
    stamps = tuple(cut.Stamp(n,len(b),digest(b)) for n,b in sorted(files.items()))
    snapshot = digest(wire([[s.name,s.size,s.sha256] for s in stamps]))
    updated = replace(inputs['held'],saved_members=stamps,saved_snapshot_sha256=snapshot)
    held,journal = bind(updated,inputs['artifacts'])
    r = inputs['registration']
    inventory = replace(r.inventory,documents=tuple(replace(d,sha256=digest(new)) if d.path == path else d
                                                     for d in r.inventory.documents))
    return inputs | dict(held=held,registration=replace(r,inventory=inventory),journal=journal,files=files)


class SavedRCTopologyTests(unittest.TestCase):
    def _denied(self, case, reason):
        outer = aw.review_single_window(case['held'],case['registration'],files=case['files'],
                                        artifacts=case['artifacts'],journal=case['journal'])
        self.assertEqual(outer['status'],'REFERENCE_ONLY')
        out = rc.review_bracketed_rc(**case)
        self.assertEqual((out['status'],out.get('reason')),('UNVERIFIED',reason),out)
        self.assertFalse({'endpoints','actual_calculation','complete_midpoint_endpoints'} & out.keys())
        self.assertFalse(any(out[k] for k in ('engineering_approval','live_grant','authorizes_write',
                                             'authorizes_dispatch','authorizes_release')))

    def test_saved_reference_pad_cannot_disagree_with_both_unchanged_originals(self):
        refs=('R76','C804','U18')
        for seed,ref,net in ((43,refs[0],'GND'),(54,refs[1],'OFFSET')):
            with self.subTest(ref=ref):
                data = synthetic_cut(seed=seed,refs=refs,midpoint='renamed-topology-test-mid')
                owner = next(r.primitive for r in data['held'].workbook_roster if r.ref == ref)
                path = next(d.path for d in data['registration'].inventory.documents if d.uid == data['held'].requested.pcb)
                def select(h,b):
                    return h['type'] == 'PAD_NET' and json.loads(h['id'])[1:3] == [owner,'1']
                mutated = _patch(data['files'][path],select,lambda b:b.update(padNet=net))
                self._denied(_rebind(data,path,mutated),'SAVED_PCB_REFERENCE_TERMINAL_CONFLICT')

    def test_selected_wire_ownership_and_axis_are_checked_separately(self):
        data = synthetic_cut(seed=58)
        path = next(d.path for d in data['registration'].inventory.documents if d.uid == data['held'].requested.page)
        def select(h,b):
            return h['type'] == 'LINE' and h['id'] == 'leg-two'
        for delta in (dict(partitionId='unowned-foreign-partition'),dict(yAxisDirection='down')):
            with self.subTest(delta=delta):
                mutated = _patch(data['files'][path],select,lambda b:b.update(delta))
                self._denied(_rebind(data,path,mutated),'SAVED_MIDPOINT_LINE_SCOPE_OR_AXIS_UNVERIFIED')

    def test_extra_saved_contact_on_connected_leg_is_not_a_complete_three_pin_roster(self):
        data = synthetic_cut(seed=64)
        path = next(d.path for d in data['registration'].inventory.documents if d.uid == data['held'].requested.page)
        raw = data['files'][path]
        rows = raw.splitlines(keepends=True)
        insert = next(i for i,b in enumerate(rows) if b'"type":"LINE"' in b)
        # An ordinary local segment from the resistor's original reference pin
        # to an existing graph vertex. ENETs, workbooks and PCB are not changed.
        head = wire(dict(type='LINE',ticket=500,id='synth-added-branch'))
        body = wire(dict(lineGroup='synth-midpoint-segments',startX=16,startY=61,endX=30,endY=61))
        rows.insert(insert,head+b'||'+body+b'|\n')
        self._denied(_rebind(data,path,b''.join(rows)),'SAVED_SCH_MIDPOINT_ENDPOINT_SET_DIFFERS')

    def test_pin_touching_segment_interior_is_counted_as_a_fourth_saved_contact(self):
        data = synthetic_cut(seed=72)
        path = next(d.path for d in data['registration'].inventory.documents if d.uid == data['held'].requested.page)
        def select(h,b):
            return h['type'] == 'PIN' and h['id'] == 'terminal-1' and b.get('partId') == 'capacitor-unit'
        # Under its retained 90 degree pose this moves C51.1 to (44,61),
        # strictly inside the first original leg rather than to a graph vertex.
        mutated = _patch(data['files'][path],select,lambda b:b.update(x=9,y=5))
        self._denied(_rebind(data,path,mutated),'SAVED_SCH_MIDPOINT_ENDPOINT_SET_DIFFERS')

    def test_realistic_synthetic_topology_retains_missing_physical_evidence(self):
        refs=('R183','C200','U17')
        case = synthetic_cut(seed=85,refs=refs,values=('6800Ω','1000nF'))
        out = rc.review_bracketed_rc(**case)
        self.assertEqual((out['status'],out['actual_calculation']['status']),('REFERENCE_ONLY','MISSING_EVIDENCE'))
        self.assertEqual(set(out['endpoints']),set(refs))
        self.assertEqual((out['input_role'],out['multipart_input_pins']),('IN2+',2))
        self.assertEqual(out['physical_load'],'UNVERIFIED')
        self.assertIsNone(out['actual_calculation']['nominal_tau_s'])
        self.assertIsNone(out['actual_calculation']['nominal_fc_hz'])


if __name__ == '__main__':
    unittest.main()
