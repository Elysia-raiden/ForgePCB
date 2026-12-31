"""P106: independently authored software fixtures, existing read-only consumers.
No procurement, real assembly, physical assumption, holder or EDA call.
"""
from base64 import b64encode
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import assembly_cut as cut, assembly_material as material, assembly_variant_delta as variant, project
import test_assembly_material as m
import test_assembly_variant_delta as v
from test_assembly_workbook import MISSING, BLANK

OLD="C22978"
FIELD="Supplier Part"
NEW="p106-replacement-top"
U,V,W=v.UIDS
H=lambda b:sha256(b).hexdigest()


def encoded(raw): return {"sha256":H(raw),"bytes":len(raw),"base64":b64encode(raw).decode("ascii")}


def window_source(w):
    return {"held":asdict(w.held),"registration":asdict(w.registration),
            "files":{k:encoded(x) for k,x in sorted(w.files.items())},
            "artifacts":{k:encoded(x) for k,x in sorted(w.artifacts.items())},
            "journal":encoded(w.journal),"scope":"new independent synthetic role-bound input only"}


def root_stamp(root):
    result={}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            s=p.stat();result[p.relative_to(root).as_posix()]=dict(sha256=H(p.read_bytes()),size=s.st_size,mtime_ns=s.st_mtime_ns,entity=[s.st_dev,s.st_ino])
    st=root.stat();return {"entity":[st.st_dev,st.st_ino],"members":result}




class MaterialVariantBindingTests(TestCase):

    def material_guard(self,r):
        self.assertEqual((r['status'],r['physical_identity'],r['procurement_identity']),('REFERENCE_ONLY','UNVERIFIED','UNVERIFIED'))
        for k in ('authorizes_write','authorizes_release','engineering_approval','live_grant'):self.assertIs(r[k],False)

    def material_compare(self,before,after):
        pins=(window_source(before),window_source(after));r=material.compare_material_windows(before,after)
        self.material_guard(r);self.assertEqual(pins,(window_source(before),window_source(after)))
        self.assertEqual(r['chronology'],'NOT_ESTABLISHED_BY_THIS_COMPARISON')
        return r

    @staticmethod
    def code(report,uid=m.UID,field=FIELD):
        row,=[row for row in report['code_availability'] if row['uid']==uid and row['field']==field]
        return row

    @staticmethod
    def lifecycle(report,uid=m.UID,field=FIELD,sides=('schematic','pcb')):
        return [x for x in report['conflict_lifecycle'] if x['uid']==uid and x['field']==field and tuple(x['sides'])==sides]

    def test_known_old_literal_to_explicit_empty_and_loss_of_source(self):
        old=m.archive('p106-known-old',sch_value='3.3kΩ',pcb_value='3.3kΩ',bom_value='3.3kΩ',sch_supplier=OLD,pcb_supplier=OLD,bom_supplier=OLD)
        blank=m.archive('p106-explicit-new',sch_value='3.3kΩ',pcb_value='5.6kΩ',bom_value='5.6kΩ',sch_supplier=OLD,pcb_supplier='',bom_supplier='')
        missing=m.archive('p106-unobserved-new',sch_value='3.3kΩ',pcb_value='5.6kΩ',bom_value='5.6kΩ',sch_supplier=m.UNSET,pcb_supplier='',bom_supplier=MISSING)
        single=material.review_material_window(blank);self.material_guard(single)
        field=single['instances'][m.UID]['fields'][FIELD]['observed'];self.assertEqual((field['schematic']['role'],field['pcb']['role'],field['bom']['role']),('PRE_SCH','PRE_PCB','BOM'));self.assertEqual((field['schematic']['value'],field['pcb']['state'],field['pcb']['value'],field['bom']['state'],field['bom']['value']), (OLD,'EMPTY','','EMPTY',''))
        a=self.material_compare(old,blank); row=self.code(a)
        self.assertEqual((row['baseline']['coverage'],row['current']['coverage']),('COMPLETE_LITERAL','PARTIAL_EXPLICIT_EMPTY'))
        for pair in (('schematic','pcb'),('schematic','bom')):
            hit,=self.lifecycle(a,sides=pair);self.assertEqual(hit['lifecycle'],'NEW_CONFLICT_AGAINST_KNOWN_BASELINE')
        b=self.material_compare(blank,missing); row=self.code(b)
        self.assertEqual(row['current']['coverage'],'INCOMPLETE_OBSERVATION');self.assertEqual(row['current']['empty_sources'],['pcb']);self.assertEqual(row['current']['unobserved_sources'],['schematic','bom'])
        self.assertEqual(row['current']['observed']['schematic']['state'],'ABSENT');self.assertEqual(row['current']['observed']['bom']['state'],'MISSING_CELL')
        for pair in (('schematic','pcb'),('schematic','bom')):
            hit,=self.lifecycle(b,sides=pair);self.assertEqual(hit['lifecycle'],'PRIOR_CONFLICT_NOW_UNVERIFIED')

    def test_same_uid_recovery_is_literal_only_missing_prior_not_resolution(self):
        conflict=m.archive('p106-known-conflict',sch_supplier=OLD,pcb_supplier='',bom_supplier='')
        lost=m.archive('p106-lost-source',sch_supplier=m.UNSET,pcb_supplier='',bom_supplier=BLANK)
        restored=m.archive('p106-known-restored',sch_supplier=OLD,pcb_supplier=OLD,bom_supplier=OLD)
        a=self.material_compare(conflict,restored); b=self.material_compare(lost,restored)
        for pair in (('schematic','pcb'),('schematic','bom')):
            hit,=self.lifecycle(a,sides=pair);self.assertEqual(hit['lifecycle'],'LITERAL_CONFLICT_RESOLVED');self.assertEqual(hit['uid'],m.UID)
            self.assertEqual(self.lifecycle(b,sides=pair),[])
        self.assertEqual(self.code(b)['baseline']['observed']['bom']['state'],'BLANK_CELL')

    def test_same_ref_different_uid_shared_strings_never_inherit(self):
        a=m.archive('p106-removed-uid', uid=m.UID, sch_supplier=OLD,pcb_supplier='',bom_supplier='')
        shared=m.archive('p106-new-uid-same-token',uid=m.ALT_UID,sch_supplier=OLD,pcb_supplier='',bom_supplier='')
        current=m.archive('p106-new-uid-literal',uid=m.ALT_UID,sch_supplier=OLD,pcb_supplier=OLD,bom_supplier=OLD)
        self.assertEqual(a.artifacts['BOM'],shared.artifacts['BOM'])  # exact display bytes are not a UID
        for name,target in [('same_strings',shared),('new_literal',current)]:
            r=self.material_compare(a,target)
            self.assertEqual(r['same_reference_different_uid'],[{'ref':m.REF,'baseline_uid':m.UID,'current_uid':m.ALT_UID}]);self.assertEqual(r['baseline_only_uids'],[m.UID]);self.assertEqual(r['current_only_uids'],[m.ALT_UID]);self.assertEqual(r['literal_or_observation_changes'],[])
            before,after=self.code(r,m.UID),self.code(r,m.ALT_UID)
            self.assertEqual(before['current']['coverage'],'INSTANCE_NOT_PRESENT');self.assertEqual(after['baseline']['coverage'],'INSTANCE_NOT_PRESENT')
            self.assertEqual(before['baseline']['bom_binding'],'HELD_REF_COVERAGE_ONLY');self.assertEqual(after['current']['bom_binding'],'HELD_REF_COVERAGE_ONLY');self.assertEqual(before['observation_stability'],after['observation_stability']);self.assertEqual(before['observation_stability'],'INSTANCE_NOT_IN_BOTH_WINDOWS')
            hit,=self.lifecycle(r,m.UID);self.assertEqual(hit['lifecycle'],'PRIOR_CONFLICT_INSTANCE_NOT_IN_CURRENT');self.assertFalse(any(x['lifecycle']=='LITERAL_CONFLICT_RESOLVED' for x in r['conflict_lifecycle']))
            if name=='same_strings':
                hit,=self.lifecycle(r,m.ALT_UID);self.assertEqual(hit['lifecycle'],'CURRENT_CONFLICT_INSTANCE_NOT_IN_BASELINE')
            else:self.assertEqual(self.lifecycle(r,m.ALT_UID),[])

    def test_borrowed_material_roles_or_old_registration_refuse(self):
        old=m.archive('p106-borrow-before',uid=m.UID,sch_supplier=OLD,pcb_supplier='',bom_supplier='')
        new=m.archive('p106-borrow-current',uid=m.ALT_UID,sch_supplier='new-schematic',pcb_supplier='new-pcb',bom_supplier='new-bom')
        failures={};originals=[window_source(old),window_source(new)]
        for name,bad in [('old_bom',replace(new,artifacts=new.artifacts|{'BOM':old.artifacts['BOM']})),('wrong_source_role',replace(new,artifacts=new.artifacts|{'PRE_PCB':new.artifacts['PRE_SCH']})),('old_registration',replace(new,registration=old.registration)),('old_journal',replace(new,journal=old.journal))]:
            with self.subTest(name=name):
                with self.assertRaises(cut.CutMismatch) as ex:material.compare_material_windows(old,bad)
                failures[name]={'exception':type(ex.exception).__name__,'message':str(ex.exception),'comparison_returned':False}
        self.assertEqual(originals,[window_source(old),window_source(new)])

    def variant_fixture(self):
        fixture=v.AssemblyVariantDeltaTests();fixture.setUp();self.addCleanup(fixture.doCleanups);return fixture

    @staticmethod
    def translated(rows):return {(NEW if uid==U else uid):value for uid,value in rows.items()}

    def pair(self,fixture,*,wrong_footprint=False):
        change=self.translated
        old_claims={(domain,uid):({'Manufacturer Part':v.MPNS[uid]}, {}, {}) for domain in ('PCB','SCH_PAGE') for uid in (U,V)}
        before=fixture.fixture(name='p106-variant-old',native_claims=old_claims)
        mpn=change(v.MPNS)|{V:'independent-known-MPN-change'}
        claims={(domain,uid):({'Manufacturer Part':mpn[uid]}, {}, {}) for domain in ('PCB','SCH_PAGE') for uid in (NEW,V)}
        names=change(v.NAMES); native_packages=names|({NEW:'same-shape-wrong-footprint-role'} if wrong_footprint else {})
        intent={'roles':change(v.BASE_ROLES)|{V:('DNP',None,'B')},'places':change(v.DESIGN_PLACES),'pads':change(v.DESIGN_PADS), 'pins':change(v.DESIGN_PINS),'names':names,'values':change(v.VALUES)}
        after=fixture.fixture(name='p106-variant-new',refs=change(v.REFS),native_poses=change(v.NATIVE_POSES),native_pads=change(v.NATIVE_PADS),native_packages=native_packages,obs_packages=names,obs_pins=change(v.DESIGN_PINS),mpns={'sch':mpn,'pcb':mpn},intent=intent,native_claims=claims)
        return before,after

    def variant_compare(self,before,after,*,borrow=False):
        original=(root_stamp(before[0].root),root_stamp(after[0].root));self.assertNotEqual(original[0]['entity'],original[1]['entity'])
        r=variant.compare(before[0],after[0],before_anchors=before[1],after_anchors=before[1] if borrow else after[1]); self.assertIs(r['authorizes_manufacturing'],False);self.assertEqual(original,(root_stamp(before[0].root),root_stamp(after[0].root)))
        return r

    def test_real_saved_variant_replacement_same_display_and_material_keeps_known_peer_change(self):
        before,after=self.pair(self.variant_fixture());r=self.variant_compare(before,after)
        self.assertEqual(r['status'],'ENGINEERING_CHANGE');self.assertEqual({(x['object_id'],x['kind']) for x in r['engineering_changes']},{(U,'component_removed'),(NEW,'component_added'),(V,'manufacturer_part_changed')})
        change,=r['changes'];self.assertEqual(change['object_id'],V);self.assertEqual(change['assembly']['after'],{'state':'DNP','installation':None});self.assertNotIn('pose',change)
        self.assertEqual(r['material_unknown'],())
        # Same ref/old literal MPN across the independently admitted UID pair is not identity.
        old=json.loads(before[0].observations)['value']['pcb']['components']['export/'+U]['props'];new=json.loads(after[0].observations)['value']['pcb']['components']['export/'+NEW]['props']
        self.assertEqual((old['Designator'],old['Value'],old['Manufacturer Part']),(new['Designator'],new['Value'],new['Manufacturer Part']));self.assertNotEqual(old['Unique ID'],new['Unique ID'])

    def test_replacement_with_wrong_native_footprint_and_borrowed_old_pin_refused(self):
        before,after=self.pair(self.variant_fixture(),wrong_footprint=True);r=self.variant_compare(before,after)
        self.assertIn(r['status'],('MISMATCH','UNKNOWN'));self.assertEqual(r['changes'],());self.assertEqual(r['engineering_changes'],());self.assertEqual(r['issues'][0]['reason'],'saved_delivery_or_pad_evidence_unverified')
        borrowed=self.variant_compare(before,after,borrow=True);self.assertEqual(borrowed['status'],'MISMATCH');self.assertEqual(borrowed['issues'][0]['reason'],'design_digest_mismatch');self.assertEqual(borrowed['changes'],());self.assertEqual(borrowed['engineering_changes'],())
