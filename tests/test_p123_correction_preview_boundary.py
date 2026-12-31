"""P123: private synthetic correction preview, no real authority or file output."""
from dataclasses import asdict, replace
from hashlib import sha256
from unittest import TestCase
from forgepcb import cross_domain as xd
from forgepcb.correction_review import Goal, Option, Policy, Probe, ProbeAccess, Receipt, compare, context_hash, model_digest
from forgepcb.eco_review import Plan, Slice
from forgepcb.manufacturing_review import REQUIRED_DOMAINS, VERSION as MANUFACTURING_VERSION
from forgepcb.placement_review import Rect
from forgepcb.project import canonical, digest
from forgepcb.route_review import Edit, Native, Proposal, Shape
from forgepcb.source_checks import Source


class DeclaredFixture:
    """All shape, model, source and protection inputs declared solely for this fixture."""
    def __init__(self, tag):
        self.tag = tag
        self.project = 'p123-private-project-' + tag
        self.before_rev, self.after_rev = 'declared-before-31', 'declared-after-32'
        self.firmware = self.source('firmware-declaration')
        self.scene = xd.Scene('synthetic-context-31', 'review-mode',
                              (('firmware_sha256', self.firmware.sha256), ('temperature-label', 7)),
                              (('A', 3), ('B', 5)), self.source('scene-independent'), 'synthetic:context-31')
        self.target = Shape('declared-target', 'fixture-link', 'trace', ('a',), Rect(0,0,2,64), 'fixture-target-before')
        self.protected = Shape('protected-peer', 'fixture-link', 'protected', ('a',), Rect(4,4,7,7), 'fixture-protected-before')
        self.unapproved = Shape('other-unapproved', 'fixture-link', 'trace', ('a',), Rect(9,9,11,12), 'fixture-other-before')
        self.parent = Native(self.project, self.before_rev, 'nm', 'synthetic-stack-31', (self.target,self.protected,self.unapproved), True)
        self.trim = replace(self.target,envelope=Rect(0,0,2,39),geometry_ref='fixture-target-only-new')
        self.local = replace(self.parent,revision=self.after_rev,shapes=(self.trim,self.protected,self.unapproved))
        self.frame0 = xd.Frame(self.project,self.before_rev,self.parent.fingerprint,'synthetic-stack-31','synthetic-assembly-31','synthetic','filled',digest(tag+'before'))
        self.limits = tuple(xd.Limit(point,self.scene.id,point,'loaded_voltage',1200,1700,self.source('limit-'+point),'independent:synthetic-range') for point in ('A','B'))
        self.channel = xd.Channel(self.scene.id,'fixture-rail',('left','right'),self.source('channel-independent'),'fixture-ports')
        self.probe = Probe('synthetic-checkpoint-31',(self.scene.id,'A'),'fixture-IC','fixture-testpoint','fixture-reference',self.source('point-declaration'),'Synthetic value only; no physical reading.','Independent observation required before any real claim.')
        self.initial = self.view(self.frame0, before=True)
        self.policy = Policy(self.frame0,model_digest(self.initial),self.source('policy-independent'),self.firmware,31,('declared-target',),('protected-peer',),(self.scene,),self.limits,(self.channel,),(Goal((self.scene.id,'A'),'numeric',self.source('declared-target-goal')),),(self.probe,),True)
        self.plan = self.plan_for(self.local, (Edit('declared-target',self.target,self.trim),), (Slice('declared-target','trimmed-fraction',(39,64)),))

    def source(self, name):
        label='synthetic-private:'+self.tag+':'+name
        return Source(label,'fixture-declaration-31',sha256(label.encode()).hexdigest())

    def plan_for(self, native, edits, slices):
        route=Proposal('candidate-'+self.tag,self.parent.fingerprint,'fixture:independent-local-preview','target-only declared candidate','review synthetic ranges; no actual change command',edits,25,0)
        return Plan('synthetic-operation-preview-'+self.tag,native.revision,digest([self.tag,'diagnosis']),digest([self.tag,'route policy']),slices,route)

    def frame(self,native):
        return replace(self.frame0,revision=native.revision,native_hash=native.fingerprint,fill_hash=digest([self.tag,native.fingerprint,'synthetic-final']))

    def proof(self,frame,relation):
        return xd.Proof(frame.fingerprint,self.scene.fingerprint,'synthetic',relation,self.source(frame.revision+':'+relation),'fixture:input','fixture-method',True)

    def view(self,frame,before=False,omitted=False):
        notes=(xd.Reading(self.limits[0].key,'A',1100 if before else 1350,'uV',self.proof(frame,'numeric'),True),
               xd.Reading(self.limits[1].key,'B',1475,'uV',self.proof(frame,'numeric'),True))
        if omitted:notes=notes[:1]
        channel=xd.Return(self.channel.key,self.channel.endpoints,'CONNECTED','COVERED',(('left','fixture-trace','right'),),(),'fixture reference',self.proof(frame,'channel'))
        return xd.View(frame,notes,(channel,),route_length_nm=64 if before else 39)

    def receipt(self,domain,scene,binding,report):
        packet=canonical(dict(domain=domain,scene=scene,context_hash=binding,report=report)); role=self.source('synthetic-receipt:'+domain+':'+str(scene))
        return Receipt(replace(role,sha256=sha256(packet.encode()).hexdigest()),packet)

    def eco(self,option):
        return dict(state='VERIFIED_DRY_RUN',reasons=[],base_hash=self.parent.fingerprint,active_hash=self.parent.fingerprint,candidate_hash=option.native.fingerprint,write_authorized=False,release_authorized=False,route_report=dict(parent_hash=self.parent.fingerprint,trials=[dict(candidate_id=option.plan.route.candidate_id,revision=option.native.revision,state='READY_FOR_REVIEW',issues=[],channels=[{'synthetic_fixture':1}],guards=[{'synthetic_fixture':1}])]))

    def manufacture(self,option):
        return dict(version=MANUFACTURING_VERSION,scope=dict(project_id=self.project,revision=option.native.revision,variant='synthetic-assembly-31',mode=self.scene.mode),parent_revision=self.before_rev,status='COMPARED',candidate='NEW_CANDIDATE',blockers=[],domains={k:{'status':'MATCH'} for k in REQUIRED_DOMAINS},rechecks=['electrical_original_modes'],manufacturing_release='NOT_AUTHORIZED',physical_verification='NOT_REQUESTED')

    def option(self,kind):
        native=self.local; plan=self.plan
        if kind=='wrong-target':
            other=replace(self.unapproved,geometry_ref='wrong-target-replacement')
            native=replace(native,shapes=(self.target,self.protected,other))
        elif kind=='protected-side-change':
            peer=replace(self.protected,geometry_ref='changed-frozen-protected-peer')
            native=replace(native,shapes=(self.trim,peer,self.unapproved)); plan=self.plan_for(native,(Edit('declared-target',self.target,self.trim),Edit('protected-peer',self.protected,peer)),(Slice('declared-target','trimmed-fraction',(39,64)),Slice('protected-peer','unapproved-change',(1,2))))
        elif kind=='unknown-nontarget':
            peer=replace(self.unapproved,geometry_ref='unexplained-other-change')
            native=replace(native,shapes=(self.trim,self.protected,peer))
        final=None if kind=='missing-final' else self.view(self.frame(native),omitted=kind=='missing-observation')
        bare=Option(plan,native,final,(),()); binding=context_hash(self.policy,bare)
        receipts=(self.receipt('eco',None,binding,self.eco(bare)),self.receipt('manufacturing',self.scene.id,binding,self.manufacture(bare)))
        a=ProbeAccess(self.probe.probe_id,binding,self.probe.point_id,self.probe.reference_id,True,self.source('independent-access'))
        access=() if kind=='missing-access' else (replace(a,source=replace(a.source,sha256=a.fingerprint)),)
        o=replace(bare,receipts=receipts,access=access)
        sources={x.source for x in (*o.receipts,*o.access)}
        for v in (self.initial,final):
            if v is not None:sources.update(x.proof.source for x in (*v.numeric,*v.channels,*v.risks))
        return o,tuple(sorted(sources,key=lambda src:src.reference))

    def read(self,kind):
        option,sources=self.option(kind)
        answer=compare(self.policy,self.parent,self.initial,(option,),reviewed_sources=sources)
        return {'classification':'synthetic isolated evidence fixture, no real issuer','policy':self.policy,'parent':self.parent,'initial':self.initial,'option':option,'reviewed_sources':sources,'actual':answer}


KINDS=('correct','missing-final','missing-observation','missing-access','wrong-target','protected-side-change','unknown-nontarget')


class P123CorrectionPreviewBoundary(TestCase):
    def read(self,kind):
        res=DeclaredFixture('ordinary-discovery-'+kind).read(kind); answer=res['actual']; row,=answer['options']
        self.assertIsNone(answer['selected']);self.assertEqual(answer['hardware_verdict'],'UNKNOWN');self.assertEqual(answer['parent_preserved'],'declared-before-31')
        self.assertFalse(answer['write_authorized']);self.assertFalse(answer['release_authorized']);self.assertFalse(row['write_authorized']);self.assertFalse(row['release_authorized']);self.assertEqual(row['physical_verification'],'NOT_MEASURED')
        self.assertNotIn('execute_authorized',answer);self.assertNotIn('rollback_authorized',answer)
        return row

    def test_correct_preview_is_synthetic_reviewable_only(self):
        row=self.read('correct');self.assertEqual(row['status'],'SYNTHETIC_REVIEWABLE');self.assertEqual(row['varied_objects'],['declared-target']);self.assertEqual(row['issues'],[]);self.assertEqual(len(row['debug_checklist']),1);self.assertIsNone(row['debug_checklist'][0]['measurement'])

    def test_missing_final_and_missing_observation_are_unknown(self):
        for kind,code in [('missing-final','cross_domain_inputs_missing'),('missing-observation','missing_observation')]:
            with self.subTest(kind=kind):
                row=self.read(kind);self.assertEqual(row['status'],'UNKNOWN');self.assertIn(code,{x['code'] for x in row['issues']});self.assertEqual(row['debug_checklist'],[])

    def test_missing_final_access_does_not_give_instruction(self):
        row=self.read('missing-access');self.assertEqual(row['status'],'UNKNOWN');self.assertIn('probe_access_unreviewed',{x['code'] for x in row['issues']});self.assertEqual(row['debug_checklist'],[])

    def test_wrong_target_protected_and_unknown_non_target_rejected(self):
        for kind,code in [('wrong-target','candidate_delta_not_the_reviewed_eco'),('protected-side-change','protected_object_changed'),('unknown-nontarget','object_not_editable')]:
            with self.subTest(kind=kind):
                row=self.read(kind);self.assertEqual(row['status'],'REJECTED');self.assertIn(code,{x['code'] for x in row['issues']});self.assertEqual(row['debug_checklist'],[]);self.assertIsNone(row['cross_domain'])
