"""A271-R: explicit saved snapshot role/name fence, negative report only."""
from dataclasses import replace
from hashlib import sha256
from unittest import TestCase
from forgepcb.native_file_assembly_reconcile import (
    PinnedVerificationReport, read_reconciliation, report_is_usable, bound_table_roles)
from test_a22_native_file_endpoints import NativeFileEndpointsTests

class ReportCutTests(TestCase):
    def setUp(self):
        f=NativeFileEndpointsTests();f.setUp();self.addCleanup(f.doCleanups)
        self.s,self.fp=f.capture()
        found={x.relative_path:x for x in (self.s.entry,*self.s.pages,self.s.pcb)}
        self.e,self.b,self.a,self.p=(found[x] for x in ('入口 .eprj3','图 .epcb2','页 added.esch2','页 p.esch2'))
        self.f=f
    def check(self,s,mode,want):
        loc='报告 negative.json'
        report=None if mode=='missing' else PinnedVerificationReport('off58-r-negative-report',loc,b'{}',
            sha256(b'{}').hexdigest() if mode=='same' else '0'*64,
            '测试::工程','r1',self.fp)
        actual=read_reconciliation(s,verification_report=report,tables=())
        usable=report_is_usable(s,report);roles=bound_table_roles(s,report)
        self.assertFalse(usable);self.assertEqual(roles,())
        if want=='cut':
            reason,slot,state,fingerprint,location='native_file_cut_unverified','native_files','UNVERIFIED',None,None
        elif want=='identity':
            reason,slot,state,fingerprint,location='independent_native_identity_required','native_files','UNVERIFIED',None,None
        else:
            reason={'missing':'independent_verification_report_missing','same':'unverified_fabrication_report','wrong':'report_digest_mismatch'}[mode]
            slot,state,fingerprint,location='verification_report','MISMATCH' if mode=='wrong' else 'UNVERIFIED',self.fp,None if report is None else loc
        issue={'state':state,'reason':reason,'input':slot,'file':location,'line':None,'object_id':None,'object_ref':None,
               'next_step':'compare_independently_retained_identity' if slot=='native_files' else 'select_independently_retained_verification_report'}
        expected={'state':state,'status':'UNKNOWN' if state=='UNVERIFIED' else state,'scope':'caller_retained_assembly_tables_only',
                  'fingerprint':fingerprint,'issues':(issue,),'tables':(),'exclusions':(),'variant':None,'authorizes_manufacturing':False}
        self.assertEqual(actual,expected)
    def cases(self,variants,want):
        for label,s in variants:
            for mode in ('missing','same','wrong'):
                with self.subTest(label=label,mode=mode):self.check(s,mode,want)
    def test_wrong_project_name_and_combined_slot(self):
        self.cases([('name',replace(self.s,project_name='另一 工程')),
                    ('name-slot',replace(self.s,project_name='另一 工程',entry=self.b,pcb=self.e))],'cut')
    def test_entry_slot_swaps(self):
        self.cases([('entry-pcb',replace(self.s,entry=self.b,pcb=self.e)),
                    ('entry-added',replace(self.s,entry=self.a,pages=(self.e,self.p))),
                    ('entry-p',replace(self.s,entry=self.p,pages=(self.a,self.e)))],'cut')
    def test_pcb_page_swaps(self):
        self.cases([('pcb-added',replace(self.s,pcb=self.a,pages=(self.b,self.p))),
                    ('pcb-p',replace(self.s,pcb=self.p,pages=(self.a,self.b)))],'cut')
    def test_three_slot_cycles(self):
        self.cases([('cycle',replace(self.s,entry=self.b,pages=(self.e,self.p),pcb=self.a)),
                    ('reverse',replace(self.s,entry=self.a,pages=(self.b,self.p),pcb=self.e))],'cut')
    def test_valid_page_order_and_restoration(self):
        self.cases([('normal',self.s),('pages',replace(self.s,pages=(self.p,self.a))),('restored',self.s)],'report')
    def test_existing_identity_and_filecut_precedence(self):
        self.cases([('fingerprint',replace(self.s,observed_fingerprint='0'*64)),
                    ('bytes',replace(self.s,entry=replace(self.e,data=self.p.data)))],'cut')
        self.cases([('no-identity',replace(self.s,matched_identity=None)),
                    ('no-identity-name-slot',replace(self.s,matched_identity=None,project_name='另一 工程',entry=self.b,pcb=self.e))],'identity')
