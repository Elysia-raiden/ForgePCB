"""Independent fixed-parent regressions; no local capture or editor dependency."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from forgepcb import client_drc

LABEL='drc_group_membership_unverified'
def envelope(obj):
    return json.dumps({'ok':True,'value':obj},ensure_ascii=True,separators=(',',':')).encode()
def fixture(group_counts, labels, *, mutate=lambda a,b,c:None):
    prior=dict(state='notChecked',totalCount=0,failedItems=0,violations=[])
    final=dict(state='failed' if labels else 'passed',checkedAt=42,totalCount=len(labels),
               failedItems=0,violations=[dict(errorType=l, payload='NEVER_DISCLOSE_DRC_PAYLOAD') for l in labels])
    run=dict(state='RETURNED',start=38,end=47,result=dict(final,groups=[
             dict(name=n,count=c) for n,c in group_counts.items()]))
    mutate(prior,run,final)
    raw=tuple(map(envelope,(prior,run,final)))
    scope=client_drc.Scope('fixture-observation','a'*64,'board',tuple(group_counts),
                            tuple(sha256(b).hexdigest() for b in raw))
    return scope,raw

class IndependentDrcMapTests(TestCase):
    def test_exact_catalog_embedded_tab_preserves_legacy(self):
        # Scope.__post_init__ explicitly accepts trimmed interior whitespace.
        catalog='Safe\tSpacing'
        got=client_drc.summarize(*fixture({catalog:1},[catalog]))
        self.assertIsNotNone(got)
        self.assertEqual(got['status'],'REFERENCE_ONLY')
        self.assertEqual(got['groups'],{catalog:1})

    def test_unknown_axis_is_bounded_not_reference(self):
        got=client_drc.summarize(*fixture({'Clearance Error':1},['Safe Spacing']))
        self.assertEqual(got,dict(status='UNVERIFIED',reason=LABEL,reported_total_count=1,engineering_approval=False))

    def test_known_count_contradiction_outranks_missing_axis(self):
        self.assertIsNone(client_drc.summarize(*fixture({'Spacing':0,'Connection':2},['Spacing','Other'])))

    def test_raw_mismatch_precedes_any_axis_diagnostic(self):
        scope,raw=fixture({'Clearance Error':1},['Safe Spacing'])
        self.assertIsNone(client_drc.summarize(scope,raw[:-1]+(raw[-1]+b'\n',)))
        self.assertIsNone(client_drc.summarize(replace(scope,hashes=scope.hashes[::-1]),raw))

    def test_invalid_unmapped_labels_stay_inconclusive(self):
        for label in ("", "bad\tlabel", " x", 4, "a" * 257):
            with self.subTest(label=label):
                self.assertIsNone(client_drc.summarize(*fixture({"Clearance": 1}, [label])))
