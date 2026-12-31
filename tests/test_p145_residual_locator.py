"""Fresh public synthetic residual endpoint locator, never physical proof."""
from unittest import TestCase
from forgepcb import native_file_residual as residual, native_file_residual_intent as intent
import a28_residual_fixture as fixture
import test_a28_native_residual_intent as declared_side
import test_pcb_preflight as saved

class ResidualEndpointLocator(TestCase):
    def scene(self, disconnected):
        scene=fixture.ResidualFixture(self)
        parent=scene.make('p145-new-case-before',retired=False)
        current=scene.make('p145-new-case-after',retired=False,metadata_revision=True)
        if disconnected:
            def edit(rows):
                line,=(body for head,body in rows if head['type']=='LINE' and head['id']=='track:0')
                self.assertEqual((line['startX'],line['endX']),(60,360))
                line['endX']=322
            saved.edit(current.files.pcb,'PCB',fixture.PCB,edit)
            current=scene.repin(current.root,current.files,'p145-new-case-after')
        p,c=parent.capture(),current.capture()
        raw=declared_side.A28ResidualIntentTests.declaration(p,c,retired=False)
        for side in ('parent','current'):
            raw[side]['line_intents'].append(dict(object_id='track:0',retain=False,purpose='ROUTE',reason='independent synthetic comparison route'))
        bound,proof=intent.read_terminal_change(p,c,supplied=declared_side.A28ResidualIntentTests.supplied(p,c,declared=raw))
        self.assertEqual(proof['state'],'BOUND')
        self.assertIsNotNone(bound)
        return p,c,bound
    def test_only_current_saved_disconnected_pair_localizes_its_bound_endpoints(self):
        p,c,bound=self.scene(True)
        ans=residual.analyze(p,c,operands=bound,native_layer=2,net_id='A',anchor_pad_net_ids=(fixture.A,fixture.B))
        self.assertEqual((ans['main_path'],ans['state'],ans['evaluated'],ans['pieces_complete'],ans['intent_complete']),('DISCONNECTED','UNKNOWN',True,True,True))
        self.assertFalse(ans['write_authorized'] or ans['release_authorized'] or ans['candidates'])
        issue,=[i for i in ans['issues'] if i['code']=='RESIDUAL_REVIEW_COVERAGE_UNVERIFIED']
        self.assertEqual((issue['state'],issue['input'],issue['version'],issue['cause']),('UNKNOWN','residual_pieces','current','saved_pair_disconnected'))
        a,b=[next(t.terminal.pad_net_source for t in bound.current if t.terminal.pad_net_source.object_id==k) for k in (fixture.A,fixture.B)]
        self.assertEqual((issue['location']['object_id'],issue['related'][0]['object_id']),(fixture.A,fixture.B))
        self.assertEqual((issue['location']['line'],issue['related'][0]['line']),(a.line,b.line))
        self.assertEqual((issue['location']['kind'],issue['related'][0]['kind']),('PAD_NET','PAD_NET'))
        self.assertEqual((issue['location']['path'],issue['related'][0]['path']),(a.path,b.path))
        self.assertGreater(a.line,0);self.assertGreater(b.line,0)
    def test_connected_and_unbound_endpoint_contract_kept(self):
        p,c,bound=self.scene(False)
        ok=residual.analyze(p,c,operands=bound,native_layer=2,net_id='A',anchor_pad_net_ids=(fixture.A,fixture.B))
        self.assertEqual((ok['state'],ok['main_path']),('OBSERVED','CONNECTED'))
        self.assertFalse(any(x.get('cause')=='saved_pair_disconnected' for x in ok['issues']))
        missing=residual.analyze(p,c,operands=bound,native_layer=2,net_id='A',anchor_pad_net_ids=(fixture.A,'unbound-key'))
        self.assertEqual((missing['state'],missing['main_path'],missing['evaluated']),('UNKNOWN','UNKNOWN',False))
        last=missing['issues'][-1]
        self.assertEqual((last['code'],last['location'],last.get('cause')),('RESIDUAL_ACTIVE_ANCHORS_UNVERIFIED',None,None))
        self.assertFalse(missing['write_authorized'] or missing['release_authorized'])
