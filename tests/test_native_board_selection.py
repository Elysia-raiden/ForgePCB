"""Synthetic contracts for explicit static selection, without project files or an editor."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_board_selection as select


def source(i):
    return f'{i:016x}'


def json_bytes(value):
    return json.dumps(value,ensure_ascii=False,separators=(',',':')).encode('utf8')


def hash_of(value):
    return sha256(value).hexdigest()


def native_row(typ, data):
    return json_bytes({'type':typ}) + b'||' + json_bytes(data) + b'|\n'


def carrier(role,uid,title,parent):
    main,edge=('SCH_PAGE','schematic') if role=='page' else ('PCB','board')
    yield native_row('DOCHEAD',{'docType':'SYMBOL','uuid':'synthetic-library-member'})
    yield native_row('META',{'title':title})  # Same text in a library is not page/PCB evidence.
    yield native_row('DOCHEAD',{'docType':main,'uuid':uid})
    yield native_row('META',{'title':title,edge:parent})


class StaticBoardSelectionTests(TestCase):
    def setUp(self):
        self.a=select.Chain(*map(source,(301,201,101,401)))
        self.b=select.Chain(*map(source,(302,202,102,402)))
        self.extra_page=source(303)
        a,b=self.a,self.b
        self.profile={'boards':{a.board:{'uuid':a.board,'title':'Left'},b.board:{'uuid':b.board,'title':'Right'}},
                      'schematics':{a.sch:{'uuid':a.sch,'name':'West','board':a.board},b.sch:{'uuid':b.sch,'name':'East','board':b.board}},
                      'sheets':{a.page:{'uuid':a.page,'title':'Throttle','schematic_uuid':a.sch},
                                b.page:{'uuid':b.page,'title':'Latch','schematic_uuid':b.sch},
                                self.extra_page:{'uuid':self.extra_page,'title':'Logic','schematic_uuid':a.sch}},
                      'pcbs':{a.pcb:{'uuid':a.pcb,'title':'Panel-A','board':a.board},b.pcb:{'uuid':b.pcb,'title':'Panel-B','board':b.board}}}
        self.entry='synthetic.eprj3'
        # Entry intentionally points its optional default at a different board.
        self.files={self.entry:self.entry_bytes()}
        docs=[]
        items=[('pcb',a.pcb,'Panel-A',a.board,'pcb/00-not-selected.epcb2'),
               ('pcb',b.pcb,'Panel-B',b.board,'pcb/99-selected-by-id.epcb2'),
               ('page',a.page,'Throttle',a.sch,'sch/directory/Latch.esch2'),
               ('page',self.extra_page,'Logic',a.sch,'sch/directory/Logic.esch2'),
               ('page',b.page,'Latch',b.sch,'sch/directory/Throttle.esch2')]
        for role,uid,title,parent,path in items:
            data=b''.join(carrier(role,uid,title,parent))
            self.files[path]=data
            docs.append(select.Document(role,uid,title,parent,path,hash_of(data)))
        self.pin=select.Pin(b,self.entry,hash_of(self.files[self.entry]),
                            tuple(sorted((key,value['title']) for key,value in self.profile['boards'].items())),
                            tuple(sorted((key,value['name'],value['board']) for key,value in self.profile['schematics'].items())),
                            tuple(docs))

    def entry_bytes(self, profile=None):
        return json_bytes({'format':'folder','default_sheet':self.a.page,'profile':profile if profile is not None else self.profile})

    def doc(self,uid):
        return next(d for d in self.pin.documents if d.uid==uid)

    def answer(self):
        return select.select_bytes(requested=self.b,independent=self.pin,members=self.files)

    def reject(self,reason,**overrides):
        args=dict(requested=self.b,independent=self.pin,members=self.files)|overrides
        with self.assertRaises(select.Rejected) as failure:
            select.select_bytes(**args)
        self.assertEqual(str(failure.exception),reason)

    def fixture_repin(self,path,replacement):
        # A new digest for a synthetic negative fixture lets the test reach identity checks.
        doc=tuple(replace(d,sha256=hash_of(replacement)) if d.path==path else d for d in self.pin.documents)
        pin=replace(self.pin,documents=doc,entry_sha256=hash_of(replacement) if path==self.entry else self.pin.entry_sha256)
        return dict(independent=pin,members=self.files|{path:replacement})

    def test_explicit_id_over_default_names_order_and_protection(self):
        original=dict(self.files)
        active=self.answer()
        self.assertEqual(active['status'],'REFERENCE_ONLY')
        self.assertEqual(active['active']['page']['path'],self.doc(self.b.page).path)
        self.assertEqual(active['active']['pcb']['path'],self.doc(self.b.pcb).path)
        self.assertEqual((active['active']['page']['dochead_line'],active['active']['page']['meta_line']),(3,4))
        self.assertEqual({r['path']:r['sha256'] for r in active['protected']},
                         {d.path:d.sha256 for d in self.pin.documents if d.uid not in (self.b.pcb,self.b.page)})
        self.assertTrue(all(active[k] is False for k in ('authorizes_write','engineering_approval','authorizes_dispatch','authorizes_release')))
        self.assertEqual(select.select_bytes(requested=self.b,independent=replace(self.pin,documents=self.pin.documents[::-1]),
                                            members=dict(reversed(tuple(self.files.items())))),active)
        self.assertEqual(self.files,original)

    def test_other_board_only_with_its_own_explicit_relation(self):
        self.reject('request_pin_mismatch',requested=self.a)
        self.reject('explicit_pin_and_request_required',requested='Left')
        self.reject('explicit_pin_and_request_required',independent=None)
        alternate=select.select_bytes(requested=self.a,independent=replace(self.pin,request=self.a),members=self.files)
        self.assertEqual(alternate['active']['pcb']['uid'],self.a.pcb)
        self.assertIn(self.b.pcb,{r['uid'] for r in alternate['protected']})

    def test_rejects_retied_board_and_wrong_page_even_if_claimed_in_both_relations(self):
        for wrong in (replace(self.b,pcb=self.a.pcb),replace(self.b,page=self.a.page),replace(self.b,sch=self.a.sch)):
            with self.subTest(wrong=wrong):
                self.reject('requested_chain_mismatch',requested=wrong,independent=replace(self.pin,request=wrong))

    def test_mixed_revisions_rejected_including_protected_member(self):
        for key,expected in ((self.entry,'entry_digest_mismatch'),(self.doc(self.b.page).path,'member_digest_mismatch'),
                             (self.doc(self.a.page).path,'member_digest_mismatch'),(self.doc(self.a.pcb).path,'member_digest_mismatch')):
            with self.subTest(key=key):
                self.reject(expected if key==self.entry else expected+':'+key,members=self.files|{key:self.files[key]+b' '})

    def test_missing_other_board_missing_target_and_shadow_fail_closed(self):
        for uid in (self.a.pcb,self.a.page,self.b.pcb,self.b.page):
            with self.subTest(uid=uid):
                self.reject('protected_inventory_mismatch',members={k:v for k,v in self.files.items() if k!=self.doc(uid).path})
        self.reject('protected_inventory_mismatch',members=self.files|{'pcb/invisible-copy.epcb2':self.files[self.doc(self.a.pcb).path]})

    def test_title_or_filename_does_not_replace_native_uuid(self):
        target=self.doc(self.b.pcb)
        wrong=b''.join(carrier('pcb',source(411),target.title,target.parent))
        self.reject('primary_identity_mismatch:'+target.path,**self.fixture_repin(target.path,wrong))
        wrong=b''.join(carrier('pcb',target.uid,target.title,self.a.board))
        self.reject('primary_meta_binding_mismatch:'+target.path,**self.fixture_repin(target.path,wrong))

    def test_duplicate_json_keys_manifest_identity_and_normalized_title(self):
        self.reject('duplicate_json_key',**self.fixture_repin(self.entry,self.files[self.entry].replace(b'"format":"folder"',b'"format":"folder","format":"folder"')))
        profile=deepcopy(self.profile)
        profile['pcbs'][self.b.page]=profile['pcbs'].pop(self.b.pcb)|{'uuid':self.b.page}
        self.reject('duplicate_declared_uuid',**self.fixture_repin(self.entry,self.entry_bytes(profile)))
        profile=deepcopy(self.profile)
        profile['pcbs'][self.a.pcb]['title']='PANEL-b'
        self.reject('duplicate_title:pcbs',**self.fixture_repin(self.entry,self.entry_bytes(profile)))

    def test_wrong_declared_key_and_nonbijective_pcb_ownership(self):
        profile=deepcopy(self.profile)
        profile['pcbs'][self.b.pcb]['uuid']=self.a.pcb
        self.reject('declared_key_id_mismatch:pcbs',**self.fixture_repin(self.entry,self.entry_bytes(profile)))
        profile=deepcopy(self.profile)
        profile['pcbs'][self.b.pcb]['board']=self.a.board
        self.reject('board_coverage_ambiguous',**self.fixture_repin(self.entry,self.entry_bytes(profile)))

    def test_duplicate_pinned_document_case_alias_and_traversal(self):
        original=self.doc(self.b.pcb)
        docs=self.pin.documents
        dup=replace(original,path='pcb/hidden.epcb2')
        self.reject('duplicate_pinned_document',independent=replace(self.pin,documents=docs+(dup,)))
        alias=replace(original,uid=source(499),path=original.path.upper())
        self.reject('duplicate_pinned_path',independent=replace(self.pin,documents=docs+(alias,)))
        self.reject('invalid_path',independent=replace(self.pin,documents=docs+(replace(dup,path='pcb/../../elsewhere.epcb2'),)))

    def test_native_duplicate_primary_meta_and_foreign_primary_fail(self):
        d=self.doc(self.b.pcb); raw=self.files[d.path]
        second=native_row('DOCHEAD',{'docType':'PCB','uuid':source(498)})
        self.reject('duplicate_or_invalid_primary:'+d.path,**self.fixture_repin(d.path,raw+second))
        second=native_row('META',{'title':d.title,'board':d.parent})
        self.reject('duplicate_primary_meta:'+d.path,**self.fixture_repin(d.path,raw+second))
        second=native_row('DOCHEAD',{'docType':'SCH_PAGE','uuid':source(498)})
        self.reject('foreign_primary:'+d.path,**self.fixture_repin(d.path,raw+second))

    def test_static_selection_never_uses_live_files_or_network(self):
        with (patch('builtins.open',side_effect=AssertionError('unexpected Python open')),
              patch('os.open',side_effect=AssertionError('unexpected low-level open')),
              patch('socket.socket',side_effect=AssertionError('unexpected network'))):
            self.assertEqual(self.answer()['status'],'REFERENCE_ONLY')
        self.assertFalse(hasattr(select,'select_directory'))
        self.assertFalse(hasattr(select,'_disk'))


class IndependentlyScopedPageTitleTests(TestCase):
    """Both boards use the same display name and path basename, but different parents."""

    def fixture(self, *, add_same_parent=False):
        chains = [
            select.Chain(*(f"{x:032x}" for x in group))
            for group in ((101, 201, 301, 401), (102, 202, 302, 402))
        ]
        categories = {name: {} for name in ("boards", "schematics", "sheets", "pcbs")}
        rows, files = [], {}

        def add(role, uid, title, parent, path):
            native = b"".join(carrier(role, uid, title, parent))
            files[path] = native
            rows.append(select.Document(role, uid, title, parent, path, hash_of(native)))

        for label, link in zip(("first", "second"), chains):
            categories["boards"][link.board] = {"uuid": link.board, "title": f"board {label}"}
            categories["schematics"][link.sch] = {"uuid": link.sch, "name": f"root {label}", "board": link.board}
            categories["sheets"][link.page] = {"uuid": link.page, "title": "Caf\u00e9", "schematic_uuid": link.sch}
            categories["pcbs"][link.pcb] = {"uuid": link.pcb, "title": f"layout {label}", "board": link.board}
            add("page", link.page, "Caf\u00e9", link.sch, f"sch/{label}/page.esch2")
            add("pcb", link.pcb, f"layout {label}", link.board, f"pcb/{label}/board.epcb2")
        if add_same_parent:
            extra, parent = f"{600:032x}", chains[0].sch
            categories["sheets"][extra] = {"uuid": extra, "title": "CAFE\u0301", "schematic_uuid": parent}
            add("page", extra, "CAFE\u0301", parent, "sch/first/duplicate.esch2")
        entry = "scoped.eprj3"
        files[entry] = json_bytes({"format": "folder", "profile": categories, "default_sheet": chains[0].page})
        pin = select.Pin(
            chains[0], entry, hash_of(files[entry]),
            tuple(sorted((uid, row["title"]) for uid, row in categories["boards"].items())),
            tuple(sorted((uid, row["name"], row["board"]) for uid, row in categories["schematics"].items())),
            tuple(reversed(rows)),
        )
        return chains, pin, files

    def test_same_display_title_across_parents_is_selected_both_ways(self):
        chains, pin, files = self.fixture()
        for i, chain in enumerate(chains):
            other = chains[1 - i]
            with self.subTest(i=i):
                answer = select.select_bytes(requested=chain, independent=replace(pin, request=chain), members=files)
                self.assertEqual(answer["status"], "REFERENCE_ONLY")
                self.assertEqual((answer["active"]["page"]["uid"], answer["active"]["page"]["parent"],
                                  answer["active"]["pcb"]["uid"]), (chain.page, chain.sch, chain.pcb))
                self.assertEqual({doc["uid"] for doc in answer["protected"]}, {other.page, other.pcb})

    def test_normalized_same_title_within_same_parent_still_rejected(self):
        chains, pin, files = self.fixture(add_same_parent=True)
        for chain in chains:
            with self.subTest(chain=chain), self.assertRaisesRegex(select.Rejected, "^duplicate_title:sheets$"):
                select.select_bytes(requested=chain, independent=replace(pin, request=chain), members=files)

    def test_same_title_cannot_be_borrowed_or_replace_same_version_evidence(self):
        (first, second), pin, files = self.fixture()
        cross = replace(first, page=second.page)
        with self.assertRaisesRegex(select.Rejected, "^requested_chain_mismatch$"):
            select.select_bytes(requested=cross, independent=replace(pin, request=cross), members=files)
        removed = dict(files)
        del removed["sch/first/page.esch2"]
        with self.assertRaisesRegex(select.Rejected, "^protected_inventory_mismatch$"):
            select.select_bytes(requested=first, independent=pin, members=removed)
