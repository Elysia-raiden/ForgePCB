"""Independent synthetic two-page/two-unit producer."""
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import board_netlists, multipart_map, native_board_selection as native, page_roles

UID, REF, PROJECT, SESSION = 'uid-multipart', 'U12', 'synthetic-project', 'synthetic-session'
SYMBOL, DEVICE, FOOT = 'symbol-original', 'device-original', 'footprint-original'
PAGE_A, PAGE_B, SCHEMATIC, BOARD, PCB = (f'{i:016x}' for i in (1,2,3,4,5))
AUX_PAGE, AUX_SCH, AUX_BOARD, AUX_PCB = (f'{i:016x}' for i in (6,7,8,9))
CHAIN = native.Chain(PAGE_A, SCHEMATIC, BOARD, PCB)
ALPHA, BETA = 'compound-left', 'compound-right'
TARGETS = {ALPHA:('1','2'), BETA:('01','3')}
NETS = {'1':'','2':'shared-supply','01':'','3':'shared-supply'}
ROLE_ENUM = dict(COMPONENT='part',NET_FLAG='netflag',NET_PORT='netport',DRAWING='sheet',
                 NON_ELECTRICAL_FLAG='nonElectrical_symbol',SHORT_CIRCUIT_FLAG='short_symbol',
                 OFF_PAGE_CONNECTOR='offPageConnector',DIFFERENTIAL_PAIRS_FLAG='diffPairsFlag',CBB_SYMBOL='block_symbol')


def wire(data):return json.dumps(data,separators=(',',':'),ensure_ascii=False).encode()

def digest(raw):return sha256(raw).hexdigest()

def row(kind,ident,body):
    header=dict(type=kind,ticket=1)
    if ident is not None:header['id']=wire(ident).decode() if type(ident) is list else ident
    return wire(header)+b'||'+wire(body)+b'|\n'

def head(kind,ident,**fields):return row('DOCHEAD',None,dict(docType=kind,uuid=ident,client='portable-fixture',**fields))

def attr(owner,key,value,**opts):
    return row('ATTR',owner+'/'+key,dict(parentId=owner,key=key,value=value,**opts))

def symbol(ident=SYMBOL,*, omit_pin=None, alias_number=False, disguise=False):
    buf=head('SYMBOL',ident,version=20261231)
    for unit,pins in TARGETS.items():
        buf+=row('PART',unit,dict(title='same display' if not disguise else 'rewritten display'))
        for pin in pins:
            if pin==omit_pin:continue
            atom='symbol-pin/'+pin
            buf+=row('PIN',atom,dict(partId=unit))
            buf+=attr(atom,'Pin Number','1' if alias_number and pin=='01' else pin,partId=unit)
            buf+=attr(atom,'Pin Name','NC' if NETS[pin]=='' else 'SUPPLY',partId=unit)
    return buf

def page(page_uid,title,unit,*, symbol_id=SYMBOL, omit_symbol_pin=None, alias_number=False, disguise=False):
    buf=head('SCH_PAGE',page_uid)+row('META','META',dict(title=title,schematic=SCHEMATIC))
    buf+=row('COMPONENT','same-local-id',dict(partId=unit,attrs={}))
    for field,val in (('Unique ID',UID),('Designator',REF),('Device',DEVICE),('Symbol',symbol_id)):
        buf+=attr('same-local-id',field,val)
    return buf+symbol(symbol_id,omit_pin=omit_symbol_pin,alias_number=alias_number,disguise=disguise)

def physical(omit_pad_net=None,duplicate_uid=False,foreign_owner=False):
    buf=head('PCB',PCB)+row('META','META',dict(title='Fixture board',board=BOARD))
    opts={'docType':'SCH_PAGE'} if foreign_owner else {}
    buf+=row('COMPONENT','physical-id',dict(attrs={'Unique ID':UID},**opts))
    if duplicate_uid:
        buf+=row('COMPONENT','other-physical-id',dict(attrs={'Unique ID':UID}))
    for k,v in (('Designator',REF),('Device',DEVICE),('Footprint',FOOT)):
        buf+=attr('physical-id',k,v)
    for number,net in NETS.items():
        if number!=omit_pad_net:
            buf+=row('PAD_NET',['PAD_NET','physical-id',number,'pad-'+number],{'padNet':net})
    buf+=head('FOOTPRINT',FOOT)
    for number in NETS:
        buf+=row('PAD','pad-'+number,dict(num=number))
    return buf


def reply(page_id,schematic):
    focus=dict(doc=page_id,project=PROJECT,tab=f'{page_id}@{PROJECT}',board=BOARD,pcb=PCB,schematic=SCHEMATIC)
    groups={name:dict(enumValue=enum,ids=['same-local-id'] if name=='COMPONENT' else []) for name,enum in ROLE_ENUM.items()}
    evidence=dict(filteredTypes=['COMPONENT'],getterMap=dict(getState_ComponentType=dict(kind='string',value='part'),
        getState_AddIntoBom=dict(kind='boolean',value=True),getState_AddIntoPcb=dict(kind='boolean',value=True)),
        source=dict(ok=True,primitiveId='same-local-id',uid=UID,designator=REF,propertyFields={'Add into BOM':'yes','Convert to PCB':'yes'}))
    return wire(dict(ok=True,value=dict(text=schematic.decode(),project=PROJECT,tab=focus['tab'],before=focus,after=focus,
                                      barrier=True,ready=[PAGE_A,PAGE_B],rosterCount=1,roleCatalog=dict(groupQueries=groups),
                                      rows=[dict(id='same-local-id',uid=UID,ref=REF,roleEvidence=evidence)])))


def fixture(*, second=BETA, symbol_id=SYMBOL, omitted_symbol_pin=None, omit_pad_net=None, alias_number=False,
            different_symbol_payload=False, duplicate_uid=False, omit_enet_pin=None, foreign_owner=False):
    props={'Unique ID':UID,'Designator':REF,'Device':DEVICE,'Footprint':FOOT,'Value':'same display'}
    def enet(role,extra):
        component=dict(props=props|extra,pinInfoMap={p:dict(number=p,net=n) for p,n in NETS.items() if p!=omit_enet_pin})
        return wire(dict(version='2.0.0',projectId=PROJECT,reference_role=role,components={UID:component}))
    exports=(enet('schematic',{'Symbol':SYMBOL}),enet('pcb',{}))
    profile=dict(boards={BOARD:dict(uuid=BOARD,title='Fixture board'),AUX_BOARD:dict(uuid=AUX_BOARD,title='Protected board')},
        schematics={SCHEMATIC:dict(uuid=SCHEMATIC,name='Fixture sch',board=BOARD),AUX_SCH:dict(uuid=AUX_SCH,name='Protected sch',board=AUX_BOARD)},
        sheets={i:dict(uuid=i,title=t,schematic_uuid=host) for i,t,host in ((PAGE_A,'Alpha',SCHEMATIC),(PAGE_B,'Beta',SCHEMATIC),(AUX_PAGE,'Other',AUX_SCH))},
        pcbs={PCB:dict(uuid=PCB,title='Fixture board',board=BOARD),AUX_PCB:dict(uuid=AUX_PCB,title='Protected board',board=AUX_BOARD)})
    entry='fixture.eprj3'; entry_raw=wire(dict(format='folder',default_sheet=PAGE_A,profile=profile))
    rows=[('page',PAGE_A,'Alpha',SCHEMATIC,'A.esch2',page(PAGE_A,'Alpha',ALPHA,omit_symbol_pin=omitted_symbol_pin,alias_number=alias_number)),
          ('page',PAGE_B,'Beta',SCHEMATIC,'B.esch2',page(PAGE_B,'Beta',second,symbol_id=symbol_id,omit_symbol_pin=omitted_symbol_pin,
                                                       alias_number=alias_number,disguise=different_symbol_payload)),
          ('pcb',PCB,'Fixture board',BOARD,'B.epcb2',physical(omit_pad_net,duplicate_uid,foreign_owner)),
          ('page',AUX_PAGE,'Other',AUX_SCH,'Other.esch2',head('SCH_PAGE',AUX_PAGE)+row('META','META',dict(title='Other',schematic=AUX_SCH))),
          ('pcb',AUX_PCB,'Protected board',AUX_BOARD,'Other.epcb2',head('PCB',AUX_PCB)+row('META','META',dict(title='Protected board',board=AUX_BOARD)))]
    pin=native.Pin(CHAIN,entry,digest(entry_raw),((BOARD,'Fixture board'),(AUX_BOARD,'Protected board')),
                   ((SCHEMATIC,'Fixture sch',BOARD),(AUX_SCH,'Protected sch',AUX_BOARD)),
                   tuple(native.Document(role,uid,title,home,path,digest(raw)) for role,uid,title,home,path,raw in rows))
    members={entry:entry_raw}|{path:raw for _,_,_,_,path,raw in rows}
    page_raws={i:reply(i,exports[0]) for i in (PAGE_A,PAGE_B)}
    return (board_netlists.BoardPair(pin,SESSION,PROJECT,*map(digest,exports)),CHAIN,members,SESSION,exports,page_raws,
            {k:digest(v) for k,v in page_raws.items()})


class MultipartMapTests(unittest.TestCase):
    def deny(self,options,reason):
        args=fixture(**options)
        upstream=page_roles.review_board(*args)
        self.assertEqual(upstream['status'],'REFERENCE_ONLY')
        self.assertEqual(len(upstream['board_census']['repeated'][UID]),2)
        out=multipart_map.review_multipart(*args,target_uid=UID)
        self.assertEqual((out['status'],out['reason']),('UNVERIFIED',reason),out)
        self.assertTrue({'pins','placements','physical'}.isdisjoint(out),out)
        self.assertFalse(out['engineering_approval'])

    def test_exact_distinct_01_and_1_keep_nc_and_use_saved_part_not_name(self):
        args=fixture()
        with patch('builtins.open',side_effect=AssertionError('no file reads')):
            out=multipart_map.review_multipart(*args,target_uid=UID)
        self.assertEqual(out['status'],'REFERENCE_ONLY',out)
        self.assertEqual(out['literal_empty_net_count'],2)
        self.assertEqual(set(out['pins']),set(NETS))
        for key,part in (('1',ALPHA),('01',BETA)):
            pin=out['pins'][key]
            self.assertEqual((pin['part_id'],pin['pcb_pad']['local_pad'],pin['pcb_pad']['net'],pin['symbol_pin']['display_name']),
                             (part,'pad-'+key,'','NC'))
        self.assertEqual(out['pins']['2']['pcb_pad']['net'],out['pins']['3']['pcb_pad']['net'])
        self.assertNotEqual(out['pins']['2']['part_id'],out['pins']['3']['part_id'])
        self.assertFalse(any(out[k] for k in ('engineering_approval','authorizes_write','authorizes_release','authorizes_dispatch')))

    def test_wrong_part_id_duplicate_or_not_declared(self):
        for cut in (ALPHA,'compound-left-impostor'):
            with self.subTest(cut=cut):self.deny(dict(second=cut),'saved_part_id_absent_or_repeated')

    def test_a_pin_missing_from_symbol_or_export_never_disappears(self):
        for opts in (dict(omitted_symbol_pin='3'),dict(omit_enet_pin='01')):
            with self.subTest(opts=opts):self.deny(opts,'physical_and_symbol_pin_coverage_conflict')

    def test_footprint_pad_without_pad_net_is_not_inferred_nc(self):
        self.deny(dict(omit_pad_net='01'),'physical_pad_net_coverage_incomplete')

    def test_pseudo_same_name_unrelated_symbol_and_same_uid_altered_section(self):
        self.deny(dict(symbol_id='other-symbol-same-display'),'page_instance_export_identity_conflict')
        self.deny(dict(different_symbol_payload=True),'symbol_originals_differ_between_pages')

    def test_symbol_pin_numbers_cannot_alias_even_with_same_display_and_net(self):
        self.deny(dict(alias_number=True),'symbol_physical_pin_overlap')

    def test_wrong_physical_instances_keep_all_pins_withheld(self):
        self.deny(dict(duplicate_uid=True),'physical_uid_not_unique')
        self.deny(dict(foreign_owner=True),'physical_instance_not_local')

    def test_whole_scope_hash_and_explicit_target_guards(self):
        args=fixture(); invalid=list(args); invalid[6]={**args[6],PAGE_B:'0'*64}
        for inp,target,reason in ((invalid,UID,'board_census_unverified'),(args,'missing','explicit_uid_not_repeated_in_checked_board'),
                                  (args,'','explicit_repeated_uid_required')):
            with self.subTest(reason=reason):
                out=multipart_map.review_multipart(*inp,target_uid=target)
                self.assertEqual((out['status'],out['reason']),('UNVERIFIED',reason))


def _change_selected_saved_member(args, file, kind, atom, fields, *, append=b"", document=None):
    # Synthetic only: re-pin the changed saved bytes, never change either ENET or the captured pages.
    from dataclasses import replace
    registry, requested, members, session, originals, page_raws, page_digests = args
    output, found, active = [], 0, None
    for original in members[file].splitlines(keepends=True):
        head_raw, _, payload = original.partition(b"||")
        header = json.loads(head_raw)
        key = header.get("id")
        if type(key) is str and key.startswith("["):
            key = json.loads(key)
        if header["type"] == "DOCHEAD":
            root = json.loads(payload.removesuffix(b"\n").removesuffix(b"|"))
            active = (root["docType"], root["uuid"])
        if (header["type"], key) == (kind, atom) and (document is None or active == document):
            body = json.loads(payload.removesuffix(b"\n").removesuffix(b"|"))
            output.append(head_raw + b"||" + wire(body | fields) + b"|\n" + append)
            found += 1
        else:
            output.append(original)
    assert found == 1
    edited = b"".join(output)
    pin = registry.inventory
    docs = tuple(replace(d, sha256=digest(edited)) if d.path == file else d for d in pin.documents)
    return (replace(registry, inventory=replace(pin, documents=docs)), requested,
            members | {file: edited}, session, originals, page_raws, page_digests)


class LocalMultipartRecordContract(unittest.TestCase):
    PAD_NET_KEY = ["PAD_NET", "physical-id", "1", "pad-1"]

    def review(self, args):
        # The real upstream census admits this synthetic board. The mapped pin reader
        # must independently check more than the retained physical UID.
        self.assertEqual(page_roles.review_board(*args)["status"], "REFERENCE_ONLY")
        result = multipart_map.review_multipart(*args, target_uid=UID)
        self.assertIsNone(result["selected_library"])
        self.assertEqual(result["procurement_identity"], "UNVERIFIED")
        self.assertFalse(any(result[k] for k in ("engineering_approval", "authorizes_write",
                                                "authorizes_dispatch", "authorizes_release")))
        return result

    def blocked(self, args):
        result = self.review(args)
        self.assertEqual(result["status"], "UNVERIFIED", result)
        self.assertTrue({"pins", "physical", "placements"}.isdisjoint(result), result)

    def test_original_audit_six_bad_bindings(self):
        original = fixture()
        cases = (
            ("page inline Symbol", "B.esch2", "COMPONENT", "same-local-id",
             {"attrs": {"Symbol": "unrelated-symbol-same-display"}}),
            ("page inline Device", "B.esch2", "COMPONENT", "same-local-id",
             {"attrs": {"Device": "unrelated-device-same-display"}}),
            ("PCB inline Symbol", "B.epcb2", "COMPONENT", "physical-id",
             {"attrs": {"Unique ID": UID, "Symbol": "unrelated-symbol-same-display"}}),
            ("PAD_NET foreign partition", "B.epcb2", "PAD_NET", self.PAD_NET_KEY,
             {"partitionId": "another-partition"}),
            ("PAD_NET foreign document", "B.epcb2", "PAD_NET", self.PAD_NET_KEY,
             {"docType": "SCH_PAGE"}),
            ("footprint PAD foreign partition", "B.epcb2", "PAD", "pad-1",
             {"partitionId": "another-partition"}),
        )
        for name, file, kind, atom, fields in cases:
            with self.subTest(name=name):
                self.blocked(_change_selected_saved_member(original, file, kind, atom, fields))

    def test_agreeing_inline_definition_is_not_a_second_local_authority(self):
        source = fixture()
        cases = (
            ("B.esch2", "same-local-id", {"Symbol": SYMBOL}),
            ("B.esch2", "same-local-id", {"Device": DEVICE}),
            ("B.esch2", "same-local-id", {"Symbols": ["symbol-original"]}),
            ("B.esch2", "same-local-id", {"Devices": ["device-original"]}),
            ("B.epcb2", "physical-id", {"Unique ID": UID, "Symbol": SYMBOL}),
            ("B.epcb2", "physical-id", {"Unique ID": UID, "Symbols": ["symbol-original"]}),
        )
        for file, atom, attrs in cases:
            with self.subTest(file=file, attrs=attrs):
                self.blocked(_change_selected_saved_member(source, file, "COMPONENT", atom, {"attrs": attrs}))

    def test_selected_pad_net_and_pad_require_exact_local_record_ownership(self):
        source = fixture()
        for record, atom in (("PAD_NET", self.PAD_NET_KEY), ("PAD", "pad-1")):
            for fields in ({"docType": "SCH_PAGE"}, {"partitionId": "elsewhere"}, {"lineGroup": "elsewhere"},
                           {"groupId": False}, {"groupID": 9}, {"parentId": "elsewhere"}):
                with self.subTest(record=record, fields=fields):
                    self.blocked(_change_selected_saved_member(source, "B.epcb2", record, atom, fields))

    def test_real_shaped_local_markers_preserve_literal_empty_physical_pads(self):
        source = fixture()
        source = _change_selected_saved_member(source, "B.epcb2", "PAD_NET", self.PAD_NET_KEY,
                                              {"docType": "PCB", "partitionId": "", "groupId": 0})
        source = _change_selected_saved_member(source, "B.epcb2", "PAD", "pad-1",
                                              {"docType": "FOOTPRINT", "groupId": 0})
        out = self.review(source)
        self.assertEqual(out["status"], "REFERENCE_ONLY", out)
        self.assertEqual(out["literal_empty_net_count"], 2)
        self.assertEqual(out["pins"]["1"]["pcb_pad"]["net"], "")
        self.assertEqual(out["pins"]["01"]["pcb_pad"]["net"], "")
        self.assertNotEqual(out["pins"]["1"]["pcb_pad"]["local_pad"], out["pins"]["01"]["pcb_pad"]["local_pad"])

    def test_foreign_pad_net_for_unselected_physical_instance_keeps_scope(self):
        source = fixture()
        appended = row("PAD_NET", ["PAD_NET", "unrelated-owner", "1", "pad-1"],
                       {"padNet": "", "partitionId": "other-owner"})
        cut = _change_selected_saved_member(source, "B.epcb2", "PAD_NET", self.PAD_NET_KEY, {}, append=appended)
        result = self.review(cut)
        self.assertEqual(result["status"], "REFERENCE_ONLY", result)
        self.assertEqual(set(result["pins"]), set(NETS))
        self.assertEqual(result["physical"]["owner"], "physical-id")


class LocalSymbolRecordContract(unittest.TestCase):
    ROOT = ("DOCHEAD", None, "symbol_header_not_local")
    PART = ("PART", ALPHA, "symbol_part_not_local")
    PIN = ("PIN", "symbol-pin/1", "symbol_pin_not_local")
    NUMBER = ("ATTR", "symbol-pin/1/Pin Number", "symbol_pin_attribute_not_local")
    NAME = ("ATTR", "symbol-pin/1/Pin Name", "symbol_pin_attribute_not_local")

    @staticmethod
    def edit(args, record, fields, *, append=b""):
        kind, atom, _ = record
        # Both copies stay byte-equivalent. These are freshly pinned synthetic
        # carrier bytes, so admission is not testing a stale file digest.
        for path in ("A.esch2", "B.esch2"):
            args = _change_selected_saved_member(args, path, kind, atom, fields,
                                                  append=append, document=("SYMBOL", SYMBOL))
        return args

    def review(self, args):
        self.assertEqual(page_roles.review_board(*args)["status"], "REFERENCE_ONLY")
        out = multipart_map.review_multipart(*args, target_uid=UID)
        self.assertFalse(any(out[k] for k in ("engineering_approval", "authorizes_write",
                                             "authorizes_dispatch", "authorizes_release")))
        return out

    def blocked(self, record, fields, reason=None):
        out = self.review(self.edit(fixture(), record, fields))
        self.assertEqual((out["status"], out["reason"]), ("UNVERIFIED", reason or record[2]), out)
        self.assertTrue({"pins", "physical", "placements"}.isdisjoint(out), out)

    def test_original_five_symbol_authority_negatives(self):
        for site, fields in (
            (self.PART, {"docType": "PCB"}),
            (self.PIN, {"docType": "PCB"}),
            (self.PIN, {"partitionId": "other-symbol-partition"}),
            (self.NUMBER, {"partitionId": "other-symbol-partition"}),
            (self.NAME, {"docType": "PCB"}),
        ):
            with self.subTest(site=site, fields=fields):
                self.blocked(site, fields)

    def test_consumed_symbol_rows_are_local_to_their_section(self):
        for site in (self.ROOT, self.PART, self.PIN, self.NUMBER, self.NAME):
            for fields in ({"partitionId": "foreign"}, {"lineGroup": "elsewhere"},
                           {"groupId": False}, {"groupID": 9}):
                with self.subTest(site=site, fields=fields):
                    self.blocked(site, fields)
        for site in (self.PART, self.PIN, self.NUMBER, self.NAME):
            for doc in ("SCH_PAGE", "FOOTPRINT", None, ""):
                with self.subTest(site=site, doc=doc):
                    self.blocked(site, {"docType": doc})

    def test_root_owners_and_part_pin_attribute_links(self):
        for site, fields, reason in (
            (self.ROOT, {"partId": ALPHA}, self.ROOT[2]),
            (self.ROOT, {"parentId": "other"}, self.ROOT[2]),
            (self.PART, {"partId": BETA}, self.PART[2]),
            (self.PART, {"parentId": "other"}, self.PART[2]),
            (self.PIN, {"parentId": "other"}, self.PIN[2]),
            (self.PIN, {"partId": "not-a-declared-part"}, "pin_attribute_authority_mismatch"),
            (self.NUMBER, {"parentId": "other"}, "pin_attribute_authority_mismatch"),
            (self.NAME, {"partId": BETA}, "pin_attribute_authority_mismatch"),
        ):
            with self.subTest(site=site, fields=fields):
                self.blocked(site, fields, reason)

    def test_explicit_local_markers_keep_each_pin_and_unconsumed_decoration_is_not_authority(self):
        cut = fixture()
        local = {"docType": "SYMBOL", "partitionId": "", "groupId": 0, "groupID": "", "lineGroup": ""}
        for site in (self.ROOT, self.PART, self.PIN, self.NUMBER, self.NAME):
            cut = self.edit(cut, site, local)
        unrelated = attr("symbol-pin/1", "Decorative Note", "not a pin label", docType="PCB", partitionId="elsewhere")
        cut = self.edit(cut, self.NAME, {}, append=unrelated)
        out = self.review(cut)
        self.assertEqual(out["status"], "REFERENCE_ONLY", out)
        self.assertEqual(out["literal_empty_net_count"], 2)
        self.assertEqual(out["pins"]["1"]["part_id"], ALPHA)
        self.assertEqual(out["pins"]["01"]["part_id"], BETA)
        self.assertTrue(all(out["pins"][k]["pcb_pad"]["net"] == "" for k in ("1", "01")))


class ConsumedDocumentRootContract(unittest.TestCase):
    ROOTS = (("A.esch2", "SCH_PAGE", PAGE_A), ("B.esch2", "SCH_PAGE", PAGE_B),
             ("A.esch2", "SYMBOL", SYMBOL), ("B.esch2", "SYMBOL", SYMBOL),
             ("B.epcb2", "PCB", PCB), ("B.epcb2", "FOOTPRINT", FOOT))

    @staticmethod
    def edit(args, selected, fields):
        file, kind, uid = selected
        return _change_selected_saved_member(args, file, "DOCHEAD", None, fields, document=(kind, uid))

    def review(self, args, reason=None):
        self.assertEqual(page_roles.review_board(*args)["status"], "REFERENCE_ONLY")
        out = multipart_map.review_multipart(*args, target_uid=UID)
        self.assertIsNone(out["selected_library"])
        self.assertEqual(out["procurement_identity"], "UNVERIFIED")
        self.assertFalse(any(out[k] for k in ("engineering_approval", "authorizes_write",
                                             "authorizes_dispatch", "authorizes_release")))
        if reason:
            self.assertEqual((out["status"],out["reason"]),("UNVERIFIED",reason),out)
            self.assertTrue({"pins","physical","placements"}.isdisjoint(out),out)
        else:
            self.assertEqual(out["status"],"REFERENCE_ONLY",out)
            self.assertEqual(set(out["pins"]),set(NETS))
            self.assertEqual(out["literal_empty_net_count"],2)
        return out

    def test_three_independent_consumed_root_counterexamples(self):
        cases = (
            (("B.esch2", "SCH_PAGE", PAGE_B), {"partitionId": "foreign-page-partition"}),
            (("B.epcb2", "PCB", PCB), {"lineGroup": "foreign-board-line-group"}),
            (("B.epcb2", "FOOTPRINT", FOOT), {"parentId": "foreign-parent-footprint"}),
        )
        for root, fields in cases:
            with self.subTest(root=root, fields=fields):
                self.review(self.edit(fixture(), root, fields), root[1].lower()+"_header_not_local")

    def test_each_actual_document_root_rejects_nonlocal_markers(self):
        for root in self.ROOTS:
            for bad in ({"partitionId":"external"}, {"parentId":"external"}, {"partId":"external"},
                        {"lineGroup":"external"}, {"groupId":False}, {"groupID":9}):
                with self.subTest(root=root, bad=bad):
                    self.review(self.edit(fixture(), root, bad), root[1].lower()+"_header_not_local")

    def test_each_actual_document_root_accepts_exact_local_markers(self):
        args=fixture()
        local=dict(partitionId="",parentId=None,partId="",lineGroup="",groupId=0,groupID=0)
        for root in self.ROOTS:
            args=self.edit(args,root,local)
        self.review(args)

    def test_unused_board_and_embedded_libraries_do_not_widen_root_admission(self):
        args=fixture()
        args=self.edit(args,("Other.epcb2","PCB",AUX_PCB),{"partitionId":"unselected-board"})
        args=self.edit(args,("Other.esch2","SCH_PAGE",AUX_PAGE),{"parentId":"unselected-page"})
        other_foot=head("FOOTPRINT","unused-footprint",partitionId="unselected-footprint")
        args=_change_selected_saved_member(args,"B.epcb2","PAD","pad-3",{},append=other_foot,document=("FOOTPRINT",FOOT))
        other_sym=head("SYMBOL","unused-symbol",parentId="unselected-symbol")
        args=_change_selected_saved_member(args,"B.esch2","ATTR","symbol-pin/3/Pin Name",{},
                                           append=other_sym,document=("SYMBOL",SYMBOL))
        with patch.object(multipart_map,"_section",wraps=multipart_map._section) as read_section:
            self.review(args)
        self.assertCountEqual([c.args[1:] for c in read_section.call_args_list],
                              [("SCH_PAGE",PAGE_A),("SCH_PAGE",PAGE_B),("SYMBOL",SYMBOL),
                               ("SYMBOL",SYMBOL),("PCB",PCB),("FOOTPRINT",FOOT)])

    def test_censused_page_without_target_placement_does_not_widen_root_admission(self):
        from dataclasses import replace
        reg,requested,members,session,originals,raws,_=fixture()
        third=f"{10:016x}";title="Unselected same schematic";path="third.esch2"
        third_raw=(head("SCH_PAGE",third,partitionId="outside-this-multipart-selection")
                   +row("META","META",dict(title=title,schematic=SCHEMATIC))
                   +row("COMPONENT","drawing-local",dict(attrs={})))
        entry=reg.inventory.entry
        entry_json=json.loads(members[entry])
        entry_json["profile"]["sheets"][third]=dict(uuid=third,title=title,schematic_uuid=SCHEMATIC)
        updated_entry=wire(entry_json)
        docs=reg.inventory.documents+(native.Document("page",third,title,SCHEMATIC,path,digest(third_raw)),)
        reg=replace(reg,inventory=replace(reg.inventory,entry_sha256=digest(updated_entry),documents=docs))
        third_reply=json.loads(reply(third,originals[0]))
        third_reply["value"]["rows"]=[dict(id="drawing-local",uid=None,ref=None,roleEvidence=dict(
            filteredTypes=["DRAWING"],getterMap=dict(getState_ComponentType=dict(kind="string",value="sheet")),
            source=dict(ok=True,primitiveId="drawing-local",uid=None,designator="",propertyFields={})))]
        third_reply["value"]["roleCatalog"]["groupQueries"]["COMPONENT"]["ids"]=[]
        third_reply["value"]["roleCatalog"]["groupQueries"]["DRAWING"]["ids"]=["drawing-local"]
        frames={}
        for doc,raw in (raws|{third:wire(third_reply)}).items():
            obj=json.loads(raw)
            obj["value"]["ready"]=[PAGE_A,PAGE_B,third]
            frames[doc]=wire(obj)
        args=(reg,requested,members|{entry:updated_entry,path:third_raw},session,originals,frames,
              {doc:digest(raw) for doc,raw in frames.items()})
        with patch.object(multipart_map,"_section",wraps=multipart_map._section) as read_section:
            self.review(args)
        self.assertNotIn(("SCH_PAGE",third),[c.args[1:] for c in read_section.call_args_list])


if __name__=='__main__':unittest.main()

class DirectPlacementMarkerTests(unittest.TestCase):
    def test_owner_markers_in_either_consumed_document(self):
        for file, doc, atom in (("B.esch2", ("SCH_PAGE", PAGE_B), "same-local-id"),
                                ("B.epcb2", ("PCB", PCB), "physical-id")):
            clear = attr(atom, "Group ID", 0)
            for marker, valid in ((clear, True), (attr(atom, "Reuse Block", ""), True),
                                  (attr(atom, "Group ID", 4), False),
                                  (attr(atom, "Reuse Block", "block"), False),
                                  (attr(atom, "Group ID", 0, partitionId="foreign"), False),
                                  (clear + clear, False)):
                with self.subTest(doc=doc, marker=marker):
                    held = _change_selected_saved_member(fixture(), file, "COMPONENT", atom, {},
                                                         append=marker, document=doc)
                    out = multipart_map.review_multipart(*held, target_uid=UID)
                    self.assertEqual(out["status"], "REFERENCE_ONLY" if valid else "UNVERIFIED")
                    if not valid:
                        self.assertTrue({"pins", "physical", "placements"}.isdisjoint(out))
