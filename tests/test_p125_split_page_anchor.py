"""P125: independent two-page literal split-source fixture; no actual editor or NC inference."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb.split_pin import BoardScope, BoundBoard, DirectEntity, PcbEntity, Rejected
from forgepcb.split_pin_source import (LocalObject, PagePin, RetainedSources, SavedCarrier, SectionPin,
                                       SourceError, read_split_sources, partition_from_saved)


def uuid(n): return f"{n:032x}"


SCOPE = BoardScope("p125-new-software-cut",uuid(0x1251),uuid(0x1252),uuid(0x1253))
PAGES = (uuid(0x1261),uuid(0x1262))
DEVICE, SYMBOL = uuid(0x1271),uuid(0x1272)
TARGET, PEER = "p125-independent-uid", "p125-other-uid"
OWNERS = ("p125-local-alpha", "p125-local-beta")
PEER_OWNER = "p125-same-symbol-peer"
REQUIRED = tuple(LocalObject(p,c) for p,c in zip(PAGES,OWNERS))


def row(kind, atom, value):
    header={"type":kind,"ticket":18}
    if atom is not None:header["id"]=atom
    return (json.dumps(header,separators=(",",":"))+"||"+json.dumps(value,separators=(",",":"))+"|\n").encode("utf8")


def doc(role,identity,*rows):return row("DOCHEAD",None,{"docType":role,"uuid":identity,"client":"p125-synthetic"})+b"".join(rows)


def attribute(atom,owner,k,v,**extra):return row("ATTR",atom,{"parentId":owner,"key":k,"value":v,**extra})


# Independent literal source, separate numeric spellings 01/1, beta 7.
SYMBOL_BYTES=doc("SYMBOL",SYMBOL,row("META","META",{"docType":2}),row("PART","alpha",{"title":"first split role"}),
    row("PART","beta",{"title":"second split role"}),row("PIN","pin-alpha-zero",{"partId":"alpha"}),
    attribute("number-alpha-zero","pin-alpha-zero","Pin Number","01",partId="alpha"),
    row("PIN","pin-alpha-one",{"partId":"alpha"}),attribute("number-alpha-one","pin-alpha-one","Pin Number","1",partId="alpha"),
    row("PIN","pin-beta-seven",{"partId":"beta"}),attribute("number-beta-seven","pin-beta-seven","Pin Number","7",partId="beta"))
DEVICE_BYTES=doc("DEVICE",DEVICE,row("META","META",{"attributes":{"Symbol":SYMBOL}}))


def object_rows(owner,role,uid,*,reuse=False,hidden_uid=False):
    props={"Reuse Block":"p125-hidden-reference-branch"} if reuse else {}
    extra={"documentUuid":PAGES[0]} if hidden_uid else {}
    return (row("COMPONENT",owner,{"partId":role,"attrs":props}),attribute(owner+"-uid",owner,"Unique ID",uid,**extra),
            attribute(owner+"-device",owner,"Device",DEVICE),attribute(owner+"-symbol",owner,"Symbol",SYMBOL))


def carrier(side,*,reuse=False,hidden_peer=False):
    # Distinct carrier labels and physical section order. Pin hashes come from
    # independently explicit raw segments, not the product parser's projection.
    location=("pages/p125-alpha.esch2","pages/p125-beta.esch2")[side]
    pieces=(("DEVICE",DEVICE,DEVICE_BYTES),("SYMBOL",SYMBOL,SYMBOL_BYTES)) if side==0 else (("SYMBOL",SYMBOL,SYMBOL_BYTES),("DEVICE",DEVICE,DEVICE_BYTES))
    rows=(row("META","META",{"schematic":SCOPE.schematic}),)
    if side==1:
        # Separate same-symbol and same numeric literal component, physically
        # independent UID. A deliberately hidden foreign/reference branch can
        # reassert TARGET only in the negative fixture.
        rows+=object_rows(PEER_OWNER,"beta",TARGET if hidden_peer else PEER,hidden_uid=hidden_peer)
    rows+=object_rows(OWNERS[side],("alpha","beta")[side],TARGET,reuse=reuse)
    head=1;anchors=[]
    for role,identity,b in pieces:
        last=head+b.count(b"\n")-1
        anchors.append(SectionPin(role,identity,head,last,sha256(b).hexdigest()))
        head=last+1
    raw=b"".join(v[2] for v in pieces)+doc("SCH_PAGE",PAGES[side],*rows)
    return (PagePin(location,PAGES[side],sha256(raw).hexdigest(),tuple(anchors)),SavedCarrier(location,raw))


def fixture(*,reuse=False,hidden_peer=False):
    pairs=(carrier(0),carrier(1,reuse=reuse,hidden_peer=hidden_peer))
    retained=RetainedSources(SCOPE,tuple(p[0] for p in pairs));carriers=tuple(p[1] for p in pairs)
    return {"bound":BoundBoard(SCOPE,PAGES),"retained":retained,"carriers":carriers,"requested":REQUIRED,
            "direct":DirectEntity(SCOPE,TARGET,DEVICE,SYMBOL,("01","1","7")),
            "pcb":PcbEntity(SCOPE,TARGET,DEVICE,("7","01","1"))}


def read(f):return read_split_sources(f["bound"],f["retained"],f["carriers"],uid=TARGET,requested=f["requested"])


def partition(f):return partition_from_saved(f["bound"],f["retained"],f["carriers"],uid=TARGET,requested=f["requested"],direct=f["direct"],pcb=f["pcb"])


def caught(f,*,partitioned=False):
    try:
        result=partition(f) if partitioned else read(f)
    except (SourceError,Rejected) as exc:
        # This is a test-side observation of actual rejection, not an invented
        # product status or partially returned pin list.
        return {"error_type":type(exc).__name__,"reason":str(exc),"actual_return":None}
    return {"error_type":None,"reason":None,"actual_return":result}


def collect():
    good=fixture();result=read(good);part,witness=partition(good);neg={};inputs={}
    def arm(name,f,part=False):
        inputs[name]=f;neg[name]=caught(f,partitioned=part)
    arm("foreign-same-symbol-pin",good|{"requested":(REQUIRED[0],LocalObject(PAGES[1],PEER_OWNER))})
    arm("hidden-reuse-branch",fixture(reuse=True));arm("hidden-document-UID-claim",fixture(hidden_peer=True))
    arm("missing-bound-page-carrier",good|{"carriers":good["carriers"][:1]})
    retained=good["retained"];p0,p1=retained.pages
    no_symbol=replace(p1,embedded=tuple(a for a in p1.embedded if a.role=="DEVICE"))
    arm("missing-local-symbol-role",good|{"retained":replace(retained,pages=(p0,no_symbol))})
    swapped=replace(p1,embedded=tuple(replace(a,role="DEVICE") if a.role=="SYMBOL" else a for a in p1.embedded))
    arm("wrong-local-section-role",good|{"retained":replace(retained,pages=(p0,swapped))})
    cs=good["carriers"];arm("old-independent-page-digest",good|{"carriers":(cs[0],replace(cs[1],data=cs[1].data+b"\n"))})
    arm("wrong-retained-cut",good|{"retained":replace(retained,scope=replace(SCOPE,cut="p125-old-cut"))})
    arm("missing-independent-pcb-pin",good|{"pcb":replace(good["pcb"],pins=("01","1"))},True)
    return {"fixture":good,"bindings":result,"partition":part,"partition_witnesses":witness,
            "rejected_inputs":inputs,"rejections":neg}


class P125SplitPageAnchorTests(TestCase):
    @classmethod
    def setUpClass(cls):cls.actual=collect()

    def reject(self,name,reason,kind="SourceError"):
        r=self.actual["rejections"][name]
        self.assertEqual(r,{"error_type":kind,"reason":reason,"actual_return":None})

    def test_two_pages_same_uid_partition_exact_literals_not_numeric_normalization(self):
        a=self.actual; b=a["bindings"]; part=a["partition"]
        self.assertEqual([(p.page,p.instance,p.uid,p.unit,p.device,p.symbol) for p in b.placements],
                         [(PAGES[0],OWNERS[0],TARGET,"alpha",DEVICE,SYMBOL),(PAGES[1],OWNERS[1],TARGET,"beta",DEVICE,SYMBOL)])
        self.assertEqual([(p.page,p.instance,p.unit,[(x.atom,x.number) for x in p.pins]) for p in part.units],
                         [(PAGES[0],OWNERS[0],"alpha",[("pin-alpha-zero","01"),("pin-alpha-one","1")]),
                          (PAGES[1],OWNERS[1],"beta",[("pin-beta-seven","7")])])
        self.assertEqual((part.scope,part.uid,part.device,part.symbol),(SCOPE,TARGET,DEVICE,SYMBOL))
        self.assertFalse(part.pcb_symbol_observed) # optional absent field not inferred from other side
        self.assertEqual(a["partition_witnesses"],b.witnesses)

    def test_independent_same_carrier_page_section_and_original_physical_rows(self):
        a=self.actual;w0,w1=a["bindings"].witnesses;fixture=a["fixture"];pins=fixture["retained"].pages;inputs=fixture["carriers"]
        self.assertEqual((w0.page_uuid,w1.page_uuid),PAGES);self.assertNotEqual(w0.page_sha256,w1.page_sha256)
        for witness,pin,source in zip((w0,w1),pins,inputs):
            self.assertEqual((witness.carrier,witness.page_sha256),(source.relative_path,sha256(source.data).hexdigest()))
            self.assertEqual((witness.carrier,witness.page_uuid,witness.page_sha256),(pin.relative_path,pin.page_uuid,pin.sha256))
            lines=source.data.splitlines(keepends=True)
            for section in (witness.device,witness.symbol):
                raw=b"".join(lines[section.head_line-1:section.end_line])
                self.assertEqual(section.sha256,sha256(raw).hexdigest())
            for origin in witness.pins:
                self.assertIn(('"id":"'+origin.atom+'"').encode(),lines[origin.pin_line-1])
                self.assertIn(('"parentId":"'+origin.atom+'"').encode(),lines[origin.number_line-1])
                self.assertIn(('"value":"'+origin.number+'"').encode(),lines[origin.number_line-1])
        self.assertEqual([(w.page_dochead_line,w.component_line,w.uid_line,w.device_line,w.symbol_line,w.device_meta_line,w.symbol_meta_line) for w in (w0,w1)],
                         [(13,15,16,17,18,2,4),(13,19,20,21,22,12,2)])
        self.assertEqual([(x.atom,x.pin_line,x.number_line) for x in w0.pins],[("pin-alpha-zero",7,8),("pin-alpha-one",9,10),("pin-beta-seven",11,12)])
        self.assertEqual([(x.atom,x.pin_line,x.number_line) for x in w1.pins],[("pin-alpha-zero",5,6),("pin-alpha-one",7,8),("pin-beta-seven",9,10)])
        self.assertEqual((w0.device.sha256,w0.symbol.sha256),(w1.device.sha256,w1.symbol.sha256));self.assertNotEqual(w0.device.head_line,w1.device.head_line)

    def test_foreign_component_same_symbol_numeric_pins_not_target(self):
        self.reject("foreign-same-symbol-pin","saved_uid_placement_set_mismatch")
        a=self.actual;self.assertEqual(a["rejected_inputs"]["foreign-same-symbol-pin"]["requested"][1].component,PEER_OWNER)
        self.assertEqual(a["bindings"].witnesses[1].component,OWNERS[1])

    def test_hidden_reference_and_unscoped_uid_claim_refuse(self):
        self.reject("hidden-reuse-branch","unscoped_local_component")
        self.reject("hidden-document-UID-claim","unscoped_uid_claim")

    def test_missing_page_or_role_and_old_page_or_cut_fail_closed(self):
        self.reject("missing-bound-page-carrier","retained_carrier_set_mismatch")
        self.reject("missing-local-symbol-role","missing_same_carrier_attested_symbol_or_device")
        self.reject("wrong-local-section-role","missing_required_same_carrier_section")
        self.reject("old-independent-page-digest","retained_page_digest_mismatch")
        self.reject("wrong-retained-cut","retained_cut_scope_mismatch")

    def test_missing_independent_pcb_pin_not_inferred_from_schematic(self):
        self.reject("missing-independent-pcb-pin","physical_pin_sets_disagree","Rejected")
        bad=self.actual["rejected_inputs"]["missing-independent-pcb-pin"]
        self.assertEqual(bad["pcb"].pins,("01","1"));self.assertIn("7",bad["direct"].pins)
