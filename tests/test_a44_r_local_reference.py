"""A44 R: native literals, local pad joins, and separate fail-closed controls."""
import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import board, native_file_endpoints, native_file_endpoint_pad_compare
from forgepcb import native_file_pads, native_files, pcb_preflight
import test_a24_native_file_pads as pad_fixture
from test_a41_native_device_references import attr, head, part, record, ROOT
from test_pcb_preflight import BOTTOM, PAD_OWNER, location


def source_records(raw):
    """Independent physical-line locator for this bounded UTF-8 fixture only."""
    domain = None
    for n, line in enumerate(raw.splitlines(), 1):
        header, _, raw_body = line.partition(b"||")
        assert _ and raw_body.endswith(b"|")
        h, b = json.loads(header), json.loads(raw_body[:-1]) if raw_body[:-1] else None
        if h["type"] == "DOCHEAD":
            domain = b["docType"], b["uuid"]
        yield n, domain, h, b


def device(uid, symbol, footprint):
    return head("DEVICE",uid) + record("META", {"attributes":{"Symbol":symbol,"Footprint":footprint}}, "META")


def make_literal_case(root, mode="unique"):
    """Independent declarations, not expectations derived from the production report."""
    f = native_files.NativeFileSet(root/"case.eprj3", (root/"a.esch2",root/"b.esch2"),root/"board.epcb2")
    entry = {"name":"A44-R-fixed","format":"folder","profile":
             {"pcbs":{"pcb-r":{}},"sheets":{"sheet-a":{},"sheet-b":{}}}}
    a = (head("SCH_PAGE","sheet-a") + part() + attr("d-a") +
         device("d-a","sym-a","fp-a") +
         head("SYMBOL","sym-a") + record("PART", {"name":"SYMA"}, "leg-a"))
    b = (head("SCH_PAGE","sheet-b") + part() + attr("d-b") +
         device("d-b","sym-b","fp-b") +
         head("SYMBOL","sym-b") + record("PART", {"name":"SYMB"}, "leg-b"))
    pcb = (head("PCB","pcb-r") + part() +
           attr("fp-a", key="pcb-footprint", name="Footprint") +
           head("FOOTPRINT","fp-a") + record("CANVAS", {"originX":0,"originY":0,"unit":"mil"},"CANVAS"))
    if mode == "missing-footprint":
        pcb = pcb.replace(attr("fp-a", key="pcb-footprint", name="Footprint"), "")
    elif mode in ("unique","duplicate-only","stale-only","duplicate-plus-other-page",
                  "duplicate-plus-stale","duplicate-plus-other-page-and-stale"):
        if mode.startswith("duplicate-"):
            pcb += device("d-a","other-symbol","other-land")
        if mode in ("duplicate-plus-other-page","duplicate-plus-other-page-and-stale"):
            b = b.replace(attr("d-b"), attr("d-a"))
        if mode in ("stale-only","duplicate-plus-stale","duplicate-plus-other-page-and-stale"):
            a = a.replace(attr("d-a"), attr("d-a") +
                          record("COMPONENT",None,"local",4) +
                          record("COMPONENT",{"x":20,"y":30,"attrs":{}},"local",5))
    else:
        raise ValueError(mode)
    for p, payload in ((f.entry,json.dumps(entry)),(f.pages[0],a),(f.pages[1],b),(f.pcb,pcb)):
        p.write_bytes(payload.encode("utf-8"))
    return f


def board_pin_order(pcb, *, reverse_scopes, broken=False):
    """Permute the named section(s), never both as the only order control."""
    lines = pcb.read_bytes().splitlines(keepends=True)
    found = {}
    for n, ctx, h, b in source_records(pcb.read_bytes()):
        if ctx == ("PCB","p-b") and h["type"]=="PAD_NET":
            key = json.loads(h["id"])
            if key[1] == PAD_OWNER and key[2] in ("01","1"):
                found["net",key[2]] = n-1
        elif ctx == ("FOOTPRINT",BOTTOM) and h["type"]=="PAD" and h["id"] in ("e6","e8"):
            found["pad",b["num"]] = n-1
    assert set(found)=={("net","01"),("net","1"),("pad","01"),("pad","1")}
    for scope in reverse_scopes:
        i, j = found[scope,"01"], found[scope,"1"]
        lines[i], lines[j] = lines[j], lines[i]
    if broken:
        i = found["net","1"]  # after reversal, this row is literal 01
        new = lines[i].replace(b'e6', b'e8', 1)
        assert new != lines[i]
        lines[i] = new
    pcb.write_bytes(b"".join(lines))


def held_bytes(f):
    return {p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in (f.entry,*f.pages,f.pcb)}


class ScopedOriginals(TestCase):
    def case(self, mode):
        folder = Path(self.enterContext(TemporaryDirectory()))
        return make_literal_case(folder,mode)

    def cli(self, f, *, strict, reverse=False, exit_code=0):
        before = held_bytes(f)
        command = [sys.executable,"-B","-X","utf8","-m","forgepcb","native-files","inspect",
                   "--entry",str(f.entry),"--pcb",str(f.pcb)]
        for p in f.pages[::-1] if reverse else f.pages:
            command.extend(("--page",str(p)))
        if strict:
            command.extend(("--require","dual-netlist"))
        r = run(command,cwd=ROOT,capture_output=True,timeout=30)
        self.assertEqual((r.returncode,r.stderr),(exit_code,b""),r.stdout)
        self.assertEqual(held_bytes(f),before)
        return json.loads(r.stdout)

    def test_unique_literals_reach_each_native_record_not_a_library_or_netlist_pass(self):
        f = self.case("unique")
        a, b, pcb = [{n:(scope,h,body) for n,scope,h,body in source_records(path.read_bytes())}
                     for path in (*f.pages,f.pcb)]
        for page, sheet, uid, symbol, fp in (
                (a,"sheet-a","d-a","sym-a","fp-a"),(b,"sheet-b","d-b","sym-b","fp-b")):
            self.assertEqual((page[2][0],page[2][1]["id"]),(("SCH_PAGE",sheet),"local"))
            self.assertEqual((page[3][2]["parentId"],page[3][2]["key"],page[3][2]["value"]),("local","Device",uid))
            self.assertEqual((page[4][0],page[5][0],page[5][2]["attributes"]),
                             (("DEVICE",uid),("DEVICE",uid),{"Symbol":symbol,"Footprint":fp}))
            self.assertEqual((page[6][0],page[7][0]),(("SYMBOL",symbol),("SYMBOL",symbol)))
        self.assertEqual((pcb[2][1]["id"],pcb[3][2]["parentId"],pcb[3][2]["key"],pcb[3][2]["value"],pcb[4][0]),
                         ("local","local","Footprint","fp-a",("FOOTPRINT","fp-a")))
        # Closed literal path is proved only for sheet-a.  Sheet-b says fp-b,
        # but the same preserved set has no original FOOTPRINT fp-b or PCB bind to it.
        self.assertEqual({ctx[1] for ctx,h,body in pcb.values() if h["type"]=="DOCHEAD" and ctx[0]=="FOOTPRINT"},
                         {"fp-a"})
        self.assertFalse(any(h["type"]=="ATTR" and body.get("key")=="Footprint" and body.get("value")=="fp-b"
                             for _,h,body in pcb.values()))
        for variant in (f,self.case("missing-footprint")):
            obs = self.cli(variant,strict=False)
            self.assertEqual((obs["state"],obs["identity_state"]),("OBSERVED","UNBOUND"))
            self.assertEqual(set(obs["supported_domains"]),{"file_bytes","declared_document_set"})
            self.assertFalse(any(g["reason"]=="duplicate_document_uuid" for g in obs["gaps"]))
            strict = self.cli(variant,strict=True,exit_code=1)
            self.assertEqual((strict["state"],strict["strict"]["state"]),("OBSERVED","UNVERIFIED"))
        missing = self.case("missing-footprint")
        self.assertFalse(any(h["type"]=="ATTR" and body["key"]=="Footprint"
                             for _,_,h,body in source_records(missing.pcb.read_bytes())))

    def test_duplicate_staleness_and_other_page_are_separate_selected_file_changes(self):
        modes = ("unique","duplicate-only","stale-only","duplicate-plus-other-page","duplicate-plus-stale",
                 "duplicate-plus-other-page-and-stale")
        cases = {mode:self.case(mode) for mode in modes}
        raws = {mode:{name:pair[0] for name,pair in held_bytes(f).items()} for mode,f in cases.items()}
        for before, after, one_file in (
                ("unique","duplicate-only","board.epcb2"),
                ("unique","stale-only","a.esch2"),
                ("duplicate-only","duplicate-plus-other-page","b.esch2"),
                ("duplicate-only","duplicate-plus-stale","a.esch2"),
                ("duplicate-plus-other-page","duplicate-plus-other-page-and-stale","a.esch2")):
            self.assertEqual({name for name, old in raws[before].items() if old!=raws[after][name]},
                             {one_file}, (before,after))
        self.assertEqual(raws["duplicate-only"]["board.epcb2"],
                         raws["unique"]["board.epcb2"]+device("d-a","other-symbol","other-land").encode())
        self.assertEqual(raws["duplicate-plus-stale"]["a.esch2"],raws["stale-only"]["a.esch2"])
        self.assertEqual(raws["duplicate-plus-other-page"]["b.esch2"],
                         raws["unique"]["b.esch2"].replace(attr("d-b").encode(),attr("d-a").encode()))
        for mode in ("unique","stale-only"):
            out = self.cli(cases[mode],strict=False)
            self.assertEqual(out["state"],"OBSERVED")
            self.assertFalse(any(g["reason"]=="duplicate_document_uuid" for g in out["gaps"]))
        for variant, pages in (("duplicate-only",{"sheet-a"}),
                               ("duplicate-plus-other-page",{"sheet-a","sheet-b"}),
                               ("duplicate-plus-stale",set()),
                               ("duplicate-plus-other-page-and-stale",{"sheet-b"})):
            f = cases[variant]
            for reverse in (False,True):
                out = self.cli(f,strict=True,reverse=reverse,exit_code=1)
                gap, = [g for g in out["gaps"] if g["reason"]=="duplicate_document_uuid"]
                self.assertEqual((out["state"],out["strict"]["state"],gap["object_id"],
                                  gap["conflict_kind"],gap["section_byte_relation"]),
                                 ("HOLD","UNVERIFIED","d-a","shared_embedded_library","DIFFERENT"))
                ref = gap["device_reference"]
                self.assertEqual((ref["candidate_total"],ref["selected_library"]),(2,None))
                self.assertEqual({r["component"]["document_id"] for r in ref["references"]},pages)
                self.assertEqual({(r["component"]["object_id"],r["attribute"]["line"])
                                   for r in ref["references"]}, {("local",3)} if pages else set())

    def test_real_readers_join_pad_net_by_literal_pin_even_with_independent_order(self):
        scene = pad_fixture.CapturedPadTests()
        scene.setUp()
        self.addCleanup(scene.doCleanups)
        for variant, reversals in (
                ("baseline",()),("links-reversed",("net",)),("pads-reversed",("pad",)),
                ("both-reversed",("net","pad")),("wrong-pad",("net","pad"))):
            with self.subTest(variant=variant):
                root, f = scene.make_files(library_first=True)
                if variant!="baseline":
                    board_pin_order(f.pcb,reverse_scopes=reversals,broken=variant=="wrong-pad")
                before = held_bytes(f)
                snap, digest = scene.capture(root,f)
                self.assertEqual(snap.observed_fingerprint,digest)
                with patch.object(Path,"open",side_effect=AssertionError("capture reopened")), patch.object(
                        pcb_preflight,"_read",side_effect=AssertionError("board reopened")):
                    endpoint = native_file_endpoints.read_saved_pcb_endpoints(snap)
                    pads = native_file_pads.inspect(snap)
                    compare = native_file_endpoint_pad_compare.compare(snap,pads)
                base = {r["pin"]:(r["local_pad_id"],r["pcb_pad_net"])
                        for r in endpoint["items"] if r["owner_id"]==PAD_OWNER}
                self.assertEqual((base["01"],base["1"]), (("e8" if variant=="wrong-pad" else "e6","B"),("e8","A")))
                if variant=="wrong-pad":
                    self.assertEqual((pads["assignments"]["state"],compare["state"]),("UNVERIFIED","UNVERIFIED"))
                    self.assertIn("independent_netlists",compare["outside_scope"])
                else:
                    self.assertEqual((pads["assignments"]["state"],compare["state"]),("OBSERVED","MATCH"))
                    native_pins = {r["pin"]:r for r in pads["assignments"]["items"] if r["owner_id"]==PAD_OWNER}
                    for pin, local, net in (("01","e6","B"),("1","e8","A")):
                        observed = native_pins[pin]
                        self.assertEqual((observed["uid"],observed["local_pad_id"],observed["pcb_pad_net"]),
                                         ("uid-b",local,net))
                        link = board.normalized(json.dumps(["PAD_NET",PAD_OWNER,pin,local]))
                        self.assertEqual(observed["pad_net_source"]["line"],location(f.pcb,"p-b",link))
                        self.assertEqual(observed["pad_source"]["line"],location(f.pcb,BOTTOM,local))
                    self.assertEqual(native_pins["01"]["pad_source"]["line"] < native_pins["1"]["pad_source"]["line"],
                                     "pad" not in reversals)
                    self.assertEqual(native_pins["01"]["pad_net_source"]["line"] < native_pins["1"]["pad_net_source"]["line"],
                                     "net" not in reversals)
                self.assertEqual(held_bytes(f),before)
