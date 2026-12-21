"""A41 R6: actual omitted groups have bounded original sources, not an ownership verdict."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files as n, native_file_strict as strict
from test_a41_native_device_references import record, head, device, part, attr
from test_configuration_cli import ROOT


class HiddenDeviceReferencesTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.fs = n.NativeFileSet(self.root/"entry.eprj3", (self.root/"a.esch2",self.root/"b.esch2"),
                                  self.root/"board.epcb2")
        self.paths = (self.fs.entry,*self.fs.pages,self.fs.pcb)
        self.fs.entry.write_bytes(json.dumps(dict(name="R6 fixture",format="folder",
                                   profile=dict(pcbs={"board":{}},sheets={"sheet-a":{},"sheet-b":{}}))).encode())

    def scene(self, unrelated, *, attrs=True, more=False, encoding="utf-8"):
        prefix = "".join(device(f"a-unrelated-{i:02}") for i in range(unrelated))
        targets = ("z-a","z-b") if not more else tuple(f"z-{i}" for i in range(6))
        def page(suffix):
            s = head("SCH_PAGE","sheet-"+suffix)
            s += "".join(record("META",{"title":"opaque annotation"},f"note-{i}") for i in range(46))
            if more:
                if suffix == "a":
                    for i,t in enumerate((*([targets[0]]*4),*targets)):
                        s += part(f"obj-{i}") + attr(t, owner=f"obj-{i}", key=f"attr-{i}")
            else:
                s += part("same-local") + attr("z-"+suffix, owner="same-local",
                        key="same-attr", name="Device" if attrs else "Name")
            if suffix == "a":
                s += prefix + "".join(device(t) for t in targets)
            return s
        self.fs.pages[0].write_bytes(page("a").encode(encoding))
        self.fs.pages[1].write_bytes(page("b").encode(encoding))
        self.fs.pcb.write_bytes((head("PCB","board")+prefix+"".join(device(t) for t in targets)).encode(encoding))

    def fingerprint(self):
        return {p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in self.paths}

    def cli(self, *, strict_mode=False, reverse=False, hold=True, identity=None):
        before = self.fingerprint()
        cmd = [sys.executable,"-B","-X","utf8","-m","forgepcb","native-files","inspect",
               "--entry",str(self.fs.entry),"--pcb",str(self.fs.pcb)]
        for page in self.fs.pages[::-1] if reverse else self.fs.pages:
            cmd.extend(("--page",str(page)))
        if strict_mode:
            cmd.extend(("--require","dual-netlist"))
        if identity:
            cmd.extend(("--identity",str(identity)))
        reply = subprocess.run(cmd,cwd=ROOT,capture_output=True,timeout=30)
        self.assertEqual((reply.returncode,reply.stderr),(1 if hold else 0,b""),reply.stdout)
        self.assertEqual(self.fingerprint(),before)
        self.assertNotIn(str(self.root).encode(),reply.stdout)
        self.assertNotIn(b"opaque annotation",reply.stdout)
        return json.loads(reply.stdout)

    def test_hidden_scope_a_and_b_are_located_through_existing_ordinary_and_strict_cli(self):
        for encoding in ("utf-8","utf-16"):
            self.scene(48,encoding=encoding)
            a = self.cli()
            b = self.cli(strict_mode=True,reverse=True)
            c = self.cli(strict_mode=True)
            self.assertEqual(b,c)
            self.assertEqual({k:v for k,v in b.items() if k!="strict"},a)
            self.assertEqual((a["state"],b["strict"]["state"]),("HOLD","UNVERIFIED"))
            old = a["duplicate_document_counts"]
            self.assertEqual((old["total"],old["omitted"]),(50,10))
            self.assertEqual(b["strict"]["summary"]["first"]["object_id"],"a-unrelated-00")
            self.assertEqual([x["object_id"] for x in a["gaps"] if x["reason"]=="duplicate_document_uuid"],
                             [f"a-unrelated-{i:02}" for i in range(40)])
            summary = a["hidden_device_references"]
            self.assertEqual((summary["scope"],summary["groups_total"],summary["groups_omitted"],
                summary["references_total"],summary["references_omitted"]),
                ("hidden_shared_device_uuid_candidates",2,0,2,0))
            for suffix, item in zip(("a","b"),summary["items"],strict=True):
                uid = "z-"+suffix
                self.assertEqual(item["object_id"],uid)
                locs = item["sources"]
                self.assertEqual([(o["file"],o["line"],o["object_id"]) for o in locs],
                                 [("a.esch2",146+2*(suffix=="b"),uid),
                                  ("board.epcb2",98+2*(suffix=="b"),uid)])
                probe = item["device_reference"]
                self.assertEqual((probe["state"],probe["candidate_total"],probe["selected_library"]),
                                 ("UNRESOLVED_DUPLICATE",2,None))
                row, = probe["references"]
                self.assertEqual((row["component"]["document_id"],row["component"]["object_id"],row["component"]["line"],
                                  row["attribute"]["document_id"],row["attribute"]["object_id"],row["attribute"]["line"]),
                                 ("sheet-"+suffix,"same-local",48,"sheet-"+suffix,"same-attr",49))

    def test_hidden_groups_and_references_count_all_but_keep_two_independent_limits(self):
        self.scene(48,more=True)
        self.root.joinpath("unselected.esch2").write_bytes(b"not native")
        real_bytes, real_page = n._selected_bytes, n._pristine_page
        disk, scans = Counter(), Counter()
        def observed_disk(root,key,*args,**kwargs):
            disk[key] += 1
            return real_bytes(root,key,*args,**kwargs)
        def observed_page(artifact,*args,**kwargs):
            scans[artifact.location] += 1
            return real_page(artifact,*args,**kwargs)
        with (patch.object(n,"_selected_bytes",side_effect=observed_disk),
              patch.object(n,"_pristine_page",side_effect=observed_page)):
            report = n.inspect(self.fs).record()
        self.assertEqual(disk,Counter({p.name:2 for p in self.paths}))
        self.assertEqual(scans,Counter({"a.esch2":1}))
        summary=report["hidden_device_references"]
        self.assertEqual((summary["groups_total"],summary["groups_omitted"],summary["references_total"],
                          summary["references_omitted"]), (6,2,10,3))
        self.assertEqual([i["object_id"] for i in summary["items"]],["z-0","z-1","z-2","z-3"])
        proof=summary["items"][0]["device_reference"]
        self.assertEqual((proof["total"],proof["omitted"],len(proof["references"])),(5,1,4))

    def test_small_visible_and_missing_reference_do_not_invent_a_hidden_item(self):
        self.scene(8)
        small = self.cli()
        self.assertNotIn("hidden_device_references",small)
        self.assertEqual([(g["object_id"],g["device_reference"]["total"]) for g in small["gaps"]
                          if g["reason"]=="duplicate_document_uuid" and g["object_id"].startswith("z-")],
                         [("z-a",1),("z-b",1)])
        self.scene(48,attrs=False)
        missing = self.cli(strict_mode=True)
        for field in ("hidden_device_references","consumers"):
            self.assertNotIn(field,missing)
        self.assertEqual(missing["strict"]["state"],"UNVERIFIED")
        self.scene(0)
        self.fs.pcb.write_bytes(head("PCB","board").encode())
        healthy = self.cli(hold=False)
        self.assertEqual(healthy["state"],"OBSERVED")
        self.assertNotIn("hidden_device_references",healthy)
        self.assertNotIn("duplicate_document_counts",healthy)

    def test_unreached_header_and_broken_page_are_not_a_source_for_preview(self):
        self.scene(48)
        a=self.fs.pages[0]
        with a.open("ab") as out:
            out.write(b'{"type":"ATTR","id":"x","ticket":500}||{"parentId":\n')
            out.write(device("unreached").encode())
        report=self.cli(strict_mode=True)
        summary=report["hidden_device_references"]
        self.assertEqual((summary["groups_total"],summary["references_total"]),(1,1))
        item,=summary["items"]
        self.assertEqual(item["object_id"],"z-b")
        row,=item["device_reference"]["references"]
        self.assertEqual(row["component"]["file"],"b.esch2")
        self.assertNotIn("unreached",json.dumps(report))

    def test_same_cut_fence_retracts_preview_on_actual_closing_resave(self):
        self.scene(48)
        page = self.fs.pages[0]
        fresh=page.read_bytes()
        for exact in (False,True):
            with self.subTest(strict=exact):
                page.write_bytes(fresh)
                actual=n._selected_bytes
                calls=[]
                def closing(root,name,*args,**kwargs):
                    raw=actual(root,name,*args,**kwargs)
                    if name==page.name:
                        calls.append(name)
                        if len(calls)==2:
                            page.write_bytes(fresh.replace(b"opaque annotation",b"second annotation",1))
                    return raw
                with patch.object(n,"_selected_bytes",side_effect=closing):
                    report=(strict.inspect(self.fs,required=("dual-netlist",)) if exact else
                            n.inspect(self.fs).record())
                self.assertEqual(calls,[page.name,page.name])
                self.assertNotEqual(page.read_bytes(),fresh)
                self.assertEqual((report["state"],report["observed_fingerprint"]),("HOLD",None))
                self.assertNotIn("hidden_device_references",report)
                self.assertEqual([g["reason"] for g in report["gaps"]],["file_set_drifted"])

    def test_stale_external_original_does_not_release_hidden_reference(self):
        self.scene(48)
        cut = [{"relative_path":p.name,"role":role,"document_id":doc,
                "sha256":sha256(p.read_bytes()).hexdigest()}
               for p,role,doc in zip(self.paths,("ENTRY","SCHEMATIC","SCHEMATIC","PCB"),
                                     (None,"sheet-a","sheet-b","board"),strict=True)]
        held = self.root/"expected.json"
        held.write_bytes(json.dumps(dict(format=n.IDENTITY_FORMAT,project_id="fixture",revision="held",
                                         project_name="R6 fixture",files=cut)).encode())
        self.assertIn("hidden_device_references",self.cli(identity=held))
        p = self.fs.pages[0]
        p.write_bytes(p.read_bytes().replace(b"opaque annotation",b"second annotation",1))
        self.assertNotIn("hidden_device_references",self.cli(strict_mode=True,identity=held))
