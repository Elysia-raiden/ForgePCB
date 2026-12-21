"""A41 R2: actual native-files stays blocked; only literal schematic references are located."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files as native
from test_configuration_cli import ROOT


def record(kind, body, key=None, ticket=2):
    h = {"type": kind}
    if key is not None:
        h.update(id=key, ticket=ticket)
    return json.dumps(h) + "||" + ("" if body is None else json.dumps(body, ensure_ascii=False)) + "|\n"


def head(kind, uid):
    return record("DOCHEAD", {"docType": kind, "uuid": uid, "client": "synthetic"})


def device(uid, message="opaque body 口"):
    return head("DEVICE", uid) + record("META", {"title": message, "attributes": {}}, "META")


def part(key="local", **extra):
    return record("COMPONENT", {"x": 2, "y": 3, "attrs": {}, **extra}, key)


def attr(value="shared", *, owner="local", key="device-attr", name="Device", ticket=3):
    return record("ATTR", {"parentId": owner, "key": name, "value": value}, key, ticket)


class NativeDeviceReferencesTests(TestCase):
    def setUp(self):
        self.d = Path(self.enterContext(TemporaryDirectory()))
        self.f = native.NativeFileSet(self.d/"case.eprj3", (self.d/"a.esch2", self.d/"b.esch2"),
                                      self.d/"b.epcb2")
        self.entry = {"name": "合成", "format": "folder", "profile":
                      {"pcbs": {"board": {}}, "sheets": {"sheet-a": {}, "sheet-b": {}}}}
        self.f.entry.write_bytes(json.dumps(self.entry, ensure_ascii=False).encode())
        self.a = head("SCH_PAGE","sheet-a") + part() + attr() + device("shared")
        self.b = (head("SCH_PAGE","sheet-b") + part(attrs={"DeviceName": "opaque body 口"}) +
                  attr("different", key="actual-different") + attr("unused", name="Name", key="not-a-ref") +
                  device("different") + device("unused"))
        self.board = (head("PCB","board") + part(attrs={"Device":"shared"}) + attr() +
                      device("shared","not this sheet") + device("unused"))
        self.write_docs()

    def write_docs(self, *, encoding="utf-8"):
        for path, content in zip((*self.f.pages,self.f.pcb),(self.a,self.b,self.board),strict=True):
            path.write_bytes(content.encode(encoding))

    def cli(self, *, strict=False, reverse=False, expected=None, hold=True):
        fs = (self.f.entry, *self.f.pages, self.f.pcb)
        before = {p:(p.read_bytes(),p.stat().st_mtime_ns) for p in fs}
        args = [sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", "native-files", "inspect",
                "--entry", str(self.f.entry), "--pcb",str(self.f.pcb)]
        for path in self.f.pages[::-1] if reverse else self.f.pages:
            args.extend(("--page",str(path)))
        if strict:
            args.extend(("--require","dual-netlist"))
        if expected is not None:
            args.extend(("--identity",str(expected)))
        result = run(args, cwd=ROOT, capture_output=True, timeout=30)
        self.assertEqual((result.returncode,result.stderr),(1 if hold else 0,b""),result.stdout)
        raw = json.loads(result.stdout)
        self.assertNotIn(str(self.d).encode(),result.stdout)
        self.assertNotIn("opaque body",result.stdout.decode())
        self.assertNotIn("not this sheet",result.stdout.decode())
        self.assertEqual(before,{p:(p.read_bytes(),p.stat().st_mtime_ns) for p in fs})
        return raw

    def gap(self, report, uid="shared"):
        gap = next(x for x in report["gaps"] if x["reason"]=="duplicate_document_uuid" and x["object_id"]==uid)
        self.assertEqual((report["state"],gap["severity"],gap["conflict_kind"]),
                         ("HOLD","BLOCKING","shared_embedded_library"))
        return gap

    def status(self, report, uid="shared"):
        return self.gap(report,uid)["device_reference"]

    def test_real_cold_cli_retains_exact_reference_not_target_with_both_page_orders_and_encodings(self):
        for encoding in ("utf-8","utf-16"):
            with self.subTest(encoding=encoding):
                self.write_docs(encoding=encoding)
                ordinary, strict = self.cli(), self.cli(strict=True,reverse=True)
                gap = self.gap(ordinary)
                self.assertEqual([(x["file"],x["line"],x["record_type"],x["object_id"]) for x in gap["sources"]],
                                 [("a.esch2",4,"DOCHEAD","shared"),("b.epcb2",4,"DOCHEAD","shared")])
                ref = gap["device_reference"]
                self.assertEqual((ref["state"],ref["scope"],ref["total"],ref["omitted"],
                                  ref["candidate_total"],ref["candidate_omitted"],ref["selected_library"]),
                                 ("UNRESOLVED_DUPLICATE","saved_schematic_attr_device",1,0,2,0,None))
                self.assertEqual(ref["references"],[{
                    "component":{"file":"a.esch2","line":2,"document_id":"sheet-a","document_type":"SCH_PAGE",
                                 "record_type":"COMPONENT","object_id":"local"},
                    "attribute":{"file":"a.esch2","line":3,"document_id":"sheet-a","document_type":"SCH_PAGE",
                                 "record_type":"ATTR","object_id":"device-attr"}}])
                self.assertEqual(strict["strict"]["state"],"UNVERIFIED")
                self.assertEqual(strict["strict"]["summary"]["first"]["device_reference"],ref)
                self.assertNotIn("consumers",strict)
                other = self.status(strict,"unused")
                self.assertEqual((other["state"],other["total"],other["references"],other["selected_library"]),
                                 ("NO_PROVEN_REFERENCE",0,[],None))

    def test_unsupported_wrong_owner_competing_field_and_broken_tail_never_name_an_instance(self):
        variants = (
            part() + attr(owner="wrong"),
            part() + attr() + attr("different",key="competing",ticket=4),
            part(attrs={"Device":"different"}) + attr(),
            part(groupId="outside-scope") + attr(),
            part() + attr() + record("COMPONENT",None,"local",4) + part(),
        )
        for body in variants:
            with self.subTest(body=body):
                self.a = head("SCH_PAGE","sheet-a") + body + device("shared")
                self.write_docs()
                self.assertEqual(self.status(self.cli())["state"],"NO_PROVEN_REFERENCE")
        self.a = (head("SCH_PAGE","sheet-a") + device("shared") + head("SYMBOL","early-library") +
                  '{"type":"META","id":"partial","ticket":3}||{"value":\n' + part() + attr())
        self.write_docs()
        report = self.cli(strict=True)
        self.assertIn("invalid_record",{x["reason"] for x in report["gaps"]})
        self.assertEqual(self.status(report)["references"],[])

    def test_proof_retains_isolated_page_scope_and_does_not_add_a_disk_read(self):
        self.b = head("SCH_PAGE","sheet-b") + part() + attr() + device("shared")
        self.write_docs()
        actual = native._selected_bytes
        seen = Counter()
        def capture(root,name,*args,**kwargs):
            seen[name] += 1
            return actual(root,name,*args,**kwargs)
        with patch.object(native,"_selected_bytes",side_effect=capture):
            report = native.inspect(self.f).record()
        self.assertEqual(seen,Counter({p.name:2 for p in (self.f.entry,*self.f.pages,self.f.pcb)}))
        hint = self.status(report)
        self.assertEqual((hint["candidate_total"],hint["candidate_omitted"],hint["selected_library"]),(3,1,None))
        self.assertEqual({(r["component"]["document_id"],r["component"]["object_id"])
                          for r in hint["references"]},{("sheet-a","local"),("sheet-b","local")})

    def test_schematic_reference_does_not_cross_the_actual_declared_file_role(self):
        # The selected PCB still has its original UUID, but it no longer has
        # the correct primary document domain for the selected PCB role.
        self.board = self.board.replace('"docType": "PCB"', '"docType": "SCH_PAGE"', 1)
        self.write_docs()
        for strict in (False, True):
            with self.subTest(strict=strict):
                report = self.cli(strict=strict, reverse=strict)
                self.assertIn("unexpected_or_duplicate_document", {g["reason"] for g in report["gaps"]})
                details = self.status(report)
                self.assertEqual(details["total"],1)
                self.assertEqual([row["component"]["file"] for row in details["references"]],["a.esch2"])

    def test_reserved_local_key_and_unsupported_line_ownership_are_not_instance_references(self):
        for label, body in (
                ("reserved component and parent", part("$$root") + attr(owner="$$root")),
                ("component line group", part(lineGroup="wire-from-elsewhere") + attr()),
                ("attribute line group", part() + attr().replace('"key": "Device"',
                        '"lineGroup": "wire-from-elsewhere", "key": "Device"',1))):
            with self.subTest(label=label):
                self.a = head("SCH_PAGE","sheet-a") + body + device("shared")
                self.write_docs()
                details = self.status(self.cli(strict=True))
                self.assertEqual((details["state"],details["total"],details["references"]),
                                 ("NO_PROVEN_REFERENCE",0,[]))

    def test_wrong_held_cut_preserves_reject_but_never_releases_current_reference(self):
        saved = self.f.pages[0].read_bytes()
        files = [
            {"relative_path":p.name,"role":role,"document_id":uid,"sha256":sha256(p.read_bytes()).hexdigest()}
            for p,role,uid in ((self.f.entry,"ENTRY",None),(self.f.pages[0],"SCHEMATIC","sheet-a"),
                               (self.f.pages[1],"SCHEMATIC","sheet-b"),(self.f.pcb,"PCB","board"))]
        expected=self.d/"identity.json"
        expected.write_bytes(json.dumps(dict(format=native.IDENTITY_FORMAT,project_id="synthetic",revision="held",
                                             project_name=self.entry["name"],files=files)).encode())
        self.assertEqual(self.status(self.cli(expected=expected))["state"],"UNRESOLVED_DUPLICATE")
        self.f.pages[0].write_bytes(saved.replace(b"opaque body",b"another body"))
        report = self.cli(strict=True,expected=expected)
        self.assertNotIn("device_reference", self.gap(report))
        self.assertNotIn("device_reference", report["strict"]["summary"]["first"])

    def test_changed_before_closing_check_withholds_completed_reference(self):
        actual = native._selected_bytes
        saves = []
        page = self.f.pages[0]
        original = page.read_bytes()
        def capture(root,name,*args,**kwargs):
            opened = actual(root,name,*args,**kwargs)
            if name == page.name:
                saves.append(name)
                if len(saves) == 2:
                    page.write_bytes(original.replace(b"opaque body", b"another body"))
            return opened
        with patch.object(native,"_selected_bytes",side_effect=capture):
            report = native.inspect(self.f).record()
        self.assertEqual(saves,[page.name,page.name])
        self.assertNotEqual(page.read_bytes(),original)
        self.assertEqual((report["state"],report["observed_fingerprint"]),("HOLD",None))
        self.assertEqual([g["reason"] for g in report["gaps"]],["file_set_drifted"])
        self.assertNotIn("device_reference",report["gaps"][0])

    def test_no_collision_does_not_add_diagnostics_or_change_admission(self):
        self.board = self.board.replace('uuid": "shared"', 'uuid": "other-board"').replace(
            'uuid": "unused"', 'uuid": "only-board"')
        self.write_docs()
        report=self.cli(hold=False)
        self.assertEqual(report["state"],"OBSERVED")
        self.assertNotIn("duplicate_document_counts",report)
        self.assertTrue(all("device_reference" not in x for x in report["gaps"]))
