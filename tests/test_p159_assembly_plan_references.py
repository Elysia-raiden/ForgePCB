"""Current independent assembly-plan row locators, software fixtures only."""
from hashlib import sha256
import csv
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


def _json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha(raw):
    return sha256(raw).hexdigest()


def _rec(kind, value, key=None):
    head = {"type": kind} if key is None else {"type": kind, "id": key, "ticket": 1}
    return _json(head) + b"||" + _json(value) + b"|\n"


def _table(fields, rows):
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields, delimiter="\t")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue().encode("utf-16")


def _fixture(root, arm):
    pid, pcb, page = "p159-test-" + arm, "pcb-local", "sch-local"
    native = {"entry.eprj3": _json(dict(name=pid, format="folder", profile={"pcbs": {pcb: {}}, "sheets": {page: {}}})),
              "page.esch2": _rec("DOCHEAD", dict(docType="SCH_PAGE", uuid=page, client="fixture"))}
    board = _rec("DOCHEAD", dict(docType="PCB", uuid=pcb, client="fixture"))
    parts, placements, declarations, plan, bom, pos = [], {}, {}, [], {}, {}
    for i, (ref, uid, state, method) in enumerate((("A1", "x-a", "FIT", "machine"),
                                                   ("D1", "x-d", "DNP", None),
                                                   ("H1", "x-h", "FIT", "hand")), 1):
        x, y, value = i*10, i*20, str(i*100)
        board += _rec("COMPONENT", dict(attrs={"Designator": ref, "Unique ID": uid}, x=x, y=y, angle=0,
                                       layerId=1, locked=False), "part-"+uid)
        parts.append(dict(id=ref, object_id=uid, value=value, pins={"1": "test"}, footprint={"name": "pkg"}))
        placements[ref] = [x, y, 0]
        declarations[ref] = dict(object_id=uid, state=state, installation=method, layer="T")
        plan.append(dict(object_id=uid, designator=ref, state=state, installation=method, included=method=="machine",
                         pose=dict(layer="T", x_nm=x*25400, y_nm=y*25400, rotation_mdeg=0)))
        common = {"Designator": ref, "Value": value, "Footprint": "pkg", "Unique ID": uid}
        bom[ref] = common | {"Quantity": "1", "Supplier": "", "Supplier Part": ""}
        pos[ref] = common | {"Mid X": f"{x}mil", "Mid Y": f"{y}mil", "Layer": "T", "Rotation": "0", "Pins": "1"}
    native["board.epcb2"] = board
    hashes = {name: _sha(raw) for name, raw in native.items()}
    fp = _sha(_json(hashes))
    coordinates = dict(frame="native_top", length_unit="mil", angle_unit="deg")
    intent = dict(revision=fp, variant="test", parts=parts, pcb={"place": placements}, assembly=dict(
        revision=fp, variant="test", coordinates=coordinates, items=[declarations[r] for r in ("D1", "A1", "H1")]))
    ids = (("entry.eprj3", "ENTRY", None), ("page.esch2", "SCHEMATIC", page), ("board.epcb2", "PCB", pcb))
    identity = dict(format="forgepcb.native-files-identity/1", project_name=pid, project_id=pid, revision="current",
                    files=[dict(relative_path=n, role=role, document_id=doc, sha256=hashes[n]) for n,role,doc in ids])
    bfields, pfields = list(bom["A1"]), list(pos["A1"])
    machine = [bom["A1"]] if arm != "missing" else []
    if arm in ("unexpected", "ambiguous"):
        machine.append(bom["D1"] if arm == "unexpected" else bom["D1"] | {"Unique ID": ""})
    tables = {"bom.tsv": _table(bfields, [bom[r] for r in ("H1", "D1", "A1")]),
              "positions.tsv": _table(pfields, [pos[r] for r in ("D1", "A1", "H1")]),
              "assembly-bom.tsv": _table(bfields, machine), "assembly-positions.tsv": _table(pfields,[pos["A1"]])}
    report = dict(status="PASS", scope="timer_export_checks", release="REVIEW", fingerprint=fp, assembly=dict(
        source="explicit",revision=fp,variant="test",coordinates=coordinates,items=plan),assembly_parts=1,
        files={n:_sha(raw) for n,raw in tables.items()})
    originals = native | tables | {"identity.json":_json(identity), "intent.json":_json(intent), "report.json":_json(report)}
    evidence = dict(format="forgepcb.native-files-consumer-evidence/1",project_id=pid,revision="current",native_fingerprint=fp,
                    editor="4.1.128",frame=None,pin_inventory=None,netlists=None,
                    assembly_intent=dict(source_id="fixture-independent-intent",sha256=_sha(originals["intent.json"])),
                    verification_report=dict(source_id="fixture-independent-report",sha256=_sha(originals["report.json"])))
    originals["evidence.json"] = _json(evidence)
    for name, raw in originals.items():
        (root/name).write_bytes(raw)
    flags = (("--entry","entry.eprj3"),("--page","page.esch2"),("--pcb","board.epcb2"),("--identity","identity.json"),
             ("--evidence","evidence.json"),("--assembly-intent","intent.json"),("--verification-report","report.json"),
             ("--bom","bom.tsv"),("--positions","positions.tsv"),("--assembly-bom","assembly-bom.tsv"),
             ("--assembly-positions","assembly-positions.tsv"))
    argv=[v for flag,name in flags for v in (flag,str(root/name))]
    return argv, originals


class P159PlanReferences(unittest.TestCase):
    def test_current_original_indices_and_ambiguous_row_refusal(self):
        for arm in ("valid", "unexpected", "missing", "ambiguous"):
            with self.subTest(arm=arm), TemporaryDirectory() as temp:
                root=Path(temp); argv, originals=_fixture(root,arm)
                before={n:(raw,(root/n).stat().st_mtime_ns) for n,raw in originals.items()}
                run=subprocess.run([sys.executable,"-B","-X","utf8","-m","forgepcb","native-files","inspect",*argv,
                                    "--require","assembly-tables"],cwd=Path(__file__).resolve().parents[1],capture_output=True,timeout=45)
                self.assertEqual(run.stderr,b"")
                data=json.loads(run.stdout)["strict"]; lane=data["domains"][0]
                self.assertEqual(before,{n:((root/n).read_bytes(),(root/n).stat().st_mtime_ns) for n in originals})
                if arm=="valid":
                    self.assertEqual((run.returncode,lane["state"]),(0,"MATCH"))
                    exclusions=lane["plan_exclusions"]
                    self.assertEqual((exclusions["total"],exclusions["omitted"]),(2,0))
                    self.assertEqual([(r["object_id"],r["plan_reference"]["pointer"]) for r in exclusions["items"]],
                                     [("x-d","/assembly/items/0"),("x-h","/assembly/items/2")])
                elif arm in ("unexpected","missing"):
                    self.assertEqual((run.returncode,lane["state"]),(1,"MISMATCH"))
                    issue=lane["issues"][0]; expected=("unexpected_dnp","x-d","/assembly/items/0") if arm=="unexpected" else ("missing_part","x-a","/assembly/items/1")
                    self.assertEqual((issue["reason"],issue["object_id"],issue["plan_reference"]["pointer"]),expected)
                    self.assertEqual(issue["plan_reference"]["input"],"assembly_intent")
                    self.assertTrue(issue["plan_reference"]["file"].endswith("intent.json"))
                    self.assertEqual(issue.get("line"),3 if arm=="unexpected" else None)
                else:
                    self.assertEqual((run.returncode,lane["state"]),(1,"MISMATCH"))
                    self.assertTrue(any(r["reason"]=="unexpected_dnp" for r in lane["issues"]))
                    self.assertTrue(all("plan_reference" not in r for r in lane["issues"]))
