"""A167-F: absent unique assembly row must not yield an invented child pointer."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from forgepcb import project
from test_a44_f_same_version import EDITOR, FILES, FRAME, PROJECT, independent_declarations, independent_tables, saved_files, wire


ROOT = Path(__file__).resolve().parents[1]
SLOT = "assembly_intent/assembly.json"


def digest(data):
    return sha256(data).hexdigest()


def read(*, withdraw_footprint=False, disputed=False, reverse=False, bad_unique_face=False, absent_unique_face=False, strict=False):
    raw = dict(zip((x[0] for x in FILES), saved_files("BASE"), strict=True))
    fp = project.digest({k: digest(v) for k, v in raw.items()})
    rev = "F0-v0"
    _, intent = independent_declarations(fp, rev)
    if withdraw_footprint:
        del intent["parts"][0]["footprint"]
    if bad_unique_face:
        intent["assembly"]["items"][1]["layer"] = "UNKNOWN-FACE"
    if absent_unique_face:
        del intent["assembly"]["items"][1]["layer"]
    if disputed:
        intent["assembly"]["items"].append(intent["assembly"]["items"][1] | {
            "state": "FIT", "installation": "machine", "layer": "T"})
    if reverse:
        intent["assembly"]["items"].reverse()
    raw["identity.json"] = wire(dict(format="forgepcb.native-files-identity/1", project_id=PROJECT,
        revision=rev, project_name=PROJECT, files=[
            dict(relative_path=k, role=role, document_id=did, sha256=digest(raw[k])) for k, role, did in FILES]))
    raw["assembly.json"] = wire(intent)
    sch, pcb = independent_tables()
    raw["sch-table.json"], raw["pcb-table.json"] = wire(sch), wire(pcb)
    raw["pin-inventory.json"] = wire(dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT,
        revision=rev, components=[dict(native_id=uid, package=pkg, pins=["01", "1"])
                                  for uid, pkg in (("A44-F-U1", "PKG-A"), ("A44-F-U2", "PKG-B"))]))

    def ref(role, file):
        return dict(source_id=role, sha256=digest(raw[file]))

    raw["evidence.json"] = wire(dict(format="forgepcb.native-files-consumer-evidence/1", project_id=PROJECT,
        revision=rev, native_fingerprint=fp, frame=FRAME, editor=EDITOR,
        pin_inventory=ref("pin-owner", "pin-inventory.json"),
        netlists=dict(schematic=ref("schematic-table-owner", "sch-table.json"),
                      pcb=ref("pcb-table-owner", "pcb-table.json")),
        assembly_intent=ref("assembly-owner", "assembly.json")))
    with TemporaryDirectory(prefix="a167-f-static-") as w:
        root = Path(w)
        for name, body in raw.items():
            (root / name).write_bytes(body)

        def originals():
            return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}

        prior = originals()
        args = [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
                "--entry", FILES[0][0], "--pcb", FILES[1][0], "--page", FILES[2][0], "--page", FILES[3][0],
                 "--identity", "identity.json", "--evidence", "evidence.json", "--assembly-intent", "assembly.json",
                "--schematic-netlist", "sch-table.json", "--pcb-netlist", "pcb-table.json",
                "--pin-inventory", "pin-inventory.json"]
        if strict:
            args += ["--require", "assembly"]
        run = subprocess.run(args, cwd=root, env=dict(os.environ, PYTHONPATH=str(ROOT)), capture_output=True,
                             encoding="utf-8", timeout=40, check=False)
        assert run.stderr == "" and originals() == prior, run.stderr
    rep = json.loads(run.stdout)
    assert fp == rep["observed_fingerprint"] and rep["identity_state"] == "MATCH"
    # A real, separately retained declaration body for every pointer assertion.
    return run.returncode, rep, intent


def select(root, locator):
    prefix, pointer = locator.split("#", 1)
    if prefix != SLOT:
        raise ValueError(locator)
    for word in pointer.removeprefix("/").split("/"):
        key = word.replace("~1", "/").replace("~0", "~")
        root = root[int(key)] if type(root) is list else root[key]
    return root


class DeclarationLocatorTests(unittest.TestCase):
    def test_duplicate_cannot_supply_a_layer_and_keeps_both_original_rows(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                for strict in (False, True):
                    rc, r, intent = read(withdraw_footprint=True, disputed=True, reverse=reverse, strict=strict)
                    if strict:
                        lane, = r["strict"]["domains"]
                        reasons = lane["issues"]
                        file, uid = "file", "object_id"
                        self.assertEqual((rc, lane["state"], lane["total"], lane["omitted"]), (1, "UNVERIFIED", 4, 0))
                    else:
                        lane = r["consumers"]["endpoints"]["assembly"]["saved_comparison"]
                        reasons = lane["issues"]
                        file, uid = "locator", "uid"
                        self.assertEqual((rc, lane["state"]), (0, "UNVERIFIED"))
                        self.assertEqual(next(x for x in lane["objects"] if x["uid"] == "A44-F-U2")["fields"]["footprint"]["state"],
                                         "MATCH")
                    face, = (x for x in reasons if x["reason"] == "assembly_declared_mount_face_unverified")
                    self.assertEqual((face[uid], face[file]), ("A44-F-U2", SLOT + "#/assembly/items"))
                    self.assertIs(select(intent, face[file]), intent["assembly"]["items"])
                    duplicates = [x for x in reasons if x["reason"] == "duplicate_assembly_disposition"]
                    self.assertEqual({x[uid] for x in duplicates}, {"A44-F-U2"})
                    self.assertEqual(len(duplicates), 2)
                    self.assertEqual({select(intent, x[file])["layer"] for x in duplicates}, {"B", "T"})
                    footprint, = (x for x in reasons if x["reason"] == "assembly_footprint_name_basis_unverified")
                    self.assertEqual((footprint[uid], footprint[file]), ("A44-F-U1", SLOT + "#/parts/0/footprint"))

    def test_unique_invalid_face_keeps_field_and_rollback_is_local(self):
        for strict in (False, True):
            rc, r, intent = read(withdraw_footprint=True, bad_unique_face=True, strict=strict)
            if strict:
                reasons = r["strict"]["domains"][0]["issues"]
                key = "file"
            else:
                reasons = r["consumers"]["endpoints"]["assembly"]["saved_comparison"]["issues"]
                key = "locator"
            face, = (x for x in reasons if x["reason"] == "assembly_declared_mount_face_unverified")
            self.assertEqual(face[key], SLOT + "#/assembly/items/1/layer")
            self.assertEqual(select(intent, face[key]), "UNKNOWN-FACE")
        rc, r, intent = read(absent_unique_face=True, strict=True)
        lane, = r["strict"]["domains"]
        self.assertEqual((rc, lane["state"]), (1, "UNVERIFIED"))
        face, = lane["issues"]
        self.assertEqual((face["object_id"], face["reason"], face["file"]),
                         ("A44-F-U2", "assembly_declared_mount_face_unverified", SLOT + "#/assembly/items/1"))
        self.assertNotIn("layer", select(intent, face["file"]))

        for no_fp, dupe, reasons in (
            (False, True, {"assembly_declared_mount_face_unverified", "duplicate_assembly_disposition"}),
            (True, False, {"assembly_footprint_name_basis_unverified"}),
            (False, False, set()),
        ):
            rc, r, _ = read(withdraw_footprint=no_fp, disputed=dupe, strict=True)
            lane, = r["strict"]["domains"]
            self.assertEqual({x["reason"] for x in lane["issues"]}, reasons)
            self.assertEqual((rc, lane["state"]), (1, "UNVERIFIED") if reasons else (0, "MATCH"))
