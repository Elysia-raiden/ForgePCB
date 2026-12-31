"""A161-F: projection of already-admitted opposite-side source locations."""
from collections import Counter
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from forgepcb import __main__ as cli, native_files, project
from test_a44_f_same_version import (
    EDITOR, FILES, FRAME, PROJECT, ROLES, independent_declarations,
    independent_tables, saved_files, wire,
)


DOMAINS = ("saved-pcb-nets", "dual-netlist", "saved-endpoints", "assembly")
ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return sha256(data).hexdigest()


def raw_inputs(*, roster=False, footprint=False, pcb_case=None, stale=False):
    # Use only the public A44-F authored native files and static declarations.
    # No synthesized save, reopen, signed export, pose or verification report.
    raw = dict(zip((x[0] for x in FILES), saved_files("BASE"), strict=True))
    fp = project.digest({name: digest(body) for name, body in raw.items()})
    rev = "F0-v0"
    identity = dict(format="forgepcb.native-files-identity/1", project_id=PROJECT,
                    revision=rev, project_name=PROJECT,
                    files=[dict(relative_path=key, role=role, document_id=doc_id,
                                sha256=digest(raw[key])) for key, role, doc_id in FILES])
    sch, pcb = independent_tables()
    old_pcb = digest(wire(pcb))
    _, intent = independent_declarations(fp, rev)
    if roster:
        intent["parts"][1]["pins"] = {"001": "N21", "1": "N22"}
    if footprint:
        intent["parts"][1]["footprint"]["name"] = "MIS"
    if pcb_case == "missing":
        del pcb["components"]["p-omega"]["pinInfoMap"]["01"]
    elif pcb_case == "escaped":
        component = pcb["components"].pop("p-omega")
        component["pinInfoMap"]["0/0~1"] = dict(number="0/0~1", net="N21")
        pcb["components"]["pcb/u~2"] = component
    elif pcb_case == "wrong_net":
        pcb["components"]["p-omega"]["pinInfoMap"]["01"]["net"] = "N22"
    elif pcb_case == "missing_and_wrong":
        pins = pcb["components"]["p-omega"]["pinInfoMap"]
        del pins["01"]
        pins["1"]["net"] = "N21"

    pin_inventory = dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT, revision=rev,
                         components=[dict(native_id=uid, package=pkg, pins=["01", "1"])
                                     for uid, pkg in (("A44-F-U1", "PKG-A"), ("A44-F-U2", "PKG-B"))])
    sources = dict(pin_inventory=pin_inventory, schematic_netlist=sch, pcb_netlist=pcb,
                   assembly_intent=intent)
    names = {role: f"{ROLES[role][0]}.json" for role in sources}
    for role, source in sources.items():
        raw[names[role]] = wire(source)
    refs = {role: dict(source_id=ROLES[role][1], sha256=digest(raw[name]))
            for role, name in names.items()}
    if stale:
        refs["pcb_netlist"]["sha256"] = old_pcb
    raw["identity.json"] = wire(identity)
    raw["evidence.json"] = wire(dict(
        format="forgepcb.native-files-consumer-evidence/1", project_id=PROJECT, revision=rev,
        native_fingerprint=fp, editor=EDITOR, frame=FRAME, pin_inventory=refs["pin_inventory"],
        netlists=dict(schematic=refs["schematic_netlist"], pcb=refs["pcb_netlist"]),
        assembly_intent=refs["assembly_intent"]))
    return raw, names, fp


def cases(required=DOMAINS, *, reverse=False, omit=(), instrument=False, **case):
    raw, roles, fingerprint = raw_inputs(**case)
    with TemporaryDirectory(prefix="a161-f-static-") as w:
        root = Path(w)
        for name, data in raw.items():
            (root / name).write_bytes(data)

        def state():
            return {p.name: (digest(p.read_bytes()), p.stat().st_mtime_ns) for p in root.iterdir()}

        prior = state()
        argv = ["native-files", "inspect", "--entry", "A44-F.eprj3", "--pcb", "board.epcb2",
                "--identity", "identity.json", "--evidence", "evidence.json"]
        pages = ("second.esch2", "first.esch2") if reverse else ("first.esch2", "second.esch2")
        for page in pages:
            argv += ["--page", page]
        for role, name in roles.items():
            if role not in omit:
                argv += ["--" + role.replace("_", "-"), name]
        for domain in required:
            argv += ["--require", domain]
        if instrument:
            # Production CLI with only a transparent read observer, scoped test process.
            old = Path.cwd()
            try:
                os.chdir(root)
                out = io.StringIO()
                with (patch.object(native_files, "_selected_bytes", wraps=native_files._selected_bytes) as reads,
                      patch.object(subprocess, "Popen", side_effect=AssertionError("no external process")),
                      redirect_stdout(out)):
                    code = cli.main(argv)
                report = json.loads(out.getvalue())
                counts = Counter(c.args[1] for c in reads.call_args_list)
            finally:
                os.chdir(old)
        else:
            run = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", *argv],
                                 cwd=root, env=dict(os.environ, PYTHONPATH=str(ROOT)), check=False,
                                 capture_output=True, encoding="utf-8", timeout=40)
            assert not run.stderr, run.stderr
            code, report = run.returncode, json.loads(run.stdout)
            counts = None
        assert state() == prior
        assert {k: val[0] for k, val in prior.items()} == {k: digest(v) for k, v in raw.items()}
        assert (report["identity_state"], report["observed_fingerprint"]) == ("MATCH", fingerprint)
        return code, report, counts


def domain_map(report):
    return {row["domain"]: row for row in report["strict"]["domains"]}


class StrictRelatedLocator(unittest.TestCase):
    def test_ordinary_and_strict_declaration_keep_both_proven_locations(self):
        rc, ordinary, _ = cases((), roster=True)
        self.assertEqual(rc, 0)
        old = {x["reason"]: x for x in ordinary["consumers"]["endpoints"]["assembly"]["saved_comparison"]["issues"]}
        self.assertEqual({k: v["related_locator"] for k, v in old.items()},
                         {"missing_saved_pin": "board.epcb2:7",
                          "unexpected_saved_pin": "assembly_intent/assembly.json#/parts/1/pins"})
        for domains, reverse in ((DOMAINS, False), (DOMAINS[::-1], True), (("assembly",), False)):
            rc, strict, _ = cases(domains, reverse=reverse, roster=True)
            self.assertEqual(rc, 1)
            seen = domain_map(strict)
            self.assertEqual({k: v["state"] for k, v in seen.items()},
                             {k: "MISMATCH" if k == "assembly" else "MATCH" for k in domains})
            lane = seen["assembly"]
            self.assertEqual((lane["total"], lane["omitted"]), (2, 0))
            self.assertEqual(strict["strict"]["summary"]["first"], lane["issues"][0] | {"domain": "assembly"})
            for row in lane["issues"]:
                formal = old[row["reason"]]
                self.assertEqual((row["file"], row["pin"], row["object_id"], row.get("related_locator")),
                                 (formal["locator"], formal["number"], "A44-F-U2", formal["related_locator"]))

    def test_unrelated_footprint_and_selected_scope_do_not_gain_location_or_reads(self):
        rc, single, reads = cases(("assembly",), roster=True, footprint=True, instrument=True)
        self.assertEqual(rc, 1)
        for name in ("sch-table.json", "pcb-table.json"):
            self.assertEqual(reads[name], 0)
        issues = {x["reason"]: x for x in domain_map(single)["assembly"]["issues"]}
        self.assertIn("saved_footprint_name_mismatch", issues)
        # The admitted saved Footprint ATTR is a real second role for this UID.
        # Preserve the original pin whitelist and first hard issue; add only
        # the explicitly verified footprint mismatch, never other reasons.
        footprint = issues["saved_footprint_name_mismatch"]
        self.assertEqual((footprint["state"], footprint["object_id"], footprint["pin"],
                          footprint["file"], footprint["related_locator"]),
                         ("MISMATCH", "A44-F-U2", None,
                          "assembly_intent/assembly.json#/parts/1/footprint/name",
                          "board.epcb2:10"))
        raw, _, _ = raw_inputs(roster=True, footprint=True)
        original = raw["board.epcb2"].splitlines()
        comp_header, _, comp_body = original[6].partition(b"||")
        attr_header, _, attr_body = original[9].partition(b"||")
        component = json.loads(comp_header)
        self.assertEqual((component["type"], component["id"],
                          json.loads(comp_body[:-1])["attrs"]["Unique ID"]),
                         ("COMPONENT", "pcb-b", "A44-F-U2"))
        self.assertEqual((json.loads(attr_header)["type"], json.loads(attr_body[:-1])),
                         ("ATTR", {"parentId": "pcb-b", "key": "Footprint", "value": "PKG-B"}))
        declared = json.loads(raw["assembly.json"])["parts"][1]
        self.assertEqual((declared["object_id"], declared["footprint"]["name"]), ("A44-F-U2", "MIS"))
        self.assertEqual(set(k for k, v in issues.items() if "related_locator" in v),
                         {"missing_saved_pin", "unexpected_saved_pin", "saved_footprint_name_mismatch"})
        self.assertEqual((issues["missing_saved_pin"]["related_locator"],
                          issues["unexpected_saved_pin"]["related_locator"]),
                         ("board.epcb2:7", "assembly_intent/assembly.json#/parts/1/pins"))
        self.assertEqual(single["strict"]["summary"]["first"],
                         issues["missing_saved_pin"] | {"domain": "assembly"})
        rc, single, reads = cases(("saved-pcb-nets",), roster=True, pcb_case="missing", instrument=True)
        self.assertEqual(rc, 1)
        for name in ("assembly.json", "sch-table.json", "pin-inventory.json"):
            self.assertEqual(reads[name], 0)
        self.assertEqual(reads["pcb-table.json"], 2)
        rc, base, _ = cases(DOMAINS)
        self.assertEqual(rc, 0)
        self.assertTrue(all(row["state"] == "MATCH" and not row["issues"] for row in domain_map(base).values()))

    def test_pcb_projection_only_for_locators_present_on_the_admitted_row(self):
        # On the independently buildable F tree the PCB fields remain absent;
        # if the exact upstream R candidate is also applied, echo them only.
        for edit, stale in (("missing", False), ("escaped", False), ("wrong_net", False),
                            ("missing_and_wrong", False), ("escaped", True)):
            with self.subTest(edit=edit, stale=stale):
                raw, roles, _ = raw_inputs(pcb_case=edit, stale=stale)
                with TemporaryDirectory(prefix="a161-f-role-") as w:
                    root = Path(w)
                    for name, body in raw.items():
                        (root / name).write_bytes(body)
                    f = native_files.NativeFileSet(root / FILES[0][0], tuple(root / x[0] for x in FILES[2:]),
                                                   root / FILES[1][0])
                    ordinary = native_files.inspect_retained(
                        f, identity_path=root / "identity.json", evidence_path=root / "evidence.json",
                        pcb_netlist_path=root / roles["pcb_netlist"], saved_pcb_nets=True)
                ordinary = {(x["reason"], x["pin"]): x for x in
                            ordinary.consumers.get("saved_pcb_nets", {}).get("issues", ())}
                rc, strict, _ = cases(("saved-pcb-nets",), pcb_case=edit, stale=stale)
                self.assertEqual(rc, 1)
                rows = domain_map(strict)["saved-pcb-nets"]["issues"]
                self.assertFalse(stale and any("related_locator" in x for x in rows))
                for row in rows:
                    key = row["reason"], row["pin"]
                    raw_loc = ordinary.get(key, {}).get("related_locator")
                    if key[0] in ("retained_pcb_pin_missing", "saved_pcb_pin_missing") and raw_loc is not None:
                        self.assertEqual(row["related_locator"], raw_loc)
                    else:
                        self.assertNotIn("related_locator", row)
                actual = {x["reason"] for x in rows}
                if not stale and edit in ("wrong_net", "missing_and_wrong"):
                    self.assertIn("pcb_pad_net_mismatch", actual)
                if not stale and edit in ("missing", "missing_and_wrong"):
                    self.assertIn("retained_pcb_pin_missing", actual)
                if not stale and edit == "escaped":
                    self.assertIn("saved_pcb_pin_missing", actual)
