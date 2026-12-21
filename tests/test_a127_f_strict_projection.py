"""Requested strict projection only, using existing public synthetic readers."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb import native_file_endpoints as endpoints, native_file_strict as strict, native_files, nets, project
from test_a23_pose_cli import A23PoseCliTests as PoseFixture, _EDITOR, _wire
from test_a27_saved_copper_path_cli import A27SavedCopperPathCliTests as CopperFixture
from test_a44_f_same_version import FILES, inputs


def _pads(data):
    for i, line in enumerate(data.splitlines(keepends=True)):
        head, _, _ = line.partition(b"||")
        obj = json.loads(head)
        if obj["type"] == "PAD_NET":
            yield i, json.loads(obj["id"])


def _set_pad_key(data, edits):
    lines = data.splitlines(keepends=True)
    for i, key in edits.items():
        header, sep, body = lines[i].partition(b"||")
        old = json.dumps(json.loads(header)["id"]).encode()
        new = json.dumps(json.dumps(key)).encode()
        assert header.count(old) == 1
        lines[i] = header.replace(old, new, 1) + sep + body
    return b"".join(lines)


class A127FStrictProjectionTests(unittest.TestCase):
    def fixture(self, kind):
        current = kind()
        current.setUp()
        self.addCleanup(current.doCleanups)
        return current

    def test_six_actual_pose_observation_codes_keep_role_and_existing_locator(self):
        def extra_netlist(v):
            part = deepcopy(v["pcb"]["components"]["K3"])
            part["props"].update({"Designator": "J5", "Unique ID": "uid-J5"})
            v["pcb"]["components"]["J5"] = part

        arms = (
            ("pose_observation_mismatch", lambda v: v["poses"][1].update(angle=180), "MISMATCH"),
            ("pose_observation_shape_or_coverage_unverified", lambda v: v["poses"].pop(), "UNVERIFIED"),
            ("pose_observation_duplicate_row", lambda v: v["poses"].append(deepcopy(v["poses"][0])), "UNVERIFIED"),
            ("pose_observation_extra_row", lambda v: v["poses"].append(v["poses"][0] | {"ref": "NEWREF"}), "UNVERIFIED"),
            ("pose_observation_netlist_identity_unverified", lambda v: v["pcb"]["components"].pop("K3"), "UNVERIFIED"),
            ("pose_observation_extra_netlist_identity", extra_netlist, "UNVERIFIED"),
        )
        for reason, edit, state in arms:
            with self.subTest(reason=reason):
                f = self.fixture(PoseFixture)
                original = json.loads(f.observation.read_bytes())
                edit(original["value"])
                original["forgepcb"] = nets.seal(original, f.fingerprint, _EDITOR)
                f.observation.write_bytes(_wire(original))
                f.evidence_payload["pose_observation"] = f._ref(f.observation, "retained-observation-owner")
                f._write_reference()
                before = f._state()
                rc, ordinary = f._read()
                self.assertEqual((rc, ordinary["identity_state"]), (0, "MATCH"))
                upstream, = [r for r in ordinary["consumers"]["geometry"]["pose_check"]["issues"]
                             if r.get("reason", r.get("code")) == reason]
                rc, cold = f._read("--require", "saved-poses")
                lane, = cold["strict"]["domains"]
                item, = [r for r in lane["issues"] if r["reason"] == reason]
                self.assertEqual((rc, lane["state"], item["state"], item["input"], item["file"]),
                                 (1, state, state, "pose_observation", upstream["locator"]))
                self.assertEqual(f._state(), before)

    def test_default_is_not_a_prefix_rule_and_explicit_input_precedes_source(self):
        # Only a projection test: no fabricated producer response in the cold checks.
        cases = (
            ("pose_observation_mismatch", {"input": "evidence", "source": "pose_reference"}, "evidence"),
            ("pose_observation_duplicate_row", {"source": "pose_reference"}, "pose_reference"),
            ("pose_observation_not_a_supported_reason", {}, "pose_reference"),
            ("pose_reference_mismatch", {}, "pose_reference"),
            ("independent_pose_observation_missing", {}, "pose_observation"),
        )
        for code, extras, expected in cases:
            with self.subTest(code=code, extras=extras):
                r = native_files.NativeFilesReport("OBSERVED", "MATCH", consumers={"geometry": {
                    "pose_check": {"state": "UNVERIFIED", "issues": ({"code": code} | extras,)}}})
                item, = strict.record(r, required=("saved-poses",))["strict"]["domains"][0]["issues"]
                self.assertEqual(item["input"], expected)

    def test_saved_board_projection_only_when_the_real_original_gap_has_a_location(self):
        for code, new_pin, new_local in (
                ("saved_endpoint_literal_unverified", "01", ""),
                ("duplicate_saved_endpoint_key", "1", "e1")):
            with self.subTest(code=code), TemporaryDirectory() as tmp:
                _, raw, paths = inputs("BASE")
                data = raw["board.epcb2"]
                i, = [i for i, key in _pads(data) if key == ["PAD_NET", "pcb-b", "01", "e1"]]
                raw["board.epcb2"] = _set_pad_key(data, {i: ["PAD_NET", "pcb-b", new_pin, new_local]})
                root = Path(tmp)
                hints = json.loads(raw["identity.json"])
                hints["revision"] = "F127-projection-" + code
                for part in hints["files"]:
                    name = part["relative_path"]
                    part["sha256"] = sha256(raw[name]).hexdigest()
                    (root / name).write_bytes(raw[name])
                identity = native_files.decode_identity(_wire(hints))
                entry, board, first, second = [root / name for name, _, _ in FILES]
                report, snap = native_files._inspect(native_files.NativeFileSet(entry, (first, second), board),
                                                     expected=identity)
                self.assertEqual(report.identity_state, "MATCH")
                found, = [g for g in endpoints.read_saved_pcb_endpoints(snap)["issues"] if g["reason"] == code]
                self.assertEqual(found["file"], "board.epcb2")
                self.assertGreater(found["line"], 0)
                pcb = raw[paths["pcb_netlist"]]
                source = endpoints.PinnedNetlist("PCB", "synthetic-pcb-owner", "pcb_netlist/pcb-table.json",
                                                 pcb, sha256(pcb).hexdigest(), identity.revision,
                                                 snap.observed_fingerprint)
                upstream = endpoints.compare_saved_pcb_nets(snap, source)
                self.assertEqual((upstream["state"], upstream["reason"]), ("UNVERIFIED", code))

                def show(lane):
                    report_view = replace(report, consumers={"saved_pcb_nets": lane})
                    return strict.record(report_view, required=("saved-pcb-nets",))["strict"]["domains"][0]

                lane = show({"state": upstream["state"], "reason": code})
                item, = lane["issues"]
                self.assertEqual((item["input"], item["file"], item.get("line")), ("pcb_netlist", None, None))
                # Only model E's delivery slots; bytes, reason and original location came from the reader.
                lane = show({"state": upstream["state"], "reason": code, "file": found["file"], "line": found["line"]})
                item, = lane["issues"]
                self.assertEqual((lane["state"], item["input"], item["file"], item["line"], item["object_id"]),
                                 ("UNVERIFIED", "saved_pcb", found["file"], found["line"], None))
                for reason, bad_file, bad_line in ((code, found["file"], True), (code, "/private/board.epcb2", 2),
                                                   (code, "board\u200b.epcb2", 2),
                                                   ("netlist_project_unverified", found["file"], 2)):
                    item, = show({"state": "UNVERIFIED", "reason": reason,
                                  "file": bad_file, "line": bad_line})["issues"]
                    self.assertEqual((item["input"], item["file"], item.get("line")), ("pcb_netlist", None, None))

    def test_copper_copies_only_the_real_bounded_group_without_recapping_at_issue_limit(self):
        f = self.fixture(CopperFixture)
        code, _, domains = f.cold(("saved-copper-path",))
        self.assertEqual((code, domains["saved-copper-path"]["copper_path"]["state"]), (0, "CONNECTED"))
        self.assertNotIn("blocking_saved_sources", domains["saved-copper-path"]["terminal_evidence"])
        saved = f.pad.pcb.read_bytes()
        changed = {i: key[:3] + [""] for i, key in list(_pads(saved))[:6]}
        self.assertEqual(len(changed), 6)
        f.pad.pcb.write_bytes(_set_pad_key(saved, changed))
        f.pad.bind_identity()
        f.pad.held = replace(f.pad.held, revision="F127-public-blocking-pad-keys")
        f.pad.identity.write_bytes(_wire({"format": native_files.IDENTITY_FORMAT, **asdict(f.pad.held)}))
        f.scene._rules()
        f.declaration()
        ordinary = native_files.inspect_retained(f.files, identity_path=f.pad.identity,
                                                  evidence_path=f.pad.evidence, saved_copper_path=True,
                                                  copper_terminals_path=f.terminal)
        generic = ordinary.consumers["saved_copper_path"]
        self.assertIn("blocking_saved_sources", generic["terminal_evidence"], generic["terminal_evidence"])
        group = generic["terminal_evidence"]["blocking_saved_sources"]
        self.assertGreater(len(group), 4)
        self.assertLessEqual(len(group), 8)
        self.assertTrue(all(set(r) == {"reason", "file", "line", "native_object_id"} for r in group))
        rc, _, domains = f.cold(("saved-copper-path",))
        lane = domains["saved-copper-path"]
        self.assertEqual((rc, lane["state"], lane["copper_path"]["evaluated"]), (1, "UNVERIFIED", False))
        expected = json.loads(json.dumps(group))
        self.assertEqual(lane["terminal_evidence"]["blocking_saved_sources"], expected)
        self.assertEqual(lane["terminal_evidence"]["terminals"], json.loads(json.dumps(generic["terminal_evidence"]["terminals"])))
