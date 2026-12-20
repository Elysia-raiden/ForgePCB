"""Existing mixed-face offline producer, checked before a copy can be made."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
from unittest import TestCase
from unittest.mock import patch

from forgepcb import builder, emit
import test_build_join as mixed


_MANAGED = "device:uid-1"
_LOCAL = "pcb-local:uid-1"
_NOTES = "notes-a31.esch2"


def _literal_device(path, uuid):
    docs = emit.sections(path, "SCH_PAGE" if path.suffix == ".esch2" else "PCB")
    return [doc for doc in docs if (doc[0][1]["docType"], doc[0][1]["uuid"]) == ("DEVICE", uuid)]


class A31MaterializedDeviceHostsTests(TestCase):
    def fixture(self, *, reverse=False, notes=False, local=False):
        case = mixed.BuildJoinTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.set_case(rename=reverse)
        design = case.out / "existing-synthetic-design.json"
        builder.save(design, {"pcb": {"tracks": [], "vias": []}})
        with (patch.object(subprocess, "Popen", side_effect=AssertionError("external fixture process")),
              patch.object(os, "system", side_effect=AssertionError("external fixture shell"))):
            case.generator(("--report", str(case.out / "report.json"), "--design", str(design)))
        stage = case.out / "raw"
        if notes:
            case.make_doc(stage / _NOTES, ())
            entry = stage / "synthetic.eprj3"
            body = json.loads(entry.read_bytes())
            body["profile"]["sheets"][Path(_NOTES).stem] = {}
            entry.write_bytes(emit.encode(body).encode())
            case.plan = replace(case.plan, pages=(*case.plan.pages, emit.Page("notes", (), _NOTES)))
        if local:
            board = stage / "b.epcb2"
            original = board.read_bytes()
            updated = original.replace(_MANAGED.encode(), _LOCAL.encode())
            self.assertNotEqual(updated, original)
            board.write_bytes(updated)
        return case, stage, case.out / "project"

    @staticmethod
    def inputs(stage):
        return {path.name: path.read_bytes() for path in stage.iterdir()}

    @staticmethod
    def append(path, raw):
        path.write_bytes(path.read_bytes() + raw.encode())

    def check_rejection(self, case, stage, output, actual, *, instance=None):
        before = self.inputs(stage)
        with patch.object(emit.shutil, "copytree", wraps=emit.shutil.copytree) as copy:
            with self.assertRaises(ValueError) as held:
                emit.materialize_with_pages(stage, output, case.circuit, plan=case.plan)
            copy.assert_not_called()
        for text in ("DEVICE 保全 UNKNOWN", _MANAGED, "s-a.esch2", actual):
            self.assertIn(text, str(held.exception))
        if instance is not None:
            self.assertIn(instance, str(held.exception))
        self.assertFalse(output.exists())
        self.assertEqual(self.inputs(stage), before)

    def test_actual_third_host_rejected_before_copy_even_when_identical_or_unreferenced(self):
        for reverse, name, edited in ((False, "s-z.esch2", False), (True, _NOTES, True)):
            with self.subTest(reverse=reverse, third=name, different_payload=edited):
                case, stage, output = self.fixture(reverse=reverse, notes=name == _NOTES, local=True)
                original, = _literal_device(stage / "s-a.esch2", _MANAGED)
                replica = [(h.copy(), b.copy()) for h, b in original]
                if edited:
                    replica[1][1]["attributes"] = dict(replica[1][1]["attributes"], Footprint="different")
                self.append(stage / name, emit._encode_document(replica))
                self.assertEqual(bool(edited), replica != original)
                self.assertEqual(len(_literal_device(stage / name, _MANAGED)), 1)
                self.check_rejection(case, stage, output, name)

    def test_unrelated_library_at_old_local_uuid_survives_the_actual_alignment(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                case, stage, output = self.fixture(reverse=reverse, notes=True, local=True)
                library = mixed.text_doc("DEVICE", _LOCAL, [
                    ("META", "free:a31", {"attributes": {"Symbol": "unrelated", "Footprint": "unrelated"}})])
                self.append(stage / _NOTES, library)
                before = self.inputs(stage)
                paths, landings = emit.materialize_with_pages(stage, output, case.circuit, plan=case.plan)
                self.assertEqual({path.name for path in paths}, {"s-a.esch2", "s-z.esch2", _NOTES, "b.epcb2"})
                emit.verify_pages(output, landings)
                hosts = {path.name for path in paths if _literal_device(path, _MANAGED)}
                self.assertEqual(hosts, {"b.epcb2", "s-a.esch2"})
                self.assertEqual(_literal_device(output / "b.epcb2", _LOCAL), [])
                self.assertTrue((output / _NOTES).read_bytes().endswith(library.encode()))
                self.assertEqual(self.inputs(stage), before)

    def test_no_designator_extra_instance_cannot_claim_final_device_on_any_host(self):
        identifier = "extra:a31"
        for path, outer, inside in (
                ("s-z.esch2", True, {}),
                ("s-a.esch2", False, {"Device": _MANAGED}),
                (_NOTES, False, {"DeviceName": emit.encode(dict(uuid=_MANAGED))}),
                ("b.epcb2", False, {"DeviceName": emit.encode(dict(uuid=_MANAGED))})):
            with self.subTest(path=path, outer=outer, inside=inside):
                case, stage, output = self.fixture(reverse=path == _NOTES, notes=path == _NOTES, local=True)
                file = stage / path
                extra = mixed.record("COMPONENT", identifier, {"attrs": inside}, 300)
                if outer:
                    extra += mixed.record("ATTR", "extra:a31:device",
                                          {"parentId": identifier, "key": "Device", "value": _MANAGED}, 301)
                original = file.read_text(encoding="utf-8")
                lines = original.splitlines(keepends=True)
                pos = next((i for i, line in enumerate(lines[1:], 1)
                            if json.loads(line.split("||", 1)[0])["type"] == "DOCHEAD"), len(lines))
                file.write_bytes(("".join(lines[:pos]) + extra + "".join(lines[pos:])).encode())
                self.check_rejection(case, stage, output, path, instance=identifier)

    def board_fields(self, board, *, outside=None, remove_inner=None):
        docs = emit.sections(board, "PCB", saved=True, _exact_devices=True)
        primary = next(doc for doc in docs if doc[0][1]["docType"] == "PCB")
        local = "local:uid-1"
        native, = (b["attrs"] for h, b in primary if h["type"] == "COMPONENT" and h["id"] == local)
        outer = emit.properties(primary)[local]

        if outside is not None:
            for key, value in outside.items():
                if key in outer:
                    outer[key]["value"] = value
                else:
                    outer[key] = {"parentId": local, "key": key, "value": value}
                    primary.append((dict(type="ATTR", id=f"{local}:{key}", ticket=300 + len(primary)), outer[key]))
        if remove_inner is not None:
            del native[remove_inner]
        if outside is not None or remove_inner is not None:
            board.write_bytes("".join(emit._encode_document(doc) for doc in docs).encode())
        return ({key: native[key] for key in ("Unique ID", "Channel ID") if key in native},
                {key: outer[key]["value"] for key in ("Unique ID", "Channel ID") if key in outer})

    def test_materialize_only_synchronizes_present_outer_pcb_fields_and_never_copies_render_conflict(self):
        expected = {"Unique ID": "uid-1", "Channel ID": "$uid-1"}
        for extra_fields in ({}, {"Unique ID": "local-generator-uid", "Channel ID": "local-generator-channel"}):
            with self.subTest(with_outer=bool(extra_fields)):
                case, stage, output = self.fixture(local=True)
                if extra_fields:
                    self.board_fields(stage / "b.epcb2", outside=extra_fields)
                before = self.inputs(stage)
                _, landings = emit.materialize_with_pages(stage, output, case.circuit, plan=case.plan)
                self.assertEqual(self.board_fields(output / "b.epcb2"), (expected, expected if extra_fields else {}))
                emit.verify_pages(output, landings)
                self.assertEqual(self.inputs(stage), before)

        for key in expected:
            with self.subTest(render_conflict=key):
                case, stage, output = self.fixture(local=True)
                self.board_fields(stage / "b.epcb2", outside=expected)

                def render(_, __, actual_props):
                    actual_props["local:uid-1"][key]["value"] = "divergent-" + key

                case.plan = replace(case.plan, render_silk=render)
                before = self.inputs(stage)
                with patch.object(emit.shutil, "copytree", wraps=emit.shutil.copytree) as copy:
                    with self.assertRaisesRegex(ValueError, "标注后属性 " + key):
                        emit.materialize_with_pages(stage, output, case.circuit, plan=case.plan)
                    copy.assert_not_called()
                self.assertFalse(output.exists())
                self.assertEqual(self.inputs(stage), before)

    def test_saved_pcb_outer_identity_cannot_conflict_with_actual_inner_or_substitute_for_it(self):
        expected = {"Unique ID": "uid-1", "Channel ID": "$uid-1"}
        case, stage, output = self.fixture(notes=True, local=True)
        library = mixed.text_doc("DEVICE", _LOCAL, [
            ("META", "free:a31", {"attributes": {"Symbol": "unrelated", "Footprint": "unrelated"}})])
        self.append(stage / _NOTES, library)
        source_before = self.inputs(stage)
        _, landings = emit.materialize_with_pages(stage, output, case.circuit, plan=case.plan)
        board = output / "b.epcb2"
        self.assertEqual(self.board_fields(board), (expected, {}))
        emit.verify_pages(output, landings)

        # This retained copy has independently written matching outer cues.
        self.board_fields(board, outside=expected)
        self.assertEqual(self.board_fields(board), (expected, expected))
        emit.verify_pages(output, landings)
        baseline = board.read_bytes()

        for key in expected:
            with self.subTest(saved_outer_conflict=key):
                board.write_bytes(baseline)
                changed = {key: "another-native-instance"}
                self.assertEqual(self.board_fields(board, outside=changed), (expected, expected | changed))
                before = self.inputs(output)
                with self.assertRaises(ValueError) as held:
                    emit.verify_pages(output, landings)
                for word in ("DEVICE 保全 UNKNOWN", _MANAGED, "s-a.esch2", "b.epcb2", "local:uid-1", key):
                    self.assertIn(word, str(held.exception))
                self.assertEqual(self.inputs(output), before)

            with self.subTest(saved_inner_missing=key):
                board.write_bytes(baseline)
                self.assertEqual(self.board_fields(board, remove_inner=key),
                                 ({name: value for name, value in expected.items() if name != key}, expected))
                before = self.inputs(output)
                with self.assertRaisesRegex(ValueError, "DEVICE 保全 UNKNOWN"):
                    emit.verify_pages(output, landings)
                self.assertEqual(self.inputs(output), before)

        board.write_bytes(baseline)
        emit.verify_pages(output, landings)
        self.assertTrue((output / _NOTES).read_bytes().endswith(library.encode()))
        self.assertEqual(self.inputs(stage), source_before)
