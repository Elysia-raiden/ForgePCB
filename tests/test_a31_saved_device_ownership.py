"""A31: exact saved DEVICE ownership at the real builder delivery boundary."""

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from forgepcb import builder, emit, project
import test_build_join as mixed
import test_device_preserve as public_device


EXPECTED = "device:uid-1"
FORMER = "independent-former-pcb-uuid-fixture"
OTHER = "unrelated-fixture-device"
OWNER_PAGE = "s-a.esch2"
ORDINARY_HOST = "s-z.esch2"
EMPTY_HOST = "notes-a31.esch2"
OLD_MARKER = b"already delivered by the good fixture, must not be rewritten"


def _device(path, uuid):
    rows, = (doc for doc in public_device.raw_docs(path)
             if public_device.read_row(doc[0])[1].get("docType") == "DEVICE"
             and public_device.read_row(doc[0])[1].get("uuid") == uuid)
    return rows


def _add_library(folder, host, *, front=False, name=EXPECTED):
    """Add only an unreferenced DEVICE document to an isolated counterpart."""
    owner = folder / OWNER_PAGE
    target = folder / host
    library = _device(owner, EXPECTED)
    if name != EXPECTED:
        head, payload = public_device.read_row(library[0])
        library = [public_device.row(head | {"id": name}, payload | {"uuid": name}), *library[1:]]
    extra = b"".join(library)
    existing = target.read_bytes()
    target.write_bytes(extra + existing if front else existing + extra)
    assert _device(target, name) == library
    return extra


def _set_other_instance_uuid(folder):
    """Only alter existing TP0's saved UID, not display, page or frozen manifest."""
    path = folder / ORDINARY_HOST
    docs = public_device.raw_docs(path)
    statement = []
    for i, doc in enumerate(docs):
        if public_device.read_row(doc[0])[1].get("docType") != "SCH_PAGE":
            continue
        for n, old in enumerate(doc):
            head, body = public_device.read_row(old)
            if (head.get("type") == "ATTR" and body.get("parentId") == "local:uid-d"
                    and body.get("key") == "Unique ID"):
                statement.append((i, n))
                doc[n] = public_device.row(head, body | {"value": "uid-1"})
    assert len(statement) == 1
    path.write_bytes(b"".join(row for doc in docs for row in doc))


class A31SavedDeviceOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.case = mixed.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        process = patch.object(subprocess, "Popen", side_effect=AssertionError("external process not allowed"))
        shell = patch.object(os, "system", side_effect=AssertionError("external shell not allowed"))
        for guard in (process, shell):
            guard.start()
            self.addCleanup(guard.stop)

    def _configure(self, *, empty=False, former=False):
        case = self.case
        case.set_case(exact_reopen=True)
        initial = case.generator
        if empty:
            case.plan = replace(case.plan, pages=(*case.plan.pages, emit.Page("documentation", (), EMPTY_HOST)))

        def generator(cmd):
            out = initial(cmd)
            if "--report" in cmd:
                raw = Path(cmd[cmd.index("--report") + 1]).parent / "raw"
                if empty:
                    (raw / EMPTY_HOST).write_bytes(mixed.text_doc("SCH_PAGE", "notes-a31", []).encode())
                    entry = raw / "synthetic.eprj3"
                    profile = json.loads(entry.read_bytes())
                    profile["profile"]["sheets"]["notes-a31"] = {}
                    entry.write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                if former:
                    public_device.mutate(raw / "b.epcb2", EXPECTED, rename=FORMER)
            return out
        return patch.object(case, "generator", side_effect=generator)

    def _finish(self, *, deferred):
        case = self.case
        if not deferred:
            return case.run_join(escape=None)
        pending, fill_id = case.prepare_late_fill()
        self.assertIsInstance(pending, builder.PendingGroundBuild)
        self.assertFalse(case.final.exists())
        proof, evidence = case.late_ground(fill_id)
        return pending.complete(metrology=proof, ground_evidence=evidence)

    def _trace(self, *, empty=False, former=False, save_edit=None, draft_edit=None, deferred=False):
        """Observe real exact PageLandings/publish; inject only as a fixture save/draft event."""
        case = self.case
        configure = self._configure(empty=empty, former=former)
        trace = {"verify": [], "publish": [], "link": [], "export_link": [], "save": [], "draft": []}
        verify_pages, publish, save, link = emit.verify_pages, builder._publish, builder.save, os.link

        def save_hook(path, data):
            saved = save(path, data)
            if draft_edit is not None and path.name == "delivery.json":
                self.assertFalse(case.final.exists())
                trace["draft"].append(draft_edit(case.out / "project"))
            return saved

        def verify_hook(folder, landings):
            prior = project.snapshot(folder)
            trace["verify"].append(tuple((item.path, len(item.bindings), len(item.devices)) for item in landings))
            try:
                return verify_pages(folder, landings)
            finally:
                self.assertEqual(project.snapshot(folder), prior, "verify_pages must not rewrite saved native files")

        def publish_hook(out, *args, **kwargs):
            trace["publish"].append(kwargs["verify_candidate"] is not None if "verify_candidate" in kwargs else False)
            return publish(out, *args, **kwargs)

        def link_hook(source, target, *args, **kwargs):
            slot = "link" if Path(target).name == "design.json" else "export_link"
            trace[slot].append((Path(source).name, Path(target).name))
            return link(source, target, *args, **kwargs)

        def on_save(pcb):
            if save_edit is not None:
                trace["save"].append(save_edit(pcb.parent))

        case.after_pour = on_save
        with (configure, patch.object(builder, "save", side_effect=save_hook),
              patch.object(emit, "verify_pages", side_effect=verify_hook),
              patch.object(builder, "_publish", side_effect=publish_hook),
              patch.object(builder.os, "link", side_effect=link_hook)):
            try:
                value = self._finish(deferred=deferred)
            except ValueError as err:
                value = err
        return value, trace

    def _block(self, value, trace, host):
        if not isinstance(value, ValueError):
            self.fail(f"managed third DEVICE was accepted: verified={len(trace['verify'])}, "
                      f"published={self.case.final.is_file()}, design_links={len(trace['link'])}, "
                      f"fingerprint={value.get('fingerprint') if isinstance(value, dict) else None}")
        for expected in ("DEVICE", EXPECTED, OWNER_PAGE, host):
            self.assertIn(expected, str(value))
        self.assertTrue(trace["verify"])
        self.assertEqual(trace["link"], [], "a failing business contract must stop before actual os.link")
        self.assertFalse(self.case.final.exists())
        self.assertFalse(list(self.case.out.rglob("delivery.json")))
        self.assertFalse((self.case.out / "assembly-bom.tsv").exists())

    def test_after_save_third_managed_device_stops_both_delivery_paths_before_link(self):
        clean, clean_trace = self._trace()
        self.assertIsInstance(clean, dict, clean)
        self.assertTrue(clean_trace["link"])
        previous = self.case.out
        original = public_device.snapshot(previous)
        for deferred in (False, True):
            for front in (False, True):
                with self.subTest(deferred=deferred, front=front):
                    value, trace = self._trace(
                        deferred=deferred, save_edit=lambda path: _add_library(path, ORDINARY_HOST, front=front))
                    self.assertEqual(len(trace["save"]), 1)
                    self.assertEqual(public_device.snapshot(previous), original, "prior delivery must stay unchanged")
                    self._block(value, trace, ORDINARY_HOST)
                    self.assertEqual(trace["publish"], [] if deferred else [False])
                    self.assertTrue(_device(self.case.out / "project" / ORDINARY_HOST, EXPECTED))

    def test_also_scans_real_declared_empty_page_after_pcb_rebinds(self):
        for deferred, front in ((False, True), (True, False)):
            with self.subTest(deferred=deferred, front=front):
                def after_saved(folder):
                    pcb = folder / "b.epcb2"
                    self.assertEqual(public_device.part_attrs(pcb, "X9")[1], EXPECTED)
                    self.assertNotIn(FORMER.encode(), pcb.read_bytes())
                    return _add_library(folder, EMPTY_HOST, front=front)
                value, trace = self._trace(deferred=deferred, empty=True, former=True, save_edit=after_saved)
                self.assertEqual(len(trace["save"]), 1)
                self._block(value, trace, EMPTY_HOST)
                self.assertIn((EMPTY_HOST, 0, 0), trace["verify"][-1])

    def test_actual_immediate_and_resumed_publish_run_the_same_business_gate_before_byte_fence(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                value, trace = self._trace(
                    deferred=deferred, draft_edit=lambda folder: _add_library(folder, ORDINARY_HOST, front=deferred))
                self.assertEqual(trace["publish"], [deferred])
                self.assertEqual(len(trace["draft"]), 1)
                self.assertEqual(len(trace["verify"]), 2 if deferred else 1)
                self._block(value, trace, ORDINARY_HOST)

    def test_unrelated_library_and_former_unclaimed_uuid_stay_readable_and_are_not_rewritten(self):
        for deferred, name in ((False, OTHER), (True, FORMER)):
            with self.subTest(deferred=deferred, name=name):
                def unrelated(folder):
                    self.assertEqual(public_device.part_attrs(folder / "b.epcb2", "X9")[1], EXPECTED)
                    return _add_library(folder, EMPTY_HOST, name=name)
                value, trace = self._trace(deferred=deferred, empty=True, former=True, save_edit=unrelated)
                self.assertIsInstance(value, dict, value)
                self.assertEqual(value["ground_audit"]["physical"]["status"], "PASS")
                self.assertEqual(trace["publish"], [deferred])
                self.assertEqual(trace["link"], [("delivery.json", "design.json")])
                self.assertTrue(self.case.final.is_file())
                self.assertEqual(b"".join(_device(self.case.out / "project" / EMPTY_HOST, name)), trace["save"][0])
                self.assertIn((EMPTY_HOST, 0, 0), trace["verify"][-1])

    def test_old_local_instance_binding_still_refuses_other_page_device_exchange(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                value, trace = self._trace(deferred=deferred, save_edit=_set_other_instance_uuid)
                self.assertIsInstance(value, ValueError)
                if deferred:
                    self.assertIn(ORDINARY_HOST, str(value))
                    self.assertIn("原生 Unique ID 与该页的独立清单不符", str(value))
                else:
                    self.assertIn("TP0 原生器件稳定身份与生成清单不符", str(value))
                self.assertEqual(trace["link"], [])
                self.assertFalse(self.case.final.exists())

    def test_earlier_pending_byte_fence_is_not_replaced_and_old_delivery_is_unchanged(self):
        first, old_trace = self._trace()
        self.assertIsInstance(first, dict, first)
        self.assertTrue(old_trace["link"])
        old = self.case.out
        old_design = self.case.final
        old_native = project.snapshot(old / "project")
        old_output = old_design.read_bytes()
        sentinel = old / "held-delivery.txt"
        sentinel.write_bytes(OLD_MARKER)
        configure = self._configure()
        with configure:
            pending, fill_id = self.case.prepare_late_fill()
            proof, evidence = self.case.late_ground(fill_id)
            _add_library(self.case.out / "project", ORDINARY_HOST)
            with (patch.object(emit, "verify_pages", wraps=emit.verify_pages) as verify,
                  patch.object(builder, "_publish", wraps=builder._publish) as publish,
                  self.assertRaisesRegex(ValueError, "待核候选的原始工程或网表发生变化")):
                pending.complete(metrology=proof, ground_evidence=evidence)
            verify.assert_not_called()
            publish.assert_not_called()
        self.assertFalse(self.case.final.exists())
        self.assertEqual(project.snapshot(old / "project"), old_native)
        self.assertEqual(old_design.read_bytes(), old_output)
        self.assertEqual(sentinel.read_bytes(), OLD_MARKER)
