"""Locate a saved ATTR, never select a DEVICE based on a second description."""
import json
from unittest import TestCase

from forgepcb import _device_preserve, native_files
import test_a41_native_device_references as refs


class StructuredDeviceReferenceTests(TestCase):
    def setUp(self):
        self.scene = refs.NativeDeviceReferencesTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)

    def observe(self, name, *, extra=None, outer=True):
        s = self.scene
        attrs = {"DeviceName": name, **(extra or {})}
        s.a = refs.head("SCH_PAGE", "sheet-a") + refs.part(attrs=attrs)
        if outer:
            s.a += refs.attr()
        s.a += refs.device("shared")
        s.write_docs()
        report = native_files.inspect(s.f).record()
        self.assertNotIn("consumers", report)
        ref = s.status(report)
        self.assertIsNone(ref["selected_library"])
        return ref

    def test_writer_description_only_corroborates_the_explicit_reference(self):
        attrs = {}
        expected = _device_preserve.InstanceDevice("shared", "shared", True, "R1", "", "0" * 64)
        _device_preserve.write_instance(attrs, expected)
        name = attrs["DeviceName"]
        for extra in (None, {"Device": "shared"}):
            ref = self.observe(name, extra=extra)
            self.assertEqual((ref["state"], ref["candidate_total"], ref["total"]),
                             ("UNRESOLVED_DUPLICATE", 2, 1))
            row, = ref["references"]
            self.assertEqual((row["component"]["line"], row["attribute"]["line"]), (2, 3))
        self.assertEqual(self.observe(name, outer=False)["total"], 0)
        self.assertEqual(self.observe(name, extra={"Device": "foreign"})["total"], 0)

    def test_descriptor_cannot_override_identity_or_conceal_ambiguity(self):
        clean = dict(uuid="shared", name="R1", source="")
        for value in (dict(clean, uuid="other"), dict(clean, uuid=""), dict(clean, source="foreign"),
                      dict(clean, name=1), dict(clean, other="shared"), {"uuid": "shared"}, [clean]):
            with self.subTest(value=value):
                self.assertEqual(self.observe(json.dumps(value))["state"], "NO_PROVEN_REFERENCE")
        for raw in ('{"uuid":"other","uuid":"shared","name":"R1","source":""}', " {", "[not parsed", 1):
            with self.subTest(raw=raw):
                self.assertEqual(self.observe(raw)["total"], 0)
