"""Bounded role-specific sample pointers use only the existing admitted raw pair."""
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import board_netlists
import test_board_netlists as fixture


def _wire(doc):
    return fixture.wire(doc)


def _sha(raw):
    return sha256(raw).hexdigest()


def _doc(raw):
    return json.loads(raw)


def _key(doc, uid):
    return next(k for k, v in doc["components"].items() if v["props"]["Unique ID"] == uid)


def _rekey(doc, uid, key):
    old = _key(doc, uid)
    doc["components"][key] = doc["components"].pop(old)


def _get_pointer(doc, path):
    for key in path.split("/")[1:]:
        doc = doc[key.replace("~1", "/").replace("~0", "~")]
    return doc


class P232SampleSourcesTests(TestCase):
    def setUp(self):
        self.fx = fixture.BoardPairPortableTests()
        self.fx.setUp()

    def compare(self, sch, pcb, **opts):
        originals = (_wire(sch), _wire(pcb))
        registration = self.fx.register(originals=originals)
        out = self.fx.compare(registration, originals=originals, **opts)
        self.assertEqual((out["status"], out["connectivity"]), ("REFERENCE_ONLY", "UNVERIFIED"))
        self.assertFalse(any(out[k] for k in ("engineering_approval","authorizes_write","authorizes_release")))
        return out["comparison"], originals

    def mixed(self):
        a, b = _doc(self.fx.sch), _doc(self.fx.pcb)
        _rekey(a, "uid-1", "s~key/row")
        _rekey(b, "uid-1", "p/key~row")
        target = b["components"]["p/key~row"]
        target["props"]["Designator"] = "R31"
        target["pinInfoMap"]["01"]["net"] = "new-A"
        target["pinInfoMap"]["1"]["net"] = "new-common"
        return a, b

    def test_role_pointer_to_literal_field_and_original_hash(self):
        a, b = self.mixed()
        report, originals = self.compare(a, b)
        self.assertEqual(report["connectivity"], "FAIL")
        sources = report["sample_sources"]
        for kind in ("pin", "property", "ref_rename"):
            for uid, detail, sample in zip(report["sample_object_ids"][kind], report["sample"][kind], sources[kind], strict=True):
                for role, src in sample.items():
                    raw, doc = (originals[0], a) if role=="schematic" else (originals[1], b)
                    self.assertEqual(src["sha256"], _sha(raw))
                    self.assertEqual(_get_pointer(doc, src["component_pointer"])["props"]["Unique ID"], uid)
                    self.assertTrue(src["field_pointer"].startswith(src["component_pointer"]+"/"))
                    self.assertIsNotNone(_get_pointer(doc, src["field_pointer"]))
        sample = sources["pin"][0]
        self.assertEqual(sample["schematic"]["field_pointer"], "/components/s~0key~1row/pinInfoMap/01")
        self.assertEqual(sample["pcb"]["field_pointer"], "/components/p~1key~0row/pinInfoMap/01")

    def test_same_designator_different_uid_only_its_role(self):
        a, b = _doc(self.fx.sch), _doc(self.fx.pcb)
        b["components"][_key(b, "uid-1")]["props"]["Unique ID"] = "different-uid"
        report, originals = self.compare(a, b)
        self.assertEqual(report["sample_object_ids"]["removed"], ["uid-1"])
        self.assertEqual(report["sample_object_ids"]["added"], ["different-uid"])
        self.assertEqual(set(report["sample_sources"]["removed"][0]), {"schematic"})
        self.assertEqual(set(report["sample_sources"]["added"][0]), {"pcb"})
        self.assertNotIn("field_pointer", report["sample_sources"]["removed"][0]["schematic"])
        self.assertEqual(report["sample_sources"]["added"][0]["pcb"]["sha256"], _sha(originals[1]))

    def test_missing_field_is_not_new_locator(self):
        a, b = self.mixed()
        target = b["components"]["p/key~row"]
        del target["pinInfoMap"]["01"]
        del target["props"]["Value"]
        report, _ = self.compare(a, b)
        for kind, key in (("pin","01"),("property","Value")):
            i = next(i for i, x in enumerate(report["sample"][kind]) if x[1] == key and report["sample_object_ids"][kind][i] == "uid-1")
            roles = report["sample_sources"][kind][i]
            self.assertIn("field_pointer", roles["schematic"])
            self.assertIn("component_pointer", roles["pcb"])
            self.assertNotIn("field_pointer", roles["pcb"])

    def test_limit_and_prior_projection_stay_identical(self):
        a, b = self.mixed()
        full, _ = self.compare(a,b,limit=32)
        small, _ = self.compare(a,b,limit=1)
        zero, _ = self.compare(a,b,limit=0)
        for report in (small, zero):
            self.assertEqual(report["counts"], full["counts"])
            self.assertEqual(report["connectivity"], full["connectivity"])
        self.assertNotIn("sample_sources",zero)
        self.assertNotIn("sample_object_ids",zero)
        for kind, samples in small["sample_sources"].items():
            self.assertEqual(samples,full["sample_sources"][kind][:1])

    def test_unsafe_or_unbounded_outer_key_withholds_only_its_role(self):
        for key in (r"C:\opaque\private", "/opaque/private","../private","has\nline","~"*180):
            with self.subTest(key=key):
                a,b=self.mixed()
                _rekey(a,"uid-1",key)
                report,_ = self.compare(a,b)
                selected = report["sample_sources"]["pin"][0]
                self.assertNotIn("schematic",selected)
                self.assertIn("pcb",selected)
                self.assertEqual(report["connectivity"],"FAIL")

    def test_aggregate_net_name_has_no_single_uid_location(self):
        a, b = _doc(self.fx.sch), _doc(self.fx.sch)
        _rekey(b,"uid-1","aggregate-target")
        for row in b["components"].values():
            for pin in row["pinInfoMap"].values():
                if pin["net"]=="A":
                    pin["net"]="A-renamed"
        report,_=self.compare(a,b)
        self.assertEqual(report["counts"],{"net_rename":1})
        self.assertNotIn("sample_sources",report)

    def test_missing_role_is_rejected_before_reader(self):
        with patch.object(board_netlists.client_netlists,"_read",side_effect=AssertionError("no read")) as read:
            with self.assertRaisesRegex(ValueError,"invalid board pair"):
                self.fx.compare(originals=(self.fx.sch,))
        read.assert_not_called()
