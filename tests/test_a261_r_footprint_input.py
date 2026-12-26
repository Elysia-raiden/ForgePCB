"""Only plain-JSON footprint structure is checked before Bom; existing precedence remains."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import json

from forgepcb.assembly_plan import resolve
from test_a22_native_file_endpoints import NativeFileEndpointsTests as _A22


class FootprintInputTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        f = _A22()
        f.root = Path(tmp.name)
        _, self.fp = f.capture()
        self.native = {"β-417": "gge-稳定-3"}
        self.retained = f.assembly_intent(self.fp)
        self.message = "β-417 封装名称缺失或结构不合法"

    def design(self):
        d = json.loads(self.retained.data)
        d["parts"][0]["pins"] = {"01": {}, "1": {}}
        return d

    def outcome(self, d, native=None):
        # Test observer only. Returning the exact class/text means a leaked
        # KeyError/TypeError is a failed assertion, not a swallowed success.
        try:
            return resolve(d, native=self.native if native is None else native,
                           fingerprint=self.fp)
        except Exception as exc:
            return type(exc).__name__, str(exc)

    def expected_plan(self):
        return {
            "source": "explicit", "revision": self.fp, "variant": "fixture-intent",
            "coordinates": {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
            "items": [{"object_id": "gge-稳定-3", "designator": "β-417",
                       "state": "DNP", "installation": None, "included": False,
                       "pose": {"layer": "B", "x_nm": 2463800, "y_nm": 558800, "rotation_mdeg": 270000}}],
        }

    def test_missing_or_malformed_footprint(self):
        for label, value in (("absent", None), ("null", None), ("list", []),
                             ("string", "PKG-8"), ("int", 8), ("bool", False),
                             ("empty", {}), ("unrelated-key", {"pads": {}})):
            with self.subTest(label=label):
                d = self.design()
                if label == "absent":
                    del d["parts"][0]["footprint"]
                else:
                    d["parts"][0]["footprint"] = value
                self.assertEqual(self.outcome(d), ("ValueError", self.message))
                d["parts"][0]["footprint"] = {"name": "PKG-8"}
                self.assertEqual(self.outcome(d), self.expected_plan())

    def test_footprint_structure_before_bom_validation(self):
        d = self.design()
        del d["parts"][0]["footprint"]
        d["assembly"]["items"][0]["state"] = "BAD"
        self.assertEqual(self.outcome(d), ("ValueError", self.message))
        d["parts"][0]["footprint"] = {"name": "PKG-8"}
        self.assertEqual(self.outcome(d), ("ValueError", "未知装配状态"))

    def test_existing_name_validation(self):
        for value in (None, "", " \t", 8):
            with self.subTest(value=value):
                d = self.design()
                d["parts"][0]["footprint"]["name"] = value
                self.assertEqual(self.outcome(d), ("ValueError", "标识和版本必须明确"))

    def test_legal_names_and_original_restoration(self):
        for footprint in ({"name": "PKG-8"}, {"name": "OTHER-8"},
                          {"name": "PKG-8", "pads": {}}):
            with self.subTest(footprint=footprint):
                d = self.design()
                d["parts"][0]["footprint"] = footprint
                self.assertEqual(self.outcome(d), self.expected_plan())
        self.assertEqual(self.outcome(self.design()), self.expected_plan())

    def test_preexisting_checks_before_footprint(self):
        d = self.design(); del d["parts"][0]["footprint"]
        d["assembly"]["revision"] = "other"
        self.assertEqual(self.outcome(d), ("ValueError", "装配声明格式、候选版本或变体不符"))
        d["assembly"]["revision"] = self.fp
        d["assembly"]["items"][0]["object_id"] = "other"
        self.assertEqual(self.outcome(d), ("ValueError", "装配声明身份未知或重复"))
        d["assembly"]["items"][0]["extra"] = True
        self.assertEqual(self.outcome(d), ("ValueError", "逐件装配声明格式不符"))

    def test_later_footprint_does_not_preempt_first_item(self):
        d = self.design()
        d["parts"].append({"id": "later", "object_id": "later-uid", "pins": {"1": {}}})
        d["pcb"]["place"]["later"] = [8, 9, 0]
        d["assembly"]["items"].append({"object_id": "later-uid", "state": "DNP",
                                       "installation": None, "layer": "B"})
        native = {"β-417": "gge-稳定-3", "later": "later-uid"}
        d["pcb"]["place"]["β-417"] = [97, 22]
        self.assertEqual(self.outcome(d, native),
                         ("ValueError", "β-417 设计位姿不是有效的 mil/mil/deg 三元组"))
        d["pcb"]["place"]["β-417"] = [97, 22, 270]
        d["assembly"]["items"][0]["state"] = "BAD"
        self.assertEqual(self.outcome(d, native), ("ValueError", "未知装配状态"))
