"""A308: ordinary JSON coordinate container failures keep the original reject."""
from copy import deepcopy
from unittest import TestCase

from forgepcb import assembly_plan
from test_a23_native_assembly_saved import A23SavedAssemblyTests


class A308PlacesInputTests(TestCase):
    def setUp(self):
        fixture = A23SavedAssemblyTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.capture()
        self.fixture = fixture
        self.original = fixture.declaration()
        self.bound = dict(native={"β-417": "gge-稳定-3"}, fingerprint=fixture.fp)

    def ordinary_bad(self):
        for label, value in (("missing", None), ("null", None), ("empty-array", []), ("array", [1]),
                             ("string", "place"), ("integer", 2), ("float", 2.5), ("false", False),
                             ("true", True), ("empty-object", {}), ("missing-place", {"other": {}})):
            d = deepcopy(self.original)
            if label == "missing":
                del d["pcb"]
            else:
                d["pcb"] = value
            yield label, d

    def test_ordinary_json_missing_nonobject_and_missing_place_value_error(self):
        for label, d in self.ordinary_bad():
            for bound, kwargs in ((False, {}), (True, self.bound)):
                with self.subTest(label=label, bound=bound):
                    with self.assertRaisesRegex(ValueError, "^装配设计与坐标位号不符$"):
                        assembly_plan.resolve(d, **kwargs)

    def test_old_early_and_places_validation_order_unchanged(self):
        for kind, expected in (("empty", "缺少非空的装配设计器件清单，无法证明齐套"),
                               ("duplicate", "装配设计位号重复"),
                               ("competing", "逐件装配声明必须统一放在 assembly.items 中")):
            d = deepcopy(self.original)
            d["pcb"] = None
            if kind == "empty":
                d["parts"] = []
            elif kind == "duplicate":
                d["parts"].append(deepcopy(d["parts"][0]))
            else:
                d["parts"][0]["dnp"] = True
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, expected):
                assembly_plan.resolve(d, **self.bound)
        for places in (None, [], False, {}, {"different": [0, 0, 0]}):
            d = deepcopy(self.original)
            d["pcb"]["place"] = places
            with self.subTest(places=places), self.assertRaisesRegex(ValueError, "装配设计与坐标位号不符"):
                assembly_plan.resolve(d, **self.bound)
        d = deepcopy(self.original)
        d["pcb"]["place"]["β-417"] = [0, 0, True]
        with self.assertRaisesRegex(ValueError, "设计位姿不是有效的"):
            assembly_plan.resolve(d, **self.bound)
        self.assertEqual(assembly_plan.resolve(self.original, **self.bound)["items"][0]["pose"]["layer"], "B")

    def test_python_dict_subclass_defaults_and_custom_errors_unchanged(self):
        class PCBDefault(dict):
            def __missing__(self, key):
                if key == "place":
                    return {"β-417": [97, 22, 270]}
                raise KeyError(key)

        class RootDefault(dict):
            def __missing__(self, key):
                if key == "pcb":
                    return {"place": {"β-417": [97, 22, 270]}}
                raise KeyError(key)

        class ErrorPCB(dict):
            def __getitem__(self, key):
                if key == "place":
                    raise RuntimeError("sentinel-place")
                return super().__getitem__(key)

        class ErrorRoot(dict):
            def __getitem__(self, key):
                if key == "pcb":
                    raise RuntimeError("sentinel-pcb")
                return super().__getitem__(key)

        class PlainSubclass(dict):
            pass

        base = assembly_plan.resolve(self.original, **self.bound)
        d = deepcopy(self.original)
        d["pcb"] = PCBDefault()
        self.assertEqual(assembly_plan.resolve(d, **self.bound), base)
        d = RootDefault(deepcopy(self.original))
        del d["pcb"]
        self.assertEqual(assembly_plan.resolve(d, **self.bound), base)
        d = deepcopy(self.original)
        d["pcb"]["place"] = PlainSubclass(d["pcb"]["place"])
        self.assertEqual(assembly_plan.resolve(d, **self.bound), base)
        d = deepcopy(self.original)
        d["pcb"] = ErrorPCB(d["pcb"])
        with self.assertRaisesRegex(RuntimeError, "sentinel-place"):
            assembly_plan.resolve(d, **self.bound)
        with self.assertRaisesRegex(RuntimeError, "sentinel-pcb"):
            assembly_plan.resolve(ErrorRoot(self.original), **self.bound)
        d = deepcopy(self.original)
        d["pcb"] = PlainSubclass()
        with self.assertRaises(KeyError):
            assembly_plan.resolve(d, **self.bound)

    def test_real_inspect_reject_unchanged_saved_discrete_and_hard_footprint(self):
        baseline = self.fixture.inspect(self.original)
        for label, d in self.ordinary_bad():
            with self.subTest(label=label):
                actual = self.fixture.inspect(d)
                self.assertEqual(actual["assembly"]["intent"], {
                    "state": "UNVERIFIED", "reason": "assembly_intent_identity_or_declaration_unverified"})
                self.assertEqual(actual["assembly"]["saved_comparison"], baseline["assembly"]["saved_comparison"])
                self.assertEqual(actual["native_endpoints"], baseline["native_endpoints"])
                self.assertEqual(actual["dual_netlist"], baseline["dual_netlist"])
        d = deepcopy(self.original)
        d["parts"][0]["footprint"]["name"] = "PKG-OTHER"
        del d["pcb"]
        actual = self.fixture.inspect(d)
        self.assertEqual(actual["assembly"]["intent"]["state"], "UNVERIFIED")
        issue, = actual["assembly"]["saved_comparison"]["issues"]
        self.assertEqual((issue["reason"], issue["state"], issue["locator"]),
                         ("saved_footprint_name_mismatch", "MISMATCH", "intent.json#/parts/0/footprint/name"))
        self.assertEqual(self.fixture.inspect(self.original), baseline)
