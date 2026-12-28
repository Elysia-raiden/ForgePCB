"""Exact JSON scalar/list root refusal, without wider mapping or slot changes."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import assembly_plan, native_files as nf
from forgepcb import native_file_endpoints as endpoints, native_file_consumers as consumers
from forgepcb import native_file_strict as strict
from forgepcb.adapters import Frame
from forgepcb.jlc_adapter import artifact
import test_jlc_adapter as fixture

MISSING = "缺少非空的装配设计器件清单，无法证明齐套"
UID, REF = "gge-稳定-3", "β-417"
FP = "a340-explicit-direct-fingerprint"
INTENT = "a340-original-intent.json"


def design(fp=FP, state="DNP", install=None):
    return dict(revision=fp, variant="a340-independent", parts=[
        {"id": REF, "object_id": UID, "pins": {"01": "$3", "1": "$3"},
         "footprint": {"name": "PKG-8"}}], pcb={"place": {REF: [97, 22, 270]}},
        assembly=dict(revision=fp, variant="a340-independent",
                      coordinates={"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
                      items=[{"object_id": UID, "state": state, "installation": install, "layer": "B"}]))


class RootProxy:
    def __init__(self, source):
        self.source = source
    def get(self, key, default=None):
        return self.source.get(key, default)
    def __getitem__(self, key):
        return self.source[key]
    def __contains__(self, key):
        return key in self.source


class ListProxy(list, RootProxy):
    def __init__(self, source):
        list.__init__(self)
        RootProxy.__init__(self, source)
    get = RootProxy.get
    __getitem__ = RootProxy.__getitem__
    __contains__ = RootProxy.__contains__


class StrProxy(str, RootProxy):
    def __new__(cls, source):
        return str.__new__(cls, "a340-proxy")
    def __init__(self, source):
        RootProxy.__init__(self, source)
    get = RootProxy.get
    __getitem__ = RootProxy.__getitem__
    __contains__ = RootProxy.__contains__


class DictProxy(dict):
    pass


class ListPlain(list):
    pass


class RejectingMap:
    def get(self, key):
        raise AttributeError("A340 retained custom get refusal")


class A340DesignRootTests(TestCase):
    def direct_arms(self):
        return ({}, {"native": {REF: UID}, "fingerprint": FP})

    def rejects_root(self, values):
        for value in values:
            for kw in self.direct_arms():
                with self.subTest(root_type=type(value).__name__, value=value, bound=bool(kw)):
                    with self.assertRaisesRegex(ValueError, "^" + MISSING + "$"):
                        assembly_plan.resolve(value, **kw)

    def test_list_root(self):
        self.rejects_root(([], [{"parts": [1]}]))

    def test_bool_root(self):
        self.rejects_root((False, True))

    def test_int_root(self):
        self.rejects_root((0, 7))

    def test_float_root(self):
        self.rejects_root((0.0, 1.25))

    def test_none_root(self):
        self.rejects_root((None,))

    def test_str_root(self):
        self.rejects_root(("", '{"parts": []}'))

    def test_empty_normal_dict_and_parts(self):
        self.rejects_root(({}, {"parts": []}, {"parts": None}, {"parts": {"id": REF}}))

    def test_good_dnp_fit_in_both_direct_arms(self):
        for state, install in (("DNP", None), ("FIT", "hand"), ("FIT", "machine")):
            for kw in self.direct_arms():
                with self.subTest(state=state, install=install, bound=bool(kw)):
                    result = assembly_plan.resolve(design(state=state, install=install), **kw)
                    self.assertEqual(result, dict(source="explicit", revision=FP,
                        variant="a340-independent", coordinates={"frame": "native_top",
                        "length_unit": "mil", "angle_unit": "deg"}, items=[dict(
                        object_id=UID, designator=REF, state=state, installation=install,
                        included=install=="machine", pose=dict(layer="B", x_nm=2463800,
                        y_nm=558800, rotation_mdeg=270000))]))

    def test_custom_mapping_and_subclasses_unchanged(self):
        good = design()
        wanted = dict(source="explicit", revision=FP, variant="a340-independent",
            coordinates={"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
            items=[dict(object_id=UID, designator=REF, state="DNP", installation=None,
                included=False, pose=dict(layer="B", x_nm=2463800, y_nm=558800, rotation_mdeg=270000))])
        for factory in (RootProxy, DictProxy, ListProxy, StrProxy):
            for kw in self.direct_arms():
                with self.subTest(factory=factory.__name__, bound=bool(kw)):
                    self.assertEqual(assembly_plan.resolve(factory(good), **kw), wanted)
        for kw in self.direct_arms():
            with self.assertRaisesRegex(AttributeError, "A340 retained custom get refusal"):
                assembly_plan.resolve(RejectingMap(), **kw)
            with self.assertRaisesRegex(AttributeError, "ListPlain.*no attribute.*get"):
                assembly_plan.resolve(ListPlain(), **kw)

    def test_bad_part_and_duplicate_ref_precedence(self):
        for kw in self.direct_arms():
            root = design()
            root["parts"] = [None]
            with self.assertRaisesRegex(ValueError, "逐件装配声明必须统一放在 assembly.items 中"):
                assembly_plan.resolve(root, **kw)
            root = design()
            root["parts"].append(root["parts"][0].copy())
            root.pop("pcb")
            with self.assertRaisesRegex(ValueError, "装配设计位号重复"):
                assembly_plan.resolve(root, **kw)

    def test_coordinate_native_ref_and_duplicate_uid(self):
        root = design()
        root["parts"][0]["id"] = "OTHER-A340"
        for kw in self.direct_arms():
            with self.assertRaisesRegex(ValueError, "装配设计与坐标位号不符"):
                assembly_plan.resolve(root, **kw)
        root["pcb"]["place"] = {"OTHER-A340": [97, 22, 270]}
        self.assertEqual(assembly_plan.resolve(root)["items"][0]["designator"], "OTHER-A340")
        with self.assertRaisesRegex(ValueError, "装配设计与原生网表位号不符"):
            assembly_plan.resolve(root, native={REF: UID}, fingerprint=FP)
        root = design()
        root["parts"].append(dict(root["parts"][0], id="SECOND-A340"))
        root["pcb"]["place"]["SECOND-A340"] = [97, 22, 270]
        with self.assertRaisesRegex(ValueError, "^装配身份重复或声明列表无效$"):
            assembly_plan.resolve(root)
        with self.assertRaisesRegex(ValueError, "装配设计与原生网表位号不符"):
            assembly_plan.resolve(root, native={REF: UID}, fingerprint=FP)

    def test_lower_place_and_bad_fingerprint_unchanged(self):
        for kw in self.direct_arms():
            root = design()
            root.pop("pcb")
            with self.assertRaises(ValueError) as held:
                assembly_plan.resolve(root, **kw)
            self.assertEqual(held.exception.args, ("装配设计与坐标位号不符",))
            root = design()
            root["pcb"].pop("place")
            with self.assertRaises(ValueError) as held:
                assembly_plan.resolve(root, **kw)
            self.assertEqual(held.exception.args, ("装配设计与坐标位号不符",))
            root = design()
            root["pcb"]["place"] = None
            with self.assertRaisesRegex(ValueError, "装配设计与坐标位号不符"):
                assembly_plan.resolve(root, **kw)
        with self.assertRaisesRegex(ValueError, "装配声明格式、候选版本或变体不符"):
            assembly_plan.resolve(design(), native={REF: UID}, fingerprint="wrong")

    def capture_upper(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        retained = []
        roles = (("ENTRY", None), ("PCB", "board-id"), ("SCHEMATIC", "p"), ("SCHEMATIC", "added"))
        files = []
        for obj, (role, uid) in zip(fixture.files(move=True), roles, strict=True):
            if obj.location == "图 .epcb2":
                old = b'"angle": 15.625, "layerId": 2'
                self.assertEqual(obj.raw.count(old), 1)
                obj = artifact(obj.raw.replace(old,b'"angle": 270, "layerId": 2'),location=obj.location)
            path = root / obj.location
            with path.open("xb") as f:
                f.write(obj.raw)
            retained.append(nf.ExpectedNativeFile(obj.location, role, uid, obj.sha256))
            files.append((path,obj.raw))
        identity = nf.NativeFileIdentity(fixture.PROJECT, "r1", "工程", tuple(retained))
        entry, pcb, *pages = (x[0] for x in files)
        capture, snap = nf._inspect(nf.NativeFileSet(entry, tuple(pages), pcb), expected=identity)
        self.assertEqual((capture.state,capture.identity_state),("OBSERVED","MATCH"))
        pin=fixture.expected_pins()
        inv=endpoints.PinInventoryInput("a340-pin",pin.location,pin.raw,pin.sha256,"4.1.128",
                                        Frame((2000000,3000000),(-1,0),(0,1),"back"))
        self.upper_hold=(identity,capture,snap,files,pin,inv)
        return snap.observed_fingerprint

    def upper(self,value):
        identity,capture,snap,files,pin,inv=self.upper_hold
        fp=snap.observed_fingerprint
        def raw(v):
            return json.dumps(v,ensure_ascii=False).encode()
        def net(key):
            return raw(dict(version="2.0.0",projectId=fixture.PROJECT,components={key:{
                "props":{"Unique ID":UID,"Designator":REF,"Footprint":"PKG-8"},
                "pinInfoMap":{"01":{"number":"01","net":"$3"},"1":{"number":"1","net":"$3"}}}}))
        a,s,b=raw(value),net("a340-sch"),net("a340-pcb")
        def src(sid,body):
            return dict(source_id=sid,sha256=sha256(body).hexdigest())
        def pinned(role,sid,path,body):
            return endpoints.PinnedNetlist(role,sid,path,body,sha256(body).hexdigest(),"r1",fp)
        pair=endpoints.IndependentNetlists(pinned("SCHEMATIC","a340-sch","a340-sch.json",s),
                                         pinned("PCB","a340-pcb","a340-pcb.json",b))
        supplied=endpoints.PinnedAssemblyIntent("a340-intent",INTENT,a,sha256(a).hexdigest(),"r1",fp)
        ev=raw(dict(format="forgepcb.native-files-consumer-evidence/1",project_id=fixture.PROJECT,
            revision="r1",native_fingerprint=fp,editor="4.1.128",frame={
                "origin_nm":[2000000,3000000],"x_basis":[-1,0],"y_basis":[0,1],"observed_face":"back"},
            pin_inventory=src("a340-pin",pin.raw),netlists={"schematic":src("a340-sch",s),"pcb":src("a340-pcb",b)},
            assembly_intent=src("a340-intent",a)))
        direct=endpoints.inspect(snap,pin_inventory=inv,netlists=pair,assembly_intent=supplied)
        proj=consumers.project(snap,native_fingerprint=fp,identity=identity,
             identity_hashes=tuple((x.relative_path,x.sha256) for x in identity.files),raw=ev,
             pin_inventory=(pin.location,pin.raw),schematic_netlist=("a340-sch.json",s),
             pcb_netlist=("a340-pcb.json",b),assembly_intent=(INTENT,a))
        self.assertEqual(proj["endpoints"],direct)
        report=strict.record(replace(capture,consumers=proj),required=("assembly",))
        self.assertEqual({k:v for k,v in report.items() if k!="strict"},replace(capture,consumers=None).record())
        self.assertEqual([path.read_bytes() for path,_ in files],[body for _,body in files])
        return direct,proj,report

    def test_actual_upper_nonobject_refusal_and_restore(self):
        fp=self.capture_upper()
        baseline=self.upper(design(fp))
        self.assertEqual(baseline[0]["assembly"]["saved_comparison"]["state"],"MATCH")
        self.assertEqual(baseline[2]["strict"]["state"],"MATCH")
        for value in ([],[1],False,True,0,7,0.0,1.25,None,"", '{"parts":[]}'):
            with self.subTest(value=value):
                direct,proj,report=self.upper(value)
                self.assertEqual(direct["assembly"]["intent"],dict(state="UNVERIFIED",
                    reason="assembly_intent_identity_or_declaration_unverified"))
                check=direct["assembly"]["saved_comparison"]
                self.assertEqual((check["state"],check["objects"]),("UNVERIFIED",()))
                issue,=check["issues"]
                self.assertEqual((issue["reason"],issue["locator"]),
                    ("assembly_declared_candidate_binding_unverified",INTENT))
                domain,=report["strict"]["domains"]
                self.assertEqual((domain["state"],domain["total"],domain["omitted"]),("UNVERIFIED",1,0))
                first=report["strict"]["summary"]["first"]
                self.assertEqual((first["reason"],first["file"]),
                    ("assembly_declared_candidate_binding_unverified",INTENT))
                self.assertEqual(direct["native_endpoints"],baseline[0]["native_endpoints"])
                self.assertEqual(direct["dual_netlist"],baseline[0]["dual_netlist"])
                self.assertEqual(proj["geometry"],baseline[1]["geometry"])
        self.assertEqual(self.upper(design(fp)),baseline)

    def test_actual_upper_fit_good_and_lower_missing_place_saved_match(self):
        fp=self.capture_upper()
        for state,install in (("DNP",None),("FIT","hand"),("FIT","machine")):
            direct,_,report=self.upper(design(fp,state,install))
            self.assertEqual(direct["assembly"]["intent"]["state"],"READ")
            self.assertEqual(direct["assembly"]["intent"]["plan"]["items"][0]["installation"],install)
            self.assertEqual(direct["assembly"]["saved_comparison"]["state"],"MATCH")
            self.assertEqual(report["strict"]["state"],"MATCH")
        x=design(fp);x["pcb"].pop("place")
        direct,_,report=self.upper(x)
        self.assertEqual(direct["assembly"]["intent"],dict(state="UNVERIFIED",
            reason="assembly_intent_identity_or_declaration_unverified"))
        self.assertEqual(direct["assembly"]["saved_comparison"]["state"],"MATCH")
        self.assertEqual(report["strict"]["state"],"MATCH")
