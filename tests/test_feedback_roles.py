"""Independent engineering-side Workspace construction for frozen L19 contract."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb import nets
from forgepcb.feedback_roles import Document, RoleAccess
from forgepcb.logical_object_facts import FactCut
from forgepcb.circuit_evidence import Circuit, Model, Part
from forgepcb.configuration_service import ConfigurationService
from forgepcb.event_inputs import LogicalDesign
from forgepcb.feedback_topology import DeviceBinding, FeedbackBinding
from forgepcb.resistor_origin import ResistorBinding
from forgepcb.rules import Interval
from forgepcb.source_checks import PinTable, Source
from forgepcb.stackup import Layer, Mask, Scope, Stackup
from forgepcb.transaction_inputs import TaskPackage, encode

CONTRACT_SHA = "57d94bb22b2f4b0205db4f71c82b6a3a246479b1b7c0a9cdae0cc87cf098546a"
HERE = Path(__file__).resolve().parent

# Engineering-side fabrication-free library entry and board contact capture,
# manually authored from the neutral plan before any role-consumer observation.
# Do not populate observed library or endpoint fields from the j assertion or
# transform the contract's intended endpoint dictionary into alleged readback.
K_LIBRARY_ROWS = (
    ("1", "P-1", "regulator_output", "output"),
    ("01", "P-01", "regulation_feedback", "input"),
    ("2", "P-2", "reference_return", "reference"),
)
K_BOARD_CONTACTS = (
    ("P-1", "L19_POWER"),
    ("P-01", "L19_SAMPLE"),
    ("P-2", "L19_RETURN"),
)


def load_contract(path):
    raw = Path(path).read_bytes()
    if sha256(raw).hexdigest() != CONTRACT_SHA:
        raise ValueError("wrong pre-frozen neutral contract")
    return json.loads(raw, object_pairs_hook=nets.unique_object)


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def text(path, s):
    path.write_bytes(s.encode("utf-8"))


def source(ref, rev, body):
    return Source(ref, rev, sha256(body.encode("utf-8")).hexdigest()), body


def row(uid, channel, ref, model, pin_nets, value=None, footprint=None):
    return {
        "props": {
            "Unique ID": uid,
            "Channel ID": channel,
            "Designator": ref,
            "Manufacturer Part": model,
            "Device": model,
            "Value": model if value is None else value,
            "Footprint": footprint,
            "Add into BOM": "yes",
        },
        "pinInfoMap": {pin: {"number": pin, "net": net} for pin, net in pin_nets.items()},
    }


def pair(c, job, variant):
    scope = c["scope"]
    ps = c["endpoints"]
    # The engineering export associates pad endpoints to nets as wired. The
    # coordinated mismatch changes the wires and the caller, not the pad layout.
    pad_nets = dict(K_BOARD_CONTACTS)
    if variant == "sync_swap" and not job["other"]:
        a, b = (ps[role]["pad"] for role in ("output", "feedback"))
        pad_nets[a], pad_nets[b] = pad_nets[b], pad_nets[a]
    raw_to_pad = {raw: pad for raw, pad, _, _ in K_LIBRARY_ROWS}
    symbol_nets = {pin: pad_nets[pad] for pin, pad in raw_to_pad.items()}
    arm_values = tuple(c["arms"].values())
    load = c["load"]
    ctrl = job["controller"]
    keys = {}
    sides = {}
    for side in ("sch", "pcb"):
        keys[side] = {p["uid"]: ("S/" if side == "sch" else "B~") + str(i)
                      for i, p in enumerate((*arm_values, ctrl, load), 1)}
        comps = {}
        renamed = variant == "presentation"
        for i, arm in enumerate(arm_values, 1):
            comps[keys[side][arm["uid"]]] = row(
                arm["uid"], "channel:" + arm["uid"], "R" + str(80-i if renamed else i),
                arm["model"], arm["terminals"], f'{arm["value_ohm"]} Ω', "SYNTH-R")
        comps[keys[side][ctrl["uid"]]] = row(
            ctrl["uid"], ctrl["channel"], "U70" if renamed else "U18",
            ctrl["model"], symbol_nets, footprint=ctrl["package"])
        comps[keys[side][ctrl["uid"]]]["props"].update({
            "Symbol Unit": ctrl["symbol_unit"], "Library ID": ctrl["library_id"],
            "Library Version": ctrl["library_version"],
        })
        comps[keys[side][load["uid"]]] = row(
            load["uid"], load["channel"], "J80" if renamed else "J14", load["model"],
            {load["supply_pin"]: ps["output"]["net"],
             load["reference_pin"]: ps["reference"]["net"]}, footprint="SYNTH-TERM")
        if renamed:
            comps = dict(reversed(tuple(comps.items())))
            for item in comps.values():
                item["pinInfoMap"] = dict(reversed(tuple(item["pinInfoMap"].items())))
        sides[side] = dict(projectId=c["project"], version=scope["table_version"], components=comps)
    capture = dict(project=c["project"], cut=scope["capture_cut"], **{
        k: scope[k] for k in ("mode", "board", "variant", "page", "tab")})
    doc = dict(scope=capture, **sides)
    return doc, keys, raw_to_pad, pad_nets


def _source_bind(c, folder, file, ref, rev, obj):
    entry = source(ref, rev, wire(obj))
    text(folder / file, entry[1])
    return entry


def _inert_origins(c):
    fields = ("resistor-model", "resistor-pin-table", "stack", "copper-top", "copper-ref", "core", "mask")
    return {field: source("evidence:L19k:" + field, "fixture-1", f"L19k isolated synthetic: {field}\n")
            for field in fields}


def net_stack(c, origins):
    scope = Scope(c["project"], c["revision"], "l19-isolated-no-obligation",
                  "l19-feedback-only", c["scope"]["mode"],
                  "top", ("ref",), "single", 1000)
    return Stackup(scope, origins["stack"][0], (
        Layer("top", "copper", Interval(1, 2), origins["copper-top"][0]),
        Layer("core", "dielectric", Interval(4, 5), origins["core"][0], Interval(2, 3)),
        Layer("ref", "copper", Interval(1, 2), origins["copper-ref"][0]),
    ), Mask(origins["mask"][0], False))


def _capture(c, folder, job, variant, current_library):
    sid = job["circuit"]
    ctrl = job["controller"]
    ep = c["endpoints"]
    if job["other"]:
        c = c | {
            "arms": {role: arm | {"uid": arm["uid"] + "-other"} for role, arm in c["arms"].items()},
            "load": c["load"] | {"uid": c["load"]["uid"] + "-other", "channel": c["load"]["channel"] + "-other"},
        }
    doc, keys, raw_to_pad, pad_nets = pair(c, job, variant)
    pair_src = _source_bind(c, folder, "paired-tables.json", "evidence:L19k:paired:" + sid,
                            c["scope"]["capture_cut"], doc)
    arm_parts = tuple(
        Part(a["uid"], a["model"], a["value_ohm"], "ohm", tuple(a["terminals"].items()))
        for a in c["arms"].values()
    )
    circuit = Circuit(sid, ep["reference"]["net"], arm_parts, pair_src[0], "/sch/components", True)
    # Actual used controller instance/placement and pad-net observations in one
    # independent engineering capture, registered under a different Source.
    use_doc = build_use(c, job, pair_src[0], current_library[0], raw_to_pad, pad_nets, keys)
    use_src = _source_bind(c, folder, "current-use.json", "evidence:L19k:current-use:" + sid,
                           c["scope"]["capture_cut"], use_doc)
    return {"circuit": circuit, "controller": ctrl, "key": keys, "sources": (pair_src, use_src),
            "pair": doc, "use": use_doc, "other": job["other"], "load": c["load"]}


def _trusted_binding(c, capture, pin, variant):
    scope, ep = c["scope"], c["endpoints"]
    device = DeviceBinding(**{k: capture["controller"][k] for k in ("uid", "model", "channel")})
    load = DeviceBinding(**{k: capture["load"][k] for k in ("uid", "model", "channel")})
    circuit = capture["circuit"]
    resistors = tuple(
        ResistorBinding(pin, c["project"], c["revision"], scope["mode"], scope["variant"], scope["page"],
                        scope["tab"], scope["board"], circuit.source,
                        f"part/{circuit.id}/{part.id}", part.model, "channel:" + part.id,
                        capture["key"]["sch"][part.id], capture["key"]["pcb"][part.id])
        for part in circuit.parts
    )
    out = ep["output"]["raw_pin"]
    fb = ep["feedback"]["raw_pin"]
    if variant == "sync_swap" and not capture["other"]:
        out, fb = fb, out
    return FeedbackBinding(resistors, device, load, out, fb, ep["reference"]["raw_pin"],
                           c["load"]["supply_pin"], c["load"]["reference_pin"],
                           ep["output"]["net"], ep["reference"]["net"])


def snapshots(root):
    return {p.name: dict(bytes=p.stat().st_size, sha256=sha256(p.read_bytes()).hexdigest(),
                         mtime_ns=p.stat().st_mtime_ns) for p in sorted(root.iterdir())}


def build_use(c, job, pair, library, raw_to_pad, pad_nets, keys):
    del keys  # Registered via the paired table and stable UID, not table row names.
    return {
        "schema": "forgepcb.feedback-pin-use/1",
        "project": c["project"], "revision": c["revision"], "generation": 1,
        "mode": c["scope"]["mode"], "circuit": job["circuit"],
        "operation_id": c["operation"]["id"], "pair": asdict(pair), "library": asdict(library),
        "controller": job["controller"],
        "rows": [{"raw_pin": raw_pin, "pad": phys, "net": pad_nets[phys]}
                 for raw_pin, phys in raw_to_pad.items()],
        "coverage": "controller_used_endpoints_exact",
    }


def make(root, contract, variant="positive", *, changed_direction=False):
    """Construct a fresh Workspace after frozen design agreement; no candidate introspection.

    The caller chooses and validates their own allowed write root. This helper
    never writes outside its fresh case folder and performs no real EDA I/O.
    """
    root = Path(root).resolve()
    if variant not in ("positive", "sync_swap", "presentation"):
        raise ValueError("unknown k variant")
    if not root.parent.is_dir():
        raise ValueError("require existing isolated parent")
    root.mkdir()
    c = contract
    origins = _inert_origins(c)
    ctrl = c["controller"]
    # This is current selected-library backing data, not the independent
    # function evidence supplied by the authorised j review holder.
    lib_doc = {
        "schema": "forgepcb.feedback-pin-library/1",
        **{key: ctrl[key] for key in ("library_id", "library_version", "model", "package", "symbol_unit")},
        "pins": [dict(raw_pin=raw, pad=pad, function=function, direction=direction)
                 for raw, pad, function, direction in K_LIBRARY_ROWS],
    }
    if changed_direction:
        next(p for p in lib_doc["pins"] if p["raw_pin"] == c["endpoints"]["feedback"]["raw_pin"])["direction"] = "output"
    library = _source_bind(c, root, "current-library.json", ctrl["library_id"], ctrl["library_version"], lib_doc)
    other_ctrl = (ctrl | c["other_instance"])
    jobs = (
        dict(circuit=c["circuit"], controller=ctrl, other=False),
        dict(circuit=c["circuit"] + "-other", controller=other_ctrl, other=True),
    )
    captures = {}
    for job in jobs:
        folder = root / ("companion" if job["other"] else "primary")
        folder.mkdir()
        captures[job["circuit"]] = _capture(c, folder, job, variant, library)
    sources = (*origins.values(), library, *(s for cap in captures.values() for s in cap["sources"]))
    task = TaskPackage(c["project"], 1, (("l19-synthetic", "isolated feedback role comparison"),),
                       (), sources, "l19k:fixture-1", c["scope"]["mode"], ())
    model = Model("r", "resistor", ("p", "n"), 1, 100, ("run",),
                  origins["resistor-model"][0], "synthetic:k-resistor")
    resistor_lib = PinTable(origins["resistor-pin-table"][0], "r", "k-base-1", "synthetic:k-resistor",
                            ("k-resistor-pin-map",), "r", "SYNTH-R", (("p", "p"), ("n", "n")), True)
    controller_lib = PinTable(library[0], ctrl["model"], ctrl["library_version"], "/pins",
                              ("k-current-library-export",), ctrl["model"], ctrl["package"],
                              tuple((p["pad"], p["function"]) for p in lib_doc["pins"]), True)
    logical = LogicalDesign(c["project"], c["revision"], "k isolated synthetic L19 feedback",
                            tuple(cap["circuit"] for cap in captures.values()), (model,), (),
                            (resistor_lib, controller_lib), net_stack(c, origins))
    bundle = json.loads(wire(dict(task=encode(task), logical=encode(logical))))
    text(root / "initial-bundle.json", wire(bundle))
    dbroot = root / "workspace"
    dbroot.mkdir()
    db, anchor = dbroot / "configuration.sqlite", dbroot / "origin.txt"
    initial = ConfigurationService.initialize(db, anchor, bundle)
    pin = initial["pin"]
    service = ConfigurationService.open(db, anchor, expected_pin=pin)
    exact = snapshots(dbroot)
    state = service._recover(pin)
    assert state["pin"] == pin
    assert not state["blockers"] and not state["events"]
    assert state["task"] == task
    current = state["inputs"]["logical"]
    assert current.project_id == c["project"] and current.revision == c["revision"]
    assert dict(state["task"].sources)[library[0]].encode("utf-8") == (root / "current-library.json").read_bytes()
    assert next(x for x in current.libraries if x.scope == ctrl["model"]) == controller_lib
    for cap in captures.values():
        sid = cap["circuit"].id
        pair_source, use_src = (p[0] for p in cap["sources"])
        cap.update(binding=_trusted_binding(c, cap, pin, variant), pair_source=pair_source, use_source=use_src)
        folder = root / ("companion" if cap["other"] else "primary")
        for source_id, name in ((pair_source, "paired-tables.json"), (use_src, "current-use.json")):
            assert dict(state["task"].sources)[source_id].encode("utf-8") == (folder / name).read_bytes()
        assert next(x for x in current.circuits if x.id == sid).source == pair_source
        assert cap["use"]["pair"] == asdict(pair_source)
        assert cap["use"]["library"] == asdict(library[0])
    assert snapshots(dbroot) == exact
    return dict(service=service, pin=pin, captures=captures, current_library=library[0],
                current_library_record=controller_lib, current_library_doc=lib_doc,
                workspace_root=dbroot, recovered=state, initial=initial)


# Independent neutral plan, original sheet and reading, frozen before the engineering fixture.
CONTRACT_TEXT = '{\n  "schema": "forgepcb-local-l19-synthetic-design/1",\n  "parent": "faa2169c3a175003e737f0815789898a20cd2b4e",\n  "project": "l19-synthetic-harbor",\n  "revision": "1",\n  "scope": {"mode":"run","board":"l19-board","variant":"base","page":"FB","tab":"page:FB","capture_cut":"l19-capture-01","table_version":"2.0.0"},\n  "target": "circuit/feedback-l19",\n  "circuit": "feedback-l19",\n  "controller": {"uid":"l19-ctl-a","channel":"ch:l19-ctl-a","model":"SYNTH-L19-C3","manufacturer":"L19 Test Components","library_id":"synthetic:l19-c3-pin-function","library_version":"l19-c3-2026.12.01","package":"SYNTH-QFN3","symbol_unit":"REG-A"},\n  "other_instance": {"uid":"l19-ctl-b","channel":"ch:l19-ctl-b","model":"SYNTH-L19-C3"},\n  "source": {"role":"synthetic_device_function_review","design_document_id":"design:l19-c3-functional-spec","review_id":"review:l19j-c3-function-01","coverage":"controller_used_endpoints_exact"},\n  "operation": {"id":"l19-junction-verify-01","holder":"isolated-l19-configured-read-holder","target_read_grant":"synthetic-grant:l19-feedback-roles-01","runtime_cut":"bind after isolated Workspace recovery; no frozen actual tail"},\n  "endpoints": {\n    "output":{"raw_pin":"1","pad":"P-1","net":"L19_POWER","function":"regulator_output","direction":"output"},\n    "feedback":{"raw_pin":"01","pad":"P-01","net":"L19_SAMPLE","function":"regulation_feedback","direction":"input"},\n    "reference":{"raw_pin":"2","pad":"P-2","net":"L19_RETURN","function":"reference_return","direction":"reference"}\n  },\n  "load":{"uid":"l19-load","channel":"ch:l19-load","model":"SYNTH-L19-LOAD","supply_pin":"1","reference_pin":"2"},\n  "arms":{"upper":{"uid":"l19-r-a","model":"r","value_ohm":37,"terminals":{"p":"L19_POWER","n":"L19_SAMPLE"}},"lower":{"uid":"l19-r-b","model":"r","value_ohm":37,"terminals":{"p":"L19_SAMPLE","n":"L19_RETURN"}}}\n}\r\n'
ASSERTION_TEXT = '{\n  "schema": "l19j-fixed-functional-assertion/1",\n  "record": "assertion:l19j-c3-function-01",\n  "lineage": ["manual:function-sheet-reader:l19j-v1"],\n  "device_document": "design:l19-c3-functional-spec",\n  "manufacturer": "L19 Test Components",\n  "model": "SYNTH-L19-C3",\n  "library_id": "synthetic:l19-c3-pin-function",\n  "library_version": "l19-c3-2026.12.01",\n  "package": "SYNTH-QFN3",\n  "symbol_unit": "REG-A",\n  "coverage": "controller_used_endpoints_exact",\n  "pins": [\n    {"raw_pin":"1","pad":"P-1","function":"regulator_output","direction":"output"},\n    {"raw_pin":"01","pad":"P-01","function":"regulation_feedback","direction":"input"},\n    {"raw_pin":"2","pad":"P-2","function":"reference_return","direction":"reference"}\n  ]\n}\r\n'
ORIGINAL_TEXT = "SYNTHETIC COMPONENT FUNCTION SHEET - NOT A COMMERCIAL DATASHEET\nDocument ID: design:l19-c3-functional-spec\nManufacturer: L19 Test Components\nDevice: SYNTH-L19-C3\nLibrary: synthetic:l19-c3-pin-function\nLibrary version: l19-c3-2026.12.01\nPackage: SYNTH-QFN3\nSymbol unit: REG-A\nCoverage: controller_used_endpoints_exact\n\nInterface table; identifiers in the first column are literal text.\nraw pin | package pad | function | direction\n01 | P-01 | regulation_feedback | input\n2 | P-2 | reference_return | reference\n1 | P-1 | regulator_output | output\nEND INTERFACE TABLE\n\nOn this fictitious device, the regulator sources the controlled output at pin 1.\nPin 01 is an input to the regulation loop and does not source the output.\nPin 2 defines the loop's reference return; it carries neither the regulated output\nnor the feedback-input signal. Reference is a separate direction class here.\nThe geometric and electrical meaning of pin 01 is not related to pin 1.\nNo GPIO drive, pad name or pin alias is used to infer the direction classes.\nThis document states no loaded performance, arm direction, manufacturing facts,\nphysical measurements, board implementation or assembly acceptance.\r\n"


class FeedbackRolesTests(unittest.TestCase):
    def configuration(self, root, variant="positive", *, changed_direction=False):
        declared = json.loads(CONTRACT_TEXT)
        data = make(root, declared, variant, changed_direction=changed_direction)
        service, pin = data["service"], data["pin"]
        state = data["recovered"]
        task = state["task"]
        pin_at_activation = FactCut(task.project_id, pin, declared["revision"], task.generation,
                                    task.mode, state["checkpoint"])
        target = declared["target"]
        operation = declared["operation"]["id"]
        controller = declared["controller"]
        bound = data["captures"][declared["circuit"]]
        record = json.loads(ASSERTION_TEXT)

        def doc(ref, rev, text):
            return Document(Source(ref, rev, sha256(text.encode()).hexdigest()), text)

        def owner(workspace, cut, requested):
            if requested != target or cut != pin_at_activation:
                return None
            return RoleAccess(workspace, cut, target, "independently-activated-read", operation,
                 bound["binding"], bound["use_source"],
                 doc("fixture:retained-plan", declared["revision"], CONTRACT_TEXT),
                 doc(record["record"], controller["library_version"], ASSERTION_TEXT),
                 doc(record["device_document"], controller["library_version"], ORIGINAL_TEXT))

        return service, pin, target, bound["binding"], owner

    def test_real_joint_scope_and_presentation(self):
        for variant in ("positive", "presentation"):
            with self.subTest(variant=variant), TemporaryDirectory() as root:
                service, pin, target, binding, owner = self.configuration(Path(root)/"case", variant)
                self.assertEqual(service.feedback_topology(expected_pin=pin, binding=binding)["status"], "IDENTIFIED")
                self.assertEqual(service.feedback_nominal(expected_pin=pin, binding=binding, review=None)["verdict"],
                                 "UNKNOWN")
                answer = service.feedback_roles(target, expected_pin=pin, authorize=owner)
                self.assertEqual((answer["status"], answer["library_use"], answer["library_selection"]),
                                 ("REFERENCE_ONLY", "REGISTERED_MATCH", "UNVERIFIED"))
                self.assertEqual([(r["role"], r["original_pin"]) for r in answer["roles"]],
                                 [("output", "1"), ("feedback", "01"), ("reference", "2")])
                self.assertTrue(all(r[k]=="MATCH" for k in ("function", "direction", "endpoint") for r in answer["roles"]))
                self.assertFalse(answer["authorizes_write"])
                self.assertEqual(service.feedback_roles(target+"-other", expected_pin=pin, authorize=owner),
                                 {"status":"HOLD"})
                self.assertEqual(service.feedback_roles(target, expected_pin=pin), {"status":"HOLD"})

    def test_legacy_topology_still_identifies_two_synchronized_wrong_roles(self):
        with TemporaryDirectory() as root:
            service, pin, target, binding, owner = self.configuration(Path(root)/"case", "sync_swap")
            self.assertEqual(service.feedback_topology(expected_pin=pin, binding=binding)["status"], "IDENTIFIED")
            roles = service.feedback_roles(target, expected_pin=pin, authorize=owner)
            self.assertEqual(roles["status"], "BLOCKED")
            self.assertEqual([(r["role"], r["endpoint"]) for r in roles["roles"]],
                             [("output", "CONFLICT"), ("feedback", "CONFLICT"), ("reference", "MATCH")])

    def test_direction_does_not_follow_endpoint_connection(self):
        with TemporaryDirectory() as root:
            service,pin,target,_,owner = self.configuration(Path(root)/"case", changed_direction=True)
            got = service.feedback_roles(target, expected_pin=pin, authorize=owner)
            self.assertEqual(got["status"], "BLOCKED")
            r = next(x for x in got["roles"] if x["role"] == "feedback")
            self.assertEqual((r["function"], r["direction"], r["endpoint"]), ("MATCH", "CONFLICT", "MATCH"))

    def test_same_source_label_and_rehashed_document_is_not_the_asserted_original(self):
        with TemporaryDirectory() as root:
            service,pin,target,_,owner = self.configuration(Path(root)/"case")
            def different_original(*scope):
                g = owner(*scope)
                altered = g.original.text.replace("P-01 | regulation_feedback | input",
                                                  "P-01 | regulation_feedback | output")
                self.assertNotEqual(altered, g.original.text)
                return replace(g, original=Document(replace(g.original.source,
                                    sha256=sha256(altered.encode()).hexdigest()), altered))
            self.assertEqual(service.feedback_roles(target, expected_pin=pin, authorize=different_original),
                             {"status":"UNVERIFIED"})

    def test_held_decision_cannot_cross_the_release_or_a_new_read(self):
        with TemporaryDirectory() as root:
            service,pin,target,_,owner = self.configuration(Path(root)/"case")
            offered = []
            def withdraw(*scope):
                if offered:
                    return None
                offered.append(owner(*scope))
                return offered[0]
            self.assertEqual(service.feedback_roles(target, expected_pin=pin, authorize=withdraw), {"status":"HOLD"})
            self.assertEqual(service.feedback_roles(target, expected_pin=pin, authorize=lambda *_: offered[0]),
                             {"status":"HOLD"})
            self.assertEqual(service.feedback_roles(target, expected_pin=pin, authorize=owner)["status"],
                             "REFERENCE_ONLY")


    def _role_case(self, root, *, wiring=None, source_revision=None):
        from copy import deepcopy
        from unittest.mock import patch
        import sys

        capture = _capture
        source_bind = _source_bind

        def wired(contract, folder, job, variant, library):
            if wiring and not job["other"]:
                contract = deepcopy(contract)
                arms = contract["arms"]
                if wiring == "exchange":
                    a, b = arms["upper"], arms["lower"]
                    a["terminals"], b["terminals"] = b["terminals"], a["terminals"]
                elif wiring == "flip":
                    for arm in arms.values():
                        ends = arm["terminals"]
                        ends["p"], ends["n"] = ends["n"], ends["p"]
            return capture(contract, folder, job, variant, library)

        def sourced(contract, folder, name, ref, revision, record):
            if source_revision and name == "current-use.json":
                revision = source_revision
            return source_bind(contract, folder, name, ref, revision, record)

        module = sys.modules[__name__]
        with patch.object(module, "_capture", wired), patch.object(module, "_source_bind", sourced):
            return self.configuration(root)

    def test_same_valued_arms_swapped_in_both_tables_and_workspace_are_blocked(self):
        with TemporaryDirectory() as root:
            service, pin, target, binding, owner = self._role_case(Path(root)/"case", wiring="exchange")
            old = service.feedback_topology(expected_pin=pin, binding=binding)
            self.assertEqual(old["status"], "IDENTIFIED")
            self.assertTrue(old["arms"]["upper"]["target"].endswith("/l19-r-b"))
            self.assertTrue(old["arms"]["lower"]["target"].endswith("/l19-r-a"))
            self.assertEqual([old["arms"][k]["ohm"] for k in ("upper", "lower")], [37, 37])
            r = service.feedback_roles(target, expected_pin=pin, authorize=owner)
            self.assertEqual(r["status"], "BLOCKED")
            self.assertEqual(r["arm_conflicts"], ["upper", "lower"])
            self.assertTrue(all(x[k] == "MATCH" for k in ("function", "direction", "endpoint") for x in r["roles"]))

    def test_passive_terminal_flip_does_not_change_the_stable_arm_role(self):
        with TemporaryDirectory() as root:
            service, pin, target, binding, owner = self._role_case(Path(root)/"case", wiring="flip")
            old = service.feedback_topology(expected_pin=pin, binding=binding)
            self.assertEqual(old["status"], "IDENTIFIED")
            self.assertTrue(old["arms"]["upper"]["target"].endswith("/l19-r-a"))
            self.assertTrue(old["arms"]["lower"]["target"].endswith("/l19-r-b"))
            self.assertEqual([old["arms"][k]["sense_pin"] for k in ("upper", "lower")], ["p", "n"])
            r = service.feedback_roles(target, expected_pin=pin, authorize=owner)
            self.assertEqual(r["status"], "REFERENCE_ONLY")
            self.assertNotIn("arm_conflicts", r)

    def test_prior_use_revision_is_unverified_even_when_originals_match(self):
        with TemporaryDirectory() as root:
            folder = Path(root)
            positive = folder/"positive"
            earlier = folder/"earlier"
            self._role_case(positive)
            service, pin, target, binding, owner = self._role_case(
                earlier, source_revision="unrelated-earlier-capture")
            for artifact in ("primary/current-use.json", "primary/paired-tables.json", "current-library.json"):
                self.assertEqual((positive/artifact).read_bytes(), (earlier/artifact).read_bytes(), artifact)
            self.assertEqual(service.feedback_topology(expected_pin=pin, binding=binding)["status"], "IDENTIFIED")
            seen = []
            def authorize(*scope):
                grant = owner(*scope)
                seen.append(grant.use_source.revision)
                return grant
            self.assertEqual(service.feedback_roles(target, expected_pin=pin, authorize=authorize),
                             {"status":"UNVERIFIED"})
            self.assertEqual(seen, ["unrelated-earlier-capture"] * 2)
