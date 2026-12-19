"""Real static original and dual-netlist audit with independent role fixtures."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import adapters, footprint_audit, ground_role, ground_role_audit as g, jlc_adapter, nets, project

if __package__:
    from . import test_jlc_adapter as native
    from . import test_net_endpoint_delta as exported
else:
    import test_jlc_adapter as native
    import test_net_endpoint_delta as exported


PROJECT = "地网角色 公共合成"
REVISION = "candidate/current"
EDITOR = "4.1.128"
ENDPOINTS = g.Endpoint("A", "01"), g.Endpoint("A", "1"), g.Endpoint("B", "1")
EXPECTED = {ENDPOINTS[0]: "main-ret", ENDPOINTS[1]: "signal-with-gnd-name", ENDPOINTS[2]: "isolated-ret"}
NATIVE_NAMES = {"main-ret": "$3", "signal-with-gnd-name": "GND", "isolated-ret": "RTN_ISO"}
SCH_NAMES = {"main-ret": "$3", "signal-with-gnd-name": "GND", "isolated-ret": "ISO return"}
PCB_NAMES = {"main-ret": "$3", "signal-with-gnd-name": "GND", "isolated-ret": "RTN_ISO"}
WIRES = {"main-ret": "a-physical-wire", "signal-with-gnd-name": "b-physical-wire",
         "isolated-ret": "c-physical-wire"}


def artifact(name, text):
    return jlc_adapter.artifact(text.encode(), location=name)


def capture(native_assign, names, *, refs, reordered=False, missing=None, revision=REVISION, config="live"):
    entry = artifact("board.eprj3", json.dumps(dict(format="folder", profile=dict(pcbs={"pcb":{}}, sheets={"p":{}}))))
    sch = [native.doc("SCH_PAGE", "p")]
    pcb = [native.doc("PCB", "pcb")]
    for net in WIRES:
        sch.extend((native.row("WIRE", WIRES[net], {"zIndex":10}, 2), native.attr(WIRES[net], "NET", names[net], 3)))
        pcb.append(native.row("NET", ["NET", names[net]], {"retLine":True}, 2))
    for uid in ("A", "B"):
        sch_parent, pcb_parent = "s-" + uid, "b-" + uid
        sch.extend((native.row("COMPONENT", sch_parent, {"x":12, "y":34}, 10),
                    native.attr(sch_parent, "Unique ID", uid, 11),
                    native.attr(sch_parent, "Designator", refs[uid], 12),
                    native.attr(sch_parent, "Footprint", "STD", 13)))
        pcb.extend((native.row("COMPONENT", pcb_parent, {"attrs":{"Unique ID":uid}}, 10),
                    native.attr(pcb_parent, "Designator", refs[uid], 11),
                    native.attr(pcb_parent, "Footprint", "STD", 12)))
    for endpoint, net in native_assign.items():
        if endpoint != missing:
            pcb.append(native.row("PAD_NET", ["PAD_NET", "b-"+endpoint.object_id, endpoint.pin, "pad-"+endpoint.pin],
                                  {"padNet":names[net]}, 20))
    if reordered:  # preserve the original main document header and all record keys/tickets
        pcb[1:] = reversed(pcb[1:])
        sch[1:] = reversed(sch[1:])
    docs = (artifact("native/board.epcb2", "".join(pcb)), artifact("native/sheet.esch2", "".join(sch)))
    cfg = artifact("native/state.ecfg", config)
    pin_data = json.dumps(dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT, revision=revision,
                               components=[dict(native_id="A", package="STD", pins=["01", "1"]),
                                           dict(native_id="B", package="STD", pins=["1"])]))
    inventory = artifact("independent-inventory", pin_data)
    files = (entry, *docs, cfg)
    inputs = {f.location: sha256(f.raw).hexdigest() for f in files}
    binding = jlc_adapter.Binding(PROJECT, revision, EDITOR, tuple((f.location, inputs[f.location]) for f in files[:-1]),
                                  adapters.Frame((0, 0), (1, 0), (0, 1), "front"),
                                  pin_inventory_sha256=sha256(inventory.raw).hexdigest())
    return footprint_audit.Capture(binding, entry, docs, inventory, (cfg,)), project.digest(inputs)


def side(assign, names, refs, *, reversed_order=False, hidden="not-public", project_id=PROJECT):
    outputs = []
    for uid in ("A", "B"):
        bits = {k.pin: ("" if n is None else names[n]) for k, n in assign.items() if k.object_id == uid}
        if reversed_order:
            bits = dict(reversed(tuple(bits.items())))
        outputs.append(exported.part(uid, refs[uid], bits))
    # This extra output has no permission or role statement in the main tests.
    outputs.append(exported.part("unapproved-other-object", "not-public-ref", {"1":hidden}))
    return exported.native(list(reversed(outputs)) if reversed_order else outputs, project_id=project_id)


class GroundRoleAuditTests(unittest.TestCase):
    def fixture(self, *, sch=None, pcb=None, native_assignment=None, names=None, sch_names=None, pcb_names=None,
                missing=None, revision=REVISION, reordered=False, refs=None, hidden="unapproved-net-one",
                fingerprint_override=None, export_project=PROJECT, config="live"):
        refs = {"A":"U07", "B":"U19"} if refs is None else refs
        names = NATIVE_NAMES if names is None else names
        sch_names = SCH_NAMES if sch_names is None else sch_names
        pcb_names = PCB_NAMES if pcb_names is None else pcb_names
        # Actual saved bytes and inventory are independently fixed before the
        # observed result or export seal. Roles and stable wire keys are separately
        # selected in this fixture, not reconstructed from either result.
        capture_bytes, fingerprint = capture(EXPECTED if native_assignment is None else native_assignment,
                                             names, refs=refs, reordered=reordered, missing=missing,
                                             revision=revision, config=config)
        plan = g.RolePlan(PROJECT, revision, fingerprint,
                          tuple(g.Network(k, "NON_GROUND" if k == "signal-with-gnd-name" else "GROUND",
                                          sch_names[k], pcb_names[k], json.dumps(["p", WIRES[k]], separators=(",", ":")))
                                for k in WIRES),
                          tuple(g.Assignment(k, v) for k,v in EXPECTED.items()))
        raw = exported.double(side(EXPECTED if sch is None else sch, sch_names, refs,
                                   reversed_order=reordered, hidden=hidden, project_id=export_project),
                              side(EXPECTED if pcb is None else pcb, pcb_names, refs,
                                   reversed_order=reordered, hidden=hidden, project_id=export_project))
        raw["forgepcb"] = nets.seal(raw, fingerprint_override or fingerprint, EDITOR)
        retained = json.dumps(raw, ensure_ascii=False).encode()
        permission = g.Access(g.Anchors(PROJECT, revision, fingerprint, EDITOR, g.plan_fingerprint(plan),
                                        sha256(retained).hexdigest(), capture_bytes.pin_inventory.sha256),
                              ENDPOINTS, ("export", "native"))
        return plan, dict(access=permission, export=retained, native=capture_bytes)

    def audit(self, plan, args):
        result = g.audit(plan, **args)
        self.assertFalse(result["write_authorized"])
        self.assertIn("copper_and_pour", result["not_covered"])
        rendered = json.dumps(result, ensure_ascii=False)
        for text in (PROJECT, REVISION, "unapproved-other-object", "unapproved-net-one", "not-public", ".epcb2", "digest", "$3", "RTN_ISO", "ISO return"):
            self.assertNotIn(text, rendered)
        return result

    def one(self, report, pin="01"):
        return next(row for row in report["endpoints"] if row["object_id"] == "A" and row["pin"] == pin)

    def test_exact_auto_name_split_ground_and_non_ground_named_gnd(self):
        plan, args = self.fixture()
        old = tuple(f.raw for f in (args["native"].entry, *args["native"].documents, args["native"].pin_inventory))
        with (patch.object(nets, "decode", wraps=nets.decode) as decode,
              patch.object(ground_role, "check_netlists", wraps=ground_role.check_netlists) as actual_role,
              patch.object(adapters, "read", wraps=adapters.read) as adapter_read):
            result = self.audit(plan, args)
        self.assertEqual((decode.call_count, adapter_read.call_count, actual_role.call_count), (1, 1, 4))
        self.assertEqual(adapter_read.call_args.args[2], jlc_adapter.LOGICAL)
        self.assertEqual(set(call.args[1].net for call in actual_role.call_args_list),
                         {"$3", "ISO return", "RTN_ISO"})
        self.assertEqual(old, tuple(f.raw for f in (args["native"].entry, *args["native"].documents,
                                                  args["native"].pin_inventory)))
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual([(i["object_id"], i["pin"], i["expected_role"]) for i in result["endpoints"]],
                         [("A", "01", "GROUND"), ("A", "1", "NON_GROUND"), ("B", "1", "GROUND")])
        self.assertTrue(all(check["status"] == "MATCH" for row in result["endpoints"]
                            for check in row["checks"].values()))

    def test_same_name_swap_01_1_on_both_exports_detected_even_when_they_agree(self):
        one, two, _ = ENDPOINTS
        swapped = EXPECTED | {one: EXPECTED[two], two: EXPECTED[one]}
        plan, args = self.fixture(sch=swapped, pcb=swapped)
        a = self.one(self.audit(plan, args))["checks"]
        self.assertEqual([c["status"] for c in a.values()], ["DIFFERENT", "DIFFERENT", "MATCH"])
        self.assertEqual(a["pcb_export"], dict(status="DIFFERENT", reason="role_conflict", role="NON_GROUND"))
        plan, args = self.fixture(native_assignment=swapped)
        b = self.one(self.audit(plan, args), "1")["checks"]
        self.assertEqual([c["status"] for c in b.values()], ["MATCH", "MATCH", "DIFFERENT"])
        self.assertEqual(b["native_logical"]["role"], "GROUND")

    def test_split_returns_conflict_rather_than_hiding_it_under_ground(self):
        plan, args = self.fixture(pcb=EXPECTED | {ENDPOINTS[0]:"isolated-ret"})
        report = self.audit(plan, args)
        self.assertEqual(report["status"], "DIFFERENT")
        self.assertEqual(self.one(report)["checks"]["pcb_export"],
                         dict(status="DIFFERENT", role="GROUND", reason="different_network_with_same_role"))

    def test_only_display_renames_independent_alias_updates_and_row_reorder_are_irrelevant(self):
        initial, left = self.fixture()
        current, right = self.fixture(names=NATIVE_NAMES | {"main-ret":"name changed"},
                                      sch_names=SCH_NAMES | {"main-ret":"sch renamed"},
                                      pcb_names=PCB_NAMES | {"main-ret":"pcb renamed"},
                                      reordered=True, refs={"A":"U19", "B":"U07"}, hidden="some other private label")
        self.assertNotEqual(initial.saved_fingerprint, current.saved_fingerprint)
        self.assertEqual(self.audit(initial, left), self.audit(current, right))
        permuted = replace(current, networks=current.networks[::-1], assignments=current.assignments[::-1])
        self.assertEqual(g.plan_fingerprint(current), g.plan_fingerprint(permuted))
        self.assertEqual(self.audit(current, right), self.audit(permuted, right))

    def test_blank_export_and_unapproved_alias_are_unknown_not_gnd(self):
        plan, args = self.fixture(sch=EXPECTED | {ENDPOINTS[0]:None})
        row = self.one(self.audit(plan, args))
        self.assertEqual(row["status"], "UNKNOWN")
        self.assertEqual([check["status"] for check in row["checks"].values()], ["UNKNOWN", "MATCH", "MATCH"])
        self.assertEqual(row["checks"]["schematic_export"]["reason"], "unnamed_or_unbound_net")
        plan, args = self.fixture()
        # Independently pinned alternative plan explicitly withholds one
        # reader alias. Do not derive it from seeing a familiar name.
        withheld = replace(plan, networks=(replace(plan.networks[0], pcb_name=None), *plan.networks[1:]))
        grants = replace(args["access"], anchors=replace(args["access"].anchors, role_plan_sha256=g.plan_fingerprint(withheld)))
        row = self.one(self.audit(withheld, args | {"access":grants}))
        self.assertEqual([check["status"] for check in row["checks"].values()], ["MATCH", "UNKNOWN", "MATCH"])

    def test_missing_current_native_and_schematic_endpoint_cannot_erase_known_pcb_conflict(self):
        sch = dict(EXPECTED)
        del sch[ENDPOINTS[0]]
        plan, args = self.fixture(sch=sch, pcb=EXPECTED | {ENDPOINTS[0]: "signal-with-gnd-name"}, missing=ENDPOINTS[0])
        with patch.object(adapters, "read", wraps=adapters.read) as invoked:
            r = self.audit(plan, args)
        self.assertEqual(invoked.call_count, 1)  # actual native incomplete PAD_NET inventory
        self.assertEqual(r["status"], "DIFFERENT")
        self.assertEqual([x["status"] for x in self.one(r)["checks"].values()], ["UNKNOWN", "DIFFERENT", "UNKNOWN"])

    def test_wrong_version_project_configuration_pin_inventory_or_role_review_never_fills_native_evidence(self):
        plan, args = self.fixture(pcb=EXPECTED | {ENDPOINTS[0]:"signal-with-gnd-name"})
        _, other = self.fixture(revision="wrong-revision")
        _, drift = self.fixture(config="configuration bytes changed")
        captures = [other["native"], drift["native"],
                    replace(args["native"], pin_inventory=artifact("untrusted-pins", "{}"))]
        for replacement in captures:
            with self.subTest(capture=replacement.binding.revision):
                got = self.audit(plan, args | {"native":replacement})
                self.assertEqual([x["status"] for x in self.one(got)["checks"].values()],
                                 ["MATCH", "DIFFERENT", "UNKNOWN"])
        for p, opt in (self.fixture(fingerprint_override="a"*64), self.fixture(export_project="other-project")):
            self.assertEqual([x["status"] for x in self.one(self.audit(p, opt))["checks"].values()],
                             ["UNKNOWN", "UNKNOWN", "MATCH"])
        wrong = replace(plan, networks=(replace(plan.networks[0], role="NON_GROUND"), *plan.networks[1:]))
        with (patch.object(adapters, "read", side_effect=AssertionError("unreviewed plan")),
              patch.object(nets, "decode", side_effect=AssertionError("unreviewed plan"))):
            got = self.audit(wrong, args)
        self.assertEqual((got["status"], got["endpoints"]), ("UNKNOWN", []))

    def test_withdrawn_sources_or_scope_never_read_or_reveal_hidden_endpoint(self):
        for hidden, variant in (("unapproved-net-one", False), ("entirely different hidden label", True)):
            plan, args = self.fixture(hidden=hidden, reordered=variant)
            permits = replace(args["access"], endpoints=(ENDPOINTS[0],), sources=("export",))
            with patch.object(adapters, "read", side_effect=AssertionError("no native permission")) as blocked:
                got = self.audit(plan, args | {"access":permits})
            self.assertFalse(blocked.called)
            self.assertEqual([(r["object_id"], r["pin"]) for r in got["endpoints"]], [("A", "01")])
            if variant:
                self.assertEqual(got, baseline)
            else:
                baseline = got
            with patch.object(nets, "decode", side_effect=AssertionError("no export permission")) as blocked:
                result = self.audit(plan, args | {"access":replace(permits, sources=("native",))})
            self.assertFalse(blocked.called)
            self.assertEqual([x["status"] for x in self.one(result)["checks"].values()],
                             ["UNKNOWN", "UNKNOWN", "MATCH"])
            with (patch.object(adapters, "read", side_effect=AssertionError("no permission")),
                  patch.object(nets, "decode", side_effect=AssertionError("no permission"))):
                self.assertEqual(self.audit(plan, args | {"access":None})["endpoints"], [])

    @staticmethod
    def trusted_raw(args, content):
        # Fixture producer pins the exact retained bytes, independent of
        # anything returned by the three audit consumers.
        access = args["access"]
        return args | {"export":content, "access":replace(
            access, anchors=replace(access.anchors, export_sha256=sha256(content).hexdigest()),
            endpoints=(ENDPOINTS[0],))}

    def test_bad_opposite_export_does_not_erase_approved_literal_endpoint_conflict(self):
        for bad_domain, good_domain, conflict, positions in (
            ("pcb", "sch", "isolated-ret", ("DIFFERENT","UNKNOWN","MATCH")),
            ("sch", "pcb", "signal-with-gnd-name", ("UNKNOWN","DIFFERENT","MATCH")),
        ):
            wanted = {good_domain: EXPECTED | {ENDPOINTS[0]:conflict}}
            plan, args = self.fixture(**wanted)
            permission = args["access"].anchors
            for defect in ("empty", "wrong_hidden_pin", "duplicate_hidden_ref", "unsupported_side_version"):
                with self.subTest(domain=bad_domain, defect=defect):
                    envelope = json.loads(args["export"])
                    other = envelope["value"][bad_domain]
                    if defect == "empty":
                        other["components"] = {}
                    elif defect == "wrong_hidden_pin":
                        exported.pin(other,"B","1")["number"] = "01"
                    elif defect == "duplicate_hidden_ref":
                        other["components"]["shadow"] = exported.part("hidden-shadow","U19",{"1":"hidden-shadow-net"})
                    else:
                        other["version"] = "outside-supported-netlist-version"
                    envelope["forgepcb"] = nets.seal(envelope,permission.saved_fingerprint,permission.editor)
                    raw = json.dumps(envelope,ensure_ascii=False).encode()
                    with self.assertRaises(ValueError):
                        nets.decode(raw)  # existing shared pair contract is still strict
                    independent = nets.parse(envelope["value"][good_domain])
                    names = SCH_NAMES if good_domain == "sch" else PCB_NAMES
                    self.assertEqual(independent["A"].pins["01"], names[conflict])
                    self.assertEqual(independent["A"].pins["1"], "GND")
                    scoped = self.trusted_raw(args,raw)
                    result = self.audit(plan,scoped)
                    self.assertEqual(result["status"], "DIFFERENT")
                    self.assertEqual(tuple((row["object_id"],row["pin"]) for row in result["endpoints"]),
                                     (("A","01"),))
                    actual = self.one(result)["checks"]
                    self.assertEqual(tuple(cell["status"] for cell in actual.values()),positions)
                    serialized = json.dumps(result)
                    for undisclosed in ("hidden-shadow", "hidden-shadow-net", "U19", permission.saved_fingerprint):
                        self.assertNotIn(undisclosed, serialized)
                    unapproved = replace(scoped["access"],sources=("native",))
                    with (patch.object(nets,"parse",side_effect=AssertionError("no export grant")),
                          patch.object(nets,"decode",side_effect=AssertionError("no export grant"))):
                        native_only = self.audit(plan,scoped | {"access":unapproved})
                    self.assertEqual(tuple(cell["status"] for cell in self.one(native_only)["checks"].values()),
                                     ("UNKNOWN","UNKNOWN","MATCH"))

    def test_bad_common_scope_or_seal_never_admits_individual_sides(self):
        plan, args = self.fixture(sch=EXPECTED | {ENDPOINTS[0]:"isolated-ret"})
        pin = args["access"].anchors
        base = json.loads(args["export"])
        cases = []
        for fault in ("different_project", "missing_peer", "missing_peer_project", "wrong_editor",
                      "stale_revision", "bad_checksum", "boolean_schema", "missing_seal", "not_success"):
            changed = json.loads(args["export"])
            peer = changed["value"]["pcb"]
            peer["components"] = {}  # only the uncorrupted source could otherwise attest this conflict
            if fault == "different_project":
                peer["projectId"] = "unapproved project"
            elif fault == "missing_peer":
                del changed["value"]["pcb"]
            elif fault == "missing_peer_project":
                del peer["projectId"]
            changed["forgepcb"] = nets.seal(changed, "a"*64 if fault == "stale_revision" else pin.saved_fingerprint,
                                            "4.1.999" if fault == "wrong_editor" else pin.editor)
            if fault == "bad_checksum":
                changed["forgepcb"]["sha256"] = "a"*64
            elif fault == "boolean_schema":
                changed["forgepcb"]["schema"] = True
            elif fault == "missing_seal":
                del changed["forgepcb"]
            elif fault == "not_success":
                changed["ok"] = False
            cases.append((fault,json.dumps(changed,ensure_ascii=False).encode()))
        # Escape-equivalent duplicate key is a failure of the common raw
        # envelope, not a conveniently separable unavailable side.
        malformed = json.dumps(base,ensure_ascii=False).replace(
            '"pinInfoMap":', '"pinInfoM\\u0061p": {}, "pinInfoMap":',1).encode()
        cases.append(("duplicate_nested_key",malformed))
        for fault, raw in cases:
            with self.subTest(fault=fault):
                with patch.object(nets,"parse",side_effect=AssertionError("common envelope failed")) as read:
                    result = self.audit(plan,self.trusted_raw(args,raw))
                read.assert_not_called()
                self.assertEqual(tuple(cell["status"] for cell in self.one(result)["checks"].values()),
                                 ("UNKNOWN","UNKNOWN","MATCH"))

    def test_no_declared_role_and_ambiguous_alias_return_unknown_without_guessing(self):
        plan, args = self.fixture()
        no_role = replace(plan, assignments=plan.assignments[1:])
        alias_overlap = replace(plan, networks=(*plan.networks, g.Network("other", "NON_GROUND", "$3", None, None)))
        for used in (no_role, alias_overlap):
            access = replace(args["access"], anchors=replace(args["access"].anchors, role_plan_sha256=g.plan_fingerprint(used)))
            self.assertEqual(self.one(self.audit(used, args | {"access":access}))["status"], "UNKNOWN")
        numeric = replace(args["access"], endpoints=(g.Endpoint("A", 1),))
        self.assertEqual(self.audit(plan, args | {"access":numeric})["endpoints"], [])


if __name__ == "__main__":
    unittest.main()
