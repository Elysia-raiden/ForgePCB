from base64 import b64encode
from hashlib import sha256
import json
import unittest

from forgepcb import native_board_selection, single_board_reference as reference


B, S, P, K, PANEL, DEV, SYMBOL, FP, OWNER, FRAME = (x * 16 for x in "abcdef1234")
PATHS = {"entry": "sample.eprj3", "schematic": "sch/P1.esch2", "pcb": "pcb/PCB1.epcb2",
         "panel": "panel/Panel1.epan2", "config": "sch/Schema.ecfg"}
MISS = object()
PROPS = {"Unique ID": "test-uid", "Designator": "R1", "Device": DEV, "Symbol": SYMBOL, "Footprint": FP,
         "Supplier Part": "TEST-NO-STOCK-CODE", "Manufacturer Part": "TEST-NOT-ORDERABLE"}


def wire(v):
    return json.dumps(v, ensure_ascii=False).encode("utf-8")


def hashes(v):
    return {"sha256": sha256(v).hexdigest(), "bytes": len(v)}


def frame(header, body):
    return wire(header) + b"||" + wire(body) + b"|\n"


def doc(k, ident):
    return frame({"type": "DOCHEAD", "ticket": 1}, {"docType": k, "uuid": ident, "client": "sample"})


def row(k, ident, body):
    return frame({"type": k, "ticket": 1, "id": ident}, body)


def fixtures(*, direct=None, sch_value="2kΩ", second_code="TEST-NO-STOCK-CODE"):
    profile = {"boards": {B: {"uuid": B, "title": "Board1"}},
               "schematics": {S: {"uuid": S, "name": "Schema", "board": B}},
               "sheets": {P: {"uuid": P, "title": "P1", "schematic_uuid": S}},
               "pcbs": {K: {"uuid": K, "title": "PCB1", "board": B}},
               "panels": {PANEL: {"uuid": PANEL, "title": "Panel1", "zIndex": None}}}
    device = doc("DEVICE", DEV) + row("META", "META", {"source": "test-embedded-only",
                        "attributes": (PROPS | {"Value": "1kΩ"})})
    comp = row("COMPONENT", OWNER, {"partId": "R", "attrs": {}})
    declarations = {k: PROPS[k] for k in ("Unique ID", "Designator", "Device", "Symbol")}
    if direct is not MISS:
        declarations["Footprint"] = direct
    declarations["Value"] = sch_value
    only_attrs = b"".join(row("ATTR", f"attr{i}", {"key": name, "value": val, "parentId": OWNER})
                         for i, (name, val) in enumerate(declarations.items()))
    members = dict(zip(PATHS.values(), [wire({"format": "folder", "name": "sample", "profile": profile}),
        doc("SCH_PAGE", P) + row("META", "META", {"title": "P1", "schematic": S}) + comp + only_attrs + device,
        doc("PCB", K) + row("META", "META", {"title": "PCB1", "board": B}) + device,
        doc("PANEL", PANEL) + row("META", "META", {"title": "Panel1", "zIndex": None}),
        doc("SCH", S) + row("META", "META", {"title": "Schema", "board": B, "source": "", "zIndex": None})]))

    def raw(value, code):
        return wire({"version": "2.0.0", "projectId": "test-runtime", "components": {"test-uid": {
            "props": PROPS | {"Value": value, "Supplier Part": code},
            "pinInfoMap": {"1": {"number": "1", "net": "PWR"}, "2": {"number": "2", "net": "LED"}}}}})

    original = {"sch": raw(sch_value, second_code), "pcb": raw("1kΩ", PROPS["Supplier Part"])}
    # Some EDA versions export precisely the same components for unchanged
    # roles. Preserve a native-format non-component distinction in the fixture.
    original["pcb"] = wire(json.loads(original["pcb"]) | {"role_marker": "PCB"})
    events = []
    labels = ("open-path", "sch-bind", "sch-native-original", "pcb-bind", "pcb-native-original", "close")
    for i, op in enumerate(labels):
        events.append({"kind": "operation", "job": "test-native-read", "op": op, "exit": 0, "ok": True,
                       "code": None, "started": i * 2, "finished": i * 2 + 1})
    captures = {"result.json": wire({"state": "ACTUAL_ONE_WINDOW_DUAL_ORIGINALS_AND_SCH_CENSUS_ONLY", "session": "test-session",
          "renderer": 1, "project": "test-runtime", "role": {"board": B, "schematic": {"id": S, "name": "Schema"},
           "pages": [{"id": P, "name": "P1", "file": PATHS["schematic"]}],
           "pcb": {"id": K, "name": "PCB1", "file": PATHS["pcb"]}}, "modelWrites": 0, "exports": 2, "saves": 0, "imports": 0,
          "netlists": {k.upper(): hashes(v) for k, v in original.items()}, "preserved": {k: hashes(v) for k,v in members.items()},
          "cleanup": {"newAlive": 0, "pending": [], "protectedUnchanged": True, "globalUnchanged": True}, "events": events})}
    visible = [{"id": OWNER, "uid": "test-uid", "ref": "R1", "device": {"uuid": DEV}, "symbol": {"uuid": SYMBOL},
                "footprint": {"uuid": FP}}, {"id": FRAME, "uid": None, "ref": None}]
    for key, kind, ident, event, items in (("sch", 1, P, events[2], visible), ("pcb", 3, K, events[4], [])):
        tab = ident + "@test-runtime"
        loc = {"doc": ident, "project": "test-runtime", "tab": tab}
        captures[f"{key}-native-raw.json"] = original[key]
        captures[f"{key}-native-original.reply.json"] = wire({"transport": {k: v for k, v in event.items()
                                                                           if k not in {"kind", "job", "op"}},
            "value": {"before": loc, "after": loc, "tab": tab, "project": "test-runtime", "kind": kind, "rows": items,
               "file": {"data": b64encode(original[key]).decode("ascii"), "size": len(original[key])}, "persist": {"ok": True,
                           "value": {"isFolder": True, "pendingDocs": [], "pendingManifest": False}}}})
    return members, captures


def pins(members, caps):
    return {"schema": "forgepcb.single-board-reference/1", "files": {r: {"path": f, **hashes(members[f])} for r, f in PATHS.items()},
            "captures": {k: hashes(v) for k, v in caps.items()}, "target_uid": "test-uid"}


def observe(members, caps, p=None):
    return reference.inspect(members=members, captures=caps, pin=p or pins(members, caps))


def edit(v, name, fn):
    data = json.loads(v[name]);fn(data);v[name] = wire(data)


def add_inline(members, captures, attrs):
    n = PATHS["schematic"]
    recovered = []
    for line in members[n].splitlines(keepends=True):
        head, body = line.split(b"||", 1)
        meta = json.loads(head)
        if meta.get("id") == OWNER and meta["type"] == "COMPONENT":
            v = json.loads(body.rstrip(b"\r\n").removesuffix(b"|"));v["attrs"].update(attrs)
            line = frame(meta, v)
        recovered.append(line)
    members[n] = b"".join(recovered)
    edit(captures, "result.json", lambda v: v["preserved"].update({n: hashes(members[n])}))


class SingleBoardReferenceTests(unittest.TestCase):
    def test_embedded_value_warning_and_explicit_null_are_reference_only(self):
        result = observe(*fixtures())
        self.assertEqual((result["status"], result["identity"], result["sources"]), ("REFERENCE_ONLY", "UNBOUND", "UNVERIFIED"))
        for grant in ("engineering_approval", "authorizes_write", "authorizes_dispatch", "authorizes_release"):
            self.assertIs(result[grant], False)
        self.assertEqual(set(result["preserved"]), set(PATHS))
        self.assertEqual(result["census"]["outside_raw_netlist"], [FRAME])
        f = result["target"]["footprint"]
        self.assertEqual(f["saved_direct"]["state"], "NULL")
        self.assertEqual(f["state"], "EFFECTIVE_AGREEMENT_WITHOUT_DIRECT_LITERAL")
        self.assertEqual(result["target"]["material"]["retained_code_warning"]["supplier_part"], "SAME_AS_DEFINITION")
        self.assertEqual(result["netlist_literal_comparison"]["sample"]["property"], [["R1", "Value", "2kΩ", "1kΩ"]])

    def test_direct_missing_empty_conflict_and_agreement_are_separate(self):
        for written, direct_state, relation in ((MISS,"MISSING","EFFECTIVE_AGREEMENT_WITHOUT_DIRECT_LITERAL"),
            ("", "EMPTY", "EFFECTIVE_AGREEMENT_WITHOUT_DIRECT_LITERAL"), ("wrong-id", "LITERAL", "DIRECT_EFFECTIVE_CONFLICT"),
            (FP, "LITERAL", "DIRECT_AND_EFFECTIVE_AGREE"), ({"bad": "shape"}, "UNVERIFIED", "EFFECTIVE_UNVERIFIED")):
            with self.subTest(written=written):
                f = observe(*fixtures(direct=written))["target"]["footprint"]
                self.assertEqual((f["saved_direct"]["state"], f["state"]), (direct_state, relation))

    def test_same_value_does_not_warn_and_an_unverified_new_code_does_not_approve(self):
        good = observe(*fixtures(sch_value="1kΩ"))
        self.assertIsNone(good["target"]["material"]["retained_code_warning"])
        new = observe(*fixtures(second_code="test-other-code"))
        self.assertEqual(new["target"]["material"]["retained_code_warning"]["supplier_part"], "DIFFERS_FROM_DEFINITION")
        self.assertIs(new["authorizes_write"], False)

    def test_non_empty_panel_and_foreign_config_stay_outside_this_route(self):
        a, c = fixtures()
        a[PATHS["panel"]] += row("LINE", "drawn", {})
        with self.assertRaisesRegex(ValueError, "empty_panel"):
            observe(a,c)
        a,c = fixtures()
        a[PATHS["config"]] = a[PATHS["config"]].replace(B.encode(), P.encode())
        with self.assertRaisesRegex(ValueError, "schematic_config_role_mismatch"):
            observe(a,c)
        with self.assertRaisesRegex(native_board_selection.Rejected, "unsupported_panels"):
            native_board_selection.manifest(a[PATHS["entry"]])

    def test_missing_ecfg_and_unexpected_path_or_bytes_fail(self):
        a,c = fixtures(); p = pins(a,c)
        for changed in ({k:v for k,v in a.items() if k!=PATHS["config"]}, a | {"other.ecfg": b"else"}):
            with self.assertRaisesRegex(ValueError, "exact_original_inventory_required"):
                observe(changed,c,p)
        with self.assertRaisesRegex(ValueError, "pinned_bytes_mismatch"):
            observe(a | {PATHS["config"]: a[PATHS["config"]] + b"\n"}, c,p)

    def test_position_witness_and_recorded_window_must_match(self):
        a,c = fixtures(); edit(c, "pcb-native-original.reply.json", lambda v: v["value"]["after"].update(doc=P))
        with self.assertRaisesRegex(ValueError, "role_focus_mismatch:pcb"):
            observe(a,c)
        a,c = fixtures(); edit(c, "result.json", lambda v: v["events"][4].update(started=0))
        with self.assertRaisesRegex(ValueError, "recorded_event_chain"):
            observe(a,c)

    def test_role_transport_does_not_coerce_a_boolean_exit(self):
        a, c = fixtures(); edit(c, "pcb-native-original.reply.json", lambda v: v["transport"].update(exit=False))
        with self.assertRaisesRegex(ValueError, "role_reply_does_not_match_recorded_event:pcb"):
            observe(a, c)

    def test_malformed_runtime_footprint_is_not_a_resolved_literal(self):
        a, c = fixtures(); edit(c, "sch-native-original.reply.json", lambda v: v["value"]["rows"][0].update(footprint=FP))
        f = observe(a, c)["target"]["footprint"]
        self.assertEqual(f["state"], "EFFECTIVE_UNVERIFIED")
        self.assertEqual(f["observed_runtime"], {"state": "UNVERIFIED"})

    def test_reserializing_the_same_json_does_not_recreate_the_original(self):
        a,c=fixtures(); rewritten=c["pcb-native-raw.json"]+b" "
        c["pcb-native-raw.json"]=rewritten
        edit(c,"result.json", lambda v:v["netlists"].update(PCB=hashes(rewritten)))
        edit(c,"pcb-native-original.reply.json", lambda v:v["value"]["file"].update(size=len(rewritten)))
        with self.assertRaisesRegex(ValueError,"role_original_not_received:pcb"):
            observe(a,c)

    def test_duplicate_native_uid_and_partial_census_are_rejected(self):
        a,c=fixtures(); edit(c,"sch-native-original.reply.json",lambda v:v["value"]["rows"][1].update(uid="test-uid",ref="R1"))
        with self.assertRaisesRegex(ValueError,"native_census_does_not_match_export_uid"):
            observe(a,c)
        a,c=fixtures(); edit(c,"sch-native-original.reply.json",lambda v:v["value"].update(rows=[]))
        with self.assertRaisesRegex(ValueError,"ambiguous_native_census"):
            observe(a,c)

    def test_distinct_identical_behaving_target_from_wrong_runtime_owner_rejected(self):
        a,c=fixtures(); edit(c,"sch-native-original.reply.json",lambda v:v["value"]["rows"][0].update(id="0"*16))
        with self.assertRaisesRegex(ValueError,"target_page_instance_not_unique_or_local"):
            observe(a,c)

    def test_inline_footprint_conflict_is_not_hidden_by_null_external_attr(self):
        a, c = fixtures(); add_inline(a, c, {"Footprint": "9" * 16})
        f = observe(a, c)["target"]["footprint"]
        self.assertEqual(f["state"], "DIRECT_EFFECTIVE_CONFLICT")
        self.assertEqual(f["saved_direct"]["state"], "NULL")
        self.assertEqual(f["saved_inline"], {"state": "LITERAL", "value": "9" * 16})

    def test_value_inline_and_external_literals_conflict_separately(self):
        a, c = fixtures(); add_inline(a, c, {"Value": "1kΩ"})
        v = observe(a, c)["target"]["values"]
        self.assertEqual(v["state"], "DIRECT_DECLARATIONS_CONFLICT")
        self.assertEqual(v["saved_inline"]["value"], "1kΩ")
        self.assertEqual(v["saved_direct"]["value"], "2kΩ")

    def test_same_saved_identity_cannot_be_claimed_by_another_owner(self):
        for key, value in (("Unique ID", "test-uid"), ("Designator", "R1")):
            with self.subTest(key=key):
                a, c=fixtures(); n = PATHS["schematic"]
                i = a[n].index(doc("DEVICE", DEV))
                a[n] = a[n][:i] + row("ATTR", "foreign-attr", {"parentId": "8" * 16, "key": key, "value": value}) + a[n][i:]
                edit(c, "result.json", lambda v: v["preserved"].update({n: hashes(a[n])}))
                with self.assertRaisesRegex(ValueError, "target_saved_identity_reused"):
                    observe(a, c)

    def test_inline_duplicate_of_a_required_external_identity_is_refused(self):
        a, c=fixtures(); add_inline(a,c,{"Unique ID": "test-uid"})
        with self.assertRaisesRegex(ValueError,"inline_target_identity_ambiguous"):
            observe(a,c)
