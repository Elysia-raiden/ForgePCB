"""合成文件夹工程与独立导出，不启动 EDA 或使用整板。"""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import mechanical, native_poses, nets, project


TOP = dict(ref="X9", object_id="uid-01", x=125, y=-40.5, angle=270, layer=1, locked=False)
BOTTOM = dict(ref="K3", object_id="uid-1", x=125, y=-40.5, angle=270, layer=2, locked=True)
KEEP_ENTRY = object()


def record(kind, key, body, ticket=1, **head):
    head = dict(type=kind, **head)
    if key is not None:
        head.update(id=json.dumps(key) if type(key) is list else key, ticket=ticket)
    value = "" if body is None else json.dumps(body)
    return f"{json.dumps(head)}||{value}|\r\n"


def doc(kind, key):
    return record("DOCHEAD", None, dict(docType=kind, uuid=key, client="fixture"))


def attribute(parent, key, value, *, ticket=1, locator=None):
    return record("ATTR", locator or (parent+":"+key), dict(parentId=parent, key=key, value=value), ticket)


def libraries():
    # 各文档独立使用局部 ID：库中的 board-b 和 CANVAS 都不是 PCB 对象。
    symbol = doc("SYMBOL", "symbol") + record("PART", "board-b", {"name": "simple"})
    footprint = (doc("FOOTPRINT", "footprint")
                 + record("CANVAS", "CANVAS", dict(originX=0, originY=0, unit="mil"))
                 + record("PAD", "e6", dict(num="01", centerX=0, centerY=0, layerId=1)))
    device = doc("DEVICE", "device") + record("META", "meta", {
        "attributes": {"Symbol": "symbol", "Footprint": "footprint"}})
    return symbol, footprint, device


def rows(*, top=None, bottom=None):
    # 保存原生字段不是导出脚本 JSON；测试分别模拟两种来源。
    a = dict(x=125, y=-40.5, angle=270, layerId=1, locked=False, attrs={"Unique ID": "uid-01"})
    b = dict(x=125, y=-40.5, angle=270, layerId=2, locked=True, attrs={"Unique ID": "uid-1"})
    if top is not None:
        a.update(top)
    if bottom is not None:
        b.update(bottom)
    return [
        record("CANVAS", "CANVAS", dict(originX=500, originY=200, unit="mm")),
        record("LAYER", ["LAYER", 2], dict(layerId=2, layerType="BOTTOM", use=True)),
        record("LAYER", ["LAYER", 1], dict(layerId=1, layerType="TOP", use=True)),
        record("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=2)),
        record("LAYER_PHYS", ["LAYER_PHYS", 1], dict(zIndex=0)),
        record("LAYER", ["LAYER", 16], dict(layerId=16, layerType="SIGNAL", use=False)),
        attribute("board-a", "Designator", "X9"),
        record("COMPONENT", "board-b", b),
        attribute("board-b", "Designator", "K3"),
        record("COMPONENT", "board-a", a),
    ]


class NativePoseTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.board = self.root/"placed.epcb2"
        self.entry = self.root/"folder.eprj3"
        self.entry.write_text(json.dumps(dict(name="fixture", format="folder",
                                              profile=dict(pcbs={"p-b": {}}, sheets={"s": {}}))))
        (self.root/"s.esch2").write_bytes(doc("SCH_PAGE", "s").encode())
        # 非原生设计文件故意坏掉：接口不应依赖或读取它。
        (self.root/"design.json").write_bytes(b"not valid json")
        self.observed = [deepcopy(TOP), deepcopy(BOTTOM)]
        self.keep = {"X9": "uid-01", "K3": "uid-1"}
        self.write_board()

    def write_board(self, body=None, *, header="p-b", first="", last=""):
        body = rows() if body is None else body
        self.board.write_bytes((first+doc("PCB", header)+"".join(body)+last).encode("utf-8-sig"))
        return self.fingerprint()

    def fingerprint(self):
        return project.digest(project.snapshot(self.root))

    def export(self, fingerprint, *, poses=None, uids=None, sealed=True):
        parts = {ref: dict(props={"Designator": ref, "Unique ID": uid},
                           pinInfoMap={"1": {"number": "1", "net": "synthetic-net"}})
                 for ref, uid in (self.keep if uids is None else uids).items()}
        side = dict(projectId="fixture", version="2.0.0", components=parts)
        result = dict(ok=True, value=dict(sch=side, pcb=side, poses=self.observed if poses is None else poses))
        if sealed:
            result["forgepcb"] = nets.seal(result, fingerprint, "synthetic")
        return json.dumps(result).encode()

    def read(self, *, expected=KEEP_ENTRY, observations=KEEP_ENTRY):
        fp = self.fingerprint() if expected is KEEP_ENTRY else expected
        return native_poses.read_poses(self.root, fingerprint=fp, observations=(
            self.export(fp) if observations is KEEP_ENTRY else observations))

    def test_same_xy_opposite_faces_no_display_conversion_and_reordering(self):
        expected = [BOTTOM, TOP]
        before = project.snapshot(self.root)
        p = self.read()
        self.assertEqual(p, expected)
        self.assertEqual(project.snapshot(self.root), before)
        self.write_board(rows()[::-1])
        self.observed.reverse()
        self.assertEqual(self.read(), expected)

    def test_saved_values_are_returned_and_consume_existing_readback(self):
        self.observed[0].update(x=125.0007, angle=-90)
        self.observed[1].update(y=-40.5004, angle=630)
        p = self.read()
        self.assertEqual(p, [BOTTOM, TOP])
        report = mechanical.readback(p, {"K3": [125, -40.5, 270], "X9": [125, -40.5, 270]},
                                     {"K3": [3.175, -1.0287, 270]}, sides=dict(
                                         coordinates={"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
                                         native_layers={"T": 1, "B": 2},
                                         items=[dict(ref="X9", object_id="uid-01", layer="T", locked=False),
                                                dict(ref="K3", object_id="uid-1", layer="B", locked=True)]))
        self.assertEqual(report, dict(status="PASS", parts=2, locked=1))

    def test_legacy_no_observed_uid_needs_saved_and_netlist_identity(self):
        p = [{k: v for k, v in r.items() if k != "object_id"} for r in self.observed]
        fp = self.write_board(rows(bottom={"attrs": {}}) + [attribute("board-b", "Unique ID", "uid-1")])
        self.assertEqual(self.read(expected=fp, observations=self.export(fp, poses=p)), [BOTTOM, TOP])
        with self.assertRaises(ValueError):
            self.read(expected=fp, observations=self.export(fp, poses=p, uids={"K3": "uid-1", "X9": "wrong"}))
        fp = self.write_board(rows(bottom={"attrs": {}}))
        with self.assertRaisesRegex(ValueError, "Unique ID"):
            self.read(expected=fp, observations=self.export(fp, poses=p))

    def test_explicit_uid_may_not_be_guessed_or_replaced(self):
        fp = self.fingerprint()
        for uid in ("K3", "uid-01", "UID-1", "uid-1 ", None):
            candidate = [TOP, BOTTOM | dict(object_id=uid)]
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                self.read(observations=self.export(fp, poses=candidate))
        self.write_board(rows(top={"attrs": {"Unique ID": "uid-1"}},
                              bottom={"attrs": {"Unique ID": "uid-01"}}))
        with self.assertRaisesRegex(ValueError, "网表"):
            self.read()

    def test_reject_wrong_surface_mirror_rotation_or_lock(self):
        fp = self.fingerprint()
        for change in (dict(layer=1), dict(layer=3), dict(layer=2.0), dict(layer="2"),
                       dict(angle=90), dict(angle=270.001), dict(angle=True), dict(angle="270"),
                       dict(x=375), dict(y=40.5), dict(x=125.0011), dict(locked=False), dict(locked=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read(observations=self.export(fp, poses=[TOP, BOTTOM | change]))
        for change in (dict(mirror=True), dict(isMirror=True), dict(x=375), dict(angle=90),
                       dict(locked=False), dict(layerId=1), dict(layerId=True)):
            fp = self.write_board(rows(bottom=change))
            with self.subTest(saved=change), self.assertRaises(ValueError):
                self.read(expected=fp)

    def test_lexical_coordinate_still_must_respect_exact_tolerance(self):
        fp = self.fingerprint()
        data = self.export(fp, poses=[TOP | dict(x=125.001), BOTTOM])
        self.assertIn(b'"x": 125.001,', data)
        self.assertEqual(self.read(observations=data), [BOTTOM, TOP])
        # float 解码与原有封套的值相同，但坐标原字面值超过了容差。
        outside = data.replace(b'"x": 125.001,', b'"x": 125.0010000000000001,')
        self.assertEqual(nets.decode(outside), nets.decode(data))
        with self.assertRaisesRegex(ValueError, "位姿"):
            self.read(observations=outside)

    def test_copper_layer_roles_and_stack_order_must_be_proven(self):
        for bad in (
            rows()[2:], rows()[:4]+rows()[5:],
            rows()+[record("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=-1), 2)],
            rows()+[record("LAYER", ["LAYER", 1], dict(layerType="BOTTOM", use=True), 2)],
            rows()+[record("LAYER", ["LAYER", 16], dict(layerType="PLANE", use=True), 2)],
            rows()+[record("LAYER", ["LAYER", 2], dict(layerId=True, layerType="BOTTOM", use=True), 2)],
        ):
            self.write_board(bad)
            with self.subTest(board=bad), self.assertRaises(ValueError):
                self.read()

    def test_conflicts_between_persisted_uid_ref_and_attributes(self):
        for bad in (
            rows()+[attribute("board-b", "Unique ID", "UID-1")],
            rows()+[attribute("board-b", "Designator", "K3", locator="other")],
            rows()+[attribute("ghost", "Designator", "Y1")],
            rows(bottom={"attrs": {"Unique ID": "uid-1", "Designator": "Y9"}}),
            rows(bottom={"attrs": {"Unique ID": "uid-01"}}),
            rows()+[attribute("board-b", "Designator", "X9", ticket=2)],
        ):
            self.write_board(bad)
            with self.subTest(board=bad), self.assertRaises(ValueError):
                self.read()
        self.write_board(rows()+[attribute("board-b", "Unique ID", "uid-1")])
        self.assertEqual(self.read(), [BOTTOM, TOP])

    def test_native_tickets_and_library_documents_do_not_drive_binding(self):
        base = rows()
        old = record("COMPONENT", "board-b", dict(x=400, attrs={"Unique ID": "obsolete"}), ticket=0)
        library = "".join(libraries())
        self.write_board(base+[old], last=library)
        self.assertEqual(self.read(), [BOTTOM, TOP])
        for bad in (base+[base[7]], base+[record("COMPONENT", "board-b", None, 2)], base+[library+doc("PCB", "else")],
                    base+[record("COMPONENT", "board-b", {}, 2, pend=True)]):
            self.write_board(bad)
            with self.subTest(board=bad), self.assertRaises(ValueError):
                self.read()

    def test_only_component_deletion_splits_identity_even_if_external_tickets_are_higher(self):
        base = rows()
        body = dict(x=125, y=-40.5, angle=270, layerId=2, locked=True, attrs={})
        base[7] = record("COMPONENT", "board-b", body, ticket=10)
        # Tickets are ordered per record key, not between a parent and another key.
        old_identity = attribute("board-b", "Unique ID", "uid-1", ticket=900)
        continued = record("COMPONENT", "board-b", body, ticket=30)
        deletion = record("COMPONENT", "board-b", None, ticket=20)
        live = base + [old_identity, continued]
        self.write_board(live)
        self.assertEqual(self.read(), [BOTTOM, TOP])
        for order in (live + [deletion], (live + [deletion])[::-1]):
            fp = self.write_board(order)
            raw = self.board.read_bytes()
            with self.assertRaisesRegex(ValueError, "器件断代|当前代"):
                self.read(expected=fp, observations=self.export(fp))
            self.assertEqual(self.board.read_bytes(), raw)
            self.assertEqual(self.fingerprint(), fp)

    def test_replaced_same_ref_and_pose_needs_current_embedded_identity(self):
        # 同位同面同位号，唯独新器件的稳定身份不同。外置旧位号明确删除，
        # 当前 COMPONENT 本身保存身份；顶面另一个器件的外置位号继续有效。
        base = rows() + [record("COMPONENT", "board-b", None, ticket=20),
                         record("ATTR", "board-b:Designator", None, ticket=2)]
        pose = dict(x=125, y=-40.5, angle=270, layerId=2, locked=True)
        bound = dict(Designator="K3", **{"Unique ID": "uid-current", "Footprint": "new-footprint"})
        export_rows = [TOP, BOTTOM | {"object_id": "uid-current"}]
        these_uids = {"X9": "uid-01", "K3": "uid-current"}
        current = record("COMPONENT", "board-b", pose | dict(attrs=bound), ticket=30)
        for data in (base+[current], (base+[current])[::-1]):
            fp = self.write_board(data, first="".join(libraries()))
            raw = self.board.read_bytes()
            self.assertEqual(self.read(expected=fp, observations=self.export(
                fp, poses=export_rows, uids=these_uids)), [export_rows[1], TOP])
            # 同版重封的旧观察，与保存的新代明确不符。
            with self.assertRaisesRegex(ValueError, "稳定身份"):
                self.read(expected=fp, observations=self.export(fp))
            self.assertEqual(self.board.read_bytes(), raw)
        for missing in ("Unique ID", "Designator"):
            partial = {key: val for key, val in bound.items() if key != missing}
            fp = self.write_board(base+[record("COMPONENT", "board-b", pose | dict(attrs=partial), ticket=30)])
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, missing):
                self.read(expected=fp, observations=self.export(fp, poses=export_rows, uids=these_uids))

    def test_replacement_at_new_raw_key_accepts_independently_scoped_external_attrs(self):
        base = rows() + [record("COMPONENT", "board-b", None, ticket=400),
                         record("ATTR", "board-b:Designator", None, ticket=300)]
        new_owner = "board-new"
        body = dict(x=125, y=-40.5, angle=270, layerId=2, locked=True, attrs={})
        # 外置字段实际指向新且未复用的原生对象；其数值票据无需跨键递增。
        added = [record("COMPONENT", new_owner, body, ticket=1),
                 attribute(new_owner, "Unique ID", "uid-current", ticket=1),
                 attribute(new_owner, "Designator", "K3", ticket=2)]
        fp = self.write_board((base+added)[::-1])
        obs = [TOP, BOTTOM | {"object_id": "uid-current"}]
        self.assertEqual(self.read(expected=fp, observations=self.export(
            fp, poses=obs, uids={"X9": "uid-01", "K3": "uid-current"})), [obs[1], TOP])

    def test_unbound_external_fields_duplicate_boundary_and_type_conflict_stay_blocked(self):
        base = rows() + [record("COMPONENT", "board-b", None, ticket=20),
                         record("ATTR", "board-b:Designator", None, ticket=2)]
        body = dict(x=125, y=-40.5, angle=270, layerId=2, locked=True,
                    attrs=dict(Designator="K3", **{"Unique ID": "uid-current", "Footprint": "new"}))
        current = record("COMPONENT", "board-b", body, ticket=30)
        stale = (attribute("board-b", "Designator", "K3", ticket=900),
                 attribute("board-b", "Unique ID", "uid-current", ticket=901),
                 attribute("board-b", "Footprint", "new", ticket=902),
                 attribute("board-b", "Footprint", "obsolete", ticket=903),
                 attribute("board-b", "Device", "new-device", ticket=904, locator="fresh-attr-key"))
        obs = [TOP, BOTTOM | {"object_id": "uid-current"}]
        expected_uids = {"X9": "uid-01", "K3": "uid-current"}
        for extra in stale:
            fp = self.write_board(base+[extra, current])
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "没有当前代归属证据"):
                self.read(expected=fp, observations=self.export(fp, poses=obs, uids=expected_uids))
        for extra, pattern in (
            (record("COMPONENT", "board-b", None, ticket=20), "票据重复或冲突"),
            (record("COMPONENT", "board-b", body, ticket=20), "票据重复或冲突"),
            (record("META", "board-b", None, ticket=18), "跨图元类型复用"),
        ):
            fp = self.write_board(([current]+base+[extra])[::-1])
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, pattern):
                self.read(expected=fp, observations=self.export(fp, poses=obs, uids=expected_uids))

    def test_pose_does_not_attest_a_replaced_components_external_pad_mapping(self):
        base = rows() + [record("COMPONENT", "board-b", None, ticket=20),
                         record("ATTR", "board-b:Designator", None, ticket=2)]
        body = dict(x=125, y=-40.5, angle=270, layerId=2, locked=True,
                    attrs={"Designator": "K3", "Unique ID": "uid-current"})
        current = record("COMPONENT", "board-b", body, ticket=30)
        pad = record("PAD_NET", ["PAD_NET", "board-b", "01", "e6"], {"padNet": "N"}, ticket=80)
        fp = self.write_board(base+[current, pad])
        obs = [TOP, BOTTOM | {"object_id": "uid-current"}]
        self.assertEqual(self.read(expected=fp, observations=self.export(
            fp, poses=obs, uids={"X9": "uid-01", "K3": "uid-current"})), [obs[1], TOP])
        with self.assertRaisesRegex(ValueError, "外置 PAD_NET 没有当前代归属证据"):
            native_poses._records(self.board.read_bytes(), "p-b")

    def test_library_first_pcb_first_and_split_order_read_same_saved_pose(self):
        symbol, footprint, device = libraries()
        library = symbol+footprint+device
        fingerprints = []
        for first, last in ((library, ""), ("", library), (symbol, footprint+device)):
            fp = self.write_board(first=first, last=last)
            original = self.board.read_bytes()
            self.assertEqual(self.read(expected=fp), [BOTTOM, TOP])
            self.assertEqual(self.board.read_bytes(), original)
            self.assertEqual(self.fingerprint(), fp)
            fingerprints.append(fp)
        self.assertEqual(len(set(fingerprints)), len(fingerprints))

    def test_symbol_display_is_locatable_but_not_pcb_pose_evidence(self):
        # 4.1.128 保存形态的最小模型，不拷贝真实标题、标识或绘图内容。
        symbol, footprint, device = libraries()
        table = record("TABLE", "local-table", dict(partId="local-part", startX=1, startY=2,
                       rowSizes=[10], colSizes=[10], tableCell={}), ticket=2)
        placeholder = record("ELE_PLACEHOLDER", "placeholder1", dict(dataType="TABLE", max=4), ticket=3)
        library = symbol+table+placeholder+footprint+device
        fingerprints = []
        for first, last, expected_line in ((library, "", 4), ("", library, 15)):
            fp = self.write_board(first=first, last=last)
            raw = self.board.read_bytes()
            saved = native_poses._read_saved(raw, "p-b")
            shape, source = saved.symbol_display
            self.assertEqual((shape.document, shape.key, shape.kind, shape.body["startX"]),
                             ("symbol", "local-table", "TABLE", 1))
            self.assertEqual((source.document, source.key, source.kind, source.ticket, source.line, source.body),
                             ("symbol", "placeholder1", "ELE_PLACEHOLDER", 3, expected_line,
                              {"dataType": "TABLE", "max": 4}))
            self.assertNotIn("TABLE", saved.project(poses=True))
            self.assertNotIn("ELE_PLACEHOLDER", native_poses._records(raw, "p-b"))
            self.assertEqual(self.read(expected=fp), [BOTTOM, TOP])
            self.assertEqual(self.board.read_bytes(), raw)
            fingerprints.append(fp)
        self.assertNotEqual(*fingerprints)

    def test_symbols_do_not_smuggle_unsupported_bindings_or_delete_state(self):
        symbol, footprint, device = libraries()
        clean = dict(dataType="ATTR", max=3)
        def marker(key="placeholder1", body=clean, **head):
            return record("ELE_PLACEHOLDER", key, body, ticket=2, **head)
        invalid = (
            marker(key="board-b"),
            marker(body=clean | {"x": 300}),
            marker(body=clean | {"dataType": "PAD_NET"}),
            marker(body=clean | {"max": True}),
            marker(body=clean | {"max": -1}),
            marker(body=None),
            marker(revoke=True),
            marker()+marker(body=clean | {"max": 4}),
            record("TABLE", "other", {"layerId": 2, "netName": "N"}, ticket=4),
            record("POSE_OVERRIDE", "other", {"x": 100}, ticket=4),
            record("COMPONENT", "other", {"x": 100}, ticket=4),
        )
        for bad in invalid:
            for prefix in (True, False):
                library = symbol+bad+footprint+device
                self.write_board(first=library if prefix else "", last="" if prefix else library)
                with self.subTest(before=prefix, raw=bad), self.assertRaisesRegex(ValueError, "PCB 第 [0-9]+ 行"):
                    self.read()

    def test_real_board_non_pose_records_remain_available_for_their_own_action(self):
        first = "".join(libraries())
        connected = record("PAD_NET", ["PAD_NET", "board-b", "01", "e6"], dict(padNet="N"))
        copper = record("FILL", "not-a-pose", dict(layerId=2, netName="N"))
        pose_change = record("POSE_OVERRIDE", "new-directive", dict(target="board-b", x=50))
        self.write_board(rows()+[connected, copper], first=first)
        raw = self.board.read_bytes()
        saved = native_poses._read_saved(raw, "p-b")
        self.assertNotIn("PAD_NET", saved.project(poses=True))
        self.assertEqual(len(native_poses._records(raw, "p-b")["PAD_NET"]), 1)
        self.assertEqual(native_poses._records(raw, "p-b")["FILL"]["not-a-pose"]["layerId"], 2)
        self.assertEqual(self.read(), [BOTTOM, TOP])
        self.write_board(rows()+[connected, copper, pose_change], first=first)
        with self.assertRaisesRegex(ValueError, "未核验图元或指令"):
            self.read()

    def test_footprint_net_metadata_stays_local_to_its_document(self):
        symbol, footprint, device = libraries()
        meta = dict(netType=None, specialColor=None, retLine=True, differentialName=None,
                    isPositiveNet=False, equalLengthGroupName=None)
        local = record("NET", ["NET", ""], meta, ticket=2)
        named = record("NET", ["NET", "one"], meta | {"retLine": False}, ticket=3)
        board_net = record("NET", ["NET", "one"], meta | {"specialColor": "#0000aa"})
        lib = symbol+footprint+local+named+device
        for prefix, suffix in ((lib, ""), ("", lib)):
            self.write_board(rows()+[board_net], first=prefix, last=suffix)
            raw = self.board.read_bytes()
            saved = native_poses._read_saved(raw, "p-b")
            self.assertEqual(len(saved.footprint_nets), 2)
            self.assertTrue(all(r.document == "footprint" and r.line > 0 for r in saved.footprint_nets))
            self.assertEqual(len(saved.project(poses=False)["NET"]), 1)
            self.assertEqual(self.read(), [BOTTOM, TOP])

    def test_footprint_net_cannot_supply_binding_or_unknown_directives(self):
        symbol, footprint, device = libraries()
        local = dict(retLine=True, isPositiveNet=False)
        for wrong in (
            record("NET", ["NET", "one"], local | {"componentId": "board-b"}),
            record("NET", ["NET", "one"], local | {"primitiveId": "e6", "net": "GND"}),
            record("NET", ["NET", "one"], local | {"padNet": "GND"}),
            record("NET", ["NET", "one"], local | {"differentialName": "pair-from-outside"}),
            record("NET", ["NET", "one"], local | {"retLine": 1}),
            record("NET", ["NET", "one"], local | {"specialColor": 1}),
            record("NET", ["PAD_NET", "board-b", "01", "e6"], local),
            record("FOOTPRINT_NET", ["NET", "one"], local),
            record("NET", ["NET", "one"], None),
        ):
            self.write_board(first=symbol+footprint+wrong+device)
            # FOOTPRINT_NET is a PCB action only and invalid inside a template.
            with self.subTest(record=wrong), self.assertRaises(ValueError):
                self.read()
        self.write_board(first=symbol+record("NET", ["NET", ""], local)+footprint+device)
        with self.assertRaises(ValueError):
            self.read()
        self.write_board(first=symbol+footprint+device+record("NET", ["NET", ""], local))
        with self.assertRaises(ValueError):
            self.read()

    def test_layers_admit_proven_non_copper_stack_without_an_extra_copper_role(self):
        base = rows()
        # Distances are not material claims. zIndex independently orders the saved stack.
        top = record("LAYER_PHYS", ["LAYER_PHYS", 1], dict(zIndex=10), 2)
        bottom = record("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=20), 2)
        def layer(layer_id, role, z, use=True):
            return [record("LAYER", ["LAYER", layer_id], dict(layerType=role, use=use), 2),
                    record("LAYER_PHYS", ["LAYER_PHYS", layer_id], dict(zIndex=z), 2)]
        top_silk = layer(3, "TOP_SILK", -2)
        top_mask = layer(5, "TOP_SOLDER_MASK", 1)
        bottom_paste = layer(8, "BOT_PASTE_MASK", 40)
        core = layer(361, "SUBSTRATE", 15, False)
        valid = base+[top, bottom]+top_silk+top_mask+bottom_paste+core
        self.write_board(valid[::-1], first="".join(libraries()))
        self.assertEqual(self.read(), [BOTTOM, TOP])
        for extra in (
            layer(3, "SIGNAL", -2),
            layer(3, "TOP_SILK", 12),
            layer(9, "TOP_SILK", 4),
            layer(8, "BOT_PASTE_MASK", 19),
            layer(361, "SUBSTRATE", 35, False),
            layer(361, "SUBSTRATE", 10, False),
            layer(16, "SIGNAL", 13),
            layer(16, "TOP_SILK", 4, False),
            layer(17, "PLANE", 13, False),
            [record("LAYER_PHYS", ["LAYER_PHYS", 3], dict(zIndex=-2))],
        ):
            self.write_board(base+[top, bottom]+extra, first="".join(libraries()))
            with self.subTest(rows=extra), self.assertRaises(ValueError):
                self.read()

    def test_library_order_cannot_hide_conflicting_identity_or_replace_board_data(self):
        library = "".join(libraries())
        conflict = attribute("board-b", "Unique ID", "another-id")
        self.write_board(rows()+[conflict], first=library)
        with self.assertRaisesRegex(ValueError, "Unique ID 缺失或冲突"):
            self.read()
        # 保存板的 Designator 漏录；库里同名局部记录不能补回独立板证据。
        self.write_board(rows()[:8]+rows()[9:], first=library + doc("FOOTPRINT", "other")
                         + attribute("board-b", "Designator", "K3"))
        with self.assertRaisesRegex(ValueError, "Designator 缺失或冲突"):
            self.read()
        self.write_board(first=library, last=doc("PCB", "p-b"))
        with self.assertRaisesRegex(ValueError, "重复 PCB 文档头"):
            self.read()

    def test_library_errors_reject_on_either_side_and_orphan_record_rejects(self):
        symbol, footprint, device = libraries()
        failures = (
            (doc("EVOLVED_DOC", "unknown")+record("META", "x", {}), "不支持其他嵌入文档"),
            (symbol+symbol, "UUID 重复"),
            (footprint+doc("DEVICE", "footprint")+record("META", "x", {}), "UUID 重复"),
            (doc("SYMBOL", "p-b")+record("PART", "e0", {}), "UUID 重复"),
            (doc("DEVICE", "empty"), "嵌入库文档不完整"),
            (symbol+record("PART", "board-b", {"name": "collision"}), "票据重复或冲突"),
            (symbol+record("PIN", "board-b", {}, ticket=2), "记录 ID 冲突"),
            (device+record("META", "pending", {}, pend=True), "协同编辑"),
            (device+record("PAD_NET", "unscoped", {}), "不支持的记录"),
            (symbol+record("LINE", "broken", {}).replace("{}|", "[]|"), "JSON 对象"),
        )
        for raw, error in failures:
            for first, last in ((raw, ""), ("", raw)):
                self.write_board(first=first, last=last)
                with self.subTest(error=error, before=bool(first)), self.assertRaisesRegex(ValueError, error):
                    self.read()
        self.write_board(first=record("META", "orphan", {})+footprint)
        with self.assertRaisesRegex(ValueError, "缺少所属文档头"):
            self.read()

    def test_missing_or_duplicate_coverage_rejected_in_both_sources(self):
        fp = self.fingerprint()
        for poses in ([], [TOP], [TOP, TOP], [TOP, BOTTOM, BOTTOM | dict(ref="extra")]):
            with self.subTest(poses=poses), self.assertRaises(ValueError):
                self.read(observations=self.export(fp, poses=poses))
        self.write_board(rows()+[record("COMPONENT", "extra", dict(x=0, y=0, angle=0, locked=False,
                                                                  layerId=1, attrs={"Unique ID": "extra"})),
                                 attribute("extra", "Designator", "extra")])
        with self.assertRaises(ValueError):
            self.read()

    def test_valid_renumber_and_reused_ref_across_revisions(self):
        original = self.fingerprint()
        stale = self.export(original)
        self.keep = {"NEW": "uid-01", "K3": "replacement"}
        self.observed[:] = [TOP | dict(ref="NEW"), BOTTOM | dict(object_id="replacement")]
        updated = self.write_board(rows(bottom={"attrs": {"Unique ID": "replacement"}})
                                   + [attribute("board-a", "Designator", "NEW", ticket=2)])
        self.assertEqual({r["ref"]: r["object_id"] for r in self.read()}, self.keep)
        with self.assertRaisesRegex(ValueError, "非同版"):
            self.read(expected=updated, observations=stale)
        # 回放旧版指纹，即使其导出和位姿完整，也不能验证新版工程。
        with self.assertRaisesRegex(ValueError, "独立预期"):
            self.read(expected=original, observations=stale)

    def test_stale_same_pose_or_unsealed_and_tampered_export(self):
        old = self.fingerprint()
        stale = self.export(old)
        new = self.write_board(rows()+[record("CANVAS", "CANVAS", dict(unit="mil"), 2)])
        self.assertEqual(self.read(), [BOTTOM, TOP])
        with self.assertRaisesRegex(ValueError, "非同版"):
            self.read(expected=new, observations=stale)
        for payload in (self.export(new, sealed=False), self.observed):
            with self.assertRaises(ValueError):
                self.read(expected=new, observations=payload)
        tampered = json.loads(self.export(new))
        tampered["value"]["poses"][0]["x"] += 1
        with self.assertRaisesRegex(ValueError, "摘要"):
            self.read(expected=new, observations=json.dumps(tampered).encode())

    def test_wrong_old_pose_cannot_pass_even_with_resealed_fingerprint(self):
        old = self.fingerprint()
        data = json.loads(self.export(old))
        new = self.write_board(rows(bottom={"x": 125.5}))
        data["forgepcb"] = nets.seal(data, new, "synthetic")
        with self.assertRaisesRegex(ValueError, "位姿"):
            self.read(expected=new, observations=json.dumps(data).encode())

    def test_before_after_fingerprints_and_bytes_used_are_checked(self):
        fp = self.write_board(first="".join(libraries()))
        exported, raw = self.export(fp), self.board.read_bytes()
        actual_decode = native_poses.nets.decode

        def changed(content):
            result = actual_decode(content)
            self.board.write_bytes(raw.replace(b'"simple"', b'"drifted"'))
            return result

        with patch.object(native_poses.nets, "decode", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "期间"):
                self.read(expected=fp, observations=exported)
        self.board.write_bytes(raw)
        real_read = Path.read_bytes
        reads = []

        def transient(path):
            if path == self.board:
                reads.append(path)
                if len(reads) == 2:
                    return raw+b"\n"
            return real_read(path)

        with patch.object(Path, "read_bytes", transient):
            with self.assertRaisesRegex(ValueError, "读取位姿时"):
                self.read(expected=fp, observations=exported)
        self.assertEqual(self.fingerprint(), fp)

    def test_matching_uuid_cannot_merge_facts_from_two_pcb_documents(self):
        # 每段自己不齐套；拼接后会假装是具有全覆盖的 PCB。
        saved = rows()
        self.write_board(saved[:6], last=doc("PCB", "p-b")+"".join(saved[6:]))
        with self.assertRaisesRegex(ValueError, "重复 PCB 文档头"):
            self.read()
        self.write_board(saved, last=doc("PCB", "p-b"))
        with self.assertRaisesRegex(ValueError, "重复 PCB 文档头"):
            self.read()

    def test_sole_pcb_and_native_header_binding(self):
        self.write_board(header="wrong-board")
        with self.assertRaisesRegex(ValueError, "文档身份"):
            self.read()
        self.write_board()
        (self.root/"second.epcb2").write_bytes(self.board.read_bytes())
        with self.assertRaises(ValueError):
            self.read()
