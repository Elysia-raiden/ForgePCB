"""DEVICE write preflight, through the real emitter and immediate/deferred builder."""
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import builder, emit, fabrication, project

if __package__:
    from . import test_build_join as fixture
    from .test_emit_plan import fragment
    from .test_ground_pour import NODE, observe_ground_command
else:
    import test_build_join as fixture
    from test_emit_plan import fragment
    from test_ground_pour import NODE, observe_ground_command


def snapshot(path):
    return {p.relative_to(path).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in path.rglob("*") if p.is_file()}


def raw_docs(path):
    docs = []
    for row in path.read_bytes().splitlines(keepends=True):
        header = json.loads(row.partition(b"||")[0])
        if header["type"] == "DOCHEAD":
            docs.append([])
        docs[-1].append(row)
    return docs


def read_row(raw, *, parse_float=float):
    header, _, body = raw.rstrip(b"\r\n").removesuffix(b"|").partition(b"||")
    return json.loads(header, parse_float=parse_float), json.loads(body, parse_float=parse_float)


def row(h, b):
    return (json.dumps(h, ensure_ascii=True, separators=(",", ":")).replace("|", r"\u007c") + "||"
            + json.dumps(b, ensure_ascii=True, separators=(",", ":")) + "|\n").encode()


def mutate(path, uuid, *, changes=None, token=None, extra=None, reverse=False, rename=None):
    docs = raw_docs(path)
    doc, = (d for d in docs if read_row(d[0])[1].get("uuid") == uuid)
    top, body = read_row(doc[0])
    meta_h, meta = read_row(doc[1])
    if changes is not None:
        changes(top, body, meta_h, meta)
    if rename is not None:
        body["uuid"] = rename
        main, = (d for d in docs if read_row(d[0])[1]["docType"] in ("SCH_PAGE", "PCB"))
        for i, raw in enumerate(main):
            h, b = read_row(raw)
            if h["type"] == "ATTR" and b.get("key") == "Device" and b.get("value") == uuid:
                b["value"] = rename
                main[i] = row(h, b)
    doc[:] = [row(top, body), row(meta_h, meta)]
    if token is not None:
        # Raw number spellings deliberately enter the real native reader, not
        # json.dumps(float(...)) or a fixture derived from the gate.
        doc[1] = doc[1].replace(b'"RAW-NUMBER"', token, 1)
    if extra is not None:
        extra(doc)
    if reverse:
        docs.reverse()
    path.write_bytes(b"".join(raw for d in docs for raw in d))


def part_attrs(path, ref, update=None):
    """Edit/read the attached raw COMPONENT and Device ATTR."""
    docs = raw_docs(path)
    main, = (d for d in docs if read_row(d[0])[1]["docType"] in ("SCH_PAGE", "PCB"))
    rows = [read_row(raw) for raw in main]
    parent, = (b["parentId"] for h,b in rows if h["type"] == "ATTR" and b.get("key") == "Designator"
               and b.get("value") == ref)
    which, = (i for i,(h,_) in enumerate(rows) if h["type"] == "COMPONENT" and h["id"] == parent)
    device, = (i for i,(h,b) in enumerate(rows) if h["type"] == "ATTR" and b.get("parentId") == parent
               and b.get("key") == "Device")
    native, outer = rows[which][1]["attrs"], rows[device][1]
    if update is not None:
        update(native, outer)
        main[which], main[device] = row(*rows[which]), row(*rows[device])
        path.write_bytes(b"".join(raw for d in docs for raw in d))
    return native, outer["value"]


DISPLAY = "中 English\n||\u0085\u2028\u2029"


def describe(uuid, name="unverified display", source=""):
    return json.dumps(dict(uuid=uuid, name=name, source=source), ensure_ascii=True)


def companion(path, addon):
    """An independent inline library document, never a bound producer."""
    path.write_bytes(path.read_bytes() + row({"type": "DOCHEAD"},
                     {"docType": "DEVICE", "uuid": "unbound-companion"}) +
                     row({"type": "META", "id": "META", "ticket": 1},
                         {"attributes": {"preserved": [{"parentDevice": addon}]},
                          "title": "decorative"}))


def encoded_reference(identity):
    # Both key and UUID value actually carry escapes *inside* the encoded object.
    first = r"\u%04x" % ord(identity[0])
    tail = json.dumps(identity[1:])[1:]
    return r'{"data":[[{"\u0075uid":"' + first + tail + '}]],"notes":"' + identity + ' in notes"}'


def extension(h, d, mh, m):
    h["stamp"] = {"Value": "not managed", "rank": [True, 1, "x"]}
    d["extension"] = {"uuid": "opaque-identifier", "ticket": 17}
    mh["metaExtension"] = {"name": "child", "Value": "untouched"}
    m["extension"] = {"depth": [{"k": "nested\u2028separator", "id": "kept"}]}
    m["attributes"]["Custom"] = {"sequence": ["x", "x", "y"], "number": "RAW-NUMBER"}


class DeviceMaterializeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root/"raw"
        self.sch = self.stage/"schematic"/"a.esch2"
        self.pcb = self.stage/"layout"/"b.epcb2"
        self.dest = self.root/"actual"
        self.plan = emit.Plan((emit.Page("logic", (emit.Binding("X9", "uid-x", "channel-x"),)),),
                              {}, None, None)
        self.circuit = {"parts": {"X9": {"value": "Reviewed name"}}}
        self.reset()

    def reset(self):
        fragment(self.sch, ["X9"])
        fragment(self.pcb, ["X9"])

    def rejected(self, reason):
        before = snapshot(self.stage)
        with patch.object(emit.shutil, "copytree", wraps=emit.shutil.copytree) as copy:
            with self.assertRaisesRegex(ValueError, reason) as caught:
                emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)
        copy.assert_not_called()
        self.assertNotIn("sensitive-raw-value", str(caught.exception))
        self.assertFalse(self.dest.exists())
        self.assertEqual(snapshot(self.stage), before)

    def test_distinct_uuid_local_stamps_and_managed_strings_only_are_normalized(self):
        def side(client, time, reverse=False):
            def update(h, d, mh, m):
                extension(h, d, mh, m)
                h.update(id=d["uuid"], ticket=time)
                mh.update(id="local-" + client, ticket=time+1)
                d.update(client=client, updateTime=time, version=str(time), ticket=time,
                         firstTicket=time, editVersion="editor-" + client)
                mh["trace"] = "a||b"
                m.update(title=client)
                m["attributes"].update(Value="raw-"+client, Name="generator-"+client)
                if reverse:
                    m["attributes"] = dict(reversed(tuple(m["attributes"].items())))
                    d["extension"] = dict(reversed(tuple(d["extension"].items())))
            return update

        mutate(self.sch, "a-X9-0", changes=side("schematic-writer", 101), token=b"0.125", reverse=True)
        mutate(self.pcb, "b-X9-0", changes=side("pcb-writer", 222, True), token=b"1.25e-1")
        # Not referenced by any actual component; not part of this comparison.
        self.pcb.write_bytes(self.pcb.read_bytes() + row({"type": "DOCHEAD"},
                             {"docType": "DEVICE", "uuid": "unbound"}) +
                             row({"type": "OTHER"}, {"independent": "not a paired DEVICE"}))
        before = snapshot(self.stage)
        paths = emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)
        self.assertEqual(snapshot(self.stage), before)
        self.assertEqual(paths, [self.dest/"schematic/a.esch2", self.dest/"layout/b.epcb2"])
        for path, local, time, token in zip(paths, ("schematic-writer", "pcb-writer"), (101, 222),
                                            (b"0.125", b"1.25e-1"), strict=True):
            docs = raw_docs(path)
            dev, = (d for d in docs if read_row(d[0])[1].get("uuid") == "a-X9-0")
            h, d = read_row(dev[0])
            mh, m = read_row(dev[1], parse_float=Decimal)
            self.assertEqual((h["id"], h["ticket"], mh["id"], mh["ticket"]),
                             ("a-X9-0", time, "local-"+local, time+1))
            self.assertEqual((d["client"], d["updateTime"], d["version"]), (local, time, str(time)))
            self.assertEqual(h["stamp"], {"Value": "not managed", "rank": [True, 1, "x"]})
            self.assertEqual(d["extension"], {"uuid": "opaque-identifier", "ticket": 17})
            self.assertEqual(mh["metaExtension"], {"name": "child", "Value": "untouched"})
            self.assertEqual(mh["trace"], "a||b")
            self.assertEqual(dev[1].count(b"||"), 1)
            self.assertEqual(m["extension"], {"depth": [{"k": "nested\u2028separator", "id": "kept"}]})
            self.assertEqual(m["attributes"]["Custom"], {"sequence": ["x", "x", "y"], "number": Decimal("0.125")})
            self.assertIn(token, dev[1])
            self.assertEqual([m["title"], m["attributes"]["Name"], m["attributes"]["Value"]],
                             ["Reviewed name"] * 3)
            main, = [doc for doc in docs if read_row(doc[0])[1]["docType"] in ("PCB", "SCH_PAGE")]
            _, instance = next(read_row(r) for r in main if read_row(r)[0]["type"] == "COMPONENT")
            self.assertEqual(json.loads(instance["attrs"]["DeviceName"]),
                             {"uuid": "a-X9-0", "name": "Reviewed name", "source": ""})
            domain = "PCB" if path.suffix == ".epcb2" else "SCH_PAGE"
            self.assertTrue(emit.sections(path, domain, saved=True))
        self.assertEqual(read_row(raw_docs(paths[1])[-1][1])[1], {"independent": "not a paired DEVICE"})

    def test_both_directions_and_all_record_zones(self):
        for i, (reason, change) in enumerate((
            ("DOCHEAD 行头", lambda h,d,mh,m: h.update(extra="sensitive-raw-value")),
            ("DOCHEAD 主体", lambda h,d,mh,m: d.update(origin={"uuid": "sensitive-raw-value"})),
            ("DOCHEAD 主体", lambda h,d,mh,m: d.update(version="sensitive-raw-value")),
            ("META 行头", lambda h,d,mh,m: mh.update(extra="sensitive-raw-value")),
            ("META 主体", lambda h,d,mh,m: m.update(extra={"Name": "sensitive-raw-value"})),
            ("META.attributes", lambda h,d,mh,m: m["attributes"].update(extra="sensitive-raw-value")),
            ("受管名称/值", lambda h,d,mh,m: m["attributes"].update(Value={"sensitive-raw-value": 1})),
            ("写入端元数据", lambda h,d,mh,m: d.update(updateTime=True)),
            ("不支持协同", lambda h,d,mh,m: mh.update(revoke=False)),
        )):
            for path, uuid in ((self.pcb, "b-X9-0"), (self.sch, "a-X9-0")):
                with self.subTest(i=i, side=path.suffix):
                    self.reset()
                    mutate(path, uuid, changes=change)
                    self.rejected(reason)

    def test_records_cannot_be_removed_or_reordered_away(self):
        for modify in (lambda d: d.append(row({"type": "UNSUPPORTED", "id": "x", "ticket": 91}, {})),
                       lambda d: d.insert(1, row({"type": "UNSUPPORTED", "id": "x", "ticket": 91}, {})),
                       lambda d: d.append(d[1]), lambda d: d.pop(1)):
            for path, uuid in ((self.pcb, "b-X9-0"), (self.sch, "a-X9-0")):
                with self.subTest(modify=modify, path=path):
                    self.reset()
                    mutate(path, uuid, extra=modify)
                    self.rejected("唯一的 META")
        self.reset()
        for path, uuid in ((self.pcb, "b-X9-0"), (self.sch, "a-X9-0")):
            mutate(path, uuid, extra=lambda d: d.append(row({"type": "UNKNOWN"}, {})))
        self.rejected("唯一的 META")

    def test_typed_exact_nested_numbers_and_array_order(self):
        def raw(_h, _d, _mh, meta):
            meta["attributes"]["ext"] = {"within": ["RAW-NUMBER"]}

        for left, right, failure in (
            (b"true", b"1", "两侧不一致"), (b"1", b"1.0", "两侧不一致"),
            (b"-0", b"0", "两侧不一致"), (b"-0", b"-0.0", "两侧不一致"),
            (b"9007199254740992", b"9007199254740993", "两侧不一致"),
            (b"0.1250000000000000000000000001", b"0.1250000000000000000000000002", "两侧不一致"),
            (b"0.1250000000000000000000000001", b"0.1250000000000000000000000001", "不能无损"),
            (b"9007199254740993", b"9007199254740993", "不能无损"),
            (b'["x","x","y"]', b'["x","y","x"]', "两侧不一致"),
            (b'["x","x","y"]', b'["x","y"]', "两侧不一致"),
            (b'{"nested":"safe"}', b'{"nested":"sensitive-raw-value"}', "两侧不一致"),
            (b'{"n":null}', b'{}', "两侧不一致"),
            (b'{"n":0,"\\u006e":1}', b'{"n":0}', "JSON 键重复|唯一有效的 JSON"),
        ):
            with self.subTest(left=left, right=right):
                self.reset()
                mutate(self.sch, "a-X9-0", changes=raw, token=left)
                mutate(self.pcb, "b-X9-0", changes=raw, token=right)
                self.rejected("META.attributes.*" + failure if "JSON" not in failure else failure)

    def test_uuid_collisions_and_opaque_old_identity(self):
        self.pcb.write_bytes(self.pcb.read_bytes() + row({"type": "DOCHEAD"},
                             {"docType": "DEVICE", "uuid": "a-X9-0"}) +
                             row({"type": "META"}, {"attributes": {}}))
        self.rejected("原生文档 UUID 冲突")
        self.reset()
        for path, uuid in ((self.pcb, "b-X9-0"), (self.sch, "a-X9-0")):
            mutate(path, uuid, changes=lambda h,d,mh,m: m.update(opaque={"source": "b-X9-0|external"}))
        self.rejected("归属不明")
        self.reset()
        self.reset_extra_page()
        self.rejected("原生文档 UUID 冲突")

    def test_uuid_permutation_uses_final_owners_not_transient_collisions(self):
        sch2 = self.stage/"schematic/z.esch2"
        fragment(sch2, ["Q2"])
        fragment(self.pcb, ["X9", "Q2"])
        self.plan = emit.Plan((*self.plan.pages,
                               emit.Page("other", (emit.Binding("Q2", "uid-z", "channel-z"),))),
                              {}, None, None)
        self.circuit["parts"]["Q2"] = {"value": "second"}
        mutate(self.sch, "a-X9-0", rename="b-Q2-1")
        mutate(sch2, "z-Q2-0", rename="b-X9-0")
        before = snapshot(self.stage)
        _, _, pcb = emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)
        self.assertEqual(snapshot(self.stage), before)
        main = next(d for d in emit.sections(pcb, "PCB", saved=True) if d[0][1]["docType"] == "PCB")
        by_ref = {a["Designator"]["value"]: a["Device"]["value"]
                  for a in emit.properties(main).values() if "Designator" in a}
        self.assertEqual(by_ref, {"X9": "b-Q2-1", "Q2": "b-X9-0"})
        self.dest = self.root/"cross-unknown"
        for path, uuid in ((self.sch, "b-Q2-1"), (self.pcb, "b-X9-0")):
            mutate(path, uuid, changes=lambda h,d,mh,m: m.update(extension={"link": "b-Q2-1"}))
        self.rejected("归属不明")

    def test_each_original_binding_synchronizes_all_three_forms(self):
        for path, original in ((self.sch, "a-X9-0"), (self.pcb, "b-X9-0")):
            part_attrs(path, "X9", lambda n,a: n.update(
                Device=original, DeviceName=describe(original, source="source:" + DISPLAY)))
        before = snapshot(self.stage)
        paths, landings = emit.materialize_with_pages(self.stage, self.dest, self.circuit, plan=self.plan)
        for path in paths:
            native, outer = part_attrs(path, "X9")
            self.assertEqual((outer, native["Device"]), ("a-X9-0", "a-X9-0"))
            self.assertEqual(json.loads(native["DeviceName"]),
                             {"uuid": "a-X9-0", "name": "Reviewed name", "source": "source:" + DISPLAY})
        emit.verify_pages(self.dest, landings)
        self.assertEqual(snapshot(self.stage), before)

    def test_plain_display_equal_to_another_uuid_is_not_a_claim(self):
        part_attrs(self.sch, "X9", lambda n,a: n.update(DeviceName="b-X9-0"))
        part_attrs(self.pcb, "X9", lambda n,a: n.update(DeviceName="[0603] " + DISPLAY))
        for path in emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan):
            native, outer = part_attrs(path, "X9")
            self.assertNotIn("Device", native)
            self.assertEqual((outer, json.loads(native["DeviceName"])),
                             ("a-X9-0", {"uuid": "a-X9-0", "name": "Reviewed name", "source": ""}))

    def test_original_forms_cannot_disagree_or_hide_ambiguous_data(self):
        for path, local in ((self.sch, "a-X9-0"), (self.pcb, "b-X9-0")):
            for key, bad, reason in (
                ("Device", "sensitive-raw-value", r"attrs\.Device 与本侧"),
                ("Device", False, r"attrs\.Device 与本侧"),
                ("Device", None, r"attrs\.Device 与本侧"),
                ("DeviceName", describe("sensitive-raw-value"), r"DeviceName\.uuid"),
                ("DeviceName", '{"uuid":"sensitive-raw-value","\\u0075uid":"'+local+'"}', "键重复"),
                ("DeviceName", '{"uuid":"'+local+'","extra":{"source":"sensitive-raw-value"}}', "未知字段"),
                ("DeviceName", '{"uuid":"'+local+'","source":{"link":"sensitive-raw-value"}}', "未知字段"),
                ("DeviceName", {"uuid": local}, "形态无效"),
                ("DeviceName", "[{}]", "未知字段"),
            ):
                with self.subTest(path=path, key=key, reason=reason):
                    self.reset()
                    part_attrs(path, "X9", lambda n,a: n.update({key: bad}))
                    self.rejected(reason)

    def test_unpaired_nested_alias_rejected_but_unrelated_device_retained(self):
        companion(self.pcb, {"unrelated-key": ["b-X9-0"]})
        self.rejected("未配对 DEVICE.*旧 UUID")
        self.reset()
        companion(self.pcb, {"unrelated-key": ["unbound-companion", "b-X9-00"]})
        before = snapshot(self.stage)
        _, board = emit.materialize(self.stage, self.dest, self.circuit, plan=self.plan)
        self.assertEqual(snapshot(self.stage), before)
        record, = [d for d in raw_docs(board) if read_row(d[0])[1].get("uuid") == "unbound-companion"]
        self.assertEqual(read_row(record[1])[1]["attributes"]["preserved"],
                         [{"parentDevice": {"unrelated-key": ["unbound-companion", "b-X9-00"]}}])

    def test_encoded_reference_requires_exact_decoded_identity_not_display_text(self):
        dangling = encoded_reference("b-X9-0")
        similar = encoded_reference("b-X9-01")
        self.assertEqual(json.loads(dangling)["data"][0][0], {"uuid": "b-X9-0"})

        def attach(encoded):
            def apply(h,d,mh,m):
                m["attributes"]["embedded-extension"] = {"native": [encoded, similar],
                    "notes": ["description includes b-X9-0", "b-X9-0-suffix", "prefix|b-X9-0"]}
            return apply

        for path, uuid in ((self.sch, "a-X9-0"), (self.pcb, "b-X9-0")):
            mutate(path, uuid, changes=attach(dangling))
        self.rejected("META.attributes.*归属不明")
        self.reset()
        companion(self.pcb, [[dangling]])
        self.rejected("未配对 DEVICE.*归属不明")
        self.reset()
        for path, uuid in ((self.sch, "a-X9-0"), (self.pcb, "b-X9-0")):
            mutate(path, uuid, changes=attach(similar))
        companion(self.pcb, [[similar, "description includes b-X9-0"]])
        before = snapshot(self.stage)
        paths, landings = emit.materialize_with_pages(self.stage, self.dest, self.circuit, plan=self.plan)
        emit.verify_pages(self.dest, landings)
        self.assertEqual(snapshot(self.stage), before)
        for path in paths:
            dev, = (d for d in raw_docs(path) if read_row(d[0])[1].get("uuid") == "a-X9-0")
            kept = read_row(dev[1])[1]["attributes"]["embedded-extension"]
            self.assertEqual(kept["native"], [similar, similar])
            self.assertEqual(kept["notes"],
                             ["description includes b-X9-0", "b-X9-0-suffix", "prefix|b-X9-0"])

    def test_saved_device_content_keeps_framing_and_legal_lexical_normalization(self):
        values = ["ASCII", "中文", "ordinary\nline", "a||b", "\u0085", "\u2028", "\u2029"]
        def ext(h,d,mh,m):
            h["samples"] = values
            m["nested"] = {"values": values, "number": "RAW-NUMBER"}

        mutate(self.sch, "a-X9-0", changes=ext, token=b"0.125")
        mutate(self.pcb, "b-X9-0", changes=ext, token=b"1.25e-1")
        paths, landings = emit.materialize_with_pages(self.stage, self.dest, self.circuit, plan=self.plan)
        emit.verify_pages(self.dest, landings)
        pcb = paths[-1]
        dev = next(d for d in raw_docs(pcb) if read_row(d[0])[1]["docType"] == "DEVICE")
        self.assertEqual(read_row(dev[0])[0]["samples"], values)
        self.assertEqual(read_row(dev[1], parse_float=Decimal)[1]["nested"],
                         {"values": values, "number": Decimal("0.125")})
        def normalize(h,d,mh,m):
            d.update(client="other-writer", updateTime=321, version="321")
            m["nested"] = {"number": "RAW-NUMBER", "values": values}
        mutate(pcb, "a-X9-0", changes=normalize, token=b"0.1250", reverse=True)
        emit.verify_pages(self.dest, landings)
        mutate(pcb, "a-X9-0", changes=normalize, token=b"0.125000000000000000000001")
        with self.assertRaisesRegex(ValueError, r"同 UUID 的 DEVICE 内容"):
            emit.verify_pages(self.dest, landings)

    def test_saved_valid_uuid_permutation_can_never_hide_wrong_owner(self):
        sch2 = self.stage/"schematic/z.esch2"
        fragment(sch2, ["Q2"])
        fragment(self.pcb, ["X9", "Q2"])
        mutate(self.sch, "a-X9-0", rename="b-Q2-1")
        mutate(sch2, "z-Q2-0", rename="b-X9-0")
        plan = emit.Plan((*self.plan.pages, emit.Page("other", (emit.Binding("Q2", "uid-z", "channel-z"),))),
                         {}, None, None)
        self.circuit["parts"]["Q2"] = {"value": "second"}
        for ref in ("X9", "Q2"):
            part_attrs(self.pcb, ref, lambda n,a: n.update(Device=a["value"]))
        paths, landings = emit.materialize_with_pages(self.stage, self.dest, self.circuit, plan=plan)
        emit.verify_pages(self.dest, landings)
        pcb = paths[-1]
        self.assertEqual(part_attrs(pcb, "X9")[0]["Device"], "b-Q2-1")
        self.assertEqual(part_attrs(pcb, "Q2")[0]["Device"], "b-X9-0")
        part_attrs(pcb, "X9", lambda n,a: n.pop("Device"))
        with self.assertRaisesRegex(ValueError, r"缺少原有 COMPONENT.attrs.Device"):
            emit.verify_pages(self.dest, landings)
        # The library UUID set is exact, but all representations now point
        # to the other already existing owner's DEVICE.
        part_attrs(pcb, "X9", lambda n,a: (n.update(Device="b-X9-0",
                   DeviceName=describe("b-X9-0", "Reviewed name")), a.update(value="b-X9-0")))
        self.assertEqual({read_row(d[0])[1]["uuid"] for d in raw_docs(pcb)
                          if read_row(d[0])[1]["docType"] == "DEVICE"}, {"b-X9-0", "b-Q2-1"})
        with self.assertRaisesRegex(ValueError, r"交付外置 ATTR.Device 未指向"):
            emit.verify_pages(self.dest, landings)

    def reset_extra_page(self):
        sch2 = self.stage/"schematic/z.esch2"
        fragment(sch2, ["Q2"])
        mutate(sch2, "z-Q2-0", rename="a-X9-0")
        fragment(self.pcb, ["X9", "Q2"])
        self.plan = emit.Plan((*self.plan.pages,
                               emit.Page("other", (emit.Binding("Q2", "uid-z", "channel-z"),))),
                              {}, None, None)
        self.circuit["parts"]["Q2"] = {"value": "same"}


class DeviceBuilderTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def _edges(self, customize, *, node=False):
        case = self.case
        original = case.generator
        materialize = emit.materialize_with_pages
        effects = {"native": [], "source": [], "copy": [], "node": []}
        components = {
            uid: {"props": {"Unique ID": uid, "Designator": case.ref[uid]},
                  "pinInfoMap": {pin: {"number": pin, "net": net} for pin, net in pins.items()}}
            for uid, pins in zip(fixture.UIDS, fixture.PINS, strict=True)
        }
        faces = [(case.ref[uid], pose[3]) for uid, pose in zip(fixture.UIDS, fixture.SAVED, strict=True)]

        def generator(cmd):
            if "--file" in cmd:
                effects["native"].append(cmd[cmd.index("--file")+1])
                if node:
                    result = observe_ground_command(cmd, nativeRows=components, faces=faces, fills="one")
                    self.assertEqual(result["value"], {"fills": 1})
                    effects["node"].extend(name for name, _ in result["calls"])
            result = original(cmd)
            if "--report" in cmd:
                customize(Path(cmd[cmd.index("--report")+1]).parent/"raw")
            return result

        def read_and_copy(src, dest, *args, **kwargs):
            before = snapshot(src)
            if not before:
                self.fail("must test original native generator files")
            try:
                return materialize(src, dest, *args, **kwargs)
            finally:
                effects["source"].append((before, snapshot(src)))
                effects["copy"].append(dest.exists())
        return effects, generator, read_and_copy

    def test_both_paths_refuse_before_copy_create_save_and_export(self):
        for deferred in (False, True):
            for mode, reason in (("pcb.record", "唯一的 META"),
                                 ("pcb.attr", "META.attributes"),
                                 ("pcb.header", "DOCHEAD 行头"),
                                 ("pcb.duplicate", "唯一的 META"),
                                 ("sch.record", "唯一的 META")):
                with self.subTest(deferred=deferred, mode=mode):
                    case = self.case
                    case.set_case()
                    kept = case.out/"existing-notes.txt"
                    kept.write_bytes(b"keep")
                    out = snapshot(case.out)

                    def customize(stage):
                        name = "s-a.esch2" if mode.startswith("sch.") else "b.epcb2"
                        options = {}
                        if mode.endswith(".record"):
                            options["extra"] = lambda d: d.append(
                                row({"type": "OTHER", "id": "ext", "ticket": 9000}, {"private": "secret"}))
                        elif mode.endswith(".attr"):
                            options["changes"] = lambda h,d,mh,m: m["attributes"].update(OnlyPCB="secret")
                        elif mode.endswith(".header"):
                            options["changes"] = lambda h,d,mh,m: h.update(supplement={"private": "secret"})
                        else:
                            options["extra"] = lambda d: d.append(d[1])
                        mutate(stage/name, "device:uid-b", **options)

                    effects, generator, copy = self._edges(customize)
                    with (patch.object(case, "generator", side_effect=generator),
                          patch.object(case, "client", wraps=case.client) as reopen,
                          patch.object(emit, "materialize_with_pages", side_effect=copy),
                          self.assertRaisesRegex(ValueError, f"DEVICE 保全 UNKNOWN.*{reason}") as raised):
                        case.run_join(escape=None, defer_ground=deferred)
                    self.assertNotIn("secret", str(raised.exception))
                    reopen.assert_not_called()
                    self.assertEqual((effects["native"], effects["node"], effects["copy"]), ([], [], [False]))
                    self.assertEqual(len(effects["source"]), 1)
                    self.assertEqual(*effects["source"][0])
                    self.assertEqual(snapshot(case.out), out)
                    self.assertEqual(sorted(p.name for p in case.out.iterdir()), [kept.name])

    @unittest.skipUnless(NODE, "需要 Node.js 验证实际覆铜创建/保存")
    def test_normalized_multisheet_delivery_and_original_owners_through_both_modes(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case = self.case
                case.set_case(rename=deferred, library_first=True, exact_reopen=True)

                def adjust(writer):
                    def change(h, d, mh, m):
                        d.update(client=writer, updateTime=456 if writer == "PCB" else 123)
                        m.update(title="generated "+writer, tags=["electrical"], images=[])
                        m["attributes"].update(Name="raw "+writer, Value="raw:"+writer,
                                               Supplier="unmodified", extra={"list": ["01", "1"], "n": 0.125})
                    return change

                def customize(stage):
                    mutate(stage/"s-a.esch2", "device:uid-b", changes=adjust("SCH"),
                           rename="sch-library-uid-b", reverse=True)
                    mutate(stage/"b.epcb2", "device:uid-b", changes=adjust("PCB"))

                effects, generator, copy = self._edges(customize, node=True)
                with (patch.object(case, "generator", side_effect=generator),
                      patch.object(emit, "materialize_with_pages", side_effect=copy)):
                    result = case.run_join(escape=None, defer_ground=deferred)
                    # The pending case has the actual saved candidate, not a final contract.
                    if deferred:
                        self.assertIsInstance(result, builder.PendingGroundBuild)
                        self.assertFalse(case.final.exists())
                        frozen = project.snapshot(case.out/"project")
                        metrology, evidence = case.late_ground("actual-fill")
                        result = result.complete(metrology=metrology, ground_evidence=evidence)
                        self.assertEqual(project.snapshot(case.out/"project"), frozen)
                self.assertEqual(result["ground_audit"]["physical"]["status"], "PASS")
                self.assertEqual(effects["copy"], [True])
                self.assertEqual(len(effects["native"]), 1)
                self.assertEqual([n for n in effects["node"] if n in ("create", "save")], ["create", "save"])
                self.assertEqual(len(effects["source"]), 1)
                self.assertEqual(*effects["source"][0])
                self.assertTrue(case.final.is_file())
                for name, client in (("s-a.esch2", "SCH"), ("b.epcb2", "PCB")):
                    dev, = (d for d in raw_docs(case.out/"project"/name)
                            if read_row(d[0])[1].get("uuid") == "sch-library-uid-b")
                    self.assertEqual(read_row(dev[0])[1]["client"], client)
                    stored = read_row(dev[1], parse_float=Decimal)[1]
                    self.assertEqual(stored["attributes"]["extra"], {"list": ["01", "1"], "n": Decimal("0.125")})
                    self.assertEqual(stored["attributes"]["Supplier"], "unmodified")
                    self.assertEqual(stored["title"], "equal")
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

    def test_both_modes_refuse_original_identity_and_unpaired_conflicts_before_effects(self):
        for deferred in (False, True):
            for mode, reason in (("inline", r"attrs\.Device 与本侧"),
                                 ("structure", r"DeviceName\.uuid 与本侧"),
                                 ("duplicate", "键重复"),
                                 ("extra", "未知字段"),
                                 ("unpaired", "未配对 DEVICE.*旧 UUID"),
                                 ("encoded", "META.attributes.*归属不明"),
                                 ("encoded-unpaired", "未配对 DEVICE.*旧 UUID")):
                with self.subTest(deferred=deferred, mode=mode):
                    case = self.case
                    case.set_case()
                    kept = case.out/"existing-notes.txt"
                    kept.write_bytes(b"keep")
                    ref = case.ref["uid-b"]

                    def customize(stage):
                        board = stage/"b.epcb2"
                        if mode == "inline":
                            part_attrs(board, ref, lambda n,a: n.update(Device="device:uid-1"))
                        elif mode == "structure":
                            part_attrs(board, ref, lambda n,a: n.update(DeviceName=describe("device:uid-1")))
                        elif mode == "duplicate":
                            part_attrs(board, ref, lambda n,a: n.update(DeviceName=
                                '{"uuid":"device:uid-1","uuid":"device:uid-b"}'))
                        elif mode == "extra":
                            part_attrs(board, ref, lambda n,a: n.update(DeviceName=
                                '{"uuid":"device:uid-b","extra":{"unreviewed":"sensitive-raw-value"}}'))
                        else:
                            sch = stage/"s-a.esch2"
                            if mode == "encoded":
                                def same_extension(h,d,mh,m):
                                    m["attributes"]["nested"] = [encoded_reference("device:uid-b"),
                                                                 encoded_reference("device:uid-b-longer")]
                                mutate(board, "device:uid-b", changes=same_extension)
                                mutate(sch, "device:uid-b", changes=same_extension, rename="sch-uid-b")
                            else:
                                alias = encoded_reference("device:uid-b") if mode == "encoded-unpaired" else (
                                    {"container": "device:uid-b"})
                                companion(board, [alias])
                                mutate(sch, "device:uid-b", rename="sch-uid-b")

                    effects, generator, copy = self._edges(customize)
                    with (patch.object(case, "generator", side_effect=generator),
                          patch.object(case, "client", wraps=case.client) as reopen,
                          patch.object(emit, "materialize_with_pages", side_effect=copy),
                          self.assertRaisesRegex(ValueError, f"DEVICE 保全 UNKNOWN.*{reason}") as caught):
                        case.run_join(escape=None, defer_ground=deferred)
                    reopen.assert_not_called()
                    self.assertNotIn("sensitive-raw-value", str(caught.exception))
                    self.assertEqual((effects["native"], effects["copy"]), ([], [False]))
                    self.assertEqual(len(effects["source"]), 1)
                    self.assertEqual(*effects["source"][0])
                    self.assertEqual(list(case.out.iterdir()), [kept])
                    self.assertEqual(kept.read_bytes(), b"keep")

    @unittest.skipUnless(NODE, "需要 Node.js 执行真实覆铜脚本")
    def test_actual_builder_both_modes_sync_three_forms_and_saved_owner(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case = self.case
                case.set_case(rename=deferred, exact_reopen=True)
                ref = case.ref["uid-b"]

                def customize(stage):
                    sch = stage/"s-a.esch2"
                    mutate(sch, "device:uid-b", rename="sch-owned-uid-b")
                    part_attrs(sch, ref, lambda n,a: n.update(Device=a["value"], DeviceName="old display"))
                    part_attrs(stage/"b.epcb2", ref, lambda n,a: n.update(
                        Device=a["value"], DeviceName=describe(a["value"], source=DISPLAY)))
                    companion(stage/"b.epcb2", "device:uid-b-longer")

                effects, generator, copy = self._edges(customize, node=True)
                with (patch.object(case, "generator", side_effect=generator),
                      patch.object(emit, "materialize_with_pages", side_effect=copy)):
                    result = case.run_join(escape=None, defer_ground=deferred)
                    if deferred:
                        self.assertIsInstance(result, builder.PendingGroundBuild)
                        self.assertFalse(case.final.exists())
                        frozen = project.snapshot(case.out/"project")
                        pinned, evidence = case.late_ground("actual-fill")
                        result = result.complete(metrology=pinned, ground_evidence=evidence)
                        self.assertEqual(project.snapshot(case.out/"project"), frozen)
                self.assertTrue(case.final.is_file())
                self.assertEqual(result["ground_audit"]["physical"]["status"], "PASS")
                self.assertEqual(effects["copy"], [True])
                self.assertEqual(len(effects["source"]), 1)
                self.assertEqual(*effects["source"][0])
                self.assertEqual([n for n in effects["node"] if n in ("create", "save")], ["create", "save"])
                for filename, source in (("s-a.esch2", ""), ("b.epcb2", DISPLAY)):
                    actual = case.out/"project"/filename
                    native, outer = part_attrs(actual, ref)
                    self.assertEqual((outer, native["Device"]), ("sch-owned-uid-b", "sch-owned-uid-b"))
                    self.assertEqual(json.loads(native["DeviceName"]),
                                     {"uuid": "sch-owned-uid-b", "name": "equal", "source": source})
                    self.assertEqual(len([d for d in raw_docs(actual)
                                          if read_row(d[0])[1].get("uuid") == outer]), 1)
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

    def test_saved_copy_owning_mismatch_cannot_become_pending_or_publish(self):
        for deferred in (False, True):
            for remove in (False, True):
                with self.subTest(deferred=deferred, remove=remove):
                    case = self.case
                    case.set_case(exact_reopen=True)
                    ref = case.ref["uid-b"]

                    def customize(stage):
                        mutate(stage/"s-a.esch2", "device:uid-b", rename="sch-owned-uid-b")
                        part_attrs(stage/"b.epcb2", ref, lambda n,a: n.update(Device=a["value"]))

                    def after_pour(path):
                        self.assertEqual(part_attrs(path, ref)[0]["Device"], "sch-owned-uid-b")
                        if remove:
                            part_attrs(path, ref, lambda n,a: n.pop("Device"))
                        else:
                            part_attrs(path, ref, lambda n,a: n.update(Device="device:uid-1"))

                    case.after_pour = after_pour
                    effects, generator, copy = self._edges(customize)
                    with (patch.object(case, "generator", side_effect=generator),
                          patch.object(emit, "materialize_with_pages", side_effect=copy),
                          self.assertRaisesRegex(ValueError, "交付缺少原有" if remove else
                                                 "交付 COMPONENT.attrs.Device 未指向")):
                        case.run_join(escape=None, defer_ground=deferred)
                    self.assertEqual(effects["copy"], [True])
                    self.assertEqual(len(effects["native"]), 1)
                    self.assertEqual(*effects["source"][0])
                    self.assertTrue((case.out/"project"/"b.epcb2").is_file())
                    self.assertFalse(case.final.exists())
                    self.assertFalse((case.out/"assembly-bom.tsv").exists())


    def test_same_uuid_saved_library_substitution_cannot_deliver(self):
        for deferred in (False, True):
            for mode in ("symbol", "opaque"):
                with self.subTest(deferred=deferred, mode=mode):
                    case = self.case
                    case.set_case(exact_reopen=True)

                    def add_sample(h,d,mh,m):
                        m["extension"] = {"nested": [True, "original"]}

                    def customize(stage):
                        for name in ("s-a.esch2", "b.epcb2"):
                            mutate(stage/name, "device:uid-b", changes=add_sample)

                    def after_pour(path):
                        def edit(h,d,mh,m):
                            if mode == "symbol":
                                m["attributes"]["Symbol"] = "sensitive-raw-value"
                            else:
                                m["extension"]["nested"][1] = "sensitive-raw-value"
                        mutate(path, "device:uid-b", changes=edit)

                    case.after_pour = after_pour
                    effects, generator, copy = self._edges(customize)
                    with (patch.object(case, "generator", side_effect=generator),
                          patch.object(emit, "materialize_with_pages", side_effect=copy),
                          self.assertRaisesRegex(ValueError, r"同 UUID 的 DEVICE 内容") as caught):
                        case.run_join(escape=None, defer_ground=deferred)
                    self.assertNotIn("sensitive-raw-value", str(caught.exception))
                    self.assertEqual(effects["copy"], [True])
                    self.assertEqual(len(effects["native"]), 1)
                    self.assertEqual(*effects["source"][0])
                    self.assertFalse(case.final.exists())


if __name__ == "__main__":
    unittest.main()
