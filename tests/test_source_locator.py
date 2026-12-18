"""直接串接生产 adapters.read + CompositeJLC + source_locator + original_index。"""
from codecs import BOM_UTF16_BE, BOM_UTF16_LE, BOM_UTF8
from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import adapters, original_index, source_locator
from forgepcb.jlc_adapter import Binding, CompositeJLC, GEOMETRY, LOGICAL, artifact

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


PROJECT = "授权 工程"
REVISION = "页-版本"
BOARD_LABEL = r"C:\证据 甲:末端\同名.eda"
SHEET_LABEL = r"D:\证据 乙:末端\同名.eda"
IDS = ("entry-key", "board-key", "sheet-key")


def j(value):
    return json.dumps(value, ensure_ascii=False)


def record(kind, uid, body, ticket=1, end="\r\n"):
    head = {"type": kind}
    if uid is not None:
        head.update(id=j(uid) if type(uid) is list else uid, ticket=ticket)
    return f"{j(head)}||{j(body)}|{end}"


def head(kind, uuid, *, end="\r\n"):
    return record("DOCHEAD", None, dict(docType=kind, uuid=uuid, client="本地"), end=end)


def pcb(extra="", *, with_library=True):
    library = (head("DEVICE", "库-唯一")
               + record("META", "META", dict(title="XYZ 甲", attributes={"Value":"0Ω"}), end="\r"))
    body = head("PCB","板-1")
    body += record("LAYER", ["LAYER",1], dict(use=True,layerType="TOP"))
    body += record("LAYER", ["LAYER",2], dict(use=True,layerType="BOTTOM"), end="\n")
    body += record("LAYER", ["LAYER",11], dict(use=True,layerType="OUTLINE"))
    body += record("LAYER_PHYS", ["LAYER_PHYS",1], dict(zIndex=0))
    body += record("LAYER_PHYS", ["LAYER_PHYS",2], dict(zIndex=1))
    body += record("POLY","板框",dict(layerId=11,path=["R",0,40,100,40,0,0],
                                     polyType="BOARD_OUTLINE"))
    body += record("COMPONENT","板对象",dict(x=4,y=-5,angle=0,layerId=1,attrs={"Unique ID":"UID-1"}))
    return (library if with_library else "") + body + extra


def sheets():
    return head("SCH_PAGE","页-1") + record("META","META",{"title":"页 信息"}, end="")


def encode(text, encoding):
    if encoding == "le":
        return BOM_UTF16_LE + text.encode("utf-16-le")
    if encoding == "be":
        return BOM_UTF16_BE + text.encode("utf-16-be")
    if encoding == "bom":
        return BOM_UTF8 + text.encode("utf-8")
    return text.encode("utf-8")


def setup(*, board_text=None, board_label=BOARD_LABEL, sheet_label=SHEET_LABEL, encoding="utf-8",
          board_bytes=None, revision=REVISION, drop_sheet=False):
    board_text = pcb() if board_text is None else board_text
    primary = j(dict(format="folder", profile=dict(pcbs={"板-1":{}}, sheets={"页-1":{}})))
    expected = (artifact(primary.encode(), location="入口: 工程.eprj3"),
                artifact(encode(board_text, encoding) if board_bytes is None else board_bytes, location=board_label),
                artifact(sheets().encode(), location=sheet_label))
    supplied = expected[:-1] if drop_sheet else expected
    pinned = tuple((f.location, f.sha256) for f in expected)
    binding = Binding(PROJECT,revision,"4.1.128",pinned,adapters.Frame((0,0),(1,0),(0,1),"front"))
    observation = adapters.read(CompositeJLC(binding,supplied[1:]),supplied[0],GEOMETRY,
                                project_id=PROJECT,revision=revision)
    # 模拟独立清单固定预期工件；实际观测使用的原件已由 Binding 校验。
    entries = tuple(source_locator.Entry(f.location,
                      original_index.OriginalBinding(PROJECT,revision,key,f.sha256))
                    for f,key in zip(expected,IDS,strict=True))
    manifest = source_locator.Manifest(PROJECT,revision,entries)
    grants = {e.binding.artifact_id:original_index.OriginalGrant(e.binding,1,100,20,16_000,True)
              for e in entries}
    return observation,manifest,grants,expected


def logical_labels(board_label, sheet_label, *, bad_inventory=False, omit_pin=False,
                   move=False, sheet_extra="", composite_original=False, second=None):
    # A pre-pinned static logical observation from original native PAD_NET,
    # with truly separate inventory. Source labels are virtual literals.
    entry, board, *pages = native.files(move=move)
    sheet = pages.pop()
    board_text, sheet_text = board.text(), sheet.text() + sheet_extra
    inventory_parts = [native.PIN_RECORD]
    if omit_pin:
        absent = native.row("PAD_NET", ["PAD_NET", native.PCB_ID, "1", "e8"], dict(padNet="$3"), 14)
        assert absent in board_text
        board_text = board_text.replace(absent, "")
    if second is not None:
        second_pcb, second_sch, second_uid = "raw-board-2", "raw-schematic-2", "stable-2"
        inventory_parts.append(dict(native_id=second_uid, package="PKG-8", pins=["01", "1"]))
        board_text += native.row("COMPONENT", second_pcb, dict(attrs={"Unique ID":second_uid}), 81)
        sheet_text += native.row("COMPONENT", second_sch, dict(x=17, y=22), 82)
        sheet_text += native.attr(second_sch, "Unique ID", second_uid, 83)
        for parent, target in ((second_pcb, "board"), (second_sch, "schematic")):
            attrs = native.attr(parent, "Designator", "U02", 84) + native.attr(parent, "Footprint", "PKG-8", 85)
            if target == "board":
                board_text += attrs
            else:
                sheet_text += attrs
        board_text += native.row("PAD_NET", ["PAD_NET", second_pcb, "01", "pad-01"], dict(padNet="$3"), 87)
        if second == "complete":
            board_text += native.row("PAD_NET", ["PAD_NET", second_pcb, "1", "pad-1"], dict(padNet="$3"), 88)
    if composite_original:
        board_text += sheet_text
    board = artifact(BOM_UTF16_BE + board_text.encode("utf-16-be"), location=board_label)
    sheet = artifact(sheet_text.encode(), location=sheet_label)
    raw = (entry, board, sheet, *pages)
    inventory = replace(native.expected_pins("wrong" if bad_inventory else "r1", components=inventory_parts),
                        location="inventory")
    obs = native.observe(raw, LOGICAL, pins=inventory)
    original = (*raw, inventory)
    entries = tuple(source_locator.Entry(f.location,
                    original_index.OriginalBinding(native.PROJECT, "r1", key, f.sha256))
                    for f, key in zip(original, (*IDS, *(f"page-{i}" for i in range(len(pages))), "inventory-key"),
                                      strict=True))
    manifest = source_locator.Manifest(native.PROJECT, "r1", entries)
    grants = {e.binding.artifact_id: original_index.OriginalGrant(e.binding, 1, 100, 20, 16_000, True)
              for e in entries}
    return obs, manifest, grants, original


def one(obs, key, *, visit="records"):
    return next(r for r in getattr(obs,visit) if r.native_id==key)


def lookup(items, first, **kwargs):
    obs,manifest,grants,_ = items
    return source_locator.locate(obs,first,**(dict(manifest=manifest,grants=grants)|kwargs))


class SourceLocatorTests(unittest.TestCase):
    def assert_gap(self, result, reason):
        self.assertEqual(result, original_index.OriginalResult(gap=reason))
        self.assertIsNone(result.content)
        self.assertIsNone(result.location)

    def test_utf16_both_orders_and_bom_preserve_exact_inclusive_rows_on_real_producer(self):
        native = pcb()
        for encoding in ("utf-8","bom","le","be"):
            with self.subTest(encoding=encoding):
                items = setup(board_text=native,encoding=encoding)
                obs,meta,_,pinned = items
                self.assertEqual(obs.status,"READ")
                # 用原生库 META 的 Opaque 与实际板器件的 RecordSource 建区间。
                first, = [r for r in obs.opaque if r.kind=="DEVICE/META"]
                last = one(obs,"板对象")
                returned = lookup(items,first,last=last,include_bytes=True)
                no_bytes = lookup(items,first,last=last)
                self.assertIsNone(no_bytes.content)
                self.assertEqual(no_bytes.location,returned.location)
                expected = encode("".join(native.splitlines(keepends=True)[1:]),encoding)
                bom = {"utf-8": b"", "bom": BOM_UTF8, "le": BOM_UTF16_LE, "be": BOM_UTF16_BE}[encoding]
                content = expected[len(bom):]
                self.assertEqual(returned.content,content)
                site = returned.location
                self.assertEqual((site.first_line,site.last_line),(2,len(native.splitlines())))
                self.assertEqual(site.offset,len(encode(native.splitlines(keepends=True)[0],encoding)))
                self.assertEqual(site.length,len(content))
                self.assertEqual(site.fragment_sha256,sha256(content).hexdigest())
                self.assertEqual(site.binding,meta.entries[1].binding)
                self.assertEqual(obs.related,pinned[1:])
                self.assertEqual(site.binding.sha256,pinned[1].sha256)
                self.assertEqual(pinned[1].raw[site.offset:site.offset+site.length],content)
                self.assertNotIn("XYZ",repr(returned))  # OriginalResult 不展示内容本身。

    def test_same_basename_on_different_artifacts_never_matches_by_name_order_or_content(self):
        items = setup()
        obs, _, _, _ = items
        board = one(obs,"板对象")
        sch = one(obs,"META")
        self.assertTrue(sch.locator.startswith(SHEET_LABEL))
        self.assertTrue(board.locator.startswith(BOARD_LABEL))
        one_result = lookup(items,board,include_bytes=True)
        two_result = lookup(items,sch,include_bytes=True)
        self.assertEqual(one_result.location.binding.artifact_id,"board-key")
        self.assertEqual(two_result.location.binding.artifact_id,"sheet-key")
        self.assertEqual(two_result.content,record("META","META",{"title":"页 信息"},end="").encode())
        self.assertNotEqual(one_result.location.binding.sha256,two_result.location.binding.sha256)
        self.assert_gap(lookup(items,board,last=sch),"cross_artifact_range")
        self.assert_gap(lookup(items,board,last=one(obs,"板框")),"invalid_range")
        self.assert_gap(lookup(items,replace(board,locator="同名.eda:2")),"unobserved_locator")

    def test_ambiguous_full_label_and_same_label_different_artifacts_fail_before_index(self):
        base = "云:板 空格"
        # 文档行 2 locator 恰好也是另一个工件的完整标签。
        items = setup(board_label=base,sheet_label=base+":2",board_text=pcb(with_library=False))
        obs, manifest, grants, _ = items
        self.assertEqual(obs.status,"READ")
        source = next(r for r in obs.records if r.locator==base+":2")
        with patch.object(original_index,"locate_original",side_effect=AssertionError("no lookup")):
            self.assert_gap(lookup(items,source),"ambiguous_locator")
            alt = source_locator.Entry(base,replace(manifest.entries[1].binding,artifact_id="另一同标签",
                                                    sha256="a"*64))
            second = replace(manifest,entries=(*manifest.entries,alt))
            source = one(obs,"板对象")
            self.assert_gap(lookup(items,source,manifest=second,grants={"board-key":grants["board-key"]}),
                            "ambiguous_locator")
        with self.assertRaises(ValueError):
            replace(manifest,entries=(*manifest.entries,manifest.entries[1]))

    def test_real_parser_unknown_record_and_bad_json_exact_gap_line_not_fake_blank(self):
        line = record("未知图元","点-未识别",{"x":314},end="")
        items = setup(board_text=pcb(line))
        obs,_,_,pinned = items
        self.assertEqual(obs.status,"UNKNOWN")
        a = one(obs,"点-未识别",visit="gaps")
        b = one(obs,"点-未识别",visit="opaque")
        actual = lookup(items,a,include_bytes=True)
        self.assertEqual(actual,lookup(items,b,include_bytes=True))
        self.assertEqual(actual.content,line.encode())
        self.assertEqual(actual.location.last_line,len(pinned[1].text().splitlines()))
        rejected = '盈亏:这一行不是 JSON 或原生记录'
        broken = setup(board_text=pcb(rejected))
        bo,_,_,_ = broken
        self.assertEqual(bo.status,"UNKNOWN")
        diagnostic = next(g for g in bo.gaps if g.reason=="invalid_record")
        result = lookup(broken,diagnostic,include_bytes=True)
        self.assertEqual(result.content,rejected.encode())
        self.assertIsNone(result.gap)
        pointer = next(g for g in bo.gaps if g.reason=="missing_document")
        self.assert_gap(lookup(broken,pointer),"not_line_locator")
        corrupt = setup(encoding="le",board_bytes=BOM_UTF16_LE+b"\x00")
        co,*_ = corrupt
        self.assertEqual(co.status,"UNKNOWN")
        byte_pointer = next(g for g in co.gaps if g.reason=="invalid_encoding")
        self.assertIn(":byte:",byte_pointer.locator)
        self.assert_gap(lookup(corrupt,byte_pointer),"not_line_locator")

    def test_missing_artifact_that_looks_like_some_other_authorized_line_is_not_redirected(self):
        base = "共享:前缀"
        items = setup(board_label=base,sheet_label=base+":3",drop_sheet=True)
        obs, manifest, grants, artifacts = items
        self.assertEqual(obs.status,"UNKNOWN")
        missing = next(g for g in obs.gaps if g.reason=="missing_artifact")
        self.assertEqual(missing.locator,base+":3")
        # 当前独立清单只随本许可提供 PCB，并没有缺件的标签作为第二个候选。
        # 生产适配器明确标出的整件缺口仍然不能被读为 PCB 的第 3 行。
        board_only = replace(manifest,entries=(manifest.entries[1],))
        with patch.object(original_index,"locate_original",side_effect=AssertionError("not a line")):
            self.assert_gap(lookup(items,missing,manifest=board_only,
                                   grants={"board-key":grants["board-key"]},include_bytes=True),
                            "not_line_locator")

    def test_real_pad_source_with_literal_pointer_or_byte_label_uses_exact_full_label(self):
        for label, prefix in (("工件#/交接区: 真实板 文件", "工件"),
                              ("工程: 公共合成:byte", "工程: 公共合成"),
                              ("合成:byte#/ 末端:7", "合成")):
            with self.subTest(label=label):
                items = logical_labels(label, prefix)
                obs, manifest, grants, originals = items
                self.assertEqual(obs.status, "READ")
                row = next(r for r in obs.records if r.kind == "PAD_NET" and json.loads(r.native_id)[2] == "01")
                line = int(row.locator.removeprefix(label+":"))
                authorized = lookup(items, row, include_bytes=True)
                self.assertIsNone(authorized.gap)
                self.assertEqual(authorized.location.binding, manifest.entries[1].binding)
                nav = original_index.locate_original(originals[1], binding=manifest.entries[1].binding,
                      first_line=line, last_line=line, authorization=grants["board-key"], include_bytes=True)
                self.assertEqual(authorized, nav)
                self.assertEqual(authorized.content, originals[1].text().splitlines(keepends=True)[line-1].encode("utf-16-be"))
                self.assertIsNone(lookup(items, row).content)
                with patch.object(original_index, "locate_original", side_effect=AssertionError("no lookup on denial")):
                    self.assert_gap(lookup(items, row, grants={"sheet-key":grants["sheet-key"]}, include_bytes=True),
                                    "not_authorized")
                    newer = replace(grants["board-key"], allow_bytes=False)
                    self.assert_gap(lookup(items, row, grants={"board-key":newer}, include_bytes=True), "not_authorized")

    def test_real_byte_and_inventory_pointer_stay_diagnostics_if_another_artifact_looks_eligible(self):
        base = "真实#/标签: 空格"
        broken = setup(board_label=base, sheet_label=base+":byte", board_bytes=b"{\xff")
        gap = next(g for g in broken[0].gaps if g.reason == "invalid_encoding")
        self.assertEqual(gap.locator, base+":byte:1")
        # Genuine JSON Pointer is even the exact whole label of another artifact.
        pointer = logical_labels("合成 板", "inventory#/revision", bad_inventory=True)
        ptr = next(g for g in pointer[0].gaps if g.reason == "pin_inventory_binding_mismatch")
        self.assertEqual(ptr.locator, pointer[3][2].location)
        with patch.object(original_index, "locate_original", side_effect=AssertionError("not a line")):
            for items, diagnostic in ((broken, gap), (pointer, ptr)):
                self.assert_gap(lookup(items, diagnostic, include_bytes=True), "not_line_locator")

    def test_observed_whole_label_collision_stays_ambiguous_without_grant_or_manifest_entry(self):
        base = "共享#/名字:byte"
        items = setup(board_label=base, sheet_label=base+":2", board_text=pcb(with_library=False))
        obs, manifest, grants, _ = items
        board = next(r for r in obs.records if r.locator == base+":2")
        board_only = replace(manifest, entries=(manifest.entries[1],))
        with patch.object(original_index, "locate_original", side_effect=AssertionError("must not redirect")):
            self.assert_gap(lookup(items, board, manifest=board_only, grants={"board-key":grants["board-key"]},
                                   include_bytes=True), "ambiguous_locator")

    def test_real_missing_pin_is_unknown_while_independently_requested_component_is_readable(self):
        items = logical_labels("工件#/完整 标签:byte", "短 标签", omit_pin=True)
        obs, manifest, grants, originals = items
        pcb = originals[1]
        self.assertEqual(obs.status, "UNKNOWN")
        self.assertIsNone(obs.logical)
        gaps = [g for g in obs.gaps if g.reason == "missing_native_pin"]
        original, pointer = (next(g for g in gaps if g.locator.startswith(prefix))
                             for prefix in (pcb.location+":", "inventory#/"))
        host = next(r for r in obs.records if r.locator == original.locator)
        self.assertEqual((original.native_id, pointer.native_id, host.kind, host.native_id),
                         ("1", "1", "COMPONENT", native.PCB_ID))
        line = int(host.locator.rsplit(":", 1)[1])
        board_only = replace(manifest, entries=(manifest.entries[1],))
        allowed = replace(grants["board-key"], first_line=line, last_line=line, max_lines=1)
        scope = dict(manifest=board_only, grants={"board-key":allowed})
        with patch.object(adapters.Artifact, "text", side_effect=AssertionError("no second artifact read")):
            proved = lookup(items, host, include_bytes=True, **scope)
        self.assertEqual(proved.content, pcb.text().splitlines(keepends=True)[line-1].encode("utf-16-be"))
        self.assertEqual(proved.location.fragment_sha256, sha256(proved.content).hexdigest())
        next_row = next(r for r in obs.records if r.locator == pcb.location+":"+str(line+1))
        self.assert_gap(lookup(items, host, last=next_row, **scope), "outside_scope")
        direct_span = lookup(items, host, last=next_row, include_bytes=True)
        self.assertEqual(direct_span.content, "".join(pcb.text().splitlines(keepends=True)[line-1:line+1])
                         .encode("utf-16-be"))
        digest_only = {"board-key": replace(allowed, allow_bytes=False)}
        redacted = lookup(items, host, manifest=board_only, grants=digest_only)
        self.assertEqual(redacted.location, proved.location)
        self.assertIsNone(redacted.content)
        with patch.object(original_index, "locate_original", side_effect=AssertionError("no speculative scan")):
            for options in (scope, dict(manifest=board_only, grants=digest_only), {}):
                for include in (False, True):
                    self.assert_gap(lookup(items, original, include_bytes=include, **options), "not_line_locator")
            self.assert_gap(lookup(items, pointer, include_bytes=True), "not_line_locator")
            self.assert_gap(lookup(items, original, last=pointer, include_bytes=True), "not_line_locator")
            self.assert_gap(lookup(items, original, last=next_row), "not_line_locator")
            self.assert_gap(lookup(items, host, last=original), "not_line_locator")
            self.assert_gap(lookup(items, host, manifest=board_only, grants=digest_only, include_bytes=True),
                            "not_authorized")
            self.assert_gap(lookup(items, host, grants={"sheet-key": grants["sheet-key"]}), "not_authorized")
            self.assert_gap(lookup(items, replace(original, locator=next_row.locator)), "unobserved_locator")
            self.assert_gap(lookup(items, replace(original, native_id=host.native_id)), "unobserved_locator")

    def test_missing_pin_cannot_borrow_scope_pointers_tickets_or_records(self):
        obs, manifest, grants, originals = logical_labels("完整 合成标签", "别页", omit_pin=True)
        pcb = originals[1]
        gap = next(g for g in obs.gaps if g.reason == "missing_native_pin" and g.locator.startswith(pcb.location+":"))
        host = next(r for r in obs.records if r.locator == gap.locator)

        def current(observation):
            return observation, manifest, grants, originals

        with patch.object(original_index, "locate_original", side_effect=AssertionError("uncertain anchor")):
            self.assert_gap(lookup(current(replace(obs, gaps=(gap,))), gap, include_bytes=True), "not_line_locator")
            wrong_scope = replace(obs, scope=replace(obs.scope, region="another-scope"))
            self.assert_gap(lookup(current(wrong_scope), gap, include_bytes=True), "not_line_locator")
            duplicate = replace(obs, records=(*obs.records, host))
            self.assert_gap(lookup(current(duplicate), gap, include_bytes=True), "not_line_locator")
            # A synthetic host claim or edited ticket in these bytes must not
            # turn a source diagnostic into a typed source row.
            altered = replace(obs, records=tuple(replace(r, ticket=r.ticket+1) if r == host else r
                                                 for r in obs.records))
            self.assert_gap(lookup(current(altered), gap, include_bytes=True), "not_line_locator")
            pad = next(r for r in obs.records if r.kind == "PAD_NET")
            as_component = replace(pad, kind="COMPONENT")
            forged = replace(gap, locator=pad.locator)
            altered = replace(obs, gaps=(*obs.gaps, forged),
                              records=tuple(as_component if r == pad else r for r in obs.records))
            self.assert_gap(lookup(current(altered), forged, include_bytes=True), "not_line_locator")

    def test_real_schematic_component_not_a_missing_pin_host_even_if_also_authorized(self):
        # No suffix conventions: the genuine PCB label looks like a sheet,
        # and the actual WIRE-free schematic page label looks like a PCB.
        items = logical_labels("主:原件#/像原理图.esch2", "另页:假看板.epcb2", omit_pin=True, move=True)
        obs, meta, grants, originals = items
        pcb, sheet = originals[1:3]
        gap = next(g for g in obs.gaps if g.reason == "missing_native_pin" and g.locator.startswith(pcb.location+":"))
        host = next(r for r in obs.records if r.kind == "COMPONENT" and r.locator.startswith(sheet.location+":"))
        self.assert_gap(lookup(items, gap, include_bytes=True), "not_line_locator")
        direct = lookup(items, host, include_bytes=True)
        self.assertEqual(direct.location.binding, meta.entries[2].binding)
        self.assertIsNotNone(direct.content)
        redirect = replace(gap, locator=host.locator)
        other = replace(obs, gaps=(*obs.gaps, redirect))
        with patch.object(original_index, "locate_original", side_effect=AssertionError("must deny before scanning")):
            self.assert_gap(lookup((other, meta, grants, originals), redirect, include_bytes=True),
                            "not_line_locator")

    def test_unsupported_or_tombstoned_pad_record_cannot_supply_pcb_domain(self):
        # Static replay retains a tombstone's RecordSource without an opaque
        # diagnostic. Choose a schematic page with no WIRE to test that edge.
        raw_id = ["PAD_NET", native.SCH_ID, "01", "other-pad"]
        live = native.row("PAD_NET", raw_id, dict(padNet="$3"), 71)
        tomb = j(dict(type="PAD_NET", id=j(raw_id), ticket=72)) + "|||\r\n"
        for name, extra in (("unsupported", live), ("tombstone", tomb)):
            with self.subTest(name=name):
                items = logical_labels("真域:原件", "另域:原件", omit_pin=True, move=True, sheet_extra=extra)
                obs, meta, grants, originals = items
                pcb, sheet = originals[1:3]
                gap = next(g for g in obs.gaps if g.reason == "missing_native_pin" and g.locator.startswith(pcb.location+":"))
                pad = next(r for r in obs.records if r.kind == "PAD_NET" and r.locator.startswith(sheet.location+":"))
                self.assertEqual(any(o.locator == pad.locator for o in obs.opaque), name == "unsupported")
                self.assertFalse(any(r.kind == "WIRE" and r.locator.startswith(sheet.location+":") for r in obs.records))
                host = next(r for r in obs.records if r.kind == "COMPONENT" and r.locator.startswith(sheet.location+":"))
                self.assertIsNotNone(lookup(items, host).location)  # direct, scoped native row still readable
                redirect = replace(gap, locator=host.locator)
                with patch.object(original_index, "locate_original", side_effect=AssertionError("uncertain domain")):
                    amended = (replace(obs, gaps=(*obs.gaps, redirect)), meta, grants, originals)
                    self.assert_gap(lookup(amended, redirect, include_bytes=True), "not_line_locator")

    def test_same_pcb_one_device_has_pin_and_cannot_replace_or_append_another_diagnostic(self):
        genuine = logical_labels("实际:板", "显示:页", omit_pin=True, second="missing")
        pcb = genuine[3][1]
        gaps = [g for g in genuine[0].gaps if g.reason == "missing_native_pin" and g.locator.startswith(pcb.location+":")]
        self.assertEqual(len(gaps), 2)
        # 同字符串脚号出现两次不建立宿主；两条真实组件记录仍独立可读。
        targets = set()
        for gap in gaps:
            component = next(r for r in genuine[0].records if r.locator == gap.locator and r.kind == "COMPONENT")
            actual = lookup(genuine, component, include_bytes=True)
            self.assertIsNotNone(actual.content)
            targets.add(actual.location.first_line)
            with patch.object(original_index, "locate_original", side_effect=AssertionError("no guessed host")):
                self.assert_gap(lookup(genuine, gap, include_bytes=True), "not_line_locator")
        self.assertEqual(len(targets), 2)
        items = logical_labels("实际:板", "显示:页", omit_pin=True, second="complete")
        obs, meta, grants, originals = items
        self.assertEqual(obs.status, "UNKNOWN")
        other = next(r for r in obs.records if r.kind == "COMPONENT" and r.native_id == "raw-board-2")
        actual = next(g for g in obs.gaps if g.reason == "missing_native_pin" and g.locator.startswith(originals[1].location+":"))
        existing = next(r for r in obs.records if r.kind == "PAD_NET"
                        and json.loads(r.native_id)[1:3] == [other.native_id, actual.native_id])
        self.assertEqual(actual.native_id, "1")
        self.assertNotEqual(actual.locator, other.locator)
        self.assertIsNotNone(lookup(items, other, include_bytes=True).content)
        self.assertIsNotNone(lookup(items, existing, include_bytes=True).content)
        self.assertFalse(any(r.kind == "PAD_NET" and json.loads(r.native_id)[1:3] == [native.PCB_ID, "1"]
                             for r in obs.records))
        redirect = replace(actual, locator=other.locator)
        variations = (obs, replace(obs, gaps=(*obs.gaps, redirect)),
                      replace(obs, gaps=tuple(redirect if g == actual else g for g in obs.gaps)))
        with patch.object(original_index, "locate_original", side_effect=AssertionError("no lookup for any Gap")):
            for change, gap in zip(variations, (actual, redirect, redirect), strict=True):
                amended = (change, meta, grants, originals)
                self.assert_gap(lookup(amended, gap, include_bytes=False), "not_line_locator")
                self.assert_gap(lookup(amended, gap, include_bytes=True), "not_line_locator")

    def test_mixed_native_documents_do_not_admit_a_single_document_host(self):
        single = logical_labels("双域 容器", "另页", omit_pin=True)
        source = next(g for g in single[0].gaps if g.reason == "missing_native_pin" and g.locator.startswith("双域 容器:"))
        mixed = logical_labels("双域 容器", "另页", omit_pin=True, composite_original=True)
        obs, meta, grants, originals = mixed
        self.assertEqual(obs.status, "UNKNOWN")
        self.assertTrue(any(g.reason == "unsupported_document" for g in obs.gaps))
        self.assertFalse(any(r.locator.startswith("双域 容器:") for r in obs.records))
        amended = (replace(obs, gaps=(*obs.gaps, source)), meta, grants, originals)
        with patch.object(original_index, "locate_original", side_effect=AssertionError("no native segment evidence")):
            self.assert_gap(lookup(amended, source, include_bytes=True), "not_line_locator")

    def test_utf16_code_units_and_unicode_non_separators_do_not_change_native_line_offsets(self):
        extra = record("未知","段-唯一",{"text":"A\u2028䄊\u0085䄍 Z"},end="")
        raw = pcb(extra)
        expected_line = raw.count("\n") + 2  # DEVICE/META 有一处单独 CR。
        for encoding,bom in (("le",BOM_UTF16_LE),("be",BOM_UTF16_BE)):
            items = setup(board_text=raw,encoding=encoding)
            source = one(items[0],"段-唯一",visit="opaque")
            result = lookup(items,source,include_bytes=True)
            self.assertIsNone(result.gap)
            self.assertEqual(result.location.first_line,expected_line)
            self.assertEqual(result.content,encode(extra,encoding)[len(bom):])

    def test_current_partial_revocation_does_not_redirect_or_scan_denied_bytes(self):
        items = setup(encoding="be")
        obs,_,grants,_ = items
        row_a,row_b = one(obs,"板框"),one(obs,"板对象")
        sch = one(obs,"META")
        initial = lookup(items,row_b,include_bytes=True)
        self.assertIsNotNone(initial.content)
        just_sch = {"sheet-key":grants["sheet-key"]}
        with patch.object(original_index,"locate_original",side_effect=AssertionError("must deny before scan")):
            self.assert_gap(lookup(items,row_b,grants=just_sch,include_bytes=True),"not_authorized")
            self.assert_gap(lookup(items,row_b,grants=None),"not_authorized")
            denied_bytes = replace(grants["board-key"],allow_bytes=False)
            self.assert_gap(lookup(items,row_b,grants={"board-key":denied_bytes},include_bytes=True),
                            "not_authorized")
        self.assertEqual(lookup(items,sch,grants=just_sch,include_bytes=True).location.binding.artifact_id,
                         "sheet-key")
        only_last = replace(grants["board-key"],first_line=initial.location.first_line,
                            last_line=initial.location.last_line,allow_bytes=False)
        only = {"board-key":only_last,"sheet-key":grants["sheet-key"]}
        self.assertEqual(lookup(items,row_b,grants=only).location,initial.location)
        self.assert_gap(lookup(items,row_a,last=row_b,grants=only),"outside_scope")
        self.assert_gap(lookup(items,row_b,grants={"board-key":replace(only_last,max_bytes=1)}),
                        "response_budget")
        self.assert_gap(lookup(items,row_b,limits=original_index.IndexLimits(max_source_bytes=30)),
                        "index_budget")

    def test_missing_unknown_stale_mixed_and_forged_source_are_not_empty(self):
        items = setup()
        obs,manifest,grants,files = items
        board = one(obs,"板对象")
        with patch.object(original_index,"locate_original",side_effect=AssertionError("must not scan")):
            self.assert_gap(lookup(items,board,manifest=replace(manifest,entries=(manifest.entries[0],))),
                            "unknown_artifact")
            self.assert_gap(lookup((replace(obs,related=()),manifest,grants,files),board),"missing_artifact")
            self.assert_gap(lookup((replace(obs,status="STALE"),manifest,grants,files),board),
                            "observation_scope_mismatch")
            self.assert_gap(lookup(items,replace(board,ticket=board.ticket+1)),"unobserved_locator")
            self.assert_gap(lookup((replace(obs,revision="另版"),manifest,grants,files),board),
                            "observation_scope_mismatch")
            self.assert_gap(lookup(items,board,grants={"board-key":grants["sheet-key"]}),"scope_mismatch")
        changed_raw = artifact((pcb()+"另内容").encode(),location=BOARD_LABEL)
        amended = (replace(obs,related=(changed_raw,files[2])),manifest,grants,files)
        self.assert_gap(lookup(amended,board),"digest_mismatch")
        dup = (replace(obs,related=(*obs.related,files[1])),manifest,grants,files)
        self.assert_gap(lookup(dup,board),"ambiguous_locator")
        unknown_line = adapters.Gap("invalid_record",BOARD_LABEL+":999")
        test = (replace(obs,gaps=(unknown_line,)),manifest,grants,files)
        self.assert_gap(lookup(test,unknown_line),"outside_scope")
        upper = dict(grants,**{"board-key":replace(grants["board-key"],last_line=1000)})
        self.assert_gap(lookup(test,unknown_line,grants=upper),"out_of_range")
        for suffix in (":0",":01",":¹",":-2",":3:续"):
            invalid = adapters.Gap("invalid_record",BOARD_LABEL+suffix)
            self.assert_gap(lookup((replace(obs,gaps=(invalid,)),manifest,grants,files),invalid),
                            "invalid_locator")
        no_sheet = setup(drop_sheet=True)
        missing = next(g for g in no_sheet[0].gaps if g.reason=="missing_artifact")
        self.assert_gap(lookup(no_sheet,missing),"not_line_locator")
