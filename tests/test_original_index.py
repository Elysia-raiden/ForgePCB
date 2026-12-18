"""合成工件的精确字节读取、授权和预算；不依赖任何工程文件。"""
from codecs import BOM_UTF8, BOM_UTF16_BE, BOM_UTF16_LE
from dataclasses import replace
from hashlib import sha256
from tempfile import TemporaryFile
from unittest import TestCase
from unittest.mock import PropertyMock, patch

from forgepcb import adapters, original_index as index


_LOCATION = "/synthetic/not-opened/同名工程.txt"
_LINES = (
    '原生甲𐐷\u0a41\u410d\r\n',
    '{"type":"UNKNOWN_未知","行":"乙😀"}\r',
    '短行\n',
    '末尾𐐷\u2028不是物理换行',
)


def fixture(raw, encoding="utf-8", **binding):
    # 独立来源已固定摘要的替身：不用解析器产出的规范视图计算。
    authority = {
        "project_id": "project-A", "revision": "revision-1", "artifact_id": "original-A",
        "sha256": sha256(raw).hexdigest(),
    } | binding
    return adapters.Artifact(_LOCATION, raw, encoding), index.OriginalBinding(**authority)


class OriginalIndexTests(TestCase):
    def opened(self, artifact, binding, first, last, authorization=None, **options):
        return index.locate_original(artifact, binding=binding, first_line=first, last_line=last,
                                     authorization=authorization, **options)

    def gap(self, result, reason):
        self.assertEqual(result, index.OriginalResult(gap=reason))
        self.assertNotIn(_LOCATION, repr(result))

    def test_boms_mixed_line_endings_unicode_and_absolute_readback(self):
        for codec, bom, encoding in (("utf-8", b"", "utf-8"),
                                     ("utf-8", BOM_UTF8, "utf-8-sig"),
                                     ("utf-8", BOM_UTF8, "utf-8"),
                                     ("utf-16-le", BOM_UTF16_LE, "utf-16"),
                                     ("utf-16-be", BOM_UTF16_BE, "utf-16")):
            with self.subTest(codec=codec, bom=bom):
                pieces = [line.encode(codec) for line in _LINES]
                raw = bom + b"".join(pieces)
                artifact, binding = fixture(raw, encoding)
                self.assertEqual(binding.sha256, sha256(raw).hexdigest())
                grant = index.OriginalGrant(binding, 1, 4, 4, len(raw), allow_bytes=True)
                with TemporaryFile() as retained:
                    retained.write(raw)
                    for first, last in ((1, 1), (2, 3), (3, 3), (4, 4), (1, 4)):
                        sample = self.opened(artifact, binding, first, last, grant, include_bytes=True)
                        expected = b"".join(pieces[first - 1:last])
                        offset = len(bom) + sum(map(len, pieces[:first - 1]))
                        self.assertIsNone(sample.gap)
                        self.assertEqual(sample.location, index.OriginalLocation(
                            binding, first, last, offset, len(expected), sha256(expected).hexdigest()))
                        retained.seek(sample.location.offset)
                        self.assertEqual(retained.read(sample.location.length), expected)
                        self.assertEqual(sample.content, expected)
                        self.assertNotIn(_LOCATION, repr(sample))
                # 全部行都在许可范围内也不默认送出字节。
                self.assertIsNone(self.opened(artifact, binding, 1, 4, grant).content)

    def test_empty_tail_not_invented_but_real_empty_lines_locate(self):
        artifact, binding = fixture(b"a\r\n\r\n")
        grant = index.OriginalGrant(binding, 1, 5, 5, 20, allow_bytes=True)
        self.assertEqual(self.opened(artifact, binding, 2, 2, grant, include_bytes=True).content, b"\r\n")
        for first, last in ((1, 3), (3, 3)):
            self.gap(self.opened(artifact, binding, first, last, grant), "out_of_range")
        for raw, encoding in ((BOM_UTF8, "utf-8-sig"), (BOM_UTF16_BE, "utf-16")):
            a, b = fixture(raw, encoding)
            permit = index.OriginalGrant(b, 1, 1, 1, 10)
            self.gap(self.opened(a, b, 1, 1, permit), "out_of_range")

    def test_unknown_or_invalid_native_records_are_not_decoded_as_design(self):
        scope = adapters.Scope("pcb", "scope", "native")

        class BrokenParser:
            profile = adapters.Profile("synthetic", "v1", "v1",
                                       (adapters.Capability("read", scope, "synthetic capability"),))

            def extract(self, *_args, **_options):
                raise ValueError("未知原生记录")

        raw = b'{"type":"unknown"}\n{uninterpretable\n'
        artifact, binding = fixture(raw)
        observed = adapters.read(BrokenParser(), artifact, scope,
                                 project_id=binding.project_id, revision=binding.revision)
        self.assertEqual(observed.status, "ERROR")
        grant = index.OriginalGrant(binding, 2, 2, 1, 128, allow_bytes=True)
        with patch("builtins.open", side_effect=AssertionError("must not open")), \
                patch("pathlib.Path.read_bytes", side_effect=AssertionError("must not read path")), \
                patch.object(adapters.Artifact, "text", side_effect=AssertionError("no semantic reader")):
            result = self.opened(observed.artifact, binding, 2, 2, grant, include_bytes=True)
        self.assertEqual(result.content, b"{uninterpretable\n")

    def test_bad_encoding_anywhere_yields_no_partial_result(self):
        for raw, encoding in ((b"valid\n\xff\nlast", "utf-8"),
                              (b"valid\n\xf0\x9f", "utf-8-sig"),
                              (b"A\x00\n\x00", "utf-16"),
                              (b"text", "latin-1"),
                              (BOM_UTF16_LE + b"A\x00\n\x00\x00\xd8", "utf-16"),
                              (BOM_UTF16_BE + b"\x00A\x00\n\xd8\x00\x00A", "utf-16"),
                              (BOM_UTF16_BE + b"\x00A\x00\n\x00", "utf-16")):
            with self.subTest(raw=raw, encoding=encoding):
                artifact, binding = fixture(raw, encoding)
                permit = index.OriginalGrant(binding, 1, 5, 5, 100, allow_bytes=True)
                self.gap(self.opened(artifact, binding, 1, 1, permit, include_bytes=True), "invalid_encoding")

    def test_strict_incremental_decode_spans_chunks_without_losing_offsets(self):
        # 两种编码在解码块边界上拆开 UTF-8 多字节字符或 UTF-16 代理对。
        for codec, prefix, bom, encoding in (("utf-8", 65535, b"", "utf-8"),
                                             ("utf-16-le", 32767, BOM_UTF16_LE, "utf-16")):
            with self.subTest(codec=codec):
                prefix_bytes = ("A" * prefix + "😀\r\n").encode(codec)
                final = "乙𐐷".encode(codec)
                artifact, binding = fixture(bom + prefix_bytes + final, encoding)
                permit = index.OriginalGrant(binding, 2, 2, 1, 50, allow_bytes=True)
                result = self.opened(artifact, binding, 2, 2, permit, include_bytes=True)
                self.assertEqual(result.content, final)
                self.assertEqual(result.location.offset, len(bom) + len(prefix_bytes))

    def test_every_call_respects_current_scope_and_does_not_reuse_revoked_rights(self):
        artifact, binding = fixture(b"one\ntwo\nthree")
        allow = index.OriginalGrant(binding, 1, 3, 3, 16, allow_bytes=True)
        self.assertEqual(self.opened(artifact, binding, 1, 2, allow, include_bytes=True).content, b"one\ntwo\n")
        self.gap(self.opened(artifact, binding, 1, 2, None, include_bytes=True), "not_authorized")
        narrower = replace(allow, first_line=2, last_line=2)
        self.gap(self.opened(artifact, binding, 1, 2, narrower, include_bytes=True), "outside_scope")
        self.assertEqual(self.opened(artifact, binding, 2, 2, narrower, include_bytes=True).content, b"two\n")
        metadata = replace(allow, allow_bytes=False)
        self.assertIsNotNone(self.opened(artifact, binding, 1, 2, metadata).location)
        self.gap(self.opened(artifact, binding, 1, 2, metadata, include_bytes=True), "not_authorized")

    def test_wrong_binding_or_same_display_name_cannot_reuse_permission_or_join_versions(self):
        original, binding = fixture(b"old-a\nold-b")
        replacement, next_version = fixture(b"new-a\nnew-b", revision="revision-2")
        grant = index.OriginalGrant(binding, 1, 2, 2, 32)
        self.assertEqual(original.location, replacement.location)
        for changed in (next_version, replace(binding, revision="revision-2"),
                        replace(binding, project_id="project-B"), replace(binding, artifact_id="original-B")):
            with self.subTest(changed=changed):
                self.gap(self.opened(original, changed, 1, 1, grant), "scope_mismatch")
        self.gap(self.opened(replacement, binding, 1, 1, grant), "digest_mismatch")
        current = replace(grant, binding=next_version)
        self.gap(self.opened(original, next_version, 2, 2, current), "digest_mismatch")
        independent = self.opened(replacement, next_version, 2, 2, current)
        self.assertEqual(independent.location.binding, next_version)
        stitched = adapters.Artifact(_LOCATION, b"old-a\nnew-b", "utf-8")
        for pinned, current in ((binding, grant), (next_version, current)):
            self.gap(self.opened(stitched, pinned, 1, 2, current), "digest_mismatch")

    def test_budgets_fail_entire_span_before_unnecessary_work(self):
        artifact, binding = fixture(b"abc\ndef\nxyz")
        grant = index.OriginalGrant(binding, 1, 3, 3, 99, allow_bytes=True)
        for a, b in ((0, 1), (2, 1), (True, 2), (1, 2.0), ("1", 2)):
            self.gap(self.opened(artifact, binding, a, b, grant), "invalid_range")
        with patch.object(adapters.Artifact, "sha256", new_callable=PropertyMock,
                          side_effect=AssertionError("must not hash")):
            self.gap(self.opened(artifact, binding, 1, 1, grant,
                                 limits=index.IndexLimits(max_source_bytes=2)), "index_budget")
            self.gap(self.opened(artifact, binding, 1, 2, replace(grant, max_lines=1)), "response_budget")
            self.gap(self.opened(artifact, binding, 1, 2), "not_authorized")
        with patch.object(index, "getincrementaldecoder", side_effect=AssertionError("must not allocate decode")):
            self.gap(self.opened(artifact, binding, 1, 1, grant,
                                 limits=index.IndexLimits(max_source_lines=2)), "index_budget")
        self.gap(self.opened(artifact, binding, 1, 2, replace(grant, max_bytes=7),
                             include_bytes=True), "response_budget")
        allowed = self.opened(artifact, binding, 1, 2, replace(grant, max_bytes=8), include_bytes=True)
        self.assertEqual(allowed.content, b"abc\ndef\n")
