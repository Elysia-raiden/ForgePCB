"""Cold OriginalLocation recheck through actual native adapters and locator."""
from dataclasses import asdict, replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import adapters, citation_recheck as citation, original_index, source_locator
import test_source_locator as native


VERIFIED = citation.Recheck("VERIFIED", "same_original_location")
UNKNOWN = citation.Recheck("UNKNOWN", "citation_unavailable")
BOARD = "公开虚拟原件#/板: 本体:byte"


def record(capture):
    return native.one(capture[0], "板对象")


def saved(capture, first, last=None):
    result = native.lookup(capture, first, last=last)
    assert result.gap is None and result.content is None
    # Persist the claim, not the earlier permission, then reconstruct it cold.
    packed = json.loads(json.dumps(asdict(result.location), ensure_ascii=False))
    packed["binding"] = original_index.OriginalBinding(**packed["binding"])
    return original_index.OriginalLocation(**packed)


def check(old, current, first, **options):
    obs, manifest, grants, _ = current
    return citation.recheck(old, obs, first, **(
        dict(manifest=manifest, current_grant=grants["board-key"]) | options))


def line(source):
    # Only this fixture uses the label to assert an expected physical line.
    return int(source.locator.rsplit(":", 1)[-1])


class CitationRecheckTests(TestCase):
    def setUp(self):
        self.capture = native.setup(board_label=BOARD)
        self.start = native.one(self.capture[0], "板框")
        self.end = record(self.capture)
        self.old = saved(self.capture, self.start, self.end)

    def assert_unavailable(self, result):
        self.assertEqual(result, UNKNOWN)
        self.assertEqual(set(asdict(result)), {"status", "reason"})

    def test_cold_unchanged_actual_locator_with_exact_utf16_and_no_bytes_or_companion_scan(self):
        for encoding in ("utf-8", "bom", "le", "be"):
            with self.subTest(encoding=encoding):
                before = native.setup(board_label=BOARD, encoding=encoding)
                now = native.setup(board_label=BOARD, encoding=encoding)
                a = native.one(now[0], "板框")
                b = record(now)
                old = saved(before, native.one(before[0], "板框"), record(before))
                self.assertIsNot(before[0], now[0])
                self.assertIsNot(before[2]["board-key"], now[2]["board-key"])
                new_grant = now[2]["board-key"]
                self.assertTrue(new_grant.allow_bytes)
                old_hash = adapters.Artifact.sha256.fget
                current_artifact = now[3][1]

                def permitted(artifact):
                    self.assertIs(artifact, current_artifact, "no companion artifact may be hashed")
                    return old_hash(artifact)

                with (patch.object(adapters.Artifact, "sha256", property(permitted)),
                      patch.object(source_locator, "locate", wraps=source_locator.locate) as located,
                      patch.object(original_index, "locate_original", wraps=original_index.locate_original) as indexed):
                    result = check(old, now, a, last=b)
                self.assertEqual(result, VERIFIED)
                located.assert_called_once()
                indexed.assert_called_once()
                self.assertIs(indexed.call_args.args[0], current_artifact)
                self.assertFalse(located.call_args.kwargs["include_bytes"])
                self.assertEqual(located.call_args.kwargs["grants"], {"board-key": replace(
                    new_grant, first_line=old.first_line, last_line=old.last_line, allow_bytes=False)})
                self.assertEqual(set(asdict(result)), {"status", "reason"})
                self.assertNotIn(BOARD, repr(result))
                self.assertNotIn(old.fragment_sha256, repr(result))

    def test_same_named_replacement_or_same_fragment_in_new_revision_is_not_an_unchanged_original(self):
        # Independently pin a new artifact identity for identical complete
        # bytes and the same native label. Neither the name nor hash is enough.
        _, manifest, grants, _ = self.capture
        prior_entry = manifest.entries[1]
        different = replace(prior_entry.binding, artifact_id="other-original-same-label")
        changed_manifest = replace(manifest, entries=(manifest.entries[0], replace(prior_entry, binding=different),
                                                       *manifest.entries[2:]))
        fresh = replace(grants["board-key"], binding=different)
        with patch.object(source_locator, "locate", side_effect=AssertionError("no cross-artifact scan")):
            self.assert_unavailable(check(self.old, self.capture, self.start, last=self.end,
                                          manifest=changed_manifest, current_grant=fresh))

        modified = native.setup(board_label=BOARD, board_text=native.pcb().replace("0Ω", "2Ω"))
        another_rev = native.setup(board_label=BOARD, revision="new project revision")
        for changed in (modified, another_rev):
            with self.subTest(revision=changed[0].revision):
                first, last = native.one(changed[0], "板框"), record(changed)
                located = native.lookup(changed, first, last=last).location
                self.assertEqual((located.first_line, located.last_line, located.fragment_sha256),
                                 (self.old.first_line, self.old.last_line, self.old.fragment_sha256))
                self.assertNotEqual(located.binding, self.old.binding)
                with patch.object(source_locator, "locate", side_effect=AssertionError("no cross-version scan")):
                    self.assert_unavailable(check(self.old, changed, first, last=last))
                    self.assert_unavailable(check(self.old, changed, first, last=last,
                                                  current_grant=grants["board-key"]))

    def test_only_crlf_or_encoding_changes_preserve_text_but_not_the_raw_citation(self):
        content = native.pcb()
        fresh = (native.setup(board_label=BOARD, board_text=content.replace("\r\n", "\n")),
                 native.setup(board_label=BOARD, board_text=content, encoding="le"),
                 native.setup(board_label=BOARD, board_text=content, encoding="bom"))
        for changed in fresh:
            data = changed[3][1]
            self.assertEqual(data.text().splitlines(), self.capture[3][1].text().splitlines())
            self.assertNotEqual(data.sha256, self.capture[3][1].sha256)
            a = native.one(changed[0], "板框")
            b = record(changed)
            located = native.lookup(changed, a, last=b).location
            self.assertEqual((located.first_line, located.last_line), (self.old.first_line, self.old.last_line))
            self.assert_unavailable(check(self.old, changed, a, last=b))

    def test_identical_fragment_moved_to_another_line_or_asked_for_outside_old_span_never_redirects(self):
        start = native.setup(board_label=BOARD, board_text=native.pcb(with_library=False))
        moved = native.setup(board_label=BOARD, board_text=native.pcb())
        captured = saved(start, record(start))
        new_site = native.lookup(moved, record(moved)).location
        self.assertEqual(new_site.fragment_sha256, captured.fragment_sha256)
        self.assertEqual(new_site.length, captured.length)
        self.assertNotEqual((new_site.first_line, new_site.offset), (captured.first_line, captured.offset))
        self.assert_unavailable(check(captured, moved, record(moved)))

        # The actual locator must not scan an unrelated in-grant line after
        # this call has restricted the broad current grant to the saved line.
        unchanged = saved(self.capture, self.end)
        self.assertLess(line(self.start), unchanged.first_line)
        with patch.object(adapters.Artifact, "sha256",
                          property(lambda _: self.fail("do not hash a line outside the saved citation"))):
            self.assert_unavailable(check(unchanged, self.capture, self.start))

    def test_each_saved_position_field_is_rechecked_and_lossy_types_fail_closed(self):
        for claim in (replace(self.old, offset=self.old.offset + 1),
                      replace(self.old, length=self.old.length + 1),
                      replace(self.old, fragment_sha256="f" * 64),
                      replace(self.old, first_line=self.old.first_line - 1),
                      replace(self.old, last_line=self.old.last_line + 1)):
            with self.subTest(claim=claim), patch.object(source_locator, "locate", wraps=source_locator.locate) as called:
                self.assert_unavailable(check(claim, self.capture, self.start, last=self.end))
                called.assert_called_once()
        forged = (replace(self.old, offset=float(self.old.offset)), replace(self.old, first_line=True),
                  replace(self.old, length=float(self.old.length)), replace(self.old, last_line=self.old.first_line-1))
        with patch.object(source_locator, "locate", side_effect=AssertionError("bad saved location")):
            for claim in forged:
                self.assert_unavailable(check(claim, self.capture, self.start, last=self.end))

    def test_revoked_or_narrowed_current_grant_is_indistinguishable_from_missing_index_evidence(self):
        initial = self.capture[2]["board-key"]
        for grant in (None, self.old, self.capture[2]["sheet-key"],
                      replace(initial, first_line=self.old.first_line+1),
                      replace(initial, last_line=self.old.last_line-1),
                      replace(initial, max_lines=1), replace(initial, max_bytes=self.old.length-1)):
            with self.subTest(grant=type(grant)), patch.object(
                    source_locator, "locate", side_effect=AssertionError("no denied index")):
                self.assert_unavailable(check(self.old, self.capture, self.start, last=self.end, current_grant=grant))
        not_seen = replace(self.start, locator=BOARD+":1")
        absent = check(self.old, self.capture, not_seen, last=self.end)
        denied = check(self.old, self.capture, self.start, current_grant=None, last=self.end)
        self.assertEqual(asdict(absent), asdict(denied))
        self.assert_unavailable(check(self.old, self.capture, self.start, last=self.end,
                                     limits=original_index.IndexLimits(max_source_bytes=10)))

    def test_current_ambiguous_complete_labels_cannot_be_resolved_by_the_old_citation(self):
        base = "共享:完整 原件"
        board_text = native.pcb(with_library=False)
        before = native.setup(board_label=base, sheet_label="另一个物件", board_text=board_text)
        first = next(r for r in before[0].records if r.locator == base+":2")
        old = saved(before, first)
        ambiguous = native.setup(board_label=base, sheet_label=base+":2", board_text=board_text)
        self.assertIn(first, ambiguous[0].records)
        self.assertEqual(ambiguous[1].entries[1].binding, old.binding)
        other = source_locator.Entry(base, replace(old.binding, artifact_id="withheld-same-label", sha256="d"*64))
        shadow = replace(before[1], entries=(*before[1].entries, other))
        with patch.object(original_index, "locate_original", side_effect=AssertionError("do not scan ambiguous source")):
            self.assert_unavailable(check(old, ambiguous, first))
            self.assert_unavailable(check(old, before, first, manifest=shadow))

    def test_real_absent_pin_and_expected_inventory_pointer_never_supply_a_physical_line(self):
        capture = native.logical_labels("工件#/板 目标:byte", "另一个受限 页", omit_pin=True)
        obs, _, _, originals = capture
        self.assertEqual(obs.status, "UNKNOWN")
        missing, pointer = tuple(next(g for g in obs.gaps if g.reason == "missing_native_pin"
                                      and g.locator.startswith(prefix))
                                 for prefix in (originals[1].location+":", "inventory#/"))
        host = next(r for r in obs.records if r.locator == missing.locator)
        old = saved(capture, host)
        self.assertEqual(check(old, capture, host), VERIFIED)  # separately attested physical record
        with (patch.object(source_locator, "locate", wraps=source_locator.locate) as actual,
              patch.object(original_index, "locate_original", side_effect=AssertionError("no host or pointer scan"))):
            self.assert_unavailable(check(old, capture, missing))
            self.assert_unavailable(check(old, capture, pointer))
        self.assertEqual(actual.call_count, 2)
        self.assertEqual([call.args[1] for call in actual.call_args_list], [missing, pointer])
