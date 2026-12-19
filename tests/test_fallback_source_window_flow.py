"""Use the real static parser and local-only source-delivery preflight.

All bytes and authority originate in public synthetic fixtures. This does not
parse the unsupported primitive, use a finding, or send a payload anywhere.
"""
from codecs import BOM_UTF16_BE, BOM_UTF16_LE, BOM_UTF8
from contextlib import closing
from dataclasses import dataclass, replace
from hashlib import sha256
import json
import sqlite3
import unittest
from unittest.mock import patch

from forgepcb import adapters, context_budget, fragment_delivery, jlc_adapter
from forgepcb import original_index, source_delivery, source_locator
from forgepcb.project import digest

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


KIND = "SYNTHETIC_UNSUPPORTED_PRIMITIVE"
REUSED_NATIVE_KEY = "page-local-shared-key"
PRODUCER_GAP = "unsupported_primitive"
LABEL_A = "fixture:/approved/a:完整/同名.esch2"
LABEL_B = "fixture:/other/b:完整/同名.esch2"
KEY_A = "fixture-a-exact-sheet"
KEY_B = "fixture-b-exact-sheet"
TARGET = context_budget.Target("parser", "local_parser", "fixture local reader",
                               "fixture parser", "1")
CODECS = {"be": (BOM_UTF16_BE, "utf-16-be"), "le": (BOM_UTF16_LE, "utf-16-le"),
          "bom": (BOM_UTF8, "utf-8")}
REVISION = "synthetic-original"
BEFORE_A = "不交付相邻甲前"
AFTER_A = "不交付相邻甲后"
BEFORE_B = "不交付相邻乙前"
AFTER_B = "不交付相邻乙后"
DATA_A = "字面未知数据 𠮷 A"
DATA_B = "字面未知数据 𠮷 B"


@dataclass(frozen=True)
class AuthoredPage:
    original: adapters.Artifact
    entry: source_locator.Entry
    site: original_index.OriginalLocation
    row: str
    row_bytes: bytes
    following_line: int


@dataclass(frozen=True)
class Specimen:
    observation: adapters.Observation
    manifest: source_locator.Manifest
    a: AuthoredPage
    b: AuthoredPage


def record(kind, key, body, ticket=1, *, ending="\r\n"):
    return native.row(kind, key, body, ticket).removesuffix("\r\n") + ending


def page(*, doc, label, stable, before, after, data, encoding, revision, extras="", known="", unsupported=True):
    # This is authored input, not a reconstruction of a parser locator.
    prefix = (record("DOCHEAD", None, dict(docType="SCH_PAGE", uuid=doc, client=before))
              + record("CANVAS", "CANVAS", {"originX": 1, "originY": -2}, ending="\n") + extras)
    row = record(KIND, REUSED_NATIVE_KEY, {"payload": data}, 30) if unsupported else ""
    suffix = record("META", "META", {"title": after}, 31, ending="\r") + known
    bom, codec = CODECS[encoding]
    prefix_bytes, row_bytes = prefix.encode(codec), row.encode(codec)
    original = jlc_adapter.artifact(bom + prefix_bytes + row_bytes + suffix.encode(codec), location=label)
    binding = original_index.OriginalBinding(native.PROJECT, revision, stable, sha256(original.raw).hexdigest())
    first_line = 3 + bool(extras)
    site = original_index.OriginalLocation(binding, first_line, first_line, len(bom) + len(prefix_bytes),
                                           len(row_bytes), sha256(row_bytes).hexdigest())
    return AuthoredPage(original, source_locator.Entry(label, binding), site, row, row_bytes, first_line + 1)


def specimen(*, encoding="be", revision=REVISION, shifted=False, reversed_sources=False, unsupported=True):
    _, board, original_page = native.files()
    # Keep the existing complete wire/part fixture after its DOCHEAD and
    # META; the second page owns its own original document and metadata.
    known = "".join(original_page.text().splitlines(keepends=True)[2:])
    a = page(doc="p", label=LABEL_A, stable=KEY_A, before=BEFORE_A, after=AFTER_A, data=DATA_A,
             encoding=encoding, revision=revision, extras="\r\n" if shifted else "", known=known,
             unsupported=unsupported)
    b = page(doc="other-sheet", label=LABEL_B, stable=KEY_B, before=BEFORE_B, after=AFTER_B, data=DATA_B,
             encoding="bom", revision=revision, unsupported=unsupported)
    profile = dict(format="folder", profile=dict(pcbs={"board-id": {}}, sheets={"p": {}, "other-sheet": {}}))
    entry = jlc_adapter.artifact(native.encode(profile).encode("utf-8"), location="fixture:/entry.eprj3")
    documents = (b.original, board, a.original) if reversed_sources else (board, a.original, b.original)
    inventory = native.expected_pins(revision)
    binding = native.bind((entry, *documents), revision, pins=inventory)
    observation = adapters.read(jlc_adapter.StaticJLC(binding, documents, inventory), entry, jlc_adapter.LOGICAL,
                                project_id=native.PROJECT, revision=revision)
    items = (a.entry, b.entry)
    manifest = source_locator.Manifest(native.PROJECT, revision, items[::-1] if reversed_sources else items)
    return Specimen(observation, manifest, a, b)


class CurrentRights:
    """Public, local fixture authority with both current rights in one SQLite read.

    The classification intentionally covers the emitted source/locator
    metadata too. Only the named native line is authorized as body text.
    """

    def __init__(self, db, specimen, page):
        self.db = db
        self.specimen = specimen
        self.page = page
        site = page.site
        binding = site.binding
        self.location = original_index.OriginalGrant(binding, site.first_line, site.last_line, 1, site.length, False)
        self.body = replace(self.location, allow_bytes=True)
        self.scope = context_budget.Scope(binding.project_id, binding.revision,
                                          digest([specimen.manifest.project_id, specimen.manifest.revision,
                                                  page.site.binding.sha256]),
                                          "fixture controlled selector")
        # Explicit caller choices, pinned to the selected artifact rather
        # than the native local key reused by both pages.
        object_id, fact = "unknown-record@" + binding.artifact_id, "opaque-source@" + binding.artifact_id
        self.request = context_budget.Request(self.scope, TARGET, (object_id,), (fact,), (fact,), True, 0)
        outbound = context_budget.Grant(self.scope, TARGET, (object_id,), (fact,), ("public",), 4096, 0)
        self.permission = fragment_delivery.CurrentPermission(site, self.body, outbound, fact,
                                                              (object_id,), "native", "public", page.original.encoding)
        db.execute("CREATE TABLE current_rights (name TEXT PRIMARY KEY)")
        db.executemany("INSERT INTO current_rights VALUES (?)", [(name,) for name in ("location", "body", "unrelated")])

    def revoke(self, name):
        self.db.execute("DELETE FROM current_rights WHERE name = ?", (name,))

    def locations(self, project, revision):
        if (project, revision) != (self.scope.project, self.scope.revision):
            return {}
        allowed = self.db.execute("SELECT 1 FROM current_rights WHERE name = 'location'").fetchone()
        return {self.page.site.binding.artifact_id: self.location} if allowed else {}

    def joint(self, scope, target, site):
        if (scope, target, site) != (self.scope, TARGET, self.page.site):
            return None
        rights = {name for name, in self.db.execute(
            "SELECT name FROM current_rights WHERE name IN ('location', 'body')")}
        return source_delivery.JointPermission(self.location, self.permission) if rights == {"location", "body"} else None

    def prepare(self, first, *, mode="fragment", **changes):
        options = dict(manifest=self.specimen.manifest, mode=mode, current_location_grants=self.locations)
        if mode == "fragment":
            options.update(request=self.request, current_joint_authorization=self.joint)
        return source_delivery.prepare(self.specimen.observation, first, **(options | changes))


class FallbackSourceWindowFlowTests(unittest.TestCase):
    def allow(self, examples, authored):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        return CurrentRights(db, examples, authored)

    def row(self, examples, authored, *, field="opaque"):
        expected = authored.entry.location + ":" + str(authored.site.first_line)
        found, = (r for r in getattr(examples.observation, field)
                  if (r.native_id, r.locator) == (REUSED_NATIVE_KEY, expected))
        if field != "records":
            self.assertEqual(found.reason, PRODUCER_GAP)
        return found

    def delivered(self, result, rights):
        self.assertEqual((result.status, result.location), ("PREPARED", None))
        self.assertEqual(type(result.payload), str)
        payload = json.loads(result.payload)
        self.assertEqual(set(payload), {"role", "fragments"})
        self.assertEqual(payload["role"], "parser")
        fragment, = payload["fragments"]
        page = rights.page
        site = page.site
        self.assertEqual((fragment["text"], fragment["objects"], fragment["kind"], fragment["coverage"]),
                         (page.row, list(rights.request.objects), "native", "complete"))
        self.assertEqual(fragment["locator"], f"lines:{site.first_line}-{site.last_line};offset:{site.offset};"
                                             f"length:{site.length};sha256:{site.fragment_sha256}")
        self.assertEqual(fragment["source"]["sha256"], site.binding.sha256)
        self.assertEqual(fragment["source"]["revision"], site.binding.revision)
        for neighbor in (BEFORE_A, AFTER_A, BEFORE_B, AFTER_B, LABEL_A, LABEL_B, rights.scope.selector):
            self.assertNotIn(neighbor, result.payload)
        self.assertEqual(page.original.raw[site.offset:site.offset + site.length], page.row_bytes)
        self.assertNotIn(page.row, repr(result))

    def denied(self, result):
        self.assertEqual(result, source_delivery.Result("UNAVAILABLE"))
        self.assertIsNone(result.location)
        self.assertIsNone(result.payload)

    def test_real_unknown_record_flows_to_one_authorized_native_line_no_more(self):
        clean = specimen(unsupported=False)
        self.assertEqual((clean.observation.status, clean.observation.opaque, clean.observation.gaps),
                         ("READ", (), ()))
        for encoding in CODECS:
            with self.subTest(encoding=encoding):
                examples = specimen(encoding=encoding)
                original = tuple(a.raw for a in (examples.observation.artifact, *examples.observation.related))
                self.assertEqual(examples.observation.status, "UNKNOWN")
                self.assertEqual(len(examples.observation.opaque), 2)
                opaque = self.row(examples, examples.a)
                diagnostic = self.row(examples, examples.a, field="gaps")
                record_row = self.row(examples, examples.a, field="records")
                self.assertEqual((opaque.kind, record_row.kind, record_row.ticket), (KIND, KIND, 30))
                rights = self.allow(examples, examples.a)
                independent = source_locator.locate(examples.observation, diagnostic, manifest=examples.manifest,
                                                     grants=rights.locations(native.PROJECT, REVISION))
                self.assertEqual(independent, original_index.OriginalResult(location=examples.a.site))
                with (patch("builtins.open", side_effect=AssertionError("only retained fixture bytes are allowed")),
                      patch("pathlib.Path.read_bytes", side_effect=AssertionError("not a disk lookup"))):
                    a = examples.a.site
                    self.assertEqual(rights.prepare(opaque, mode="location"), source_delivery.Result("LOCATED",
                         location=source_delivery.LocationSummary(a.first_line, a.last_line, a.offset, a.length,
                                                                  a.fragment_sha256, a.binding.sha256)))
                    self.delivered(rights.prepare(opaque), rights)
                    self.delivered(rights.prepare(diagnostic), rights)
                self.assertEqual(examples.observation.status, "UNKNOWN")
                self.assertEqual(tuple(a.raw for a in (examples.observation.artifact, *examples.observation.related)),
                                 original)

    def test_same_name_reused_local_key_never_selects_the_other_page(self):
        examples = specimen()
        shifted_order = specimen(reversed_sources=True)
        first, other = self.row(examples, examples.a), self.row(examples, examples.b)
        self.assertEqual(first.native_id, other.native_id)
        self.assertEqual(examples.a.original.location.rsplit("/", 1)[1],
                         examples.b.original.location.rsplit("/", 1)[1])
        rights, reordered = self.allow(examples, examples.a), self.allow(shifted_order, shifted_order.a)
        good = rights.prepare(first)
        self.delivered(good, rights)
        self.assertNotIn(DATA_B, good.payload)
        self.assertEqual(reordered.prepare(self.row(shifted_order, shifted_order.a)), good)
        self.denied(rights.prepare(other))
        self.denied(rights.prepare(first, last=other))
        # Genuine independent permission for the other page allows only
        # its real original; this is not a blanket rejection of same names.
        other_rights = self.allow(examples, examples.b)
        answer = other_rights.prepare(other)
        self.delivered(answer, other_rights)
        self.assertNotIn(DATA_A, answer.payload)
        self.assertNotEqual(answer, good)

    def test_old_observation_and_previous_byte_window_are_not_current(self):
        before, after = specimen(), specimen(revision="after-original", shifted=True)
        old = self.allow(before, before.a)
        fresh = self.allow(after, after.a)
        then, now = self.row(before, before.a), self.row(after, after.a)
        previous = old.prepare(then)
        current = fresh.prepare(now)
        self.delivered(previous, old)
        self.delivered(current, fresh)
        self.assertEqual(before.a.row_bytes, after.a.row_bytes)
        self.assertEqual(before.a.site.fragment_sha256, after.a.site.fragment_sha256)
        self.assertNotEqual(before.a.site.offset, after.a.site.offset)
        self.assertNotEqual(before.a.site.binding.sha256, after.a.site.binding.sha256)
        self.denied(fresh.prepare(then))
        self.denied(fresh.prepare(now, request=old.request))
        # The previous permission remains an unmodified historical record.
        # A mismatched saved envelope is never handed onward as current.
        with patch.object(original_index, "locate_original", wraps=original_index.locate_original) as locate:
            self.denied(fresh.prepare(now, current_joint_authorization=lambda *_:
                                      source_delivery.JointPermission(fresh.location, old.permission)))
            self.assertTrue(locate.call_args_list)
            self.assertTrue(all(not call.kwargs["include_bytes"] for call in locate.call_args_list))

    def test_narrowing_refuses_an_adjacent_observed_line_instead_of_truncating(self):
        examples = specimen()
        first = self.row(examples, examples.a)
        nearby, = (row for row in examples.observation.records
                   if row.locator == LABEL_A + ":" + str(examples.a.following_line))
        self.assertEqual(nearby.kind, "META")
        rights = self.allow(examples, examples.a)
        original = rights.location
        self.delivered(rights.prepare(first), rights)
        with patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as out:
            self.denied(rights.prepare(first, last=nearby))
            self.denied(rights.prepare(nearby))
            rights.location = replace(original, max_bytes=original.max_bytes - 1)
            self.denied(rights.prepare(first))
            self.denied(rights.prepare(first, mode="location"))
            out.assert_not_called()
        rights.location = original
        rights.permission = replace(rights.permission, original=replace(rights.body,
                                                                        allow_bytes=False))
        self.denied(rights.prepare(first))
        self.assertEqual(rights.prepare(first, mode="location").status, "LOCATED")

    def test_withdrawal_at_the_final_joint_read_releases_no_payload_or_location(self):
        examples = specimen()
        first = self.row(examples, examples.a)
        for right in ("location", "body", "unrelated"):
            with self.subTest(right=right), closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
                rights = CurrentRights(db, examples, examples.a)
                expected = rights.prepare(first)
                self.delivered(expected, rights)
                process = fragment_delivery.prepare
                ready, final = [], []

                def complete(*args, **kwargs):
                    result = process(*args, **kwargs)
                    self.assertTrue(result.admitted)
                    self.assertEqual(result.payload, expected.payload)
                    rights.revoke(right)
                    ready.append(True)
                    return result

                def joint(*args):
                    result = rights.joint(*args)
                    if ready:
                        final.append(result is not None)
                    return result

                with patch.object(fragment_delivery, "prepare", side_effect=complete):
                    returned = rights.prepare(first, current_joint_authorization=joint)
                self.assertEqual(final, [right == "unrelated"])
                if right == "unrelated":
                    self.assertEqual(returned, expected)
                else:
                    self.denied(returned)
