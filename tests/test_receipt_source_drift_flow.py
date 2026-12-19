"""H82: a current authorization does not renew an old saved original location."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import (citation_recheck as recheck, citation_transition as transition, context_budget as budget,
                      fragment_delivery as delivery, original_index as index, source_locator)
from test_citation_transition import ID, R0, R1, evaluate, history
import test_source_locator as synthetic


LABEL = "合成:归档/同名原件.epcb2"
RECORD = synthetic.record("COMPONENT", "板对象", dict(x=4, y=-5, angle=0, layerId=1,
                                                      attrs={"Unique ID": "UID-1"}))
LINE = 10
TARGET = budget.Target("parser", "local_parser", "public-fixture-reader", "local-parse-only", "v1")
FACT = "reviewed-one-source-line"


class Authorization:
    """Independent one-record approval for the current local target; no sending."""
    def __init__(self, request, permission):
        self.scope, self.target = request.scope, request.target
        self.current = permission

    def __call__(self, scope, target, _supplied_location):
        # The current approved location remains fixed and must itself be
        # checked by prepare. We don't derive it from the submitted location.
        return self.current if (scope, target) == (self.scope, self.target) else None


class ReceiptSourceDriftFlowTests(TestCase):
    def capture(self, revision, encoding, *, later):
        initial = synthetic.pcb()
        self.assertEqual(initial.count("0Ω"), 1)
        content = initial.replace("0Ω", "2Ω") if later else initial
        self.assertTrue(content.endswith(RECORD))
        obs, manifest, _, originals = synthetic.setup(board_text=content, board_label=LABEL,
                                                       revision=revision, encoding=encoding)
        board = originals[1]
        ent, = (e for e in manifest.entries if e.location == LABEL)
        codec = {"bom": "utf-8", "le": "utf-16-le", "be": "utf-16-be"}[encoding]
        raw_record = RECORD.encode(codec)
        # The fixture authors a single known line and exact BOM-inclusive
        # offset separately from any reported locator or old receipt.
        prefix = content.removesuffix(RECORD)
        self.assertEqual(len(prefix.splitlines()), LINE - 1)
        self.assertEqual(board.raw[len(synthetic.encode(prefix, encoding)):], raw_record)
        fixed = index.OriginalLocation(ent.binding, LINE, LINE, len(synthetic.encode(prefix, encoding)),
                                       len(raw_record), sha256(raw_record).hexdigest())
        source = synthetic.one(obs, "板对象")
        one_line = index.OriginalGrant(ent.binding, LINE, LINE, 1, len(raw_record), allow_bytes=False)
        found = source_locator.locate(obs, source, manifest=manifest,
                                     grants={ent.binding.artifact_id: one_line})
        self.assertEqual((found.location, found.content, found.gap), (fixed, None, None))
        stored = json.loads(json.dumps(asdict(found.location), ensure_ascii=False))
        stored["binding"] = index.OriginalBinding(**stored["binding"])
        return obs, manifest, source, board, fixed, one_line, index.OriginalLocation(**stored)

    def paired(self, encoding="bom"):
        old, now = self.capture(R0, encoding, later=False), self.capture(R1, encoding, later=True)
        a, b = old[-1], now[-1]
        self.assertEqual((old[3].location, now[3].location), (LABEL, LABEL))
        self.assertEqual(a.binding.artifact_id, b.binding.artifact_id)
        self.assertNotEqual(a.binding.revision, b.binding.revision)
        self.assertNotEqual(a.binding.sha256, b.binding.sha256)
        self.assertEqual((a.offset, a.length, a.first_line, a.last_line, a.fragment_sha256),
                         (b.offset, b.length, b.first_line, b.last_line, b.fragment_sha256))
        self.assertEqual(old[3].raw[a.offset:a.offset + a.length], now[3].raw[b.offset:b.offset + b.length])
        return old, now

    def live_permissions(self, case, now):
        _, snapshot, _, task, _ = case
        obs, manifest, source, board, independent_location, location_grant, _ = now
        self.assertEqual((snapshot.project_id, snapshot.revision), (obs.project_id, obs.revision))
        scope = budget.Scope(snapshot.project_id, snapshot.revision, snapshot.fingerprint, "one-reviewed-source-line")
        request = budget.Request(scope, TARGET, (ID,), (FACT,), (FACT,), True, 0)
        # Authorize exactly this one line of text and the normal verified
        # provenance metadata to a local parser only. Nothing gets sent.
        outbound = budget.Grant(scope, TARGET, (ID,), (FACT,), ("public",), max_bytes=4096, max_cost_micros=0)
        fragment_permission = delivery.CurrentPermission(independent_location,
            replace(location_grant, allow_bytes=True), outbound, FACT, (ID,), "native", "public", board.encoding)
        citation_permission = transition.CitationAccess(
            task, ID, independent_location, obs.scope, obs.profile, obs.action, manifest, source, location_grant)
        return request, Authorization(request, fragment_permission), citation_permission

    def recheck(self, location, now):
        obs, manifest, source, _, _, current, _ = now
        return recheck.recheck(location, obs, source, manifest=manifest, current_grant=current)

    def denied(self, result):
        self.assertEqual(result, budget.Assessment(False, result.reason))
        for forbidden in (LABEL, RECORD.strip(), "UID-1"):
            self.assertNotIn(forbidden, repr(result))

    def test_retained_old_position_does_not_join_a_current_grant_despite_equal_absolute_byte_window(self):
        for encoding in ("bom", "le", "be"):
            with self.subTest(encoding=encoding):
                old, now = self.paired(encoding)
                case = history()
                log = case[0]
                ledger, raw = log.dumps(), now[3].raw
                request, authority, citation_permission = self.live_permissions(case, now)
                retired = transition.Citation(old[-1], now[0], now[2])
                with (patch.object(index, "locate_original", wraps=index.locate_original) as read,
                      patch.object(budget, "assess", wraps=budget.assess) as project):
                    self.assertEqual(evaluate(case, citation_permission, retired),
                                     transition.Result("REUSABLE", "UNKNOWN"))
                    self.assertEqual(self.recheck(old[-1], now), recheck.Recheck("UNKNOWN", "citation_unavailable"))
                    self.denied(delivery.prepare(now[3], old[-1], request, current_authorization=authority))
                read.assert_not_called()
                project.assert_not_called()

                # A separately saved, current location has the same numeric
                # span. The real committed checkpoint and original still match.
                fresh = transition.Citation(now[-1], now[0], now[2])
                self.assertEqual(evaluate(case, citation_permission, fresh),
                                 transition.Result("REUSABLE", "VERIFIED"))
                self.assertEqual(self.recheck(now[-1], now), recheck.Recheck("VERIFIED", "same_original_location"))
                result = delivery.prepare(now[3], now[-1], request, current_authorization=authority)
                self.assertTrue(result.admitted)
                row, = json.loads(result.payload)["fragments"]
                self.assertEqual(row["text"], RECORD)
                self.assertEqual(row["source"]["revision"], R1)
                self.assertEqual(result.source_hashes, (now[4].binding.sha256,))
                self.assertNotIn(LABEL, result.payload)
                self.assertNotIn("2Ω", result.payload)
                self.assertEqual((log.dumps(), now[3].raw), (ledger, raw))

    def test_current_citation_is_not_permission_to_disclose_after_revocation(self):
        _, now = self.paired()
        case = history()
        request, authority, permit = self.live_permissions(case, now)
        fresh = transition.Citation(now[-1], now[0], now[2])
        self.assertEqual(evaluate(case, permit, fresh).citation, "VERIFIED")

        current = authority.current
        authority.current = None
        with patch.object(index, "locate_original", wraps=index.locate_original) as read:
            self.denied(delivery.prepare(now[3], now[-1], request, current_authorization=authority))
        read.assert_not_called()

        authority.current = current
        locate = index.locate_original

        def withdraw_after_the_permitted_read(*args, **kwargs):
            result = locate(*args, **kwargs)
            self.assertIsNotNone(result.content)
            authority.current = None
            return result

        with (patch.object(index, "locate_original", side_effect=withdraw_after_the_permitted_read) as read,
              patch.object(budget, "assess", wraps=budget.assess) as project):
            result = delivery.prepare(now[3], now[-1], request, current_authorization=authority)
        read.assert_called_once()
        project.assert_not_called()
        self.denied(result)
        self.assertEqual(result.reason, "原件片段许可已变化")

    def test_metadata_only_offset_mutation_makes_the_old_location_assertion_fail(self):
        old, now = self.paired()

        def require_old_is_unavailable():
            self.assertEqual(self.recheck(old[-1], now), recheck.Recheck("UNKNOWN", "citation_unavailable"))

        require_old_is_unavailable()

        def offset_only(saved, obs, first, *, manifest, current_grant):
            # Test-process mutation of the metadata decision only. Read the
            # ordinary currently allowed location, never accept or emit
            # bytes at the old location, and never rebind the saved receipt.
            fresh = source_locator.locate(obs, first, manifest=manifest,
                grants={current_grant.binding.artifact_id: current_grant}, include_bytes=False)
            self.assertIsNone(fresh.content)
            return (recheck.Recheck("VERIFIED", "same_original_location")
                    if saved.offset == fresh.location.offset else recheck.Recheck("UNKNOWN", "citation_unavailable"))

        with patch.object(recheck, "recheck", side_effect=offset_only):
            with self.assertRaisesRegex(AssertionError, "VERIFIED"):
                require_old_is_unavailable()
        require_old_is_unavailable()
