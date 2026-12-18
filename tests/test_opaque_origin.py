"""Public source bytes through real Static/Composite JLC, impact and locator."""

from dataclasses import asdict, replace
from decimal import Decimal
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import adapters, jlc_adapter, opaque_impact, opaque_origin, original_index, source_locator

if __package__:
    from . import test_source_locator as native
else:
    import test_source_locator as native


UNKNOWN = opaque_origin.Jump("UNKNOWN", "source_unavailable")
ARC_ID = "shared-raw-key"
ARC = native.record("ARC", ARC_ID, {"layerId": 11, "path": "not a locating descriptor"})
BOARD = native.BOARD_LABEL
BOARD_ID = "板-1"
SHEET_ID = "页-1"


class OpaqueOriginTests(unittest.TestCase):
    def fixture(self, *, composite=False, hidden=None, hidden_label=native.SHEET_LABEL,
                revision=native.REVISION, board_label=BOARD, broad=True, board_suffix="",
                project_id=native.PROJECT, pcb_uuid=BOARD_ID, profile_board=BOARD_ID, sheet_uuid=SHEET_ID,
                target_kind="PCB", ticket=1, disk=None):
        arc = native.record("ARC", ARC_ID, {"layerId":11, "path":"not a locating descriptor"}, ticket=ticket)
        hidden = (native.head("SCH_PAGE", sheet_uuid) + arc) if hidden is None else hidden
        board_text = native.pcb(arc, with_library=composite).replace(
            json.dumps(BOARD_ID, ensure_ascii=False), json.dumps(pcb_uuid, ensure_ascii=False), 1) + board_suffix
        entry = jlc_adapter.artifact(
            native.j(dict(format="folder", profile=dict(pcbs={profile_board: {}}, sheets={SHEET_ID: {}}))).encode(),
            location="entry:公开-样件.eprj3",
        )
        board = jlc_adapter.artifact(native.encode(board_text, "be"), location=board_label)
        sheet = jlc_adapter.artifact(hidden.encode(), location=hidden_label)
        if disk is not None:
            paths = tuple(disk / name for name in ("entry.eprj3", "board.epcb2", "page.esch2"))
            for path, artifact in zip(paths, (entry,board,sheet), strict=True):
                path.write_bytes(artifact.raw)
            entry, board, sheet = (jlc_adapter.artifact(path.read_bytes(), location=artifact.location)
                                   for path, artifact in zip(paths,(entry,board,sheet),strict=True))
        originals = (entry, board, sheet)
        target_file, document_id, line = ((board, pcb_uuid, 9 + 2 * composite) if target_kind == "PCB"
                                         else (sheet, sheet_uuid, 2))

        # Fix the original, project, document UUID, physical line, scope and
        # expected typed record independently of either observation/diagnostic.
        binding = jlc_adapter.Binding(project_id, revision, "4.1.128",
                                      tuple((file.location, file.sha256) for file in originals),
                                      adapters.Frame((0, 0), (1, 0), (0, 1), "front"))
        own = source_locator.Entry(target_file.location, original_index.OriginalBinding(
            project_id, revision, "target-stable-binding-not-public", target_file.sha256))
        root_entry = source_locator.Entry(entry.location, original_index.OriginalBinding(
            project_id, revision, "project-entry-stable-binding-not-public", entry.sha256))
        reader = jlc_adapter.CompositeJLC if composite else jlc_adapter.StaticJLC
        scope = jlc_adapter.GEOMETRY

        def read(files):
            return adapters.read(reader(binding, files), entry, scope,
                                 project_id=binding.project_id, revision=binding.revision)
        observed = read((sheet, board) if broad else (target_file,))
        source = read((target_file,))
        record = adapters.RecordSource("ARC", ARC_ID, f"{target_file.location}:{line}", ticket, "本地")
        target = opaque_origin.Origin("legacy-board-alias", source, own, target_kind, document_id, record, line)
        project_host = opaque_origin.ProjectHost(source, root_entry, own, target_kind, document_id)
        fact, = (row for row in observed.opaque if row.locator == record.locator)
        self.assertEqual(fact.reason, "unsupported_primitive")
        request = opaque_impact.Request("affected-region", observed, scope)
        diagnostic = opaque_impact.ReadGrant(observed, project_id, revision, scope, scope, sources=(
            opaque_impact.SourceAccess("open-arc", fact),))
        allowed = original_index.OriginalGrant(own.binding, line, line, 1, 600, False)
        args = dict(diagnostic_access=diagnostic, origin=target, whole_read=opaque_origin.WholeRead(source, own),
                    project_host=project_host, original_access=allowed)
        return request, args, originals

    def audit(self, request, args, token="open-arc"):
        result = opaque_origin.locate(request, token, **args)
        for private in ("stable-binding-not-public", "locator", "fragment_sha256", "content", "opaque",
                        "legacy-board-alias", "entry:公开-样件", ARC_ID):
            self.assertNotIn(private, json.dumps(asdict(result), ensure_ascii=False))
        return result

    def test_real_current_line_through_both_producers_and_reopens_exact_native_document(self):
        for composite in (False, True):
            with self.subTest(composite=composite):
                request, args, (_, board, sheet) = self.fixture(composite=composite)
                before = (board.raw, sheet.raw)
                live, = [r for r in request.observation.records
                         if r.kind == "ARC" and r.native_id == ARC_ID and r.locator == args["origin"].record.locator]
                self.assertEqual(live, args["origin"].record)
                impact = opaque_impact.review((request,), current_access=(args["diagnostic_access"],))["items"][0]
                self.assertEqual(impact["sources"][0]["token"], "open-arc")
                with (patch.object(source_locator, "locate", wraps=source_locator.locate) as locate,
                      patch.object(original_index, "locate_original", wraps=original_index.locate_original) as index):
                    result = self.audit(request, args)
                self.assertEqual(result, opaque_origin.Jump("LOCATED", "verified_original_line",
                                                            opaque_origin.Line("open-arc", 9+2*composite)))
                self.assertEqual((locate.call_count, index.call_count), (1, 1))
                self.assertIs(locate.call_args.args[0], args["origin"].read)
                self.assertIs(index.call_args.args[0], board)
                self.assertIs(index.call_args.kwargs["include_bytes"], False)
                self.assertEqual((board.raw, sheet.raw), before)

                # The exact producer's paired row gap is locatable as well;
                # a textual gap without this independent host is not.
                obs = request.observation
                pair, = [row for row in obs.gaps if row.locator == live.locator]
                by_gap = replace(args["diagnostic_access"],
                                 sources=(opaque_impact.SourceAccess("open-arc", pair),))
                self.assertEqual(self.audit(request, args | {"diagnostic_access": by_gap}), result)

    def test_same_id_same_kind_and_body_in_other_document_do_not_bind_target(self):
        request, args, (_, board, sheet) = self.fixture()
        obs = request.observation
        peers = [row for row in obs.records if row.native_id == ARC_ID]
        self.assertEqual(len(peers), 2)
        actual = args["origin"]
        sheet_record, = [row for row in peers if row != actual.record]
        self.assertEqual(sheet_record.kind, actual.record.kind)
        self.assertIn(ARC, board.text())
        self.assertIn(ARC, sheet.text())

        wrong_native = (
            replace(actual, document_kind="SCH_PAGE", document_id=SHEET_ID),
            replace(actual, record=sheet_record),
            replace(actual, document_id=SHEET_ID, record=sheet_record),
            replace(actual, record=replace(actual.record, ticket=2)),
            replace(actual, record=replace(actual.record, client="伪同形客户端")),
            replace(actual, line=actual.line-1),
        )
        for wrong in wrong_native:
            with self.subTest(target=wrong.document_kind, line=wrong.line):
                self.assertEqual(self.audit(request, args | {"origin": wrong}), UNKNOWN)

    def test_forged_descriptor_at_real_source_line_and_unpaired_gap_cannot_bind(self):
        request, args, _ = self.fixture(composite=True)
        obs = request.observation
        known = args["diagnostic_access"].sources[0].evidence
        invalid = (
            replace(known, reason="description resembling supported source"),
            replace(known, kind="COMPONENT"),
            replace(known, native_id="not-the-original-key"),
            adapters.Gap("missing_native_pin", known.locator, known.native_id),
        )
        for fake in invalid:
            with self.subTest(fake=type(fake).__name__, reason=fake.reason):
                stale = (replace(obs, opaque=(fake, *obs.opaque)) if type(fake) is adapters.Opaque
                         else replace(obs, gaps=(fake, *obs.gaps)))
                report = replace(request, observation=stale)
                granted = replace(args["diagnostic_access"], observation=stale,
                                  sources=(opaque_impact.SourceAccess("open-arc", fake),))
                visible = opaque_impact.review((report,), current_access=(granted,))["items"][0]["sources"]
                self.assertTrue(visible)  # even then, never takes the descriptor as line proof
                self.assertEqual(self.audit(report, args | {"diagnostic_access": granted}), UNKNOWN)

    def test_revoked_or_wrong_scope_stops_before_full_original_read(self):
        request, args, _ = self.fixture()
        own = args["origin"].entry
        place = replace(request.scope, region="other-area")
        projected = replace(request, scope=place)
        same_descriptor = replace(args["diagnostic_access"], region_scope=place)
        visible, = opaque_impact.review((projected,), current_access=(same_descriptor,))["items"]
        self.assertTrue(visible["sources"])  # region projection was not an actual read
        altered_binding = replace(own.binding, revision="another-version")
        no_read = (
            (request, args | {"whole_read": None}),
            (request, args | {"project_host": None}),
            (request, args | {"project_host": args["whole_read"]}),
            (request, args | {"project_host": replace(args["project_host"], entry=own)}),
            (request, args | {"whole_read": own}),  # a submitted manifest entry is not a permission
            (request, args | {"whole_read": replace(args["whole_read"], entry=replace(own, binding=altered_binding))}),
            (request, args | {"whole_read": replace(args["whole_read"], read=request.observation)}),
            (request, args | {"original_access": None}),
            (request, args | {"original_access": replace(args["original_access"], binding=altered_binding)}),
            (request, args | {"original_access": replace(args["original_access"], first_line=1, last_line=2)}),
            (request, args | {"diagnostic_access": None}),
            (projected, args | {"diagnostic_access": same_descriptor}),
        )
        with (patch.object(adapters.Artifact, "text", side_effect=AssertionError("no full text scan")) as raw,
              patch.object(original_index, "locate_original", side_effect=AssertionError("no original index")) as index):
            for query, supplied in no_read:
                self.assertEqual(self.audit(query, supplied), UNKNOWN)
        self.assertFalse(raw.called or index.called)

    def test_hidden_peers_cannot_change_output_even_if_label_looks_like_public_row(self):
        raw_control = self.fixture()
        private_primitive = native.record("ARC", "old-hidden", {"hidden": "old spelling"})
        published = []
        for fragment in (None, "", private_primitive, private_primitive*2,
                         native.record("UNREVIEWED", "different-hidden", {"secret": "changed content"})):
            if fragment is None:
                request, args, originals = raw_control
            else:
                request, args, originals = self.fixture(
                    hidden=native.head("SCH_PAGE", SHEET_ID) + fragment,
                    hidden_label=raw_control[1]["origin"].record.locator,
                )
            entry, board, other = originals
            text = adapters.Artifact.text
            def only_allowed(artifact):
                self.assertTrue(artifact is entry or artifact is board)
                self.assertIsNot(artifact, other)
                return text(artifact)
            with patch.object(adapters.Artifact, "text", only_allowed):
                published.append(self.audit(request, args))
        self.assertTrue(all(result == published[0] and result.status == "LOCATED" for result in published))

    def test_other_version_or_artifact_and_nonlocal_source_view_cannot_supply_line(self):
        request, args, _ = self.fixture()
        _, newer, _ = self.fixture(revision="new-version")
        _, equal_labels, _ = self.fixture()
        actual = args["origin"]
        for alternative in (newer["origin"], equal_labels["origin"],
                            replace(actual, read=request.observation)):
            self.assertEqual(self.audit(request, args | {"origin": alternative,
                                                        "whole_read": opaque_origin.WholeRead(alternative.read, alternative.entry),
                                                        "original_access": replace(args["original_access"],
                                                                                   binding=alternative.entry.binding)}),
                             UNKNOWN)

    def test_same_container_duplicate_and_competing_primary_docs_stay_unknown(self):
        for doc in (native.head("PCB", BOARD_ID), native.head("SCH_PAGE", SHEET_ID)):
            request, args, _ = self.fixture(composite=True, board_suffix=doc + ARC)
            obs = request.observation
            proven_record = args["origin"].record
            self.assertIn(proven_record, obs.records)
            self.assertEqual(opaque_impact.review(
                (request,), current_access=(args["diagnostic_access"],))["items"][0]["sources"][0]["token"],
                "open-arc")
            self.assertEqual(self.audit(request, args), UNKNOWN)

    def test_genuine_same_row_cannot_claim_an_unregistered_current_project_host(self):
        for composite in (False, True):
            for domain, registered in (("PCB", BOARD_ID), ("SCH_PAGE", SHEET_ID)):
                with self.subTest(composite=composite, domain=domain):
                    base, args, originals = self.fixture(composite=composite, target_kind=domain)
                    line = args["origin"].line
                    positive = opaque_origin.Jump("LOCATED", "verified_original_line",
                                                 opaque_origin.Line("open-arc", line))
                    self.assertEqual(self.audit(base, args), positive)
                    other = "independently-unregistered-native-document"
                    altered = {"pcb_uuid":other} if domain == "PCB" else {"sheet_uuid":other}
                    bad, supplied, raw = self.fixture(composite=composite, target_kind=domain, **altered)
                    board_index = 1 if domain == "PCB" else 2
                    self.assertEqual(originals[0].raw, raw[0].raw)
                    self.assertNotEqual(originals[board_index].sha256, raw[board_index].sha256)
                    self.assertEqual(originals[board_index].text().replace(registered,other,1),
                                     raw[board_index].text())
                    self.assertEqual(args["origin"].record, supplied["origin"].record)
                    self.assertTrue(any(item.native_id == other and item.reason == "unexpected_or_duplicate_document"
                                        for item in supplied["origin"].read.gaps))
                    diagnostic = opaque_impact.review((bad,), current_access=(supplied["diagnostic_access"],))
                    self.assertEqual(diagnostic["items"][0]["sources"][0]["token"], "open-arc")
                    text = adapters.Artifact.text

                    def only_entry(artifact):
                        self.assertIs(artifact, raw[0])
                        return text(artifact)

                    with (patch.object(adapters.Artifact, "text", only_entry),
                          patch.object(original_index, "locate_original", wraps=original_index.locate_original) as index):
                        self.assertEqual(self.audit(bad, supplied), UNKNOWN)
                    index.assert_not_called()

    def test_entry_scope_and_target_must_be_independently_granted_before_decoding_any_source(self):
        request, args, originals = self.fixture(composite=True)
        host, origin = args["project_host"], args["origin"]
        _, other_project, foreign = self.fixture(project_id="foreign-independent-project", composite=True)
        self.assertEqual(originals[0].sha256, foreign[0].sha256)
        self.assertEqual(originals[1].sha256, foreign[1].sha256)
        copied_view = replace(origin.read)
        _, other_version, _ = self.fixture(revision="previous-entry-version", composite=True)
        changed_origin = replace(origin, document_id="replacement-native-claim")
        unapproved = (
            args | {"origin":changed_origin},
            args | {"project_host":None},
            args | {"project_host":replace(host, read=copied_view)},
            args | {"project_host":replace(host, entry=other_project["project_host"].entry)},
            args | {"project_host":replace(host, target=other_project["project_host"].target)},
            args | {"project_host":replace(host, entry=other_version["project_host"].entry)},
            args | {"project_host":replace(host, entry=replace(host.entry, binding=replace(host.entry.binding,
                                                                                       sha256="1"*64)))},
            args | {"project_host":replace(host, entry=replace(host.entry, binding=replace(host.entry.binding,
                                                                          artifact_id=origin.entry.binding.artifact_id)))},
            args | {"project_host":replace(host, document_kind="SCH_PAGE")},
            args | {"project_host":replace(host, document_id="same-text-other-native-id")},
        )
        with (patch.object(adapters.Artifact, "text", side_effect=AssertionError("no original text")),
              patch.object(source_locator, "locate", wraps=source_locator.locate) as acquire):
            for supplied in unapproved:
                self.assertEqual(self.audit(request, supplied), UNKNOWN)
        acquire.assert_not_called()

    def test_only_the_already_public_diagnostic_token_can_be_emitted(self):
        for composite in (False, True):
            request, supplied, _ = self.fixture(composite=composite)
            expected = opaque_origin.Jump("LOCATED", "verified_original_line",
                                         opaque_origin.Line("open-arc", supplied["origin"].line))
            for alias in ("public-looking-but-ungranted", r"V:\unapproved\file.epcb2", False):
                with self.subTest(alias=alias, composite=composite):
                    alternative = replace(supplied["origin"],handle=alias)
                    self.assertEqual(self.audit(request, supplied | {"origin":alternative}), expected)
            self.assertEqual(self.audit(request, supplied, token="arbitrary-new-token"), UNKNOWN)

    def test_noncanonical_ticket_in_supplied_or_authorized_row_stops_before_reads(self):
        for composite in (False, True):
            for kind in ("PCB", "SCH_PAGE"):
                for ticket in (0, 1, 2):
                    request, supplied, _ = self.fixture(composite=composite,target_kind=kind,ticket=ticket)
                    origin = supplied["origin"]
                    canonical = origin.record
                    self.assertEqual(self.audit(request,supplied),
                        opaque_origin.Jump("LOCATED","verified_original_line",opaque_origin.Line("open-arc",origin.line)))
                    variants = (float(ticket),Decimal(ticket),bool(ticket),-1,Decimal("sNaN"),str(ticket))
                    for wrong in variants:
                        with self.subTest(composite=composite, kind=kind, ticket=ticket, wrong=type(wrong).__name__):
                            counterfeit = replace(canonical,ticket=wrong)

                            def substitute(read):
                                return replace(read,records=tuple(counterfeit if row.locator == canonical.locator
                                                                  else row for row in read.records))

                            scoped = substitute(origin.read)
                            observed = substitute(request.observation)
                            query = replace(request,observation=observed)
                            altered_source = supplied | {"origin":replace(origin,read=scoped),
                                "whole_read":replace(supplied["whole_read"],read=scoped),
                                "project_host":replace(supplied["project_host"],read=scoped)}
                            altered_diagnostic = supplied | {"diagnostic_access":
                                replace(supplied["diagnostic_access"],observation=observed)}
                            offered = supplied | {"origin":replace(origin,record=counterfeit)}
                            with (patch.object(adapters.Artifact,"text",
                                               side_effect=AssertionError("no original decoding")),
                                  patch.object(source_locator,"locate",
                                               side_effect=AssertionError("no source lookup")),
                                  patch.object(original_index,"locate_original",
                                               side_effect=AssertionError("no index"))):
                                self.assertEqual(self.audit(request,offered),UNKNOWN)
                                self.assertEqual(self.audit(request,altered_source),UNKNOWN)
                                self.assertEqual(self.audit(query,altered_diagnostic),UNKNOWN)

    def test_real_saved_target_drift_under_old_pin_checks_both_bytes_before_decoding(self):
        for composite in (False, True):
            with self.subTest(composite=composite), TemporaryDirectory() as folder:
                disk = Path(folder)
                _, old, retained = self.fixture(composite=composite,disk=disk)
                addition = native.record("META","disjoint-display",{"title":"different saved bytes"})
                request, renewed, new = self.fixture(composite=composite,board_suffix=addition,disk=disk)
                self.assertEqual((new[0].raw,new[2].raw),(retained[0].raw,retained[2].raw))
                self.assertNotEqual(new[1].sha256,retained[1].sha256)
                self.assertEqual(new[1].raw,(disk/"board.epcb2").read_bytes())
                self.assertEqual(old["origin"].record,renewed["origin"].record)
                stale_target = old["origin"].entry
                old_pin = renewed | {
                    "origin":replace(renewed["origin"],entry=stale_target),
                    "whole_read":replace(renewed["whole_read"],entry=stale_target),
                    "project_host":replace(renewed["project_host"],target=stale_target),
                    "original_access":old["original_access"],
                }
                with (patch.object(adapters.Artifact,"text",side_effect=AssertionError("do not decode either")),
                      patch.object(source_locator,"locate",side_effect=AssertionError("do not locate stale bytes")),
                      patch.object(Path,"read_bytes",side_effect=AssertionError("do not reopen disk"))):
                    self.assertEqual(self.audit(request,old_pin),UNKNOWN)
                with patch.object(Path,"read_bytes",side_effect=AssertionError("retained scoped originals only")):
                    self.assertEqual(self.audit(request,renewed),
                        opaque_origin.Jump("LOCATED","verified_original_line",
                                           opaque_origin.Line("open-arc",renewed["origin"].line)))

    def test_no_library_or_missing_document_host_is_invented(self):
        request, args, _ = self.fixture(composite=True, broad=False)
        obs = request.observation
        library, = [d for d in obs.opaque if d.kind == "DEVICE/META"]
        missing, = [d for d in obs.gaps if d.reason == "missing_artifact"]
        actual = args["origin"]
        # An unrelated live row with explicit byte permission must never
        # act as the host of a library's retained opaque metadata.
        for diagnostic in (library, missing):
            granted = replace(args["diagnostic_access"],
                              sources=(opaque_impact.SourceAccess("open-arc", diagnostic),))
            self.assertEqual(self.audit(request, args | {"diagnostic_access": granted, "origin": actual}), UNKNOWN)


if __name__ == "__main__":
    unittest.main()
