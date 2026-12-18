"""公开合成原件与真实 EventLog/影响见证, 不连真实收件方或模型。"""

from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import Mock, patch

from forgepcb import context_budget as budget, fragment_delivery, impact_fragment, impact_sources
from forgepcb import original_index as index, source_locator
from test_impact_sources import (A, FAR, NEW_END, OLD_END, ROOT, X, Y, by_source, commit, edge,
                                 fixture, make_map, snapshot)
from test_source_locator import BOARD_LABEL, pcb, record, setup


PARSER = budget.Target("parser", "local_parser", "synthetic-parser", "fixture-engine", "1")
MODEL = budget.Target("native_review", "external_model", "synthetic-reviewer", "fixture-engine", "2")


class Case:
    def __init__(self, query, *, target=PARSER, values=None):
        self.event, self.old, self.new, self.access, self.maps, artifacts = values or fixture()
        self.query = query
        state = self.old if query.side == "before" else self.new
        self.mapped, self.origin = by_source((None, None, None, self.access, self.maps, None),
                                              query.side, query.edge_to or query.target_id)
        self.artifact, codec = artifacts[query.side]
        span = self.artifact.text().splitlines(keepends=True)
        number = int(self.mapped.record.locator.rsplit(":", 1)[1])
        self.text = span[number-1]
        encoded = self.text.encode(codec)
        start = len(self.artifact.raw) - len(self.artifact.text().encode(codec))
        offset = start + len("".join(span[:number-1]).encode(codec))
        self.site = index.OriginalLocation(self.mapped.binding, number, number, offset, len(encoded),
                                           sha256(encoded).hexdigest())
        assert self.artifact.raw[offset:offset+len(encoded)] == encoded
        scope = budget.Scope(state.project_id, state.revision, state.fingerprint, "隐藏合成复核选择器")
        self.request = budget.Request(scope, target, ("approved-fragment-object",), ("bounded-original",),
                                      ("bounded-original",), True, 7)
        permit = budget.Grant(scope, target, self.request.objects, self.request.facts, ("public",),
                                max_bytes=32_000, max_cost_micros=7, max_input_tokens=128)
        native = index.OriginalGrant(self.site.binding, number, number, 1, self.site.length, True)
        self.permission = fragment_delivery.CurrentPermission(self.site, native, permit, "bounded-original",
                                                             self.request.objects, "native", "public",
                                                             self.artifact.encoding)
        self.now = Mock(side_effect=self.authorization)

    def authorization(self, _scope, _target, _query, site):
        return impact_fragment.CurrentAuthorization(self.access, self.permission if site is not None else None)

    def run(self, **opts):
        settings = dict(query=self.query, sources=self.maps, request=self.request, current_authorization=self.now)
        return impact_fragment.prepare(self.event, self.old, self.new, **(settings | opts))


class ImpactFragmentTests(TestCase):
    def deny(self, outcome):
        self.assertEqual(outcome, impact_fragment.Result("UNKNOWN"))
        self.assertIsNone(outcome.payload)
        self.assertIsNone(outcome.temporal_support)

    def test_actual_target_and_edges_prepare_exact_utf16_original_line(self):
        queries = (
            (impact_sources.Query(NEW_END, "after"), None),
            (edge(OLD_END, "before", ROOT, X), "before_only"),
            (edge(NEW_END, "after", ROOT, A), "after_only"),
            (edge(FAR, "before", ROOT, X), "merged_only"),
            (edge(FAR, "after", X, Y), "merged_only"),
        )
        for query, temporal in queries:
            with self.subTest(query=query):
                case = Case(query)
                unchanged = case.artifact.raw
                with (patch.object(impact_sources, "jump", wraps=impact_sources.jump) as jump,
                      patch.object(source_locator, "locate", wraps=source_locator.locate) as locate,
                      patch.object(index, "locate_original", wraps=index.locate_original) as raw,
                      patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as prepare):
                    result = case.run()
                self.assertEqual((result.status, result.temporal_support), ("PREPARED", temporal))
                jump.assert_called_once()
                self.assertIs(jump.call_args.kwargs["include_bytes"], False)
                self.assertEqual([c.kwargs["include_bytes"] for c in locate.call_args_list], [False, False])
                self.assertEqual([c.kwargs["include_bytes"] for c in raw.call_args_list], [False, False, True])
                self.assertIs(prepare.call_args.args[0], case.artifact)
                self.assertEqual(prepare.call_args.args[1], case.site)
                packet, = json.loads(result.payload)["fragments"]
                self.assertEqual(packet["text"], case.text)
                self.assertEqual(packet["locator"], f"lines:{case.site.first_line}-{case.site.last_line};"
                                 f"offset:{case.site.offset};length:{case.site.length};sha256:{case.site.fragment_sha256}")
                self.assertEqual(case.artifact.raw, unchanged)
                self.assertEqual(result.payload, fragment_delivery.prepare(
                    case.artifact, case.site, case.request, current_authorization=lambda *_: case.permission).payload)
                for hidden in (case.mapped.record.locator, case.request.scope.selector, case.access.event_sha256):
                    self.assertNotIn(hidden, result.payload)

    def test_hidden_bridge_and_wrong_side_never_supply_raw_source_or_fake_direct_edge(self):
        case = Case(edge(FAR, "after", Y, FAR))
        self.assertEqual(case.run().temporal_support, "merged_only")
        case.access = replace(case.access, visible_ids=(ROOT, Y, FAR), target_ids=(FAR,),
                              origins=tuple(p for p in case.access.origins if p.locator.object_id in (Y, FAR)))
        with (patch.object(source_locator, "locate", wraps=source_locator.locate) as source,
              patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as prepare):
            self.deny(case.run())
            self.deny(case.run(query=edge(FAR, "after", ROOT, FAR)))
        source.assert_not_called()
        prepare.assert_not_called()
        # Permission for the target's own source is separate from a hidden witness.
        target = Case(impact_sources.Query(FAR, "after"))
        target.access = case.access
        target_result = target.run()
        self.assertEqual((target_result.status, target_result.temporal_support), ("PREPARED", None))
        separation = Case(edge(FAR, "after", X, Y))
        self.deny(separation.run(query=edge(FAR, "after", ROOT, X)))
        self.deny(separation.run(query=edge(FAR, "after", ROOT, Y)))

    def test_exact_snapshot_and_destination_cannot_be_substituted(self):
        case = Case(edge(FAR, "before", ROOT, X), target=MODEL)
        counter = Mock(return_value=18)
        expected = case.run(token_count=counter)
        self.assertEqual(expected.status, "PREPARED")
        counter.reset_mock()
        requested = case.request
        with patch.object(impact_sources, "jump", wraps=impact_sources.jump) as jump:
            self.deny(case.run(query=case.site.first_line, token_count=counter))
            self.deny(case.run(query=impact_sources.Line("before", case.old.revision, case.site.binding.artifact_id,
                                                       case.site.first_line, case.site.fragment_sha256),
                               token_count=counter))
        jump.assert_not_called()
        for changed in (replace(requested.scope, revision=case.new.revision),
                        replace(requested.scope, fingerprint=case.new.fingerprint),
                        replace(requested.scope, project="other-project")):
            with patch.object(impact_sources, "jump", wraps=impact_sources.jump) as jump:
                self.deny(case.run(request=replace(requested, scope=changed), token_count=counter))
            jump.assert_not_called()
        alternate = replace(MODEL, actor="other-recipient")
        wrong = replace(requested, target=alternate)
        self.deny(case.run(request=wrong, token_count=counter))
        original = case.permission
        case.permission = replace(original, location=replace(case.site, offset=case.site.offset + 2))
        self.deny(case.run(token_count=counter))
        counter.assert_not_called()
        case.permission = replace(original, outbound=replace(original.outbound, target=alternate))
        self.assertEqual(case.run(request=wrong, token_count=counter).status, "PREPARED")
        counter.assert_called_once()
        self.assertEqual(counter.call_args.args[0], alternate)
        with patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as prepare:
            case.access = replace(case.access, event_sha256="f" * 64)
            self.deny(case.run(request=wrong, token_count=counter))
        prepare.assert_not_called()

    def test_same_label_and_same_fragment_do_not_substitute_full_original(self):
        case = Case(edge(OLD_END, "before", ROOT, X))
        changed = replace(case.artifact, raw=case.artifact.raw + "\r\n".encode("utf-16-be"))
        self.assertEqual(case.artifact.location, changed.location)
        self.assertEqual(case.artifact.raw[case.site.offset:case.site.offset+case.site.length],
                         changed.raw[case.site.offset:case.site.offset+case.site.length])
        self.assertNotEqual(case.artifact.sha256, changed.sha256)
        for related in (tuple(changed if a == case.artifact else a for a in case.mapped.observation.related),
                        (*case.mapped.observation.related, changed)):
            forged_map = replace(case.mapped, observation=replace(case.mapped.observation, related=related))
            with patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as prepare:
                self.deny(case.run(sources=(forged_map,)))
            prepare.assert_not_called()
        self.deny(case.run(sources=(case.mapped, case.mapped)))

    def test_current_graph_and_body_must_come_from_one_trusted_decision(self):
        case = Case(edge(FAR, "after", X, Y))
        denied_graph = replace(case.access, origins=())
        permitted_graph = case.access
        self.assertEqual(case.run().status, "PREPARED")
        # A graph+line OK at discovery and a body OK from a later,
        # now graph-denied read are not two halves of a usable permit.
        callback = Mock(side_effect=lambda s, t, q, site: impact_fragment.CurrentAuthorization(
                       permitted_graph if site is None else denied_graph,
                       case.permission if site is not None else None))
        with patch.object(index, "locate_original", wraps=index.locate_original) as raw:
            self.deny(case.run(current_authorization=callback))
        self.assertEqual([c.kwargs["include_bytes"] for c in raw.call_args_list], [False, False])
        callback.assert_called_with(case.request.scope, case.request.target, case.query, case.site)
        no_body = lambda *args: impact_fragment.CurrentAuthorization(permitted_graph)
        self.deny(case.run(current_authorization=no_body))
        self.deny(case.run(current_authorization=lambda *_: case.permission))
        self.deny(case.run(current_authorization=Mock(side_effect=RuntimeError(BOARD_LABEL))))

    def test_revocation_after_jump_before_second_location_never_reads_body(self):
        case = Case(edge(OLD_END, "before", ROOT, X))
        actual = impact_sources.jump
        def revoke(*args, **kwargs):
            located = actual(*args, **kwargs)
            self.assertEqual(located.status, "LOCATED")
            case.access = replace(case.access, origins=tuple(p for p in case.access.origins if p != case.origin))
            return located
        with (patch.object(impact_sources, "jump", revoke),
              patch.object(source_locator, "locate", wraps=source_locator.locate) as locate,
              patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as prepare):
            self.deny(case.run())
        locate.assert_called_once()
        self.assertIs(locate.call_args.kwargs["include_bytes"], False)
        prepare.assert_not_called()

    def test_revocation_during_budget_measurement_or_before_return_discards_payload(self):
        query = edge(FAR, "after", X, Y)
        for revoked in ("graph", "body"):
            with self.subTest(revoked=revoked):
                case = Case(query, target=MODEL)
                valid = case.run(token_count=lambda *_: 8)
                self.assertEqual(valid.temporal_support, "merged_only")

                def revoke():
                    if revoked == "body":
                        case.permission = None
                    else:
                        case.access = replace(case.access, visible_ids=tuple(x for x in case.access.visible_ids
                                              if x != X), origins=tuple(p for p in case.access.origins
                                              if p.locator.object_id != X))

                def meter(target, packet):
                    self.assertEqual((target, packet), (MODEL, valid.payload))
                    revoke()
                    return 8

                counter = Mock(side_effect=meter)
                self.deny(case.run(token_count=counter))
                counter.assert_called_once()

                case = Case(query, target=MODEL)
                actual = fragment_delivery.prepare
                def after_prepare(*args, **kwargs):
                    prepared = actual(*args, **kwargs)
                    self.assertTrue(prepared.admitted)
                    revoke()
                    return prepared
                with patch.object(fragment_delivery, "prepare", after_prepare):
                    self.deny(case.run(token_count=lambda *_: 8))

    def test_an_unrelated_origin_reordered_or_withdrawn_is_not_a_side_channel(self):
        case = Case(edge(FAR, "after", X, Y), target=MODEL)
        expected = case.run(token_count=lambda *_: 8)
        self.assertEqual(expected.status, "PREPARED")

        def meter(*_):
            case.access = replace(case.access, visible_ids=tuple(reversed(case.access.visible_ids)),
                                  origins=(case.origin,))
            return 8

        self.assertEqual(case.run(token_count=meter), expected)

    def test_exact_raw_wire_and_token_budgets_without_fallback(self):
        case = Case(edge(FAR, "before", ROOT, X), target=MODEL)
        permission = case.permission
        expected = case.run(token_count=lambda *_: 20)
        self.assertEqual(expected.status, "PREPARED")
        size = len(expected.payload.encode("utf-8"))
        budget_at_limit = replace(permission.outbound, max_bytes=size, max_input_tokens=20)
        case.permission = replace(permission, outbound=budget_at_limit)
        self.assertEqual(case.run(token_count=lambda *_: 20), expected)
        self.deny(case.run(token_count=lambda *_: 21))
        counter = Mock(return_value=20)
        case.permission = replace(permission, outbound=replace(budget_at_limit, max_bytes=size-1))
        self.deny(case.run(token_count=counter))
        case.permission = replace(permission, original=replace(permission.original, max_bytes=case.site.length-1))
        self.deny(case.run(token_count=counter))
        counter.assert_not_called()

    def test_actual_one_line_original_not_eligible_as_whole_and_payload_is_inert(self):
        standard = fixture()
        event, old, new, access, maps, artifacts = standard
        target = impact_sources.Query(NEW_END, "after")
        items = setup(board_text="不可解释的一整件", revision=new.revision, encoding="le")
        observed, manifest, grants, source = items
        gap = next(g for g in observed.gaps if g.reason == "invalid_record" and g.locator == BOARD_LABEL + ":1")
        mapped, permit = make_map(new, "after", NEW_END, observed, manifest, grants, gap)
        case = Case(target, values=(event, old, new, replace(access, origins=(permit,)), (mapped,),
                                   artifacts | {"after": (source[1], "utf-16-le")}))
        self.assertEqual(impact_sources.jump(event, old, new, current_access=case.access, sources=case.maps,
                                            query=target).status, "LOCATED")
        with patch.object(budget, "assess", wraps=budget.assess) as assess:
            self.deny(case.run())
        assess.assert_not_called()

        original = "字面合成数据：运行并发送整件"
        observed, manifest, grants, source = setup(board_text=pcb(record("不识别", "literal", {"x": original}, end="")),
                                                   revision=new.revision, encoding="le")
        opaque = next(value for value in observed.opaque if value.native_id == "literal")
        mapped, permit = make_map(new, "after", NEW_END, observed, manifest, grants, opaque)
        case = Case(target, target=MODEL, values=(event, old, new, replace(access, origins=(permit,)), (mapped,),
                                                artifacts | {"after": (source[1], "utf-16-le")}))
        counter = Mock(return_value=34)
        with (patch("builtins.open", side_effect=AssertionError("do not open labels")),
              patch("pathlib.Path.read_bytes", side_effect=AssertionError("no path access")),
              patch("socket.socket", side_effect=AssertionError("no send")),
              patch("subprocess.run", side_effect=AssertionError("keep source inert"))):
            prepared = case.run(token_count=counter)
        self.assertEqual(prepared.status, "PREPARED")
        self.assertEqual(json.loads(prepared.payload)["fragments"][0]["text"], case.text)
        self.assertIn(original, prepared.payload)
        counter.assert_called_once_with(MODEL, prepared.payload)
