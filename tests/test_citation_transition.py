"""Actual logical commits and native original bytes, independently held."""
from dataclasses import asdict, replace
from decimal import Decimal
from unittest import TestCase
from unittest.mock import patch

from forgepcb import adapters, citation_recheck, citation_transition as transition
from forgepcb import events, original_index, reread_set, source_locator
from forgepcb.event_delta import Anchor, Window
from forgepcb.event_inputs import record_commit
from forgepcb.project import canonical
import test_citation_recheck as saved_original
import test_event_inputs as inputs
import test_source_locator as native


ID = "part/test/load"
MODEL = "model/r"
TASK = "authorized-synthetic-task"
LABEL = r"C:\公开 原件#/归档:byte\同名"
R0, R1, R2 = "logic-0", "logic-1", "logic-2"


def design(revision, **options):
    value = inputs.design(revision, **options)
    stack = replace(value.stackup, scope=replace(value.stackup.scope, project_id=native.PROJECT))
    return replace(value, project_id=native.PROJECT, stackup=stack)


def commit(log, before, after):
    return record_commit(log, before, after, kind="logic_committed", operation_id="synthetic:" + after.revision,
                         cause_id="independent-logical-change", sequence=len(log.events)+1,
                         parent_event_id=log.events[-1].event_id if log.events else None)


def history(*, model=100, title="Independently changed title", evidence=(MODEL,)):
    old, new = design(R0), design(R1, title=title, model=model)
    log = events.EventLog(old.snapshot())
    commit(log, old, new)
    current = log.head("logical")
    window = Window(Anchor.of(old.snapshot()), Anchor.of(current))
    task = transition.Task(TASK, "task-scoped-independent-reader", 2, window, log.checkpoint)
    target = reread_set.Target(ID)
    dependencies = (ID, MODEL)
    prior = reread_set.Inventory(task.reader_id, 1, window.since, (
        reread_set.Read(target, dependencies, reread_set.read_fingerprint(old.snapshot(), target, dependencies)),
    ))
    facts = reread_set.Access(task.reader_id, task.generation, window, log.checkpoint, (target,), evidence,
                             (ID,), prior.fingerprint)
    return log, current, prior, task, facts


def board(revision=R1, **options):
    return native.setup(revision=revision, board_label=LABEL, **options)


def bind(task, capture, *, stored=None, first=None, last=None, grant=None, object_id=ID):
    obs, manifest, grants, _ = capture
    first = native.one(obs, "板对象") if first is None else first
    stored = saved_original.saved(capture, first, last) if stored is None else stored
    permit = transition.CitationAccess(task, object_id, stored, obs.scope, obs.profile, obs.action, manifest,
                                       first, grants["board-key"] if grant is None else grant, last)
    return permit, transition.Citation(stored, obs, first, last)


def evaluate(case, source=None, candidate=None, **options):
    log, current, prior, task, facts = case
    access = transition.Access(task, ID, facts, source)
    return transition.evaluate(log, current, **(dict(task=task, object_id=ID,
        prior_reads=prior, candidate=candidate, current_authorization=lambda *_: access) | options))


class CitationTransitionTests(TestCase):
    def test_unchanged_facts_dont_move_old_reference_even_for_identical_bytes(self):
        case = history()
        log, current, prior, task, facts = case
        self.assertEqual(log.head("logical"), current)
        actual = reread_set.compare(log, current, current_access=facts, prior_reads=prior)
        self.assertEqual(actual.rows[0].outcome, "REUSABLE")
        old = board(R0, board_text=native.pcb(with_library=False), encoding="le")
        prior_loc = saved_original.saved(old, native.one(old[0], "板对象"))
        cold = board(board_text=native.pcb(with_library=False), encoding="le")
        moved = board(board_text=native.pcb(), encoding="le")
        for present, repositioned in ((cold, False), (moved, True)):
            with self.subTest(repositioned=repositioned):
                current_loc = saved_original.saved(present, native.one(present[0], "板对象"))
                self.assertEqual((prior_loc.fragment_sha256, prior_loc.length),
                                 (current_loc.fragment_sha256, current_loc.length))
                self.assertEqual((prior_loc.offset == current_loc.offset, prior_loc.first_line == current_loc.first_line),
                                 (not repositioned, not repositioned))
                self.assertEqual(prior_loc.binding.sha256 == current_loc.binding.sha256, not repositioned)
                source, incoming = bind(task, present, stored=prior_loc)
                # Fresh grant is for the new binding; retired binding remains
                # unknown even if an old grant and old capture are replayed.
                old_source, old_incoming = bind(task, old, stored=prior_loc)
                with patch.object(citation_recheck, "recheck", wraps=citation_recheck.recheck) as indexed:
                    self.assertEqual(evaluate(case, source, incoming), transition.Result("REUSABLE", "UNKNOWN"))
                    self.assertEqual(evaluate(case, old_source, old_incoming), transition.Result("REUSABLE", "UNKNOWN"))
                    indexed.assert_not_called()
                current_source, current_incoming = bind(task, present)
                self.assertEqual(evaluate(case, current_source, current_incoming),
                                 transition.Result("REUSABLE", "VERIFIED"))
        self.assertEqual(log.checkpoint, task.checkpoint)

    def test_current_saved_citation_is_independent_of_an_older_changed_logic_read(self):
        case = history(model=101, title="A")
        log, current, prior, task, facts = case
        event, = log.events
        self.assertEqual(event.before.index()[ID], event.after.index()[ID])
        impact = events.impact(event.before, event.after)
        self.assertIn(MODEL, impact.changed_ids)
        self.assertIn(ID, impact.observe_ids)
        r0 = board(R0, encoding="be")
        saved_at_r1 = board(encoding="be")
        reobserved = board(encoding="be")
        self.assertEqual(r0[3][1].raw, reobserved[3][1].raw)
        first = native.one(saved_at_r1[0], "板框")
        loc = saved_original.saved(saved_at_r1, first, native.one(saved_at_r1[0], "板对象"))
        self.assertEqual((prior.snapshot.revision, loc.binding.revision), (R0, R1))
        # Saved citation was already captured on r1; no logical change can
        # re-issue it. Current authority only grants the exact inclusive lines.
        now_first = native.one(reobserved[0], "板框")
        now_last = native.one(reobserved[0], "板对象")
        current_grant = original_index.OriginalGrant(loc.binding, loc.first_line, loc.last_line,
                            loc.last_line-loc.first_line+1, loc.length, False)
        permit, candidate = bind(task, reobserved, stored=loc, first=now_first, last=now_last, grant=current_grant)
        self.assertIsNot(saved_at_r1[0], reobserved[0])
        original = reobserved[3][1]
        before = log.dumps(), original.raw
        with (patch.object(reread_set, "compare", wraps=reread_set.compare) as compared,
              patch.object(citation_recheck, "recheck", wraps=citation_recheck.recheck) as rechecked,
              patch.object(original_index, "locate_original", wraps=original_index.locate_original) as checked):
            self.assertEqual(evaluate(case, permit, candidate), transition.Result("REREAD", "VERIFIED"))
            compared.assert_called_once_with(log, current, current_access=facts, prior_reads=prior)
            rechecked.assert_called_once()
            checked.assert_called_once()
            self.assertIs(checked.call_args.args[0], original)
            self.assertFalse(checked.call_args.kwargs["include_bytes"])
            self.assertFalse(checked.call_args.kwargs["authorization"].allow_bytes)
        self.assertEqual((log.dumps(), original.raw), before)
        # Grant narrowing stops evidence at the read boundary; the changed
        # logical disposition is still a current independently proved fact.
        denied = replace(permit, grant=replace(current_grant, first_line=loc.last_line))
        with patch.object(original_index, "locate_original", wraps=original_index.locate_original) as checked:
            self.assertEqual(evaluate(case, denied, candidate), transition.Result("REREAD", "UNKNOWN"))
            checked.assert_not_called()

    def test_same_labels_or_bytes_cannot_supply_a_new_original_or_a_different_host(self):
        case = history()
        task = case[3]
        filename = native.pcb() + native.record("COMPONENT", "另一宿主", dict(
                    x=4, y=-5, angle=0, layerId=1, attrs={"Unique ID":"other-stable-uid"}))
        capture = board(board_text=filename)
        permit, candidate = bind(task, capture)
        other = native.one(capture[0], "另一宿主")
        other_loc = saved_original.saved(capture, other)
        same_file = replace(permit.grant.binding, artifact_id="different-original-same-label-same-bytes")
        swapped = replace(permit.manifest, entries=tuple(
            replace(e, binding=same_file) if e.binding == permit.grant.binding else e for e in permit.manifest.entries))
        foreign = replace(permit, manifest=swapped, grant=replace(permit.grant, binding=same_file))
        wrong_task = replace(permit, task=replace(task, task_id="different-task-same-generation"))
        with patch.object(citation_recheck, "recheck", wraps=citation_recheck.recheck) as tried:
            for use, supplied in (
                    (permit, replace(candidate, first=other, saved=other_loc)),
                    (foreign, candidate), (wrong_task, candidate),
                    (replace(permit, object_id="part/test/src", saved=other_loc, first=other),
                     replace(candidate, first=other, saved=other_loc)),
                    (permit, replace(candidate, first=replace(candidate.first, ticket=True))),
                    (permit, replace(candidate, first=replace(candidate.first, ticket=Decimal(candidate.first.ticket)))),
                    (permit, replace(candidate, observation=replace(candidate.observation, capability_evidence="wrong")))):
                with self.subTest(supplied=type(supplied), object_is_expected=use.object_id == ID):
                    self.assertEqual(evaluate(case, use, supplied), transition.Result("REUSABLE", "UNKNOWN"))
            tried.assert_not_called()
        self.assertEqual(evaluate(case, permit, candidate), transition.Result("REUSABLE", "VERIFIED"))

    def test_metadata_only_permission_and_fact_history_are_separate_and_current(self):
        case = history()
        _, _, prior, task, facts = case
        source, candidate = bind(task, board())
        use = transition.Access(task, ID, citation=source)
        with patch.object(reread_set, "compare", wraps=reread_set.compare) as compared:
            only_line = evaluate(case, source, candidate, current_authorization=lambda *_: use)
            compared.assert_not_called()
        self.assertEqual(only_line, transition.Result("UNKNOWN", "VERIFIED"))
        self.assertEqual(evaluate(case, source, candidate, prior_reads=replace(prior, reader_id="foreign-reader")),
                         only_line)
        wrong_fact_access = replace(facts, generation=task.generation + 1)
        self.assertEqual(evaluate(case, source, candidate, current_authorization=lambda *_:
                         replace(use, facts=wrong_fact_access)), only_line)
        with patch.object(adapters.Artifact, "sha256", property(lambda _: self.fail("revoked original was hashed"))):
            self.assertEqual(evaluate(case, None, candidate), transition.Result("REUSABLE", "UNKNOWN"))
            self.assertEqual(evaluate(case, replace(source, grant=None), candidate),
                             transition.Result("REUSABLE", "UNKNOWN"))
        self.assertEqual(evaluate(case, source, None), evaluate(case, None, candidate))
        self.assertEqual(evaluate(case, source, candidate, current_authorization=lambda *_: None), transition.Result())

    def test_revocation_at_both_boundaries_never_erases_the_other_proved_outcome(self):
        case = history()
        _, _, _, task, facts = case
        source, candidate = bind(task, board())
        access = transition.Access(task, ID, facts, source)
        early = iter((access, replace(access, citation=None), replace(access, citation=None)))
        with patch.object(citation_recheck, "recheck", wraps=citation_recheck.recheck) as checked:
            self.assertEqual(evaluate(case, source, candidate, current_authorization=lambda *_: next(early)),
                             transition.Result("REUSABLE", "UNKNOWN"))
            checked.assert_not_called()
        for changed, expected in ((replace(access, citation=None), transition.Result("REUSABLE", "UNKNOWN")),
                                  (replace(access, facts=None), transition.Result("UNKNOWN", "VERIFIED"))):
            choices = iter((access, access, changed))
            with patch.object(citation_recheck, "recheck", wraps=citation_recheck.recheck) as checked:
                self.assertEqual(evaluate(case, source, candidate, current_authorization=lambda *_: next(choices)),
                                 expected)
                checked.assert_called_once()

    def test_current_approved_projection_is_invariant_to_unrelated_private_side(self):
        results = []
        for name in ("side-withheld", "independent-hidden-name-123"):
            case = history(title=name)
            task = case[3]
            capture = board(sheet_label=name, encoding="le")
            permit, candidate = bind(task, capture)
            issued = capture[3][1]
            allowed_sha = adapters.Artifact.sha256.fget

            def guarded_sha(artifact):
                self.assertIs(artifact, issued, "do not hash unauthorized companion bytes")
                return allowed_sha(artifact)

            with patch.object(adapters.Artifact, "sha256", property(guarded_sha)):
                data = evaluate(case, permit, candidate)
                withheld = evaluate(case, None, candidate)
            self.assertEqual(data, transition.Result("REUSABLE", "VERIFIED"))
            self.assertEqual(withheld, transition.Result("REUSABLE", "UNKNOWN"))
            wire = canonical(asdict(data)), canonical(asdict(withheld))
            for text in (name, LABEL, permit.saved.fragment_sha256, candidate.first.locator,
                         MODEL, ID, permit.grant.binding.sha256, permit.grant.binding.artifact_id):
                self.assertNotIn(text, "".join(wire))
            results.append(wire)
        self.assertEqual(*results)

    def test_head_must_be_real_even_when_recheck_was_good_and_final_callback_commits(self):
        case = history()
        log, current, _, task, facts = case
        permit, candidate = bind(task, board())
        access = transition.Access(task, ID, facts, permit)
        # Same revision string, different actual committed branch is not
        # substitutable. Wrong key cannot trigger a scan on either interface.
        wrong = history(title="different committed branch at same revision")
        self.assertEqual(current.revision, wrong[1].revision)
        with (patch.object(citation_recheck, "recheck", wraps=citation_recheck.recheck) as checked,
              patch.object(reread_set, "compare", wraps=reread_set.compare) as compared):
            self.assertEqual(transition.evaluate(wrong[0], wrong[1], task=task, object_id=ID,
                prior_reads=case[2], candidate=candidate, current_authorization=lambda *_: access), transition.Result())
            checked.assert_not_called()
            compared.assert_not_called()

        # The fixture, not the bridge, commits again in the final auth call.
        calls = 0
        def next_authorization(*_):
            nonlocal calls
            calls += 1
            if calls == 3:
                commit(log, design(R1, title="Independently changed title"), design(R2, title="live task advanced"))
            return access
        self.assertEqual(evaluate(case, permit, candidate, current_authorization=next_authorization), transition.Result())
        self.assertEqual(log.head("logical").revision, R2)
        self.assertEqual(len(log.events), 2)
