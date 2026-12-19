"""H86: real saved premises, independently retained old read, scoped explanation."""
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import event_delta, events, impact_trace, recovery_brief, reread_reason as why, reread_set
from forgepcb import resume_digest, resume_window, revision_resume_brief as handoff
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, input_digest, review_text
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue
from test_event_inputs import design, source


TARGET, PREMISE = "channel/link", "stackup"
DEPS = (TARGET, PREMISE)  # independently declared complete old read scope
READ_TARGET = reread_set.Target(TARGET)
READER, MODE = "scoped synthetic operator", "run"
PROJECT, CHILD = "demo", "synthetic local inspection descriptor"
BASE = 5000
PREMISES = (BASE, BASE, 6000, 7000, 8000, BASE)
NOISE = "Synthetic hidden title change / never publish"
APPROVALS = ("unrelated-title", "material-6000", "material-7000", "material-8000", "restore-material")


def pin(event, *, disclose):
    return why.EventPin(event.sequence, sha256(event.dumps().encode("utf-8")).hexdigest(), disclose)


def thickness(actual):
    return next(layer.thickness_nm.upper for layer in actual.stackup.layers if layer.kind == "dielectric")


@contextmanager
def only_reads():
    with ExitStack() as watches:
        spies = [watches.enter_context(patch.object(owner, name, side_effect=AssertionError("unexpected " + name)))
                 for owner, methods in ((Workspace, ("_save", "_publish", "commit_logical", "reconcile")),
                                        (VerificationQueue, ("request", "claim", "finish")))
                 for name in methods]
        yield
        for checked in spies:
            checked.assert_not_called()


class RecordedChain:
    """Authorized writer fixture; its trusted old read precedes all edits."""

    def __init__(self, resources, *, count=5, noise=NOISE):
        directory = Path(resources.enter_context(TemporaryDirectory()))
        self.path = directory / "history.sqlite"
        writer = resources.enter_context(closing(sqlite3.connect(self.path)))
        # Exact old value and successive requirements are authored here,
        # independent of every consumer's event, comparison and summary output.
        self.values = [design(str(n+1), title="Initial title" if n == 0 else noise, thickness=value)
                       for n, value in enumerate(PREMISES)]
        ordinary = tuple((source(key), key) for key in
                         ("logic", "v", "r", "lib", "expect", "stack", "copper", "core", "mask"))
        draft = TaskPackage(PROJECT, 1, (("D", "confirmed local stackup study and title edit"),), (),
                            ordinary, "local compare:v3", MODE, (("logical", "title"), ("logical", PREMISE)))
        approvals = []
        for index, operation in enumerate(APPROVALS):
            expected_key = "title" if index == 0 else PREMISE
            text = review_text(replace(draft, generation=index+1), self.values[index], self.values[index+1],
                               operation_id=operation, requirement_id="D", rationale="isolated approved observation",
                               whitelist=(expected_key,))
            review = Source("independently pinned review for " + operation, str(index+1),
                            sha256(text.encode("utf-8")).hexdigest())
            ordinary += ((review, text),)
            approvals.append(Approval("", input_digest(self.values[index+1]), operation, "D",
                                      "isolated approved observation", review, (expected_key,)))

        store = Workspace.create(writer, replace(draft, sources=ordinary), logical=self.values[0])
        first = store.recover()
        self.start = first["inputs"]["logical"].snapshot()
        old = reread_set.Read(READ_TARGET, DEPS, reread_set.read_fingerprint(self.start, READ_TARGET, DEPS))
        self.prior = reread_set.Inventory(READER, first["task"].generation, event_delta.Anchor.of(self.start), (old,))
        self.prior_pin = self.prior.fingerprint  # stored before the first engineering change
        self.old_observation = handoff.PreviouslyRead(store.origin, first["task"].generation,
                                                     first["checkpoint"], self.prior.snapshot)
        self.tails = [first]
        for index in range(count):
            saved = self.tails[-1]
            ack = store.commit_logical(self.values[index+1], replace(approvals[index], pin=saved["pin"]))
            assert ack["state"] == "COMMITTED"
            self.tails.append(store.recover())
        origin = store.origin
        writer.close()
        receiver = resources.enter_context(closing(sqlite3.connect(self.path)))
        self.cold = Workspace(receiver, origin)
        self.saved = self.cold.recover(expected=self.tails[-1]["pin"])
        self.log = events.EventLog.loads(self.saved["event_log"], expected=self.saved["checkpoint"])
        self.final = self.log.head("logical")
        self.window = event_delta.Window(self.prior.snapshot, event_delta.Anchor.of(self.final))
        self.generation = self.saved["task"].generation
        self.access = reread_set.Access(READER, self.generation, self.window, self.saved["checkpoint"],
                                       (READ_TARGET,), (PREMISE,), (TARGET,), self.prior_pin)
        # The current controller grants inspection of the innocuous early
        # event, but never presentation of its details. All other selections
        # are explicit, independent grants over verified actual receipts.
        self.pins = tuple(pin(event, disclose=index != 0) for index, event in enumerate(self.saved["events"]))
        current_value = self.saved["inputs"]["logical"]
        assert self.final == current_value.snapshot()
        assert thickness(current_value) == PREMISES[count]

        grant = resume_digest.Access(event_delta.Access(READER, 17, self.window, DEPS),
                                    self.saved["checkpoint"], self.generation)
        chosen = replace(self.final, facts=tuple(f for f in self.final.facts if f.object_id in DEPS))
        # A separately owned complete synthetic queue for these two exact
        # visible facts; explicitly no check requests for this read fixture.
        self.queue = VerificationQueue(chosen, "independently scoped empty review", generation=self.generation)
        self.findings = resume_digest.FindingScope(grant, self.queue, event_delta.Anchor.of(chosen))
        common = recovery_brief.ReadAccess(self.cold, PROJECT, ("parents", "generation", "actions"),
                                           self.saved["pin"], ("logical",))
        location = recovery_brief.CurrentContext(PROJECT, self.generation, CHILD, CHILD,
                                                 workspace_pin=self.saved["pin"])
        resume = resume_window.Access(common, location, grant, self.prior.snapshot,
                    resume_window.Findings(origin, self.findings, digest("synthetic scoped empty checker list")))
        self.joint = handoff.Access(resume, self.old_observation, self.access)

    def explanation(self, *, pins=None, log=None, display=(TARGET, PREMISE)):
        authority = why.Disclosure(self.access.reader_id, self.access.generation, self.window,
                                   self.access.checkpoint, self.pins if pins is None else pins, display, (PREMISE,))
        return why.read(self.log if log is None else log, self.final,
                        current_access=why.Access(self.access, authority), prior_reads=self.prior)

    def summary(self):
        return handoff.read(self.cold, self.window, current_authorization=lambda: self.joint,
                            prior_reads=self.prior)

    def state(self):
        return (self.path.read_bytes(), self.log.dumps(), self.log.checkpoint, self.queue.snapshot,
                self.queue.generation, self.queue.notifications, self.queue.archive)


class RereadOriginChainFlowTests(TestCase):
    def chain(self, **kwargs):
        return RecordedChain(self.enterContext(ExitStack()), **kwargs)

    def test_first_actual_invalidation_survives_three_changes_and_return_to_old_value(self):
        chain = self.chain()
        self.assertEqual(tuple(thickness(row["inputs"]["logical"]) for row in chain.tails), PREMISES)
        self.assertEqual(tuple(event.operation_id for event in chain.log.events), APPROVALS)
        self.assertEqual([event.record()["changed_ids"] for event in chain.log.events],
                         [("title",), *((PREMISE,) for _ in range(4))])
        self.assertEqual(tuple((f.object_id, f.value_ref, f.depends_on) for f in chain.start.facts if f.object_id in DEPS),
                         tuple((f.object_id, f.value_ref, f.depends_on) for f in chain.final.facts if f.object_id in DEPS))
        self.assertNotEqual(chain.start.revision, chain.final.revision)
        first = chain.log.events[1]
        self.assertNotEqual(first.event_id, chain.log.events[-1].event_id)
        before = chain.state()
        with (only_reads(),
              patch.object(reread_set, "compare", wraps=reread_set.compare) as actual_decision,
              patch.object(impact_trace, "explain", wraps=impact_trace.explain) as actual_explanation,
              patch.object(resume_digest, "read", wraps=resume_digest.read) as actual_page):
            report = chain.explanation()
            brief = chain.summary()
        self.assertGreaterEqual(actual_decision.call_count, 2)
        actual_explanation.assert_called_once()
        self.assertEqual(actual_explanation.call_args.args[0], first)
        self.assertGreaterEqual(actual_page.call_count, 1)
        self.assertEqual((report.status, report.reason), ("REVIEWED", "selected_targets"))
        (row,) = report.rows
        self.assertEqual((row.object_id, row.current, row.outcome), (TARGET, "OBSERVED", "REREAD"))
        loc = (impact_trace.Locator("before", "2", TARGET), impact_trace.Locator("after", "3", TARGET))
        self.assertEqual(row.first_cause, why.Cause(first.event_id, TARGET, "dependency_recheck", "retained", loc,
                         impact_trace.Witness(PREMISE, "both", (impact_trace.Edge(PREMISE, TARGET, loc),))))
        self.assertEqual(brief, handoff.Brief("READ", "committed_read_only",
                         (handoff.Change(PREMISE, "updated"),) * 4, None, (
                         handoff.ReadDecision(TARGET, "OBSERVED", "REREAD", "read_dependencies_changed"),)))
        self.assertEqual(chain.state(), before)
        exposed = canonical([asdict(report), asdict(brief)])
        for private in (NOISE, "unrelated-title", chain.log.events[0].event_id, chain.log.events[-1].event_id,
                        chain.access.checkpoint, chain.prior_pin, str(chain.path)):
            self.assertNotIn(private, exposed)

    def test_later_revocation_cannot_erase_proven_first_and_older_gap_cannot_be_skipped(self):
        chain = self.chain()
        full = chain.explanation()
        first = chain.log.events[1]
        with only_reads():
            # Current comparison and current historical display-read are
            # distinct; the third event is not open to the explanation.
            late_withdrawal = tuple(p for p in chain.pins if p.sequence != 3)
            self.assertEqual(chain.explanation(pins=late_withdrawal), full)
            earlier_gap = tuple(p for p in chain.pins if p.sequence != first.sequence)
            event_dumps = events.EngineeringEvent.dumps
            with (patch.object(events.EngineeringEvent, "dumps", autospec=True, side_effect=event_dumps) as consumed,
                  patch.object(impact_trace, "explain", wraps=impact_trace.explain) as trace):
                incomplete = chain.explanation(pins=earlier_gap)
            # The comparator may use its independently granted complete
            # history. The narrower explanation did not open the absent pin
            # or any later evidence to replace the missing prefix.
            self.assertEqual([call.args[0] for call in consumed.call_args_list], [chain.log.events[0]])
            trace.assert_not_called()
            self.assertEqual(incomplete, why.Report("REVIEWED", "selected_targets",
                                                   (why.Row(TARGET, "OBSERVED", "REREAD"),)))
            inspect_only = tuple(replace(p, disclose_location=False) if p.sequence == first.sequence else p
                                 for p in chain.pins)
            self.assertEqual(chain.explanation(pins=inspect_only), incomplete)
            self.assertEqual(chain.summary().reads[0].outcome, "REREAD")
        payload = canonical(asdict(incomplete))
        for event in chain.log.events:
            self.assertNotIn(event.event_id, payload)
        self.assertNotIn("first_cause_count", payload)

    def test_actual_missing_middle_archive_and_withdrawal_do_not_return_partial_success(self):
        chain = self.chain()
        before = chain.state()
        # Real independently retained older bytes are readable in their own
        # cut only. With the trusted final checkpoint a transport copy with
        # an omitted intermediate event cannot produce today's EventLog.
        missing = json.loads(chain.saved["event_log"])
        missing["events"].pop(2)
        with self.assertRaises(ValueError):
            events.EventLog.loads(canonical(missing), expected=chain.saved["checkpoint"])
        earlier = chain.tails[2]
        prefix = events.EventLog.loads(earlier["event_log"], expected=earlier["checkpoint"])
        with (only_reads(), patch.object(impact_trace, "explain", wraps=impact_trace.explain) as trace):
            self.assertEqual(chain.explanation(log=prefix), why.Report("UNKNOWN", "history_unverified"))
            digest_page = resume_digest.read(prefix, chain.window, current=chain.findings.access,
                                             finding_scope=chain.findings)
            self.assertEqual((digest_page.status, digest_page.rows, digest_page.omitted, digest_page.next_query),
                             ("UNAVAILABLE", (), None, None))
            self.assertEqual(why.read(chain.log, chain.final, current_access=None, prior_reads=chain.prior),
                             why.Report("BLOCKED", "current_access_unavailable"))
            trace.assert_not_called()
        self.assertEqual(chain.state(), before)

    def test_unavailable_first_cause_is_neutral_to_unrelated_title_and_real_no_change_still_reuses(self):
        one, two = self.chain(), self.chain(noise="other unpresentable synthetic title")
        self.assertNotEqual(one.log.checkpoint, two.log.checkpoint)
        steady = self.chain(count=0)
        before_one, before_two, before_steady = one.state(), two.state(), steady.state()
        with only_reads():
            # Early timeline inspection permission is absent, so irrespective
            # of the hidden title the first cause is unproved. Current signed
            # impact can still say the old read requires a fresh observation.
            a, b = (x.explanation(pins=x.pins[1:]) for x in (one, two))
            self.assertEqual(a, b)
            self.assertEqual(a.rows, (why.Row(TARGET, "OBSERVED", "REREAD"),))
            self.assertEqual(one.summary(), two.summary())
            self.assertEqual(steady.explanation().rows, (why.Row(TARGET, "OBSERVED", "REUSABLE"),))
            unchanged = steady.summary()
            self.assertEqual((unchanged.state, unchanged.changes, unchanged.reads),
                             ("NO_CHANGE", (), (
                              handoff.ReadDecision(TARGET, "OBSERVED", "REUSABLE", "verified_unchanged_read"),)))
        self.assertEqual((one.state(), two.state(), steady.state()), (before_one, before_two, before_steady))
