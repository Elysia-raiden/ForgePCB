"""Fixture-side author of one logical Workspace, dual RC scopes and manual timing."""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
from pathlib import Path

from forgepcb import check_plan, rule_inputs, rules, timing_obligation as timing
from forgepcb.configuration_verification import PLAN_REFERENCE
from forgepcb.event_inputs import LogicalDesign
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, decode, encode, input_digest, review_text

from a04_mixed_workspace_fixture import MixedFixture, scope, wire
from circuit_cli_fixture import SECOND_CASE, read_json
from test_a03_timing_link import _document
from test_circuit_execution import prepare_rc_bundle
from test_configuration_cli import POLICY
from test_logical_cli import CASE, VALIDATOR, prepare_review
import test_timing_obligation_workspace as reviewed


ORIGINAL = Path(__file__).with_name("fixtures") / "a05_dual_scope_originals.json"
ORIGINAL_SHA256 = "42af07a7227cf2525029a8765dd8bbf3f06fc4b4565eee26e29ae393a4609f63"


@dataclass(frozen=True)
class A05TimingFiles:
    anchor: Path
    packet: Path
    edge_source: Path


class A05DualScopeFixture(MixedFixture):
    def _edit_cases(self, design, overrides, generation):
        self.test.assertFalse(set(overrides) - set(self.contract["cases"]))
        allowed = self.contract["allowed_case_override_ohm"]
        cases, originals = [], []
        for case in design.cases:
            key = "case/" + case.scope
            if key in overrides:
                number = overrides[key]
                self.test.assertTrue(number is None or (type(number) is int and number in allowed))
                original = canonical(dict(case=key, logical_revision=design.revision, override_ohm=number))
                source, content = reviewed._original("a05:approved-case-input/" + key, generation, original)
                originals.append((source, content))
                case = replace(case, overrides=() if number is None else (("load", number, "ohm"),),
                               source=source, locator="/override_ohm")
            cases.append(case)
        return replace(design, cases=tuple(cases)), tuple(originals)

    def bootstrap(self, *, initial_case_overrides=None):
        # Both independent calendars and source originals exist before any
        # evaluation. Case B's 1-ohm override is actual case input, not a result.
        dual = ORIGINAL.read_bytes()
        self.test.assertEqual(sha256(dual).hexdigest(), ORIGINAL_SHA256)
        self.contract = json.loads(dual)
        self.test.assertEqual(canonical(self.contract).encode(), dual)
        raw = reviewed.ORIGINALS.read_bytes()
        self.test.assertEqual(sha256(raw).hexdigest(), reviewed.ORIGINALS_SHA256)
        self.manual = json.loads(raw)
        self.models = prepare_rc_bundle(self.inputs, execution="AUTO")
        self.task = self.inputs / "task.json"
        bundle_path = self.inputs / "bundle.json"
        bundle = read_json(bundle_path)
        original = Source("independent-a05-dual-case-table", "1", ORIGINAL_SHA256)
        logical = decode(LogicalDesign, bundle["logical"])
        first, = logical.cases
        second = replace(first, id=SECOND_CASE.rsplit("/", 1)[-1], locator="/cases/secondary", source=original)
        logical, originals = self._edit_cases(replace(logical, cases=(first, second)), initial_case_overrides or {}, 1)
        bundle["logical"] = encode(logical)
        prior, = (item for item in bundle["task"]["sources"] if item[0]["reference"] == POLICY)
        policy = json.loads(prior[1])
        policy["checks"] = {VALIDATOR: dict(required=True, default="AUTO"),
                            timing.CHECK_ID: dict(required=True, default="MANUAL")}
        policy_source, text = reviewed._original(POLICY, "a05-independent-rc-and-timing", canonical(policy))
        bundle["task"]["sources"].remove(prior)
        bundle["task"]["locks"] = [row for row in bundle["task"]["locks"] if row[:2] != ["logical", "title"]]
        bundle["task"]["sources"] += [(asdict(original), dual.decode()), (asdict(policy_source), text)]
        bundle["task"]["sources"] += [(asdict(source), contents) for source, contents in originals]
        wire(bundle_path, bundle)
        wire(self.task, bundle["task"])
        draft = self.inputs / "ready.json"
        raw_draft = read_json(draft) | dict(checks={VALIDATOR: "AUTO", timing.CHECK_ID: "MANUAL"})
        wire(draft, raw_draft)
        initialized = self.config("init", "--bundle", bundle_path)
        preview = self.config("preview", "--draft", draft)
        result = self.config("confirm", "--pin", initialized["pin"], "--draft", draft,
                             "--preview-digest", preview["preview_digest"], "--operation-id", "a05-confirm",
                             "--actor", "independent-configuration-fixture")
        self.test.assertEqual(result["state"], "COMMITTED")
        self.controls = self.root / "a05-independent-authorities"
        self.reports = self.root / "a05-presented-originals"
        self.controls.mkdir()
        self.reports.mkdir()
        return self.config("show")

    def trusted_local(self, *, cost=40):
        super().trusted_local(cost=cost)
        # Independent fixture allows up to four successive dual-scope cuts.
        independent = read_json(self.local)
        independent["budget"]["max_calls"] = 8
        wire(self.local, independent)

    def scoped_local(self, case):
        self.test.assertIn(case, self.contract["cases"])
        document = read_json(self.local)
        document["capability"]["scope"] = scope(case)
        return wire(self.controls / (case.rsplit("/", 1)[-1] + "-local.json"), document)

    def _authorize(self, package, logical, plan, profile):
        self.test.assertIn(profile, self.contract["timing_profiles"])
        early, = [row for row in plan["rules"] if row["validator"] == VALIDATOR]
        early = early | dict(hard=True, interval=dict(lower=self.contract["rc_lower_mv"], upper=None),
                             selector=early["selector"] | dict(objects=sorted(self.contract["cases"])))
        requirement, text = reviewed._original("a05:handwritten-timing-requirement", "1",
                                                reviewed._requirement_text(self.manual))
        locator = f"requirement:{requirement.reference}@{requirement.revision}:requirement_original:{requirement.sha256}"
        manual = rules.Rule(self.manual["rule_id"], "1", locator, rules.Selector(objects=(self.manual["object_id"],)),
            ("run",), "logical", timing.METRIC, "us", rules.Interval(self.manual["minimum_us"], None),
            timing.CHECK_ID, timing.CHECKER_VERSION)
        catalog = tuple(sorted((decode(rules.Rule, json.loads(canonical(early))), manual),
                               key=lambda rule: rule.rule_id))
        compiled = rule_inputs.precheck(logical, catalog)
        row, = (row for row in compiled["activations"] if row["check_id"] == timing.CHECK_ID)
        activation = check_plan.activation_key(compiled, row, generation=plan["generation"])
        evidence, originals_sha = reviewed._prepare_evidence(self.manual, logical, activation, profile, requirement)
        plan |= dict(rules=list(map(asdict, catalog)), catalog_sha256=compiled["catalog_hash"],
                     budget=dict(max_calls=2, max_cost_micros=9),
                     execution={key: plan["execution"][VALIDATOR] for key in (VALIDATOR, timing.CHECK_ID)})
        plan_source, plan_text = reviewed._original(PLAN_REFERENCE, package.generation, canonical(plan))
        anchor, anchor_text = reviewed._original(timing.ANCHOR_REFERENCE, package.generation, canonical(dict(
            format=timing.ANCHOR_FORMAT, project_id=logical.project_id, revision=logical.revision, domain="logical",
            target=asdict(activation), plan_source=asdict(plan_source), originals_sha256=originals_sha, work_limit=100)))
        sources = tuple((source, contents) for source, contents in package.sources if source.reference not in
                        (PLAN_REFERENCE, timing.ANCHOR_REFERENCE, requirement.reference))
        sources = tuple(pair for pair in sources if not pair[0].reference.startswith("a02:trace:"))
        package = replace(package, sources=sources + ((requirement, text), (plan_source, plan_text), (anchor, anchor_text))
                          + reviewed._registered_capture_sources(self.manual, profile))
        name = "timing-generation-" + str(plan["generation"])
        packet = wire(self.reports / (name + ".json"), _document(evidence))
        external = Source("a05:independent-edge:" + name, "1", sha256(packet.read_bytes()).hexdigest())
        return package, catalog, A05TimingFiles(
            wire(self.controls / (name + "-anchor.json"), asdict(anchor)), packet,
            wire(self.controls / (name + "-edge-source.json"), asdict(external)))

    def edit_dual(self, prior, label, resistance, profile, *, case_overrides=None, title=None):
        export = wire(self.root / (label + "-before.json"),
                      self.config("show", "--pin", prior["pin"], "--include-logical"))
        before = decode(LogicalDesign, read_json(export)["logical"])
        folder = self.root / label
        live_resistance, = (part.value for item in before.circuits for part in item.parts if part.id == "load")
        if resistance is None:
            resistance = live_resistance
        _, approval = prepare_review(self.task, export, folder, operation=label, resistance=resistance)
        package = decode(TaskPackage, read_json(folder / "task.json"))
        target = decode(LogicalDesign, read_json(folder / "target.json"))
        target, additional = self._edit_cases(target, case_overrides or {}, package.generation)
        if title is not None:
            target = replace(target, title=title)
        if case_overrides or title is not None:
            whitelist = (*(("circuit/test", "drawing", "part/test/load") if resistance != live_resistance else ()),
                         *sorted(case_overrides or ()), *(("title",) if title is not None else ()))
            identifier, rationale = "a05-approved-unique-input", "independent fixture authorization for exact changed facts"
            old = decode(Approval, read_json(approval))
            package = replace(package, requirements=((identifier, rationale),),
                              rules=tuple(("logical", key) for key in whitelist),
                              sources=tuple(pair for pair in package.sources if pair[0] != old.evidence) + additional)
            text = review_text(package, before, target, operation_id=label, requirement_id=identifier,
                               rationale=rationale, whitelist=whitelist)
            proof, text = reviewed._original("a05:independent-edit:" + label, package.generation, text)
            package = replace(package, sources=package.sources + ((proof, text),))
            wire(folder / "target.json", encode(target))
            wire(approval, encode(Approval("fill-from-rebound-parent", input_digest(target), label,
                                          identifier, rationale, proof, whitelist)))
        plan, = (json.loads(text) for source, text in package.sources if source.reference == PLAN_REFERENCE)
        authorized, rules, originals = self._authorize(package, target, plan, profile)
        wire(folder / "task.json", encode(authorized))
        changed_ids = ["title"] if title is not None and resistance == live_resistance and not case_overrides else None
        head = self._replace_and_commit(prior, label, export, folder, approval,
                                        required_mv=self.contract["rc_lower_mv"], changed_ids=changed_ids)
        self.test.assertEqual({(row["check_id"], row["scope"]) for row in head["verification_plan"]["auto_candidates"]},
                             {(VALIDATOR, scope(CASE)), (VALIDATOR, scope(SECOND_CASE))})
        obligation, = head["verification_plan"]["manual_pending"]
        self.test.assertEqual((obligation["target"]["check_id"], obligation["hard"]), (timing.CHECK_ID, True))
        self.latest_catalog, self.latest_timing_files = rules, originals
        return head, rules, originals

    def edit_title(self, prior, operation, title, *, required_mv=None, profile="500"):
        if required_mv is not None:
            self.test.assertEqual(required_mv, self.contract["rc_lower_mv"])
        return self.edit_dual(prior, operation, None, profile, title=title)[0]
