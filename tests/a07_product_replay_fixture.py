"""Independent authored inputs and public CLI/controller driver for A07."""

from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from typing import NamedTuple

from forgepcb import check_plan, power_timing as edge, rule_inputs, rules
from forgepcb import timing_admission as manual, timing_obligation as timing
from forgepcb.circuit_evidence import CHECK_ID as RC, VERSION as RC_VERSION, Case, Circuit, Model, Part
from forgepcb.circuit_finding_issuer import CircuitFindingController, RecheckGrant, read_issued_history
from forgepcb.circuit_frontier_issuer import FrontierIssuer, Head, Owner, TimingBinding, TimingInput
from forgepcb.circuit_session import load_local, open_circuit_audit_workspace
from forgepcb.context_ledger import Ledger
from forgepcb.event_inputs import LogicalDesign
from forgepcb.project import canonical, digest
from forgepcb.source_checks import PinTable, Source
from forgepcb.stackup import Layer, Mask, Scope, Stackup
from forgepcb.transaction_inputs import Approval, TaskPackage, decode, encode, input_digest, review_text
from forgepcb.transactions import Workspace


ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = Path(__file__).with_name("fixtures") / "a07_product_replay_originals.json"
ORIGINAL_SHA256 = "41044349b7beecc414a268c3412959c1e9d672f2165c103279bf0afd71f107a0"
TIMING_CLOCK = "a07-independent-edge-sequence"
RC_CLOCK = "a07-independent-rc-observation-sequence"
RC_RULE = "a07-independent-voltage-floor"
POLICY = "forgepcb.configuration-policy"
PLAN = "forgepcb.configuration-plan"


def source(reference, text, revision="1"):
    return Source(reference, str(revision), sha256(text.encode("utf-8")).hexdigest()), text


def wire(path, value):
    path.write_bytes(canonical(value).encode("utf-8"))
    return path


def scope(case):
    return "rules:" + digest([RC_RULE, "logical", "run", "case/test/" + case, "case"])


class EdgeFiles(NamedTuple):
    anchor: Path
    packet: Path
    original: Path


class A07Replay:
    def __init__(self, test, root):
        self.t = test
        self.root = root
        independent = ORIGINAL.read_bytes()
        self.t.assertEqual(sha256(independent).hexdigest(), ORIGINAL_SHA256)
        self.original = json.loads(independent)
        self.t.assertEqual(canonical(self.original).encode(), independent)
        self.project = self.original["rc"]["project"]
        self.cases = tuple(self.original["rc"]["cases"])
        self.working = root / "synthetic work # A07"
        self.authored = root / "authored before evaluation"
        self.trusted = root / "independent authority"
        self.presented = root / "presented reports"
        self.artifacts = self.working / "artifacts"
        self.replicas = self.working / "indexes"
        self.model_dir = root / "runtime originals"
        for directory in (self.working, self.authored, self.trusted, self.presented,
                          self.artifacts, self.replicas, self.model_dir):
            directory.mkdir()
        self.db = self.working / "workspace.sqlite"
        self.origin_file = self.working / "origin.txt"
        self.ledger_file = self.working / "ledger.sqlite"
        self.rc_control = self.trusted / "rc-control.sqlite"
        self.frontier_store = self.trusted / "frontier.sqlite"
        self.tick = 0
        self.rc_tick = 700

    def cli(self, family, action, *args, code=0, db=None):
        # Use only the packaged entry point. No observer, hooks, worker wrapper,
        # cross-test imports or retained hand-off scripts.
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONSTARTUP")
               and not k.startswith("FORGEPCB_TEST_")}
        out = subprocess.run([sys.executable, "-S", "-B", "-m", "forgepcb", family, action,
            "--db", str(db or self.db), "--origin", str(self.origin_file), *map(str, args)],
            cwd=ROOT, env=env, capture_output=True, encoding="utf-8", timeout=55)
        allowed = code if isinstance(code, tuple) else (code,)
        self.t.assertIn(out.returncode, allowed, (family, action, out.stdout, out.stderr))
        self.t.assertEqual(out.stderr, "")
        self.t.assertEqual(len(out.stdout.splitlines()), 1, out.stdout)
        return json.loads(out.stdout)

    def boot(self):
        model_sources = {name: source("a07:primitive-model:" + name, value)
                         for name, value in (("d", "pulse model"), ("r", "resistor model"), ("c", "cap model"))}
        models = tuple(Model(key, kind, ("p", "n"), 1, upper, ("run",), model_sources[key][0], "/domain")
                       for key, kind, upper in (("d", "source", 3000), ("r", "resistor", 200), ("c", "capacitor", 2000)))
        rc = self.original["rc"]
        parts = (Part("pulse", "d", rc["supply_mv"], "mV", (("p", "in"), ("n", "ground"))),
                 Part("load", "r", rc["base_ohm"], "ohm", (("p", "in"), ("n", "sense"))),
                 Part("cap", "c", rc["cap_nf"], "nF", (("p", "sense"), ("n", "ground"))))
        netlist = source("a07:logical-circuit", "independently authored pulse RC")
        case_originals = {case: source("a07:expected-case:" + case, canonical(
            dict(case=case, period_us=100, high_us=40, cycles=5, override=None))) for case in self.cases}
        circuit = Circuit("test", "ground", parts, netlist[0], "/logical", True)
        cases = tuple(Case(name, "test", "run", "authored",
            tuple((part.id, pin, net) for part in parts for pin, net in part.pins), (), "pulse", "sense",
            (("ground", 0), ("in", 0), ("sense", 0)), 100, 40, 5, 2, 180, 1520,
            case_originals[name][0], "/trace") for name in self.cases)
        inputs = ROOT / "examples" / "control"
        library = source("a07:public-pin-mux", (inputs / "stm32g030f6p6.json").read_text(encoding="utf-8"))
        extraction = source("a07:independent-logical-footprints", "logical primitive pin tables")
        pins = tuple(PinTable(extraction[0], m.id, "1", "/pins", ("fixture-a07-extraction",),
                             m.id, "synthetic", (("1", "p"), ("2", "n")), True) for m in models)
        stack_src, copper, core, mask = (source("a07:" + name, name) for name in ("stack", "copper", "core", "mask"))
        layer = Layer("top", "copper", rules.Interval(1, 2), copper[0])
        stack = Stackup(Scope(self.project, "1", "link", "area", "run", "top", ("ref",), "single", 1000),
            stack_src[0], (layer, Layer("core", "dielectric", rules.Interval(4, 5), core[0], rules.Interval(2, 3)),
                           replace(layer, layer_id="ref")), Mask(mask[0], False))
        design = LogicalDesign(self.project, "1", "synthetic A07 design", (circuit,), models, cases, pins, stack)
        checks = {RC: dict(required=True, default="AUTO"), timing.CHECK_ID: dict(required=True, default="MANUAL")}
        lock = self.original["configuration"]["locked_console"]
        self.policy, policy_text = source(POLICY, canonical(dict(library=asdict(library[0]), locks={"console": lock},
                                                                checks=checks)))
        all_sources = (*model_sources.values(), netlist, *case_originals.values(), library, extraction,
                       stack_src, copper, core, mask, (self.policy, policy_text))
        self.task = TaskPackage(self.project, 1, (("configuration", "independent SI1 confirmation"),),
            (), all_sources, "fixture-a07/1", "run", (("logical", "configuration"),))
        bundle = wire(self.authored/"bundle.json", dict(task=encode(self.task), logical=encode(design)))
        draft = dict(requirements=json.loads((inputs / "board.json").read_bytes()), library=asdict(library[0]),
                     checks={RC: "AUTO", timing.CHECK_ID: "MANUAL"})
        ready = wire(self.authored/"ready.json", draft)
        draft["requirements"]["ports"]["console"]["instances"] = [self.original["configuration"]["conflict_console"]]
        conflict = wire(self.authored/"conflict.json", draft)
        initial = self.cli("config", "init", "--bundle", bundle)
        pin = initial["pin"]
        before = self.storage()
        denied = self.cli("config", "preview", "--draft", conflict, code=1)
        one, = denied["conflicts"]
        self.t.assertEqual((denied["status"], denied["can_confirm"], one["code"], one["instance"], one["source"]),
            ("CONFLICT", False, "locked_instance_excluded", lock, asdict(self.policy) | {"locator": "/locks/console"}))
        valid = self.cli("config", "preview", "--draft", ready)
        self.t.assertEqual((valid["pin"], valid["status"], valid["can_confirm"]), (pin, "READY", True))
        args = ("--pin", pin, "--preview-digest", valid["preview_digest"], "--operation-id", "a07-config",
                "--actor", "independent-authorized-fixture")
        self.cli("config", "confirm", "--draft", conflict, *args, code=2)
        self.t.assertEqual(self.storage(), before)
        saved = self.cli("config", "confirm", "--draft", ready, *args)
        self.t.assertEqual((saved["state"], saved["event"]["changed_ids"]), ("COMMITTED", ["configuration"]))
        after = self.storage()
        self.t.assertEqual(self.cli("config", "confirm", "--draft", ready, *args), saved)
        self.t.assertEqual(self.storage(), after)
        self.origin = self.origin_file.read_text(encoding="ascii").strip()

        solver = Path(os.environ["FORGEPCB_NGSPICE"]).resolve(strict=True)
        trusted_solver = os.environ["FORGEPCB_NGSPICE_SHA256"]
        with solver.open("rb") as stream:
            from hashlib import file_digest
            self.t.assertEqual(file_digest(stream, "sha256").hexdigest(), trusted_solver)
        runtime_sources = []
        for model_id, (basis, raw) in model_sources.items():
            rel = model_id + ".original"
            (self.model_dir / rel).write_bytes(raw.encode("utf-8"))
            runtime_sources.append(dict(model_id=model_id, reference=basis.reference, revision=basis.revision, path=rel))
        self.locals = {}
        for case in self.cases:
            self.locals[case] = wire(self.trusted/(case+"-local.json"), dict(
                format="forgepcb.circuit-local/1", scene="synthetic-a07-scene", model_root=str(self.model_dir.resolve()),
                models=runtime_sources, capability=dict(project=self.project, domain="logical", mode="run", check_id=RC,
                    scope=scope(case), checker_version=RC_VERSION, owner="a07-operator", model_ids=["c", "d", "r"],
                    serial=1, state="available"), solver=dict(library=str(solver), sha256=trusted_solver, max_points=400),
                budget=dict(project=self.project, pool="a07-independent-rc", max_calls=12, max_bytes=200_000,
                            max_input_tokens=0, max_cost_micros=100)))
        self.ledger = Ledger.create(self.ledger_file, load_local(self.locals[self.cases[0]]).budget)
        self.controller = CircuitFindingController.create(
            self.rc_control, self.artifacts, self.replicas, origin=self.origin, ledger=self.ledger)
        self.timing_auth, self.timing_head = manual.create(self.trusted/"timing.sqlite", issuer_id="a07-manual-authority",
            origin=self.origin, project_id=self.project, clock_domain=TIMING_CLOCK)
        owner = Owner(digest("a07-retained-d1-authority"), self.origin, self.project, self.ledger_file.as_uri(),
                      digest(asdict(self.ledger.budget)), str(self.rc_control), None,
                      timing=TimingBinding(self.timing_auth.issuer_id, self.timing_auth.store_id,
                                           str(self.timing_auth.store_path), TIMING_CLOCK))
        self.issuer = FrontierIssuer.create(self.frontier_store, owner=owner)
        self.owner_file = wire(self.trusted/"frontier-owner.json", asdict(owner))
        self.frontier_head = Head(0, "0"*64)
        self.head_file = self.trusted/"frontier-head.json"
        self.timing_file = self.trusted/"timing-control-input.json"
        return self.cli("config", "show")

    def storage(self):
        return {str(p.relative_to(self.working)): (sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
                for p in self.working.rglob("*") if p.is_file()}

    def read(self):
        return open_circuit_audit_workspace(self.db, self.origin_file)

    def _timing_requirement(self):
        spec = self.original["manual"]
        return edge.Delay(spec["rule"], "run", edge.Event("rail", "rail_stable", 1700, 1900, spec["hold_us"]),
                          edge.Event("reset_n", "rise"), spec["min_us"], None, (("reset_n", False),))

    def _claimed_trace(self, original):
        return original

    def _edge_packet(self, target, activation, profile, requirement):
        manual_spec = self.original["manual"]
        delay = self._timing_requirement()
        cases = tuple(edge.Case("run", key, tuple(sorted(facts.items())))
                      for key, facts in sorted(manual_spec["cases"].items()))
        req = edge.Review(target.revision, activation.scope, delay.fingerprint, "requirement", "independent-spec",
                                                     requirement, "/delay", ("a07-authored-rule",), True)
        times = manual_spec["profiles"][profile]
        traces, reviews, capture_sources = [], {}, []
        for case in cases:
            if case.id not in times:
                continue
            sample = times[case.id]
            trace = edge.Trace(case, (("rail", 0), ("reset_n", False)),
                               ((sample[0], "rail", 1800), (sample[1], "reset_n", True)), 4000)
            basis, raw = source("a07:independent-edge/" + case.id, canonical(dict(trace=asdict(trace))),
                                revision=profile)
            capture_sources.append((basis, raw))
            claimed = self._claimed_trace(trace)
            reviews[case.key] = edge.Review(target.revision, activation.scope, claimed.fingerprint, "circuit",
                "independent-edge-observer", basis, "/trace", ("a07-observer-lineage",), True)
            traces.append(claimed)
        envelope = dict(format=timing.EVIDENCE_FORMAT, delay=asdict(delay), cases=list(map(asdict, cases)),
            traces=list(map(asdict, traces)), requirement_review=asdict(req),
            circuit_reviews=[[key, asdict(value)] for key, value in sorted(reviews.items())], complete=True)
        original_set = digest([timing.ORIGINALS_FORMAT, target.project_id, target.revision, asdict(activation),
            delay.fingerprint, list(map(asdict, cases)), sorted((trace.case.key, trace.fingerprint) for trace in traces),
            True, asdict(req), [(key, asdict(value)) for key, value in sorted(reviews.items())]])
        return envelope, original_set, tuple(capture_sources)

    def approve(self, prior, phase, *, title=None, retain_configuration=False):
        label = phase["label"]
        shown = self.cli("config", "show", "--pin", prior["pin"], "--include-logical")
        before = decode(LogicalDesign, shown["logical"])
        revision = "reviewed-" + label
        (circuit,) = before.circuits
        parts = tuple(replace(p, value=phase["ohm"]) if p.id == "load" else p for p in circuit.parts)
        generation = prior["generation"] + 1
        case_sources = []
        cases = []
        for item in before.cases:
            wanted = (("load", phase["overrides"][item.id], "ohm"),) if item.id in phase["overrides"] else ()
            if item.overrides != wanted:
                authored = source("a07:case-override/" + item.id, canonical(wanted), revision=generation)
                case_sources.append(authored)
                item = replace(item, overrides=wanted, source=authored[0], locator="/approved-override")
            cases.append(item)
        target = replace(before, title=before.title if title is None else title, revision=revision,
            circuits=(replace(circuit, parts=parts),), cases=tuple(cases),
            stackup=replace(before.stackup, scope=replace(before.stackup.scope, revision=revision)))
        whitelist = tuple(sorted(key for key, fact in target.snapshot().index().items()
                                 if fact != before.snapshot().index().get(key)))
        self.t.assertTrue(whitelist)
        self.t.assertFalse(set(whitelist) - {"title", "drawing", "circuit/test", "part/test/load",
                                            *("case/test/" + name for name in self.cases)})
        requirement, req_text = source("a07:edge-delay-rule-original",
                         canonical(dict(delay=asdict(self._timing_requirement()))))
        requirement_ref = f"requirement:{requirement.reference}@{requirement.revision}:/delay:{requirement.sha256}"
        catalog = tuple(sorted((
            rules.Rule(RC_RULE, "1", "a07:independent-voltage-contract", rules.Selector(
                roles=("circuit_case",), objects=tuple("case/test/" + case for case in self.cases)), ("run",),
                "logical", "sample_voltage", "mV", rules.Interval(self.original["rc"]["limit_mv"], None), RC, RC_VERSION),
            rules.Rule(self.original["manual"]["rule"], "1", requirement_ref,
                rules.Selector(objects=("channel/link",)), ("run",), "logical", "edge_delay", "us",
                rules.Interval(self.original["manual"]["min_us"], None), timing.CHECK_ID, timing.CHECKER_VERSION),
            ), key=lambda row: row.rule_id))
        compiled = rule_inputs.precheck(target, catalog)
        row, = [a for a in compiled["activations"] if a["check_id"] == timing.CHECK_ID]
        activation = check_plan.activation_key(compiled, row, generation=generation + 1)
        profile = phase["timing"]
        packet, aggregate, captures = self._edge_packet(target, activation, profile, requirement)
        config = shown["configuration"]
        plan_src, plan = source(PLAN, canonical(dict(
            format="forgepcb.configuration-plan/1", project_id=self.project, domain="logical", mode="run",
            generation=generation+1, revision=revision, policy=asdict(self.policy), catalog_sha256=compiled["catalog_hash"],
            rules=list(map(asdict, catalog)), budget=dict(max_calls=2, max_cost_micros=9),
            execution={key: dict(owner="a07-operator", priority=1, budget_micros=9, estimate_micros=4)
                       for key in (RC, timing.CHECK_ID)}, confirmation_event=shown["last_confirmation"]["event"]["event_id"],
            configuration_sha256=digest(config), library={k: config["library"][k] for k in ("reference", "revision", "sha256")},
            locks={name: detail["instance"] for name, detail in config["locks"].items()})), revision=generation)
        anchor, anchor_text = source(timing.ANCHOR_REFERENCE, canonical(dict(
            format=timing.ANCHOR_FORMAT, project_id=self.project, revision=revision, domain="logical",
            target=asdict(activation), plan_source=asdict(plan_src), originals_sha256=aggregate, work_limit=100)),
            revision=generation)
        inputs = tuple(pair for pair in self.task.sources if pair[0].reference not in
                       {PLAN, timing.ANCHOR_REFERENCE, requirement.reference}
                       and not pair[0].reference.startswith("a07:independent-edge/"))
        requirements = (("edit", "independent case and timing review"),)
        task_rules = tuple(("logical", key) for key in whitelist)
        if retain_configuration:
            # This authority is authored before the first transaction or seal.
            # The separate electrical Approval still receives only whitelist.
            requirements += (("configuration", "independently approved next configuration"),)
            task_rules += (("logical", "configuration"),)
        task = replace(self.task, generation=generation, requirements=requirements, rules=task_rules,
                       sources=inputs + tuple(case_sources) + captures
                       + ((plan_src, plan), (anchor, anchor_text), (requirement, req_text)))
        decision = review_text(task, before, target, operation_id=label, requirement_id="edit",
                               rationale="exact authored synthetic change", whitelist=whitelist)
        approval_origin = source("a07:approved-change/" + label, decision, generation)
        self.task = task = replace(task, sources=task.sources + (approval_origin,))
        target_file = wire(self.authored/(label+"-logical.json"), encode(target))
        task_file = wire(self.authored/(label+"-task.json"), encode(task))
        # Fixed external identities are retained before hot observation or any result.
        presented = wire(self.presented/(label+"-edge.json"), packet)
        edge_src, _ = source("a07:outside-review/" + label, canonical(packet), generation)
        files = EdgeFiles(wire(self.trusted/(label+"-anchor.json"), asdict(anchor)), presented,
                          wire(self.trusted/(label+"-edge-source.json"), asdict(edge_src)))
        self.t.assertEqual(self.cli("config", "replace-task", "--pin", prior["pin"], "--task", task_file), {"state":"REBOUND"})
        rebound = self.cli("config", "show")
        permit = wire(self.authored/(label+"-approval.json"), encode(Approval(
            rebound["pin"], input_digest(target), label, "edit", "exact authored synthetic change",
            approval_origin[0], whitelist)))
        committed = self.cli("config", "commit-logical", "--pin", rebound["pin"], "--target", target_file, "--approval", permit)
        self.t.assertEqual((committed["state"], committed["event"]["changed_ids"]), ("COMMITTED", list(whitelist)))
        head = self.cli("config", "show")
        self.t.assertEqual(head["generation"], generation+1)
        self.t.assertEqual({row["scope"] for row in head["verification_plan"]["auto_candidates"]},
                           {scope(case) for case in self.cases})
        return head, files

    def boundary(self):
        report = self.issuer.read_source_cut(self.ledger, self.controller,
            expected_ledger_checkpoint=self.ledger.audit()["checkpoint"])
        self.t.assertEqual(report["state"], "VERIFIED_SOURCE", report)
        return report["source"]

    def _time(self, tick=None):
        return TimingInput(self.timing_auth, self.timing_head, self.tick if tick is None else tick)

    def open(self, head):
        self.tick += 10
        with self.read() as ws:
            result = self.issuer.capture_commit(ws, expected_pin=head["pin"], expected_head=self.frontier_head,
                ledger=self.ledger, controller=self.controller, boundary=self.boundary(), timing=self._time())
        self.t.assertEqual(result["state"], "CAPTURED", result)
        self.frontier_head = result["head"]

    def seal(self, head):
        with self.read() as ws:
            result = self.issuer.seal_cut(ws, self.ledger, expected_pin=head["pin"], expected_head=self.frontier_head,
                controller=self.controller, boundary=self.boundary(), timing=self._time())
        self.t.assertEqual(result["state"], "SEALED", result)
        self.frontier_head = result["seal"].head
        return result["seal"]

    def _manual_write(self, call, tick, **kwargs):
        with closing(sqlite3.connect(self.db.as_uri()+"?mode=rw", uri=True)) as connection:
            result = call(Workspace(connection, self.origin), authority=self.timing_auth,
                expected_head=self.timing_head, clock=manual.TimingClock(TIMING_CLOCK, tick), **kwargs)
        if result["head"] is not None:
            self.timing_head = result["head"]
        return result

    def issue_timing(self, head, files, verdict, *, bounded=False):
        anchor, edge_source = (decode(Source, json.loads(path.read_bytes())) for path in (files.anchor, files.original))
        with self.read() as w:
            state = w.recover(expected=head["pin"])
        activation = decode(check_plan.ActivationKey, json.loads(dict(state["task"].sources)[anchor])["target"])
        cut = manual.TimingCut(self.origin, head["pin"], state["checkpoint"], len(state["events"]),
            head["generation"], self.project, head["revision"], "logical", "run",
            activation.snapshot_hash, activation.catalog_hash)
        operation = head["revision"] + "-independent-edge"
        self.tick += 1
        expires = self.tick + 8 if bounded else None
        grant = manual.ObservationGrant(operation, cut, activation, anchor, edge_source,
                                        self.tick, self.tick + 4, expires)
        registered = self._manual_write(manual.register, self.tick, grant=grant, edge_bytes=files.packet.read_bytes())
        self.t.assertEqual(registered["state"], "REGISTERED", registered)
        self.tick += 1
        observed = self._manual_write(manual.observe, self.tick, expected_pin=head["pin"], operation=operation)
        self.t.assertEqual(observed["state"], "ACCEPTED", observed)
        with self.read() as w:
            admission = manual.read_observation(w, authority=self.timing_auth, expected_head=self.timing_head,
                                               expected_pin=head["pin"], operation=operation)
            self.t.assertEqual((admission.result.verdict, admission.edge_source), (verdict, edge_source))
            accepted = self.issuer.capture_manual_timing(w, expected_pin=head["pin"], expected_head=self.frontier_head,
                                                        timing=self._time(), operation=operation)
        self.t.assertEqual(accepted["state"], "CAPTURED", accepted)
        self.frontier_head = accepted["head"]
        return grant, admission

    def revoke_timing(self, grant, tick=None):
        self.tick = self.tick + 1 if tick is None else tick
        result = self._manual_write(manual.revoke, self.tick, expected_cut=grant.cut, operation=grant.operation)
        self.t.assertEqual(result["state"], "REVOKED", result)

    def circuit(self, action, head, case, *args, code=0, db=None):
        return self.cli("circuit", action, "--pin", head["pin"], "--local", self.locals[case],
            "--ledger", self.ledger_file, "--artifacts", self.artifacts,
            "--finding-control", self.rc_control, "--finding-index", self.replicas, *args, code=code, db=db)

    def run(self, head, case, verdict=None, *, record=True, code=None):
        flags = ("--scope", scope(case), "--authorize-run")
        if record:
            self.head_file = wire(self.head_file, asdict(self.frontier_head))
            flags += ("--frontier-store", self.frontier_store, "--frontier-owner", self.owner_file,
                      "--frontier-head", self.head_file)
        if code is None:
            code = 0 if verdict == "PASS" else 1
        report = self.circuit("run", head, case, *flags, code=code)
        if verdict is not None:
            self.t.assertEqual((report["state"], report["verdict"]), ("ACCEPTED", verdict), report)
            if record:
                captured = report["frontier_capture"]
                self.t.assertEqual(captured["state"], "CAPTURED", captured)
                self.frontier_head = Head(**captured["head"])
        return report

    def publish(self, head):
        with self.read() as w:
            result = self.controller.publish(w, expected_pin=head["pin"])
            self.t.assertEqual(result["state"], "PUBLISHED", result)
            history = read_issued_history(w, self.ledger, self.artifacts, self.replicas, control_path=self.rc_control,
                                         expected_origin=self.origin, expected_pin=head["pin"], include_cut=True)
        self.t.assertEqual(history["state"], "VERIFIED_HISTORY", history)
        return history

    def link(self, head, issue, repair, case, name):
        grant = RecheckGrant(name, self.origin, head["pin"], "logical", RC, scope(case), tuple(issue["roots"]),
            issue["source_job_id"], issue["finding_id"], head["events"][-1]["event_id"], repair["job_id"])
        with self.read() as w:
            self.t.assertEqual(self.controller.authorize_recheck(w, grant)["state"], "RECORDED")
            self.t.assertEqual(self.controller.authorize_recheck(w, grant)["state"], "REPLAY")
        return grant

    def retained_seal_file(self, seal):
        doc = asdict(seal)
        path = self.trusted/("retained-frontier-seal-" + digest(doc) + ".json")
        if path.exists():
            self.t.assertEqual(path.read_bytes(), canonical(doc).encode("utf-8"))
            return path
        return wire(path, doc)

    def full(self, head, seal, files, jobs, *, code=1, as_of=None, db=None, cut=None):
        # The locally authored validity source binds literal admitted jobs and
        # a separately obtained control checkpoint; never derive it from a read result.
        cut = self.publish(head)["trusted_cut"] if cut is None else cut
        tick = self.rc_tick
        self.rc_tick += 10
        topology = self._time(as_of)
        timing_in = wire(self.timing_file, dict(
            authority=asdict(topology.authority) | {"store_path": str(topology.authority.store_path)},
            head=asdict(topology.head), as_of=topology.as_of))
        seal_file = self.retained_seal_file(seal)
        flags = ["--frontier-store", self.frontier_store, "--frontier-owner", self.owner_file,
                 "--frontier-seal", seal_file, "--frontier-timing-input", timing_in,
                 "--timing-authority", files.anchor, "--timing-edge-source", files.original,
                 "--timing-evidence", files.packet, "--verifier-clock-domain", RC_CLOCK, "--verifier-tick", tick]
        for case, job in jobs.items():
            record = dict(record_id=digest(["forgepcb.rc-acceptance/1", self.origin, job["job_id"]]),
                          accepted_at=tick-1, valid_from=tick, expires_at=tick+5, no_expiry=False)
            window = wire(self.trusted/(case+"-validity.json"), dict(format="forgepcb.rc-receipt-validity/1",
                origin=self.origin, workspace_pin=head["pin"], control_epoch=cut.control_epoch,
                index_sha256=cut.index_sha256, clock_domain=RC_CLOCK, records=[record]))
            flags.extend(("--rc-window", scope(case), window, sha256(window.read_bytes()).hexdigest()))
        return self.circuit("full-check", head, self.cases[0], *flags, code=code, db=db)
