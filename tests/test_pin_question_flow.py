"""Z02/Z04/Z05, public synthetic software only.

Exercise the production configuration, solver, native adapter and original
locator endpoints. There is no integrated UI in this test. The small caller
harness provides an independent UID registry and current per-role grants;
the upstream trusted review object is not a recipient-facing response.
"""
from codecs import BOM_UTF16_BE
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from pathlib import PureWindowsPath
import unittest
from unittest.mock import patch

from forgepcb import adapters, configuration_admission as admission, configuration_compare as comparison
from forgepcb import identity_preview, original_index as original, resource_conflicts, resources, source_locator
from forgepcb.jlc_adapter import Binding, LOGICAL, StaticJLC, artifact
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from test_configuration_admission import independently_register, source
import test_configuration_compare as cfg
from test_resource_conflicts import inputs


SERIAL = "stable-role-console-source"
SENSOR = "stable-role-sensor-source"
PAD = "01"
NEIGHBOR = "1"
PCB_RECORD_ID = "same-local-pcb-object"
SCH_RECORD_ID = "same-local-sheet-object"
PCB_PEER_ID = "second-local-pcb-object"
SCH_PEER_ID = "second-local-sheet-object"
PEER_PAD_ID = "second-physical-pad"
REF = "U-共同位号"
PACKAGE = "SYNTHETIC-PKG"
FRAME = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
ABSENT = original.OriginalResult(gap="not_authorized")


def record(kind, body, uid=None, ticket=1):
    head = {"type": kind}
    if uid is not None:
        head.update(id=canonical(uid) if type(uid) is list else uid, ticket=ticket)
    return canonical(head) + "||" + canonical(body) + "|\r\n"


def attributes(parent, props):
    return "".join(record("ATTR", dict(parentId=parent, key=k, value=v), parent + "-attr-" + str(i), 20 + i)
                   for i, (k, v) in enumerate(props))


def native_piece(uid, *, net, secret, directory, line_shift=0, utf16=False, revision=cfg._REVISION,
                 selected_pad=PAD, scope=LOGICAL, peer_uid=None, swapped=False,
                 selected_parent=PCB_RECORD_ID, omit_selected_parent=False):
    """Author separate, complete-for-this-reader source excerpts, not boards.

    Both selected physical pin strings exist independently in the complete
    inventory. They are not interchangeable and the selected line is proof
    of the native association for one variant, not a physical solution to
    the conflicting combined specification.
    """
    board_id, sheet_id = "toy-board-document", "toy-sheet-document"
    loc = directory + r"\同名.epcb2"
    other_nets = "AUX_NEIGHBOR"
    first_uid, second_uid = (peer_uid, uid) if swapped else (uid, peer_uid)
    assert first_uid is not None
    components = [(PCB_RECORD_ID, SCH_RECORD_ID, first_uid, secret)]
    if second_uid is not None:
        components.append((PCB_PEER_ID, SCH_PEER_ID, second_uid, PEER_PAD_ID))

    head = record("DOCHEAD", dict(docType="PCB", uuid=board_id, client="synthetic PCB"))
    raw_text = head + "\r\n" * line_shift
    sheet_body = record("DOCHEAD", dict(docType="SCH_PAGE", uuid=sheet_id, client="synthetic SCH"))
    selected_line, before_line = None, None
    for index, (pcb_key, sch_key, component_uid, pad_id) in enumerate(components):
        raw_text += (record("COMPONENT", dict(attrs={"Unique ID": component_uid}), pcb_key, 3)
                     + attributes(pcb_key, (("Designator", REF), ("Footprint", PACKAGE))))
        if index == 0:
            raw_text += (record("NET", dict(retLine=True), ["NET", net], 31)
                         + record("NET", dict(retLine=True), ["NET", other_nets], 32))
        parent = "unrecorded-component-parent" if omit_selected_parent and pcb_key == selected_parent else pcb_key
        line = record("PAD_NET", dict(padNet=net), ["PAD_NET", parent, selected_pad, pad_id], 44)
        if pcb_key == selected_parent:
            selected_line, before_line = line, raw_text
        alternate_pin = NEIGHBOR if selected_pad == PAD else PAD
        raw_text += line + record("PAD_NET", dict(padNet=other_nets),
                                  ["PAD_NET", pcb_key, alternate_pin, "other-native-endpoint"], 45)
        sheet_body += (record("COMPONENT", dict(x=1, y=-1), sch_key, 3)
                       + attributes(sch_key, (("Unique ID", component_uid), ("Designator", REF),
                                              ("Footprint", PACKAGE))))
    assert selected_line is not None
    codec = "utf-16-be" if utf16 else "utf-8"
    bom = BOM_UTF16_BE if utf16 else b""
    board = artifact(bom + raw_text.encode(codec), location=loc)
    for number, name in enumerate((net, other_nets)):
        wire = "source-wire-" + str(number)
        sheet_body += (record("WIRE", dict(zIndex=7), wire, 70 + number)
                       + attributes(wire, (("NET", name),)))
    sheet = artifact(sheet_body.encode(), location=directory + r"\另页.esch2")
    entry = artifact(canonical(dict(format="folder", profile=dict(sheets={sheet_id: {}}, pcbs={board_id: {}}))).encode(),
                     location=directory + r"\入口.eprj3")
    independently_listed = dict(format="forgepcb-jlc-pin-inventory-v1", project_id=cfg._PROJECT, revision=revision,
                               components=[dict(native_id=member, package=PACKAGE, pins=[PAD, NEIGHBOR])
                                           for member in (uid, peer_uid) if member is not None])
    inventory = artifact(canonical(independently_listed).encode(), location=directory + r"\独立脚序.json")
    # These pins are furnished at ingestion. The observation is not used
    # to infer a stable mapping or to issue a later source permission.
    binding = Binding(cfg._PROJECT, revision, "4.1.128",
                      tuple((f.location, sha256(f.raw).hexdigest()) for f in (entry, board, sheet)),
                      FRAME, pin_inventory_sha256=sha256(inventory.raw).hexdigest())
    bound_board = original.OriginalBinding(cfg._PROJECT, revision, "synthetic-artifact/" + uid,
                                           sha256(board.raw).hexdigest())
    manifest = source_locator.Manifest(cfg._PROJECT, revision, (
        source_locator.Entry(board.location, bound_board),
        source_locator.Entry(sheet.location, original.OriginalBinding(
            cfg._PROJECT, revision, "synthetic-sheet/" + uid, sha256(sheet.raw).hexdigest())),
    ))
    physical_line = before_line.count("\n") + 1
    fragment = selected_line.encode(codec)
    permission = original.OriginalGrant(bound_board, physical_line, physical_line, 1, len(fragment), True)
    observation = adapters.read(StaticJLC(binding, (board, sheet), inventory), entry, scope,
                                project_id=cfg._PROJECT, revision=revision)
    return Piece(observation, manifest, permission, (entry, board, sheet, inventory), fragment,
                 len(bom + before_line.encode(codec)), secret)


@dataclass(frozen=True)
class Piece:
    observed: adapters.Observation
    manifest: source_locator.Manifest
    grant: original.OriginalGrant
    files: tuple[adapters.Artifact, ...]
    fragment: bytes
    offset: int
    secret: str


@dataclass(frozen=True)
class Route:
    """Independent control-plane input, not produced from the conflict string."""
    query_uid: str
    conflict_role: tuple[str, str, str, str, str]
    component_uid: str
    native_record_key: str
    manifest: source_locator.Manifest
    ticket: int = 44


def role_pin(uid, role, component_uid, original_record_token, piece, *, parent=PCB_RECORD_ID):
    return Route(uid, role, component_uid,
                 canonical(["PAD_NET", parent, PAD, original_record_token]), piece.manifest)


class FixtureArchive:
    """Trusted fixture-side custody of already ingested observations, not line authority."""
    def __init__(self, observations):
        self.observations = observations
        self.lookups = []

    def observation_for(self, uid):
        self.lookups.append(uid)
        return self.observations.get(uid)

    def endpoint_for(self, uid, observed, component, pin):
        # Replay exactly the trusted, complete input already held by this
        # fixture, not material obtained by widening a recipient's line grant.
        # This is existing identity-preview source evidence, not a new public API.
        if self.observations.get(uid) is not observed:
            return None
        try:
            return identity_preview._Trace(observed, "after").endpoint(
                (component.instance, component.native_id), pin)
        except (identity_preview._Unknown, KeyError):
            return None


def question(reviewed, *, query_uid, routes, current, archive, include_bytes=False):
    """Call the real locator for an independently routed, currently granted row.

    No product-side inference or sanitization is being tested here: the
    fixture caller makes a single object-specific request and does not hand
    a trusted full review or unrestricted native observation to a recipient.
    """
    row, = reviewed["candidates"]
    analysis = row["resource"]["analysis"]
    if (row["review_state"] != "BLOCKED" or analysis is None or analysis["status"] != "FAIL"
            or analysis["reason"] != "locked_pad_contention"):
        return ABSENT
    granted = current.get(query_uid)
    route = routes.get(query_uid)
    if granted is None or route is None or route.query_uid != query_uid:
        return ABSENT
    authorized_project = reviewed["project_id"], reviewed["revision"]
    if authorized_project != (route.manifest.project_id, route.manifest.revision):
        return ABSENT
    confirmed = [side for c in analysis["conflicts"] for side in c["sides"]
                 if (side["port"], side["instance"], side["role"], c["pad"], side["net"]) == route.conflict_role]
    if len(confirmed) != 1:
        return ABSENT
    observed = archive.observation_for(query_uid)
    if (type(observed) is not adapters.Observation or observed.status != "READ"
            or observed.action != "read" or observed.scope != LOGICAL
            or authorized_project != (observed.project_id, observed.revision)):
        return ABSENT
    parts = [part for part in observed.logical.components if part.native_id == route.component_uid]
    if len(parts) != 1:
        return ABSENT
    component, = parts
    pin = confirmed[0]["pad"]
    selected = component.pins.get(pin)
    if selected is None or observed.logical.nets.get(selected.net_id) != confirmed[0]["net"]:
        return ABSENT
    endpoint = archive.endpoint_for(query_uid, observed, component, pin)
    pad = endpoint["pad"] if endpoint is not None else None
    if pad is None or (pad["kind"], pad["native_id"]) != ("PAD_NET", route.native_record_key):
        return ABSENT
    # The exact source located by native owner and pin must be the very row
    # handed to the permission-aware locator, not another matching display pin.
    rows = [r for r in observed.records if (r.kind, r.native_id, r.ticket, r.locator) ==
            ("PAD_NET", route.native_record_key, route.ticket, pad["locator"])]
    if len(rows) != 1:
        return ABSENT
    return source_locator.locate(observed, rows[0], manifest=route.manifest,
                                 grants={granted.binding.artifact_id: granted}, include_bytes=include_bytes)


class PinQuestionFlowTests(unittest.TestCase):
    def setUp(self):
        self.spec, self.library = inputs()
        # Distinct strings "01" and "1", not integers or truncated names.
        self.spec["fixed"] = {"00": "STRAP"}
        self.library["pads"]["00"] = self.library["pads"].pop("01")
        self.library["pads"][PAD] = self.library["pads"].pop("20")
        self.library["pads"][NEIGHBOR] = ["synthetic_unused_neighbor"]
        self.serial = native_piece("component-serial-verified", net="UTX", secret="native-console-canary",
                                   directory=r"C:\批准:串口 数据", utf16=True)
        self.sensor = native_piece("component-sensor-verified", net="DATA", secret="native-sensor-canary",
                                   directory=r"D:\只读:传感器 资料", line_shift=2)
        self.routes = {
            SERIAL: role_pin(SERIAL, ("console", "UART1", "TX", PAD, "UTX"), "component-serial-verified",
                             "native-console-canary", self.serial),
            SENSOR: role_pin(SENSOR, ("sensor", "I2C1", "SDA", PAD, "DATA"), "component-sensor-verified",
                             "native-sensor-canary", self.sensor),
        }
        for piece in (self.serial, self.sensor):
            self.assertEqual(piece.observed.status, "READ", piece.observed.gaps)
        self.current = {SERIAL: self.serial.grant, SENSOR: self.sensor.grant}
        self.archive = FixtureArchive({SERIAL: self.serial.observed, SENSOR: self.sensor.observed})

    def actual_review(self, *, spec=None, resource_budget=100, omit_reset=False, source_labels=False):
        spec = self.spec if spec is None else spec
        authorized = cfg.authority(spec, self.library)
        locks = []
        for lock in authorized.user_locks:
            # Independently authored *public lock evidence*, intentionally
            # distinct from restricted native bytes and labels.
            text = canonical(dict(port=lock.port, locked_instance=lock.instance, stated="synthetic user lock"))
            published = Source("published-lock/" + lock.port, "reviewed-lock-version", sha256(text.encode()).hexdigest())
            locator = "public-lock:777" if source_labels else "published-lock-claim/" + lock.port
            locks.append(replace(lock, source=published, locator=locator))
        authorized = replace(authorized, user_locks=tuple(locks))
        proposal = comparison.Candidate("synthetic-two-interfaces", "USER", spec)
        mode_rows = ("run",) if omit_reset else ("run", "reset")
        bindings, observations = zip(*(independently_register(proposal, source(mode)) for mode in mode_rows))
        report = admission.review(cfg.limits(), self.library, (proposal,), observations,
                                  authority=authorized, rule_bindings=bindings, resource_budget=resource_budget)
        expected = resource_conflicts.analyze(spec, self.library, locks=tuple(locks), budget=resource_budget)
        row, = report["candidates"]
        self.assertEqual(row["resource"]["analysis"], expected)
        self.assertFalse(report["authorizes_lock_change"] or report["authorizes_confirmation"]
                         or report["authorizes_dispatch"] or report["authorizes_execution"])
        return report

    def ask(self, reviewed, uid, **overrides):
        kwargs = dict(query_uid=uid, routes=self.routes, current=self.current, archive=self.archive)
        return question(reviewed, **(kwargs | overrides))

    def assert_source(self, returned, piece, *, include_bytes):
        self.assertIsNone(returned.gap)
        loc = returned.location
        self.assertEqual(loc.binding, piece.grant.binding)
        self.assertEqual((loc.first_line, loc.last_line), (piece.grant.first_line, piece.grant.last_line))
        self.assertEqual((loc.offset, loc.length), (piece.offset, len(piece.fragment)))
        self.assertEqual(loc.fragment_sha256, sha256(piece.fragment).hexdigest())
        self.assertEqual(returned.content, piece.fragment if include_bytes else None)

    def test_actual_review_solver_and_locator_share_one_exact_string_pin_despite_rule_gap(self):
        baseline = (deepcopy(self.spec), deepcopy(self.library),
                    tuple(f.raw for p in (self.serial, self.sensor) for f in p.files))
        result = self.actual_review(omit_reset=True)
        row, = result["candidates"]
        self.assertEqual((row["status"], row["review_state"]), ("BLOCKED", "BLOCKED"))
        self.assertIn("rule_scope_not_registered", {e["reason"] for e in row["verification_by_mode"]})
        analysis = row["resource"]["analysis"]
        conflict, = analysis["conflicts"]
        self.assertEqual(conflict["pad"], PAD)
        self.assertNotEqual(conflict["pad"], NEIGHBOR)
        self.assertEqual(analysis["baseline"], resources.solve(self.spec, self.library, budget=100))
        self.assertIn(conflict["solver_witness"], analysis["baseline"]["rejected"])
        self.assertEqual(tuple((v["instance"], v["role"], v["pad"]) for v in conflict["sides"]),
                         (("UART1", "TX", PAD), ("I2C1", "SDA", PAD)))
        self.assert_source(self.ask(result, SERIAL), self.serial, include_bytes=False)
        self.assert_source(self.ask(result, SENSOR, include_bytes=True), self.sensor, include_bytes=True)
        self.assertEqual(self.archive.lookups, [SERIAL, SENSOR])
        # Neither a lock evidence string nor a library JSON Pointer is a CAD line.
        edited_labels = self.actual_review(omit_reset=True, source_labels=True)
        self.assertEqual(self.ask(result, SERIAL), self.ask(edited_labels, SERIAL))
        self.assertEqual((self.spec, self.library, tuple(f.raw for p in (self.serial, self.sensor) for f in p.files)),
                         baseline)

    def test_byte_only_revocation_never_inherits_from_review_or_other_roles_grant(self):
        result = self.actual_review()
        old = self.ask(result, SERIAL, include_bytes=True)
        self.assert_source(old, self.serial, include_bytes=True)
        current = {SERIAL: replace(self.serial.grant, allow_bytes=False), SENSOR: self.sensor.grant}
        self.assertEqual(self.ask(result, SERIAL, current=current, include_bytes=True), ABSENT)
        self.assert_source(self.ask(result, SERIAL, current=current), self.serial, include_bytes=False)
        self.assert_source(self.ask(result, SENSOR, current=current, include_bytes=True), self.sensor, include_bytes=True)
        # An authorized exact line cannot lend its grant to the peer's line.
        borrowed = self.ask(result, SENSOR, current={SENSOR: current[SERIAL]}, include_bytes=False)
        self.assertEqual(borrowed, ABSENT)

    def test_only_one_role_has_source_and_hidden_only_changes_leave_its_result_byte_identical(self):
        reviewed = self.actual_review()
        visible = {SERIAL: self.serial.grant}
        fresh_sensor = native_piece("component-sensor-verified", net="DATA", secret="unapproved-new-secret",
                                    directory=r"E:\换成隐藏 标签", line_shift=17, utf16=True)
        self.assertEqual(fresh_sensor.observed.status, "READ")
        moved = role_pin(SENSOR, self.routes[SENSOR].conflict_role, self.routes[SENSOR].component_uid,
                         "unapproved-new-secret", fresh_sensor)
        rendered = []
        for hidden_routes, other in ((self.routes, self.sensor), ({SERIAL: self.routes[SERIAL], SENSOR: moved},
                                                                 fresh_sensor),
                                     ({SERIAL: self.routes[SERIAL]}, None)):
            book = FixtureArchive({SERIAL: self.serial.observed,
                                   **({SENSOR: other.observed} if other is not None else {})})
            first = self.ask(reviewed, SERIAL, routes=hidden_routes, current=visible, archive=book)
            blocked = self.ask(reviewed, SENSOR, routes=hidden_routes, current=visible, archive=book,
                               include_bytes=True)
            self.assert_source(first, self.serial, include_bytes=False)
            self.assertEqual(blocked, ABSENT)
            self.assertIsNone(blocked.location)
            self.assertIsNone(blocked.content)
            self.assertEqual(book.lookups, [SERIAL])
            packet = canonical((asdict(first), asdict(blocked)))
            for hidden in (self.sensor.secret, fresh_sensor.secret, self.sensor.files[1].location,
                           fresh_sensor.files[1].location, self.sensor.grant.binding.sha256,
                           fresh_sensor.grant.binding.sha256, sha256(other.fragment).hexdigest() if other else "",
                           "omitted", "count"):
                if hidden:
                    self.assertNotIn(hidden, packet)
            rendered.append(packet)
        self.assertEqual(rendered, [rendered[0]] * 3)

    def test_display_name_record_key_or_path_do_not_transfer_stable_uid_or_current_original(self):
        reviewed = self.actual_review()
        decoy = native_piece("same-display-different-stable-component", net="UTX",
                             secret=self.serial.secret, directory=r"F:\另工件 完全相同名称", utf16=True)
        self.assertEqual(decoy.observed.status, "READ")
        self.assertEqual(PureWindowsPath(decoy.files[1].location).name,
                         PureWindowsPath(self.serial.files[1].location).name)
        self.assertEqual(decoy.observed.logical.components[0].ref, self.serial.observed.logical.components[0].ref)
        self.assertEqual([r.native_id for r in decoy.observed.records if r.kind == "PAD_NET"],
                         [r.native_id for r in self.serial.observed.records if r.kind == "PAD_NET"])
        swapping = FixtureArchive({SERIAL: decoy.observed})
        self.assertEqual(self.ask(reviewed, SERIAL, archive=swapping, include_bytes=True), ABSENT)
        # A real observation with the same UID, text pin, native ID, and exact
        # transport label but changed bytes cannot override the manifest pin.
        edited = native_piece("component-serial-verified", net="UTX", secret=self.serial.secret,
                              directory=r"C:\批准:串口 数据", line_shift=2, utf16=True)
        self.assertEqual(edited.observed.status, "READ")
        self.assertEqual(edited.files[1].location, self.serial.files[1].location)
        self.assertEqual(edited.fragment, self.serial.fragment)
        self.assertNotEqual(edited.grant.binding.sha256, self.serial.grant.binding.sha256)
        # Widen the *current synthetic test grant* just enough to reach the
        # actual digest guard even though the line moved in the wrong file.
        authorized = replace(self.serial.grant, last_line=edited.grant.last_line)
        unbound = self.ask(reviewed, SERIAL, current={SERIAL: authorized},
                           archive=FixtureArchive({SERIAL: edited.observed}), include_bytes=True)
        self.assertEqual(unbound, original.OriginalResult(gap="digest_mismatch"))
        stale = native_piece("component-serial-verified", net="UTX", secret=self.serial.secret,
                             directory=r"C:\批准:串口 数据", utf16=True, revision="other version")
        self.assertEqual(stale.observed.status, "READ")
        self.assertEqual(self.ask(reviewed, SERIAL, archive=FixtureArchive({SERIAL: stale.observed})), ABSENT)
        mislabeled_role = replace(self.routes[SERIAL], conflict_role=("sensor", "I2C1", "TX", PAD, "UTX"))
        self.assertEqual(self.ask(reviewed, SERIAL, routes={SERIAL: mislabeled_role}), ABSENT)

    def test_resaved_same_board_same_designators_require_current_pad_owner(self):
        reviewed = self.actual_review()
        uid = self.routes[SERIAL].component_uid
        other_uid = "independent-same-name-peer"
        opts = dict(net="UTX", secret=self.serial.secret, directory=self.serial.files[1].location.rsplit("\\", 1)[0],
                    peer_uid=other_uid, utf16=True)
        initial = native_piece(uid, **opts)
        reassigned = native_piece(uid, **opts, swapped=True)
        corrected = native_piece(uid, **opts, swapped=True, selected_parent=PCB_PEER_ID)
        for piece in (initial, reassigned, corrected):
            self.assertEqual(piece.observed.status, "READ", piece.observed.gaps)
            self.assertEqual({p.native_id for p in piece.observed.logical.components}, {uid, other_uid})
            self.assertEqual({p.ref for p in piece.observed.logical.components}, {REF})
            self.assertTrue(all(piece.observed.logical.nets[p.pins[PAD].net_id] == "UTX"
                                and piece.observed.logical.nets[p.pins[NEIGHBOR].net_id] == "AUX_NEIGHBOR"
                                for p in piece.observed.logical.components))
        left, right = initial.observed.logical, reassigned.observed.logical
        self.assertEqual((left.pages, left.nets), (right.pages, right.nets))
        self.assertEqual({p.native_id: p for p in left.components}, {p.native_id: p for p in right.components})
        self.assertEqual((initial.fragment, initial.grant.first_line), (reassigned.fragment, reassigned.grant.first_line))
        self.assertNotEqual(initial.grant.binding.sha256, reassigned.grant.binding.sha256)
        self.assertEqual(corrected.files, reassigned.files)
        before = tuple(f.raw for piece in (initial, reassigned) for f in piece.files)
        role = self.routes[SERIAL].conflict_role
        route = role_pin(SERIAL, role, uid, self.serial.secret, initial)

        def ask(piece, source):
            book = FixtureArchive({SERIAL: piece.observed})
            result = self.ask(reviewed, SERIAL, routes={SERIAL: source}, current={SERIAL: piece.grant},
                              archive=book, include_bytes=True)
            self.assertEqual(book.lookups, [SERIAL])
            return result

        def physical_keys(piece, member):
            src = identity_preview._Trace(piece.observed, "after").endpoint(((), member), PAD)
            return src["pcb_component"]["native_id"], src["pad"]["native_id"]

        self.assertEqual(physical_keys(initial, uid), (PCB_RECORD_ID, route.native_record_key))
        self.assert_source(ask(initial, route), initial, include_bytes=True)
        self.assertEqual(physical_keys(reassigned, other_uid), (PCB_RECORD_ID, route.native_record_key))
        self.assertEqual(physical_keys(reassigned, uid)[0], PCB_PEER_ID)
        stale = replace(route, manifest=reassigned.manifest)
        line, = (r for r in reassigned.observed.records if r.native_id == stale.native_record_key)
        row_only = source_locator.locate(reassigned.observed, line, manifest=stale.manifest,
                                         grants={reassigned.grant.binding.artifact_id: reassigned.grant},
                                         include_bytes=True)
        self.assert_source(row_only, reassigned, include_bytes=True)
        with patch.object(source_locator, "locate", wraps=source_locator.locate) as locator:
            # The stale row's current original, bytes, exact pin and net were
            # granted. That row belongs to the other same-named component now.
            self.assertEqual(ask(reassigned, stale), ABSENT)
            locator.assert_not_called()
        current = role_pin(SERIAL, role, uid, PEER_PAD_ID, corrected, parent=PCB_PEER_ID)
        self.assertEqual(physical_keys(corrected, uid), (PCB_PEER_ID, current.native_record_key))
        self.assert_source(ask(corrected, current), corrected, include_bytes=True)
        self.assertEqual(tuple(f.raw for piece in (initial, reassigned) for f in piece.files), before)

    def test_pad_with_no_native_component_parent_never_reaches_the_locator(self):
        uid = self.routes[SERIAL].component_uid
        role = self.routes[SERIAL].conflict_role
        piece = native_piece(uid, net="UTX", secret=self.serial.secret, directory=r"C:\缺少本体",
                             peer_uid="same-name-other", omit_selected_parent=True)
        self.assertEqual(piece.observed.status, "UNKNOWN")
        self.assertIsNone(piece.observed.logical)
        route = role_pin(SERIAL, role, uid, self.serial.secret, piece, parent="unrecorded-component-parent")
        self.assertIn(("orphan_pad", route.native_record_key),
                      {(gap.reason, gap.native_id) for gap in piece.observed.gaps})
        archive = FixtureArchive({SERIAL: piece.observed})
        with patch.object(source_locator, "locate", wraps=source_locator.locate) as locator:
            self.assertEqual(self.ask(self.actual_review(), SERIAL, routes={SERIAL: route},
                                      current={SERIAL: piece.grant}, archive=archive, include_bytes=True), ABSENT)
            locator.assert_not_called()
        self.assertEqual(archive.lookups, [SERIAL])

    def test_same_uid_cannot_lend_a_different_pin_or_bypass_exact_line_scope(self):
        reviewed = self.actual_review()
        self.assert_source(self.ask(reviewed, SERIAL, include_bytes=True), self.serial, include_bytes=True)
        wrong_pin = native_piece("component-serial-verified", net="UTX", secret=self.serial.secret,
                                 directory=r"C:\批准:串口 数据", utf16=True, selected_pad=NEIGHBOR)
        self.assertEqual(wrong_pin.observed.status, "READ")
        part, = wrong_pin.observed.logical.components
        self.assertEqual(part.native_id, self.serial.observed.logical.components[0].native_id)
        self.assertEqual(wrong_pin.observed.logical.nets[part.pins[NEIGHBOR].net_id], "UTX")
        self.assertNotEqual(wrong_pin.observed.logical.nets[part.pins[PAD].net_id], "UTX")
        self.assertEqual(self.ask(reviewed, SERIAL, archive=FixtureArchive({SERIAL: wrong_pin.observed})), ABSENT)
        narrow = replace(self.serial.grant, first_line=self.serial.grant.first_line+1,
                         last_line=self.serial.grant.last_line+1)
        self.assertEqual(self.ask(reviewed, SERIAL, current={SERIAL: narrow}),
                         original.OriginalResult(gap="outside_scope"))
        wrong_domain = native_piece("component-serial-verified", net="UTX", secret=self.serial.secret,
                                   directory=r"C:\批准:串口 数据", utf16=True,
                                   scope=adapters.Scope("logical", "board", "static-folder"))
        self.assertEqual(wrong_domain.files[1].raw, self.serial.files[1].raw)
        self.assertEqual(wrong_domain.observed.status, "UNKNOWN")
        self.assertIn("undeclared_capability", wrong_domain.observed.reason)
        self.assertEqual(self.ask(reviewed, SERIAL, archive=FixtureArchive({SERIAL: wrong_domain.observed})), ABSENT)

    def test_no_real_contention_or_failure_unknown_never_opens_a_source(self):
        distinct = deepcopy(self.spec)
        distinct["ports"]["sensor"]["instances"] = ["I2C2"]
        clear = self.actual_review(spec=distinct)
        still_unknown = self.actual_review(resource_budget=0)
        for report, state in ((clear, "PASS"), (still_unknown, "UNKNOWN")):
            with self.subTest(state=state):
                row, = report["candidates"]
                self.assertEqual(row["resource"]["status"], state)
                self.assertEqual(row["resource"]["analysis"]["conflicts"], ())
                self.assertEqual(self.ask(report, SERIAL, include_bytes=True), ABSENT)
                self.assertEqual(self.ask(report, SENSOR, include_bytes=True), ABSENT)
        self.assertEqual(self.archive.lookups, [])
