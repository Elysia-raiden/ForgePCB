"""Pure synthetic, repository-portable static selection → snapshot → holder tests."""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
import math
import unittest

from forgepcb.native_board_selection import Chain, Document, Pin, Rejected, load_pin, select_bytes
from forgepcb._rc_reference.holder import CardHolder, SavedOwner, SavedRun
from forgepcb._rc_reference.rc_measure import Branch, Intersection, Point, Result, Source
from forgepcb._rc_reference.reference_view import Phase, Selection
from forgepcb._rc_reference import snapshot


def blob(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(raw):
    return sha256(raw).hexdigest()


def uid(i):
    return f"{i:032x}"


def row(kind, data):
    return blob({"type": kind}) + b"||" + blob(data) + b"|\n"


@dataclass(frozen=True)
class Profile:
    source: bytes
    revision: str
    board: str
    page: str


@dataclass(frozen=True)
class Part:
    run_id: str
    role: str
    launch_id: str


class Owner(SavedOwner):
    def __init__(self, selection, source):
        self.identity = "holder-" + selection.board
        self.profile = Profile(source, selection.revision, selection.board, selection.page)
        self.run = selection.run
        self.runs = {self.run: dict(phase="COMPLETE", owner_id=self.identity, run_id=self.run)}
        self.pair = tuple(Part(self.run, k, "launch:" + k) for k in ("ac", "step"))
        self.digests = tuple(digest(k.encode()) for k in ("ac", "step"))
        self.reads = []

    def parts(self, key):
        return self.pair

    def observe(self, run, ac, step):
        self.reads.append((run, ac.role, step.role))
        ac_ref, step_ref = (Source(f"{run}/{k}/result.tsv", h)
                            for k, h in zip(("ac", "step"), self.digests))
        ac_cut = Intersection("ac_minus_3db", ac_ref, "Hz", "V/V", "magnitude", 1 / math.sqrt(2),
                              Point(0, 1, (1, 0)), Point(1, 2, (0, 0)))
        parts = (("step_input_50", "source_voltage", 0.5),
                 ("step_output_63_2", "output_voltage", -math.expm1(-1.0)),
                 ("step_output_90", "output_voltage", 0.9), ("step_output_99", "output_voltage", 0.99))
        edges = tuple(Intersection(k, step_ref, "s", "V", ch, value, Point(i*2, i*2, (0, 0)),
                                   Point(i*2+1, i*2+1, (1, 1))) for i, (k, ch, value) in enumerate(parts))
        return Result("MEASURED", None, None, Branch("MEASURED", intersections=(ac_cut,)),
                      Branch("MEASURED", intersections=edges)), "gate_read"


class Fixture:
    def __init__(self, same=False, selected=0, phase=Phase.NOMINAL):
        self.chains = cs = tuple(Chain(*map(uid, group)) for group in ((21, 11, 1, 31), (22, 12, 2, 32)))
        self.subject = c = cs[selected]
        p = {k: {} for k in ("boards", "schematics", "sheets", "pcbs")}
        self.files = members = {}
        docs = []
        for i, other in enumerate(cs):
            title = "Common" if same else f"Sheet {i}"
            p["boards"][other.board] = dict(uuid=other.board, title=f"Board {i}")
            p["schematics"][other.sch] = dict(uuid=other.sch, name=f"Root {i}", board=other.board)
            p["sheets"][other.page] = dict(uuid=other.page, title=title, schematic_uuid=other.sch)
            p["pcbs"][other.pcb] = dict(uuid=other.pcb, title=f"PCB {i}", board=other.board)
            for role, ident, label, parent, path, kind, edge in (
                ("page", other.page, title, other.sch, f"sch/{i}/main.esch2", "SCH_PAGE", "schematic"),
                ("pcb", other.pcb, f"PCB {i}", other.board, f"pcb/{i}/main.epcb2", "PCB", "board"),
            ):
                raw = members[path] = row("DOCHEAD", dict(docType=kind, uuid=ident)) + row("META", {"title": label, edge: parent})
                docs.append(Document(role, ident, label, parent, path, digest(raw)))
        entry = "fixture.eprj3"
        members[entry] = blob(dict(format="folder", default_sheet=cs[1 - selected].page, profile=p))
        self.pin = Pin(c, entry, digest(members[entry]),
                       tuple(sorted((k, v["title"]) for k, v in p["boards"].items())),
                       tuple(sorted((k, v["name"], v["board"]) for k, v in p["schematics"].items())), tuple(docs))
        source = members[self.doc(c.page).path]
        basis = dict(entry=self.pin.entry_sha256, page=digest(source),
                     identity=dict(page=c.page, schematic=c.sch, pcb=c.pcb, board=c.board))
        self.selection = Selection(digest(blob(basis)), c.board, c.page, digest(source), uid(111 + selected), phase)
        self.owner = Owner(self.selection, source)
        self.run = SavedRun(self.owner.identity, self.selection, *self.owner.digests)
        self.display = CardHolder()

    def doc(self, uid_):
        return next(d for d in self.pin.documents if d.uid == uid_)

    def binding(self, **overrides):
        historical = overrides.pop("historical_inventory", self.pin)
        run = overrides.pop("registration", self.run)
        reg = snapshot.SnapshotRegistration(historical, run)
        return snapshot.select_snapshot(self.display, self.owner, **(
            dict(requested=self.subject, inventory=self.pin, members=self.files, registration=reg) | overrides))

    def repin(self, document, raw):
        return self.files | {document.path: raw}, replace(
            self.pin, documents=tuple(replace(d, sha256=digest(raw)) if d == document else d for d in self.pin.documents))


class CoreTests(unittest.TestCase):
    def read(self, f, **overrides):
        stamp = f.binding(**overrides)
        self.assertEqual(f.owner.reads, [])
        card = f.display.card(stamp)
        self.assertEqual(card["status"], "REFERENCE_ONLY")
        self.assertEqual(card["phase"], f.selection.phase.value)
        self.assertEqual(card["local_reference"]["board_label"], f.subject.board)
        self.assertEqual(card["local_reference"]["page_label"], f.subject.page)
        self.assertEqual(card["local_reference"]["retained_source_sha256"], f.selection.source_sha256)
        self.assertEqual(card["local_reference"]["experiment_run"], f.selection.run)
        self.assertFalse(any(card[k] for k in ("engineering_approval", "authorizes_dispatch", "authorizes_release")))
        self.assertEqual(f.owner.reads, [(f.selection.run, "ac", "step")])
        self.assertIsNone(f.display.card(stamp))

    def test_nominal_edit_restore(self):
        for phase in (Phase.NOMINAL, Phase.SAVED_EDIT, Phase.RESTORE):
            with self.subTest(phase=phase):
                self.read(Fixture(phase=phase))

    def test_same_title_both_parents_use_own_holder(self):
        for selected in (0, 1):
            with self.subTest(selected=selected):
                self.read(Fixture(same=True, selected=selected))

    def test_cross_board_chain_does_not_consume_good_run(self):
        f = Fixture(same=True)
        mixed = replace(f.subject, pcb=f.chains[1].pcb)
        malformed = replace(f.pin, request=mixed)
        with self.assertRaisesRegex(Rejected, "requested_chain_mismatch"):
            f.binding(requested=mixed, inventory=malformed, historical_inventory=malformed)
        self.read(f)

    def test_missing_any_native_carrier_never_reaches_holder_run(self):
        f = Fixture(same=True)
        for d in f.pin.documents:
            with self.subTest(d=d.path), self.assertRaisesRegex(Rejected, "protected_inventory_mismatch"):
                f.binding(members={k: v for k, v in f.files.items() if k != d.path})
        self.read(f)

    def test_wrong_revision_and_holder_owner_are_different_gates(self):
        f = Fixture()
        for run, reason in ((replace(f.run, selection=replace(f.selection, revision="e" * 64)),
                             "saved snapshot registration mismatch"),
                            (replace(f.run, owner_id="other-owner"), "saved run registration mismatch")):
            with self.assertRaisesRegex(ValueError, reason):
                f.binding(registration=run)
        self.read(f)

    def test_role_mismatch_reaches_real_holder_without_publishing(self):
        f = Fixture()
        other = replace(f.run, ac_sha256=digest(b"not actual ac"))
        self.assertIsNone(f.display.card(f.binding(registration=other)))
        self.assertEqual(f.owner.reads, [(f.selection.run, "ac", "step")])


class HistoricalInventoryTests(unittest.TestCase):
    def test_changed_board_bytes_cannot_use_old_historical_registration(self):
        for affected in (0, 1):
            with self.subTest(affected=affected):
                f = Fixture(same=True)
                d = f.doc(f.chains[affected].pcb)
                changed = f.files[d.path] + row("SYNTHETIC_EDIT", {"revision": "different PCB bytes"})
                files, pin = f.repin(d, changed)
                # The new static package really is well-formed, including the
                # repinned PCB. It is not the inventory registered historically.
                selected = select_bytes(requested=f.subject, independent=pin, members=files)
                self.assertEqual(selected["status"], "REFERENCE_ONLY")
                self.assertNotEqual(f.pin, pin)
                try:
                    stamp = f.binding(inventory=pin, members=files)
                except ValueError as exc:
                    self.assertEqual(str(exc), "invalid saved snapshot")
                else:
                    card = f.display.card(stamp)
                    self.fail(f"historical registration accepted changed PCB {affected}; holder={card and card['status']}")
                self.assertEqual(f.owner.reads, [])

    def test_equivalent_rebuilt_inventory_and_new_mapping_can_read(self):
        f = Fixture(same=True)
        rebuilt = load_pin(json.loads(blob(asdict(f.pin))))
        self.assertEqual(rebuilt, f.pin)
        self.assertIsNot(rebuilt, f.pin)
        CoreTests().read(f, inventory=rebuilt, members=dict(reversed(tuple(f.files.items()))))
