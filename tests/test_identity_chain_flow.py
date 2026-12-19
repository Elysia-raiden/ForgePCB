"""Three independently admitted native versions through real identity/history consumers."""

from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from forgepcb import adapters, identity, identity_history as history, identity_preview, jlc_adapter as jlc

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


PROJECT, BOARD = "scoped-synthetic-lineage", "saved-native-board"
P1, P2 = "primary", "secondary"
ENTRY, PCB = "source.eprj3", "candidate.epcb2"
SOURCE_PAGES = {P1: "main.esch2", P2: "secondary.esch2"}
UID1, UID2, OTHER = "stable-old-id", "stable-migrated-id", "stable-other-id"
V1, V2, V3 = "observed-r1", "observed-r2", "observed-r3"
FRAME = adapters.Frame((530, -237), (0, 1), (-1, 0), "front")
ORIGINAL_NAMES = {"wire-a": "ret-return", "wire-b": "bias-net"}
ORIGINAL_TITLES = {P1:"first page", P2:"secondary page"}


@dataclass(frozen=True)
class Component:
    uid: str
    ref: str
    page: str
    pcb_record: str
    sch_record: str
    wire_a: str = "wire-a"
    wire_b: str = "wire-b"


START = Component(UID1, "R7", P1, "pcb-component-start", "sch-component-start")
OTHERWISE = Component(OTHER, "R9", P2, "pcb-component-other", "sch-component-other", "wire-b")
MOVED = replace(START, ref="R31", page=P2, sch_record="sch-component-moved")
MID = replace(MOVED, uid=UID2, pcb_record="pcb-component-mid", sch_record="sch-component-mid")
REUSED = replace(MID, uid=UID1, pcb_record="pcb-component-renewed", sch_record="sch-component-renewed")


def wire_id(key):
    return json.dumps([P1,key],separators=(",",":"))


def authored(version, parts, *, retired=(), names=ORIGINAL_NAMES, titles=ORIGINAL_TITLES,
             order=False, project_id=PROJECT):
    """Freeze original bytes and expected semantic facts before either is read."""
    pcb = []
    sch = {page:[native.row("META","meta",{"title":titles[page]})] for page in (P1,P2)}
    for key, name in names.items():
        pcb.append(native.row("NET",["NET",name],{"retLine":True},6))
        sch[P1].extend((native.row("WIRE",key,{"zIndex":10},6), native.attr(key,"NET",name,7)))
    expected, inventory = [], []
    for part in parts:
        pcb.extend((
            native.row("COMPONENT",part.pcb_record,{"attrs":{"Unique ID":part.uid}},90),
            native.attr(part.pcb_record,"Designator",part.ref,92),
            native.attr(part.pcb_record,"Footprint","P-02",93),
        ))
        sch[part.page].extend((
            native.row("COMPONENT",part.sch_record,{"x":7,"y":21},90),
            native.attr(part.sch_record,"Unique ID",part.uid,91),
            native.attr(part.sch_record,"Designator",part.ref,92),
            native.attr(part.sch_record,"Footprint","P-02",93),
        ))
        for pin, key in (("01",part.wire_a),("1",part.wire_b)):
            pcb.append(native.row("PAD_NET",["PAD_NET",part.pcb_record,pin,"local-pad-"+pin],
                                  {"padNet":names[key]},94))
        expected.append(identity.Component((),part.uid,part.page,part.ref,"P-02",
                         {"01":identity.Pin(wire_id(part.wire_a)), "1":identity.Pin(wire_id(part.wire_b))}))
        inventory.append({"native_id":part.uid,"package":"P-02","pins":["01","1"]})
    for retired_part in retired:
        pcb.append(native.row("COMPONENT",retired_part.pcb_record,None,60))
        sch[retired_part.page].append(native.row("COMPONENT",retired_part.sch_record,None,60))
    entry = native.encode({"format":"folder","profile":{"pcbs":{BOARD:{}},"sheets":dict.fromkeys(titles,{})}})
    def rows(group):
        return "".join(reversed(group) if order else group)

    original = {
        ENTRY:entry.encode(),
        PCB:(native.doc("PCB",BOARD) + rows(pcb)).encode("utf-16"),
        **{SOURCE_PAGES[page]:(native.doc("SCH_PAGE",page) + rows(content)).encode()
            for page, content in sch.items()},
    }
    independent = native.encode({"format":"forgepcb-jlc-pin-inventory-v1","project_id":project_id,
                                 "revision":version,"components":inventory}).encode()
    facts = identity.Snapshot(project_id,dict(titles),{wire_id(key):value for key,value in names.items()},
                              tuple(expected))
    return original, independent, facts


def acquire(version, parts, *, directory=None, project_id=PROJECT, **options):
    originals, inventory, expected = authored(version,parts,project_id=project_id,**options)
    pin_name = "private-independent-pins.json"
    official = (ENTRY,PCB,*SOURCE_PAGES.values())
    labels = {name:str(directory/name) if directory is not None else name for name in (*official,pin_name)}
    binding = jlc.Binding(project_id,version,"4.1.128",
                          tuple((labels[name],sha256(originals[name]).hexdigest()) for name in official),
                          FRAME,pin_inventory_sha256=sha256(inventory).hexdigest())
    if directory is None:
        entry, *related = (jlc.artifact(originals[name],location=labels[name]) for name in official)
        reader = jlc.StaticJLC(binding,tuple(related),jlc.artifact(inventory,location=labels[pin_name]))
        result = adapters.read(reader,entry,jlc.LOGICAL,project_id=project_id,revision=version)
    else:
        directory.mkdir()
        for name,data in originals.items():
            (directory/name).write_bytes(data)
        (directory/pin_name).write_bytes(inventory)
        result = jlc.read_paths(directory/ENTRY,tuple(directory/n for n in official[1:]),jlc.LOGICAL,
                                binding=binding,project_id=project_id,revision=version,
                                pin_inventory_path=directory/pin_name)
        if (directory/pin_name).read_bytes() != inventory or any(
                (directory/name).read_bytes() != raw for name,raw in originals.items()):
            raise AssertionError("read-only fixture changed")
    # Treat a bad native observation as evidence of absence, never a
    # completed logical snapshot supplied to History.
    if result.status == "READ":
        observed = {part.native_id:part for part in result.logical.components}
        if (observed != {part.native_id:part for part in expected.components}
                or result.logical.pages != expected.pages or result.logical.nets != expected.nets):
            raise AssertionError("actual native read is not the independently authored scope")
    return result, expected


def proposal(new, parent, generation=None):
    observation, independently_expected = new
    return history.Revision(observation.revision,parent.generation+1 if generation is None else generation,
                            parent,independently_expected)


def edge(candidate, old_id, new_id):
    # Fixed by the independent test authority for this exact parent/candidate
    # record. No offered migration comes from observed ref, pads, or preview.
    return history.Migration(candidate.parent,candidate.fingerprint(),(),old_id,new_id,
                             "reviewed synthetic transfer")


def active(state, checkpoint):
    return {row["native_id"]:row["persistent_id"] for row in state.bindings(checkpoint)}


class IdentityChainFlowTests(unittest.TestCase):
    def root(self, view):
        obs, expected = view
        self.assertEqual(obs.status,"READ")
        return history.History.bootstrap(history.Revision(obs.revision,1,None,expected))

    def preview(self, old, new, book, expected, candidate, *, proofs=()):
        issued, archived = book.head, book.dumps()
        original = tuple(item.raw for view in (old[0],new[0]) for item in (view.artifact,*view.related))
        outcome = identity_preview.preview(old[0],new[0],history=book,expected_parent=expected,
                                           candidate=candidate,trusted_migrations=proofs)
        self.assertEqual((book.head,book.dumps()),(issued,archived))
        self.assertEqual(tuple(item.raw for view in (old[0],new[0]) for item in (view.artifact,*view.related)),original)
        self.assertFalse(outcome["ledger_written"])
        self.assertFalse(outcome["write_authorized"])
        self.assertNotIn("head",outcome)  # the preview does not issue a checkpoint
        return outcome

    def advance(self, first, revision, *, proofs=()):
        frozen = first.dumps()
        new, report = first.advance(revision,trusted_migrations=proofs)
        self.assertTrue(report["recorded"], report)
        self.assertFalse(report["write_authorized"])
        self.assertEqual(first.dumps(),frozen)
        return new, report

    def hold(self, parent, revision, *, proofs=(), blocker):
        archive, checkpoint = parent.dumps(), parent.head
        stable, report = parent.advance(revision,trusted_migrations=proofs)
        self.assertIs(stable,parent)
        self.assertEqual((stable.dumps(),stable.head),(archive,checkpoint))
        self.assertIn(blocker,report["blockers"])
        for key in ("recorded","write_authorized","mappings"):
            self.assertFalse(report[key])
        return report

    def test_three_real_saves_move_page_and_ref_without_a_new_persistent_identity(self):
        with TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            first = acquire(V1,(START,OTHERWISE),directory=root/"retained-1")
            second = acquire(V2,(MOVED,OTHERWISE),directory=root/"retained-2",order=True,
                            titles=ORIGINAL_TITLES | {P2:"renamed second"}, names=ORIGINAL_NAMES|{"wire-a":"display rename"})
            third = acquire(V3,(replace(MOVED,ref="R33"),OTHERWISE),directory=root/"retained-3",order=True,
                            titles=ORIGINAL_TITLES | {P2:"renamed second"}, names=ORIGINAL_NAMES|{"wire-a":"display rename"})
            for observation, _ in (first,second,third):
                self.assertEqual(observation.status,"READ")
            book = self.root(first)
            h1 = book.head
            persistent = active(book,h1)
            r2 = proposal(second,h1)
            preview2 = self.preview(first,second,book,h1,r2)
            self.assertEqual((preview2["status"],preview2["lineage"]),("PASS","VERIFIED_PARENT_PREVIEW"))
            self.assertEqual({item["kind"] for item in preview2["display_changes"]},{"ref","page","net"})
            move, = preview2["page_moves"]
            self.assertEqual((move["before"],move["after"],move["persistent_id"]),(P1,P2,persistent[UID1]))
            self.assertTrue(move["before_source"]["schematic_component"]["locator"].startswith(str(root/"retained-1"/SOURCE_PAGES[P1])+":"))
            self.assertTrue(move["after_source"]["schematic_component"]["locator"].startswith(str(root/"retained-2"/SOURCE_PAGES[P2])+":"))
            middle, _ = self.advance(book,r2)
            checkpoint = middle.head  # independently retained before loading the archive bytes
            cold = history.History.loads(middle.dumps(),expected=checkpoint)
            r3 = proposal(third,checkpoint)
            preview3 = self.preview(second,third,cold,checkpoint,r3)
            self.assertEqual((preview3["status"],preview3["page_moves"],preview3["endpoint_changes"]),
                             ("PASS",[],[]))
            self.assertEqual({row["native_id"]:row["persistent_id"] for row in preview3["mappings"]},persistent)
            latest, _ = self.advance(cold,r3)
            end = latest.head
            self.assertEqual((end.generation,active(history.History.loads(latest.dumps(),expected=end),end)),
                             (3,persistent))
            with self.assertRaises(ValueError):
                latest.bindings(checkpoint)  # previous history is not the current authorization anchor

    def test_real_deletion_retirement_and_id_reuse_require_fresh_adjacent_proof(self):
        first = acquire(V1,(START,OTHERWISE))
        second = acquire(V2,(MID,OTHERWISE),retired=(START,),order=True)
        third = acquire(V3,(REUSED,OTHERWISE),retired=(START,MID))
        for observation, _ in (first,second,third):
            self.assertEqual(observation.status,"READ")
        self.assertNotIn(UID1,{part.native_id for part in second[0].logical.components})
        raw_mid = second[0].related[0].text()
        self.assertIn(native.row("COMPONENT",START.pcb_record,None,60).strip(),raw_mid)
        self.assertNotEqual(REUSED.pcb_record,START.pcb_record)
        book = self.root(first)
        h1 = book.head
        stable = active(book,h1)
        r2 = proposal(second,h1)
        self.hold(book,r2,blocker="identity_anchor_required")
        no_link = self.preview(first,second,book,h1,r2)
        self.assertEqual((no_link["pairwise_status"],no_link["status"],no_link["mappings"]),("PASS","UNKNOWN",[]))
        m2 = edge(r2,UID1,UID2)
        # Same parent, version, stable keys, and display references do not
        # make a separately observed branch the target of this proof.
        alternate = acquire(V2,(replace(MID,wire_a="wire-b",wire_b="wire-a"),OTHERWISE),retired=(START,))
        alternate_r2 = proposal(alternate,h1)
        self.assertEqual((r2.version,r2.generation,r2.parent),
                         (alternate_r2.version,alternate_r2.generation,alternate_r2.parent))
        self.assertNotEqual(r2.fingerprint(),alternate_r2.fingerprint())
        wrong_scope = self.hold(book,alternate_r2,proofs=(m2,),blocker="ambiguous_identity")
        self.assertIn("migration_scope",{item["basis"] for item in wrong_scope["ambiguities"]})
        self.assertFalse(self.preview(first,alternate,book,h1,alternate_r2,proofs=(m2,))["mappings"])
        fixed = self.preview(first,second,book,h1,r2,proofs=(m2,))
        adopted, = [item for item in fixed["mappings"] if item["basis"]=="trusted_migration"]
        self.assertEqual(adopted["persistent_id"],stable[UID1])
        middle,_ = self.advance(book,r2,proofs=(m2,))
        h2 = middle.head
        cold = history.History.loads(middle.dumps(),expected=h2)
        self.assertEqual(active(cold,h2),{UID2:stable[UID1],OTHER:stable[OTHER]})
        r3 = proposal(third,h2)
        missing = self.hold(cold,r3,blocker="ambiguous_identity")
        self.assertIn("historical_native_reuse",{item["basis"] for item in missing["ambiguities"]})
        denied = self.preview(second,third,cold,h2,r3)
        self.assertEqual((denied["pairwise_status"],denied["status"],denied["mappings"]),("PASS","UNKNOWN",[]))
        stale = self.preview(second,third,cold,h2,r3,proofs=(m2,))
        self.assertIn("migration_scope",{item["basis"] for item in stale["ambiguities"]})
        self.assertFalse(stale["mappings"])
        m3 = edge(r3,UID2,UID1)
        fresh = self.preview(second,third,cold,h2,r3,proofs=(m3,))
        self.assertEqual((fresh["status"],fresh["lineage"]),("PASS","VERIFIED_PARENT_PREVIEW"))
        final, _ = self.advance(cold,r3,proofs=(m3,))
        current = final.head
        self.assertEqual(active(final,current),stable)
        self.assertEqual(active(history.History.loads(final.dumps(),expected=current),current),stable)

    def test_deleted_native_parent_recreated_in_place_cannot_borrow_old_endpoint_ownership(self):
        first = acquire(V1,(START,OTHERWISE))
        second = acquire(V2,(MID,OTHERWISE),retired=(START,))
        current = self.root(first)
        r2 = proposal(second,current.head)
        middle,_ = self.advance(current,r2,proofs=(edge(r2,UID1,UID2),))
        renewed = acquire(V3,(REUSED,OTHERWISE),retired=(START,))
        same_key = acquire(V3,(replace(REUSED,pcb_record=START.pcb_record),OTHERWISE),retired=(START,))
        self.assertEqual((renewed[0].status,same_key[0].status),("READ","UNKNOWN"))
        self.assertIsNone(same_key[0].logical)
        self.assertTrue(any(item.reason == "unproven_component_generation" for item in same_key[0].gaps))
        candidate = proposal(renewed,middle.head)
        proof = edge(candidate,UID2,UID1)
        denied = self.preview(second,same_key,middle,middle.head,candidate,proofs=(proof,))
        self.assertEqual((denied["status"],denied["mappings"]),("UNKNOWN",[]))
        self.assertEqual(denied["blockers"][0]["code"],"incomplete_native_evidence")
        # A true deletion with no separate active identity to claim is not
        # itself an admitted lineage transition, even though the native
        # logical observation of the remaining component is valid.
        deleted = acquire(V2,(OTHERWISE,),retired=(START,))
        self.assertEqual(deleted[0].status,"READ")
        blank = proposal(deleted,current.head)
        self.hold(current,blank,blocker="identity_anchor_required")
        view = self.preview(first,deleted,current,current.head,blank)
        self.assertEqual((view["status"],view["mappings"]),("UNKNOWN",[]))
        self.assertEqual([row["native_id"] for row in view["unpaired_before"]],[UID1])

    def test_checked_lineage_can_record_a_real_pin_failure_without_licensing_the_design(self):
        first = acquire(V1,(START,OTHERWISE))
        second = acquire(V2,(MOVED,OTHERWISE))
        start = self.root(first)
        middle,_ = self.advance(start,proposal(second,start.head))
        h2 = middle.head
        # Same continued UID and same number of literal pad rows, different
        # actual native PAD_NET assignments. Validate from raw locators.
        third = acquire(V3,(replace(MOVED,wire_a="wire-b",wire_b="wire-a"),OTHERWISE),order=True)
        r3 = proposal(third,h2)
        out = self.preview(second,third,middle,h2,r3)
        self.assertEqual((out["status"],out["logical_status"],out["lineage"]),
                         ("FAIL","FAIL","VERIFIED_PARENT_PREVIEW"))
        self.assertEqual([item["pin"] for item in out["endpoint_changes"]],["01","1"])
        for change in out["endpoint_changes"]:
            for direction, original in (("before",second[0]),("after",third[0])):
                location = change[direction+"_source"]["pad"]["locator"]
                label, line = location.rsplit(":",1)
                raw = next(item for item in original.related if item.location==label)
                header,payload = raw.text().splitlines()[int(line)-1].split("||",1)
                self.assertEqual(json.loads(json.loads(header)["id"])[2],change["pin"])
                self.assertIn("padNet",json.loads(payload.removesuffix("|")))
            self.assertNotEqual(change["before"]["net_id"],change["after"]["net_id"])
        latest, recorded = self.advance(middle,r3)
        self.assertEqual(recorded["status"],"FAIL")
        self.assertEqual(active(latest,latest.head),active(middle,h2))

    def test_wrong_fork_checkpoints_or_missing_middle_cannot_be_healed_by_later_appearance(self):
        first = acquire(V1,(START,OTHERWISE))
        middle_native = acquire(V2,(MOVED,OTHERWISE))
        sibling_native = acquire(V2,(replace(MOVED,ref="same-version-other-branch"),OTHERWISE))
        last_native = acquire(V3,(MOVED,OTHERWISE))
        book = self.root(first)
        h1 = book.head
        middle, _ = self.advance(book,proposal(middle_native,h1))
        sibling, _ = self.advance(book,proposal(sibling_native,h1))
        h2, other_head = middle.head,sibling.head
        self.assertEqual((h2.project_id,h2.version,h2.generation),
                         (other_head.project_id,other_head.version,other_head.generation))
        self.assertNotEqual(h2.digest,other_head.digest)
        with self.assertRaises(ValueError):
            history.History.loads(sibling.dumps(),expected=h2)
        with self.assertRaises(ValueError):
            history.History.loads(middle.dumps(),expected=replace(h2,digest="a"*64))
        candidate = proposal(last_native,h2)
        rejection = self.preview(sibling_native,last_native,sibling,h2,candidate)
        self.assertIn({"code":"current_parent_required"},rejection["blockers"])
        substituted = self.preview(sibling_native,last_native,middle,h2,candidate)
        self.assertIn({"code":"parent_observation_mismatch","side":"before"},substituted["blockers"])
        self.assertFalse(rejection["mappings"] or substituted["mappings"])
        self.hold(book,candidate,blocker="current_parent_required")
        self.hold(book,replace(candidate,parent=h1),blocker="current_parent_required")
        not_adjacent = self.preview(first,last_native,book,h1,candidate)
        self.assertIn({"code":"current_parent_required"},not_adjacent["blockers"])
        self.assertFalse(not_adjacent["mappings"])
        duplicate_version = proposal(middle_native,h2)
        self.hold(middle,duplicate_version,blocker="version_already_recorded")
        self.assertEqual(self.preview(middle_native,middle_native,middle,h2,duplicate_version)
                         ["blockers"][0]["code"],"distinct_versions_required")

        latest, _ = self.advance(middle,candidate)
        trusted_head = latest.head
        archive = json.loads(latest.dumps())
        omitted = archive | {"records":[archive["records"][0],archive["records"][2]]}
        spliced = archive | {"records":[archive["records"][0],
                    json.loads(sibling.dumps())["records"][1],archive["records"][2]]}
        for unsupported in (omitted,spliced):
            with self.assertRaises(ValueError):
                history.History.loads(json.dumps(unsupported),expected=trusted_head)
        with self.assertRaises(ValueError):
            history.History.loads(latest.dumps(),expected=replace(trusted_head,project_id="other-project"))

        # The root of trust is supplied separately; a fresh interpreter
        # cold-loads actual accepted ledger bytes, not a cached comparison.
        program = """
import json, sys
from forgepcb.identity_history import Head, History
archive, checkpoint = json.load(sys.stdin)
head = Head(**checkpoint)
ledger = History.loads(archive, expected=head)
print(json.dumps([ledger.dumps() == archive, ledger.bindings(head)]))
"""
        run = subprocess.run([sys.executable,"-c",program],input=json.dumps([latest.dumps(),asdict(trusted_head)]),
                             text=True,capture_output=True,check=True)
        self.assertEqual(json.loads(run.stdout),[True,latest.bindings(trusted_head)])

    def test_same_display_and_native_ids_from_a_different_project_do_not_carry_parent_authority(self):
        first = acquire(V1,(START,OTHERWISE))
        second = acquire(V2,(START,OTHERWISE),project_id="independently-other-project")
        self.assertEqual(second[0].status,"READ")
        self.assertEqual(first[0].artifact.raw,second[0].artifact.raw)
        self.assertEqual(first[0].logical.components,second[0].logical.components)
        book = self.root(first)
        proposed = proposal(second,book.head)
        self.hold(book,proposed,blocker="project_mismatch")
        rejection = self.preview(first,second,book,book.head,proposed)
        self.assertEqual((rejection["status"],rejection["blockers"],rejection["mappings"]),
                         ("UNKNOWN",[{"code":"project_mismatch"}],[]))
