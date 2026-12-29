from dataclasses import replace
from unittest import TestCase

from forgepcb.multipage_pin_pairing import Instance, InstanceKey, Pin, Relation, pair_pins


def trio(uid, page, channel, ref, board_ref, n=("01","1"), *, same_object="obj"):
    sch = InstanceKey(uid,page,channel,same_object,"sch:" + uid)
    pcb = InstanceKey(uid,"board",channel,"pcbkey:" + uid,"pcbkey:" + uid)
    saved = InstanceKey(uid,"board",channel,"owner:" + uid,"owner:" + uid)
    def pins(prefix):
        return tuple(Pin(x,prefix + x) for x in n)
    return (Instance(sch,ref,pins("a")), Instance(pcb,board_ref,pins("b")),
            Instance(saved,board_ref,pins("c")), Relation(sch,pcb,saved))


def compare(*cases):
    return pair_pins(**dict(zip(("schematic","pcb_live","pcb_saved","relations"),
                               map(tuple,zip(*cases,strict=True)),strict=True)))


class MultiPagePhysicalPair(TestCase):
    def test_same_local_object_on_two_distinct_pages_and_literal_numbers(self):
        a = trio("a","sheet1","$1obj","TP1","N",("01","1"))
        b = trio("b","sheet2","$2obj","TP2","N",("01","1"))
        found = compare(b,a)
        self.assertEqual(found,compare(a,b))
        self.assertTrue(found.complete)
        self.assertEqual([(p.uid,p.number) for p in found.pins],
                         [("a","01"),("a","1"),("b","01"),("b","1")])
        self.assertEqual([x.reason for x in found.naming_issues],
                         ["designator_conflict","designator_conflict","duplicate_designator","duplicate_designator"])
        self.assertEqual(found.pins[0].pcb_saved[1].object_id, "c01")

    def test_swapped_refs_do_not_steer_explicit_uid_join(self):
        a = trio("a","sheet1","$1obj","X1","X2")
        b = trio("b","sheet2","$2obj","X2","X1")
        found = compare(a,b)
        self.assertTrue(found.complete)
        self.assertEqual(found.pins[0].pcb_saved[0].object_id,"owner:a")
        self.assertEqual(sum(x.reason == "shared_designator_different_uids" for x in found.naming_issues),4)

    def test_declaration_anchor_mismatches_quarantine_not_guess(self):
        a = trio("a","sheet1","$1obj","X1","X1")
        for field, value in (("document","sheet2"),("channel","$2obj"),
                             ("object_id","elsewhere"),("source_key","wrong")):
            with self.subTest(field=field):
                wrong = replace(a[0],key=replace(a[0].key,**{field:value}))
                found = compare((wrong,*a[1:]))
                self.assertFalse(found.complete)
                self.assertFalse(found.pins)
                self.assertEqual(found.coverage_issues[0].detail,(field,))
        for key, value, why in (("uid","alien","relation_uid_conflict"),
                                ("channel","$2obj","relation_channel_conflict"),
                                ("document","alien-board","relation_pcb_location_conflict")):
            changed = replace(a[3],pcb_saved=replace(a[3].pcb_saved,**{key:value}))
            found = compare((*a[:3], changed))
            self.assertFalse(found.pins)
            self.assertIn(why,[x.reason for x in found.coverage_issues])

    def test_duplicate_uid_channel_and_relation_leave_other_instance_observable(self):
        a = trio("a","sheet1","$1obj","X1","X1")
        b = trio("b","sheet2","$2obj","X2","X2")
        duplicate = replace(a[0],key=replace(a[0].key,document="sheet3"))
        common = dict(schematic=(a[0],b[0],duplicate),pcb_live=(a[1],b[1]),
                      pcb_saved=(a[2],b[2]),relations=(a[3],b[3]))
        found = pair_pins(**common)
        self.assertFalse(found.complete)
        self.assertEqual({p.uid for p in found.pins},{"b"})
        self.assertIn("ambiguous_uid",[i.reason for i in found.coverage_issues])
        common["schematic"] = (a[0],b[0])
        common["pcb_live"] = (a[1],replace(b[1],key=replace(b[1].key,channel=a[1].key.channel)))
        common["relations"] = (a[3],a[3],b[3])
        found = pair_pins(**common)
        self.assertFalse(found.pins)
        self.assertTrue({"ambiguous_channel","ambiguous_relation"} <= {i.reason for i in found.coverage_issues})

    def test_missing_and_duplicate_physical_rows_do_not_consume_other_pin(self):
        a = trio("a","sheet1","$1obj","X1","X1",("01","1","P3"))
        s,l,b,r = a
        found = compare((s,replace(l,pins=(Pin("1","only-one"),Pin("P3","p3"))),
                         replace(b,pins=(Pin("01","p1"),Pin("1","r1"),Pin("1","dup"),Pin("P3","p3"))),r))
        self.assertFalse(found.complete)
        self.assertEqual([p.number for p in found.pins],["P3"])
        self.assertIn(("missing_physical_pin","pcb_live","01"),
                      [(i.reason,i.role,i.pin) for i in found.coverage_issues])
        self.assertIn(("ambiguous_pin_anchor","pcb_saved","1"),
                      [(i.reason,i.role,i.pin) for i in found.coverage_issues])

    def test_no_relation_or_missing_side_cannot_become_complete(self):
        s,p,b,r = trio("a","sheet1","$1obj","X1","X1")
        output = pair_pins(schematic=(s,),pcb_live=(p,),pcb_saved=(),relations=(r,))
        self.assertFalse(output.complete)
        self.assertEqual(output.coverage_issues[0].reason,"missing_instance")
        self.assertFalse(pair_pins(schematic=(),pcb_live=(),pcb_saved=(),relations=()).complete)
        output = pair_pins(schematic=(s,),pcb_live=(p,),pcb_saved=(b,),relations=())
        self.assertEqual(len(output.coverage_issues),3)
        self.assertFalse(output.pins)
