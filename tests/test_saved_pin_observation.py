from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
import json
import unittest
from forgepcb import saved_pin_observation as m
def row(kind, rid, body):
    h={"type":kind,"ticket":1}
    if rid is not None:
        h["id"]=rid
    dump=lambda v:json.dumps(v,separators=(",",":")).encode()
    return dump(h)+b"||"+dump(body)+b"|\n"


def head(tag,uid):
    return row("DOCHEAD",None,dict(docType=tag,uuid=uid,client="writer",version="v1"))


def attr(k,owner,key,value,**extras):
    return row("ATTR",k,dict(parentId=owner,key=key,value=value,**extras))


def nc(key="nc", owner="inst-a", value="yes", x=12.25, y=23):
    return attr(key,owner,"NO_CONNECT",value,x=x,y=y)


def fixture(*,angle=0,mirror=False,y_axis="up", pins=(("a",2.25,3,"01"),("b",-1,4,"1")), annotations=(),
            added_page=(), added_symbol=(), same_uuid=False, part="member", ref_symbol="symbol-id", pin_axis="up",
            sym_ref=True, inline=None):
    s=head("SYMBOL","symbol-id")+row("PART","member",{"title":"test"})
    for pid,x,y,num in pins:
        s+=row("PIN",pid,dict(partId="member",x=x,y=y,yAxisDirection=pin_axis))
        s+=attr("num-"+pid,pid,"Pin Number",num,partId="member")
        s+=attr("name-"+pid,pid,"Pin Name","pin "+pid,partId="member")
    s+=b"".join(added_symbol)
    p=head("SCH_PAGE","page")+row("COMPONENT","inst",
        dict(partId=part,x=10,y=20,rotation=angle,isMirror=mirror,attrs={} if inline is None else inline,yAxisDirection=y_axis))
    p+=attr("stable","inst","Unique ID","uid-a")+attr("ref","inst","Designator","T1")
    if sym_ref:
        p+=attr("symref","inst","Symbol",ref_symbol)
    p+=b"".join((*annotations,*added_page))
    if same_uuid:
        s+=head("FOOTPRINT","symbol-id")+row("META","META",{})
    raw=s+p
    cut=m.Cut("sheet.esch2",sha256(raw).hexdigest(),"page")
    return raw,m.Target(cut,"inst","uid-a","T1")


def proof(target,positive="CCW",source="independent-frame"):
    return m.RotationBasis(target.cut,source,positive)


def by_num(out):
    return {p.number:p for p in out.pins}


def issues(out):
    return {g.code for g in out.gaps}


class ObservationTests(unittest.TestCase):
    def test_exact_coordinate_and_source_identity(self):
        raw,t=fixture(annotations=(nc(),))
        got=m.observe(raw,t)
        pin=by_num(got)["01"]
        self.assertEqual(got.status,"REFERENCE_ONLY")
        self.assertEqual((got.roster_complete,got.points_complete,got.nc_complete),(True,True,True))
        self.assertEqual((pin.local_point,pin.saved_point),((Fraction(9,4),3),(Fraction(49,4),23)))
        self.assertEqual((pin.section_local_id,pin.instance_pin_id,pin.number),("a","inst-a","01"))
        self.assertIn("1",by_num(got))
        self.assertEqual((pin.pin_source.section_kind,pin.pin_source.cut,pin.pin_source.line),
                         ("SYMBOL",t.cut,3))
        self.assertEqual((pin.number_source.line,pin.name_source.line,pin.nc.sources[0].section_kind),
                         (4,5,"SCH_PAGE"))
        self.assertEqual(pin.nc.state,"EXPLICIT_AT_SAVED_PIN")
        self.assertEqual(by_num(got)["1"].nc.state,"NO_DECLARATION")
        self.assertEqual((got.library_selection,got.connectivity),("UNVERIFIED","UNVERIFIED"))
        self.assertFalse(got.engineering_approval or got.authorizes_write or got.authorizes_dispatch)

    def test_half_turn_does_not_require_direction(self):
        raw,t=fixture(angle=180)
        got=m.observe(raw,t)
        self.assertEqual((got.status,by_num(got)["01"].saved_point),("REFERENCE_ONLY",(Fraction(31,4),17)))

    def test_independent_same_cut_quarter_turn_both_senses(self):
        for angle,positive,xy in ((90,"CCW",(7,Fraction(89,4))), (90,"CW",(13,Fraction(71,4))),
                                  (270,"CCW",(13,Fraction(71,4))), (270,"CW",(7,Fraction(89,4)))):
            with self.subTest(angle=angle,positive=positive):
                raw,t=fixture(angle=angle)
                got=m.observe(raw,t,rotation_basis=proof(t,positive))
                self.assertEqual(by_num(got)["01"].saved_point,xy)
                self.assertEqual((got.status,got.rotation_basis),("REFERENCE_ONLY","independent-frame"))

    def test_no_rotation_from_nc_matching_only_one_choice(self):
        raw,t=fixture(angle=90,annotations=(nc(x=7,y=22.25),))
        got=m.observe(raw,t)
        self.assertFalse(got.points_complete or got.nc_complete)
        self.assertTrue(got.roster_complete)
        self.assertIsNone(by_num(got)["01"].saved_point)
        self.assertEqual(issues(got),{"quarter_turn_basis_unverified","nc_anchor_unverified"})
        good=m.observe(raw,t,rotation_basis=proof(t))
        self.assertEqual(by_num(good)["01"].nc.state,"EXPLICIT_AT_SAVED_PIN")
        wrong=m.observe(raw,t,rotation_basis=proof(t,"CW"))
        self.assertIn("nc_location_mismatch",issues(wrong))

    def test_unsupported_frame_or_wrong_basis_never_projects(self):
        for opts in (dict(angle=45),dict(angle=True),dict(angle=360),dict(mirror=True),dict(y_axis="down")):
            with self.subTest(opts=opts):
                raw,t=fixture(**opts)
                got=m.observe(raw,t,rotation_basis=proof(t))
                self.assertEqual(issues(got),{"instance_orthogonal_frame_unverified"})
                self.assertTrue(all(p.saved_point is None for p in got.pins))
        raw,t=fixture(angle=90)
        for basis in (proof(t,source=t.cut.file), replace(proof(t),cut=replace(t.cut,sha256="0"*64))):
            self.assertEqual(issues(m.observe(raw,t,rotation_basis=basis)),{"quarter_turn_basis_unverified"})

    def test_origin_convention_invariant(self):
        raw,t=fixture(angle=270,pins=(("a",0,0,"1"),))
        got=m.observe(raw,t)
        self.assertEqual((got.status,got.pins[0].saved_point,got.rotation_basis),("REFERENCE_ONLY",(10,20),None))

    def test_exact_nc_owner_and_saved_point_required(self):
        for details, expected in ((dict(x=12.250000000001),"nc_location_mismatch"),
                                  (dict(value="no"),"nc_unsupported_declaration"),
                                  (dict(owner="inst-z"),"nc_unknown_pin_suffix"),
                                  (dict(owner="inst"),"nc_unknown_pin_suffix")):
            with self.subTest(details=details):
                raw,t=fixture(annotations=(nc(**details),))
                got=m.observe(raw,t)
                self.assertFalse(got.nc_complete)
                self.assertIn(expected,issues(got))
                self.assertTrue(got.points_complete)
                self.assertEqual(got.status,"UNVERIFIED")
        raw,t=fixture(annotations=(nc(owner="other-a"),))
        self.assertEqual(m.observe(raw,t).status,"REFERENCE_ONLY")

    def test_duplicate_nc_preserves_both_lines_and_does_not_claim_yes(self):
        raw,t=fixture(annotations=(nc(),nc("again")))
        got=m.observe(raw,t)
        nc_view=by_num(got)["01"].nc
        self.assertEqual((nc_view.state,len(nc_view.sources)),("UNVERIFIED",2))
        self.assertIn("nc_duplicate_declaration",issues(got))

    def test_compound_prefix_collision_does_not_select_owner(self):
        raw,t=fixture(pins=(("a-b",2.25,3,"01"),),annotations=(nc(owner="inst-a-b"),),
                      added_page=(row("COMPONENT","inst-a",{"attrs":{}}),))
        got=m.observe(raw,t)
        self.assertIn("nc_ambiguous_compound_owner",issues(got))
        self.assertTrue(got.points_complete)

    def test_wrong_cut_identity_and_symbol_source_hold(self):
        raw,t=fixture()
        for bad in (replace(t,uid="other"),replace(t,designator="T2"),
                    replace(t,cut=replace(t.cut,sha256="0"*64))):
            self.assertFalse(m.observe(raw,bad).pins)
        for opts in (dict(sym_ref=False),dict(same_uuid=True),dict(ref_symbol="no"),
                     dict(inline={"Symbol":"symbol-id"}),dict(part="wrong")):
            raw,t=fixture(**opts)
            self.assertFalse(m.observe(raw,t).roster_complete)

    def test_repeated_pin_number_and_multiple_parts_hold(self):
        for opts in (dict(pins=(("a",1,1,"1"),("b",1,2,"1"))),
                     dict(added_symbol=(row("PART","second",{}),)),
                     dict(pin_axis="down")):
            raw,t=fixture(**opts)
            self.assertFalse(m.observe(raw,t).roster_complete)

    def test_two_pin_names_at_one_point_are_not_a_unique_spatial_join(self):
        raw,t=fixture(pins=(("a",1,2,"1"),("b",1,2,"2")))
        got=m.observe(raw,t)
        self.assertEqual(issues(got),{"coincident_pin_points"})
        self.assertTrue(got.roster_complete)
        self.assertFalse(got.points_complete)
        self.assertEqual(len(got.pins),2)

    def test_original_coordinate_bounds_and_nonfinite_values(self):
        raw,t=fixture(pins=(("a",1e100,2,"1"),))
        self.assertIn("coordinate_unverified",issues(m.observe(raw,t)))
        raw,t=fixture(pins=(("a",False,2,"1"),))
        self.assertIn("coordinate_unverified",issues(m.observe(raw,t)))


if __name__=="__main__":
    unittest.main()
