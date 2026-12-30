"""Portable literal-XLSX declaration tests; no editor, archive fixture, or workspace."""
from io import BytesIO
from unittest import TestCase
from xml.etree import ElementTree as ET
from zipfile import ZipFile, ZIP_DEFLATED

from forgepcb.assembly_workbook import parse_bom, parse_pick_place, WorkbookError


CONTENT = "[Content_Types].xml"
ROOT_RELS = "_rels/.rels"
WORK_RELS = "xl/_rels/workbook.xml.rels"
MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
SHEET = "application/vnd.openxmlformats-officedocument.spreadsheetml."

BOM = ("No.", "Quantity", "Comment", "Designator", "Footprint", "Value",
       "Manufacturer Part", "Manufacturer", "Supplier Part", "Supplier")
PNP = ("Designator", "Device", "Footprint", "Mid X", "Mid Y", "Ref X", "Ref Y", "Pad X", "Pad Y",
       "Pins", "Layer", "Rotation", "SMD", "Comment", "Value", "Type", "Supplier", "Datasheet")


def tag(namespace, local):
    return f"{{{namespace}}}{local}"


def workbook(read_role, change=None):
    manifest = ET.Element(tag(TYPES,"Types"))
    for ext,mime in (("xml","application/xml"),("rels","application/vnd.openxmlformats-package.relationships+xml")):
        ET.SubElement(manifest,tag(TYPES,"Default"),Extension=ext,ContentType=mime)
    for name,mime in (("/xl/workbook.xml",SHEET+"sheet.main+xml"),
                      ("/xl/worksheets/sheet1.xml",SHEET+"worksheet+xml")):
        ET.SubElement(manifest,tag(TYPES,"Override"),PartName=name,ContentType=mime)
    root_links = ET.Element(tag(PKG,"Relationships"))
    ET.SubElement(root_links,tag(PKG,"Relationship"),Id="r1",Type=OFFICE+"/officeDocument",Target="xl/workbook.xml")
    book_links = ET.Element(tag(PKG,"Relationships"))
    ET.SubElement(book_links,tag(PKG,"Relationship"),Id="r1",Type=OFFICE+"/worksheet",Target="worksheets/sheet1.xml")
    book = ET.Element(tag(MAIN,"workbook"))
    group = ET.SubElement(book,tag(MAIN,"sheets"))
    ET.SubElement(group,tag(MAIN,"sheet"),{"name":"Fixture","sheetId":"1",tag(OFFICE,"id"):"r1"})
    sheet = ET.Element(tag(MAIN,"worksheet"))
    sheet_data = ET.SubElement(sheet,tag(MAIN,"sheetData"))
    if read_role == "bom":
        rows = (BOM,(1,1,"","R42","0603","6.8kΩ","","","",""))
    else:
        rows = (PNP,("R42","Device","0603","1mm","2mm","3mm","4mm","5mm","6mm",
                     2,"T",90,"Yes","","6.8kΩ","","",""))
    for index,values in enumerate(rows,1):
        row=ET.SubElement(sheet_data,tag(MAIN,"row"),r=str(index))
        for column,value in enumerate(values):
            c=ET.SubElement(row,tag(MAIN,"c"),r=chr(65+column)+str(index))
            if type(value) is int:
                ET.SubElement(c,tag(MAIN,"v")).text=str(value)
            else:
                c.set("t","inlineStr")
                ET.SubElement(ET.SubElement(c,tag(MAIN,"is")),tag(MAIN,"t")).text=value
    manifests={CONTENT:manifest,ROOT_RELS:root_links,WORK_RELS:book_links}
    if change is not None:
        change(manifests)
    files=manifests|{"xl/workbook.xml":book,"xl/worksheets/sheet1.xml":sheet}
    output=BytesIO()
    with ZipFile(output,"w",ZIP_DEFLATED) as z:
        for name,tree in files.items():
            z.writestr(name,ET.tostring(tree,encoding="utf-8"))
    return output.getvalue()


def mutate(manifests, which, field):
    tree=manifests[which]
    # For Content_Types target the actual worksheet declaration, not an invented feature.
    item=tree[-1] if which==CONTENT else tree[0]
    if field=="root_text":
        tree.text="invalid-root-content"
    elif field=="item_text":
        item.text="invalid-leaf-body"
    elif field=="tail_text":
        item.tail="invalid-inter-declaration-text"
    elif field=="nested":
        attrs=item.attrib.copy()
        if which==CONTENT:
            attrs["ContentType"]=SHEET+"styles+xml"
        else:
            attrs["Target"]="dangling.xml"
        ET.SubElement(item,item.tag,attrs)
    else:
        raise AssertionError(field)


class DeclarationGrammarTests(TestCase):
    readers = (("bom",parse_bom),("pnp",parse_pick_place))

    def malformed(self, member, field, error):
        for role,read in self.readers:
            with self.subTest(member=member,field=field,role=role):
                bad=workbook(role,lambda trees:mutate(trees,member,field))
                with self.assertRaisesRegex(WorkbookError,error):
                    read(bad)

    def test_content_type_declarations_cannot_hold_children_or_text(self):
        self.malformed(CONTENT,"nested","invalid package declaration content")
        self.malformed(CONTENT,"item_text","invalid package declaration content")
        self.malformed(CONTENT,"tail_text","invalid package declaration content")
        self.malformed(CONTENT,"root_text","unexpected package manifest text")

    def test_root_relationship_declarations_are_empty_leaves(self):
        self.malformed(ROOT_RELS,"nested","invalid package declaration content")
        self.malformed(ROOT_RELS,"item_text","invalid package declaration content")
        self.malformed(ROOT_RELS,"tail_text","invalid package declaration content")
        self.malformed(ROOT_RELS,"root_text","unexpected package manifest text")

    def test_workbook_relationship_declarations_are_empty_leaves(self):
        self.malformed(WORK_RELS,"nested","invalid package declaration content")
        self.malformed(WORK_RELS,"item_text","invalid package declaration content")
        self.malformed(WORK_RELS,"tail_text","invalid package declaration content")
        self.malformed(WORK_RELS,"root_text","unexpected package manifest text")

    def test_xml_indentation_whitespace_preserves_literal_results(self):
        def indent(manifests):
            for tree in manifests.values():
                tree.text="\n\t"
                for item in tree:
                    item.text=" \t\n"
                    item.tail="\n "
        for role,read in self.readers:
            with self.subTest(role=role):
                plain=read(workbook(role))
                spaced=read(workbook(role,indent))
                self.assertNotEqual(spaced.sha256,plain.sha256)
                self.assertEqual(spaced.sheet,plain.sheet)
                self.assertEqual(spaced.empty_tail,plain.empty_tail)
                if role=="bom":
                    self.assertEqual(spaced.groups,plain.groups)
                else:
                    self.assertEqual(spaced.placements,plain.placements)
