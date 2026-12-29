import json
from unittest import TestCase
from forgepcb.client_netlists import Scope, matches_documents
from test_native_poses import doc


class BoardParentTests(TestCase):
    def test_board_and_page_must_share_declared_parent(self):
        scope = Scope("obs", "0"*64, "pcb", "sheet", "runtime", ("1"*64, "2"*64))
        documents = [("one.epcb2", doc("PCB","pcb").encode()),
                     ("one.esch2", doc("SCH_PAGE","sheet").encode())]

        def check(**fields):
            entry = dict(format="folder", name="same", profile=fields)
            return matches_documents(scope, "project.eprj3", json.dumps(entry).encode(), documents)

        self.assertTrue(check(pcbs={"pcb":{}}, sheets={"sheet":{}}))
        profile = dict(boards={"a":{"title":"same"}, "b":{"title":"same"}},
                       schematics={"s":{"board":"a"}, "other":{"board":"b"}},
                       pcbs={"pcb":{"board":"a"}}, sheets={"sheet":{"schematic_uuid":"s"}})
        self.assertTrue(check(**profile))
        for field, replacement in (
                ("sheets", {"sheet":{"schematic_uuid":"other"}}),
                ("sheets", {"sheet":{}}), ("pcbs", {"pcb":{"board":"b"}}),
                ("pcbs", {"pcb":{"board":"a", "uuid":"foreign"}}),
                ("sheets", {"sheet":{"schematic_uuid":"s", "uuid":"foreign"}}),
                ("schematics", {"s":{"board":"a", "uuid":"other"}}),
                ("boards", {"a":{"uuid":"b"}}),
                ("boards", {"b":{}}), ("boards", None),
                ("schematics", {"s":{"board":"b"}}), ("schematics", {}),
                ("pcbs", {"pcb":{"board":True}})):
            with self.subTest(field=field, replacement=replacement):
                self.assertFalse(check(**(profile | {field:replacement})))
