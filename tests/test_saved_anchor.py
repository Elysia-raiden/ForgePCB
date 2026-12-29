from dataclasses import replace
from unittest import TestCase

from forgepcb import terminals, _saved_anchor as anchors
from test_saved_pin_observation import fixture, nc, row


class IncidenceTests(TestCase):
    def sample(self, *, x=12.25, marked=False):
        data, target = fixture(annotations=(nc(),) if marked else (), added_page=(
            row("CANVAS", "CANVAS", dict(originX=0, originY=0, yAxisDirection="up")),
            row("WIRE", "w", {}),
            row("LINE", "line", dict(lineGroup="w", startX=x, startY=23, endX=16, endY=23)),
            row("ATTR", "name", dict(parentId="w", key="NET", value="A", x=9, y=24)),
        ))
        scope = terminals.PageBinding(1, target.cut.file, target.cut.page, ("T1",))
        return terminals._page(scope, data, ()), data, target

    def test_coincidence_does_not_infer_a_net_or_use_a_label_as_a_pin(self):
        panel = anchors.read(*self.sample())
        self.assertEqual((panel.status, panel.connectivity), ("REFERENCE_ONLY", "UNKNOWN"))
        a, b = panel.rows
        self.assertEqual((a.pin.number, a.ends[0].side, a.state), ("01", "start", "ENDPOINT_OBSERVED"))
        self.assertEqual((b.pin.number, b.ends), ("1", ()))

    def test_nc_old_page_and_almost_same_point(self):
        page, data, target = self.sample(marked=True)
        self.assertEqual(anchors.read(page, data, target).rows[0].state, "NC_AND_ENDPOINT")
        moved, changed, new = self.sample(marked=True, x=12.250001)
        self.assertEqual(anchors.read(moved, changed, new).rows[0].state, "EXPLICIT_NC")
        self.assertFalse(anchors.read(moved, changed, target).rows)
        self.assertFalse(anchors.read(page, data, replace(target, uid="other")).rows)
        self.assertFalse(anchors.read(page, changed, new).rows)
        alien = replace(new, cut=replace(new.cut, file="another.esch2"))
        self.assertEqual(anchors.read(moved, changed, alien).reason, "different_page_or_revision")

    def test_missing_wire_and_foreign_partition_cannot_supply_a_match(self):
        for group, attrs in (("absent", {}), ("w", {"partitionId":"other"}),
                             ("w", {"unsupported":True}), ("w", {})):
            data, target = fixture(annotations=(nc(),), added_page=(
                row("CANVAS", "CANVAS", dict(originX=0, originY=0, yAxisDirection="up")),
                row("WIRE","w",{}), row("LINE","line",dict(lineGroup=group,startX=12.25,
                    startY=23,endX=20,endY=23)), row("JUNCTION","j",dict(x=12.25,y=23,**attrs))))
            binding = terminals.PageBinding(1, target.cut.file, target.cut.page, ("T1",))
            panel = anchors.read(terminals._page(binding, data, ()), data, target)
            pin = panel.rows[0]
            self.assertEqual(len(pin.junctions), 0 if attrs else 1)
            self.assertEqual(len(pin.ends), int(group == "w"))
            self.assertEqual(panel.status, "UNVERIFIED" if attrs or group!="w" else "REFERENCE_ONLY")

    def test_bound_pair_one_read_per_page_and_reject_stale_sibling(self):
        from hashlib import sha256
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        _, data, target = self.sample()
        sibling = data.replace(b'"page"', b'"other"').replace(b'"T1"', b'"T2"').replace(b'uid-a', b'uid-b')
        with TemporaryDirectory() as folder:
            base = Path(folder).resolve()
            a, b = base / target.cut.file, base / "second.esch2"
            a.write_bytes(data)
            b.write_bytes(sibling)
            opts = dict(root=base, bindings=(terminals.PageBinding(1,a.name,"page",("T1",)),
                                            terminals.PageBinding(2,b.name,"other",("T2",))),
                        expected_sha256={a.name:target.cut.sha256, b.name:sha256(sibling).hexdigest()})
            before = terminals.read_bound_pages([a,b], **opts)
            calls, original = [], Path.open
            def counted(path, *args, **kwargs):
                calls.append(path)
                return original(path, *args, **kwargs)
            with patch.object(Path,"open",counted):
                result = anchors.read_bound([b,a], **opts, target=target)
            self.assertEqual(calls, [a,b])
            self.assertEqual(result.status, "REFERENCE_ONLY")
            self.assertEqual(terminals.read_bound_pages([b,a], **opts), before)
            b.write_bytes(sibling+b"\n")
            held = anchors.read_bound([a,b], **opts, target=target)
            self.assertEqual((held.status, held.rows), ("UNVERIFIED", ()))
