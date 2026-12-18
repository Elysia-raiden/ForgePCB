"""公开合成：用真实原生读取、缺脚宿主和原件索引核对物理行。"""

from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import Mock, patch

from forgepcb import adapters, jlc_adapter as jlc, original_index as index
from forgepcb import pin_gap_evidence as producer, pin_gap_sources as bridge, source_locator
from test_pin_gap_evidence import (A, B, BOARD_ID, DECLARED, ENTRY, INVENTORY, KEY_A, KEY_B,
                                   PCB, PKG, PROJECT, REVISION, SCH, TARGET, fixture,
                                   golden_inventory, plan, row, scope)


class Case:
    def __init__(self, native=None, inventory=None):
        self.native = fixture() if native is None else native
        self.inventory = golden_inventory() if inventory is None else inventory
        self.binding = plan(self.native, self.inventory)
        self.whole = scope(self.native, self.inventory)
        files = self.native | {INVENTORY: self.inventory}
        self.read = Mock(side_effect=lambda ref: files[ref.artifact_id])
        self.whole_now = Mock(side_effect=lambda *_: self.whole)
        self.observation = adapters.read(
            jlc.StaticJLC(self.binding, (self.native[PCB], self.native[SCH]), self.inventory),
            self.native[ENTRY], jlc.LOGICAL, project_id=PROJECT, revision=REVISION)
        self.entries = {label: source_locator.Entry(label, index.OriginalBinding(PROJECT, REVISION, key, item.sha256))
                        for (label, item), key in zip(files.items(), ("entry", "board", "sheet", "inventory"),
                                                      strict=True)}
        self.manifest = source_locator.Manifest(PROJECT, REVISION, tuple(self.entries.values()))
        self.lines = {"board": index.OriginalGrant(self.entries[PCB].binding, 1, 100, 1, 16_000)}
        self.line_now = Mock(side_effect=lambda *_: self.lines)

    def source(self, label=PCB, native_id=KEY_A):
        return next(r for r in self.observation.records if r.native_id == native_id and r.kind == "COMPONENT"
                    and r.locator.rsplit(":", 1)[0] == label)

    def locate(self, target=TARGET, source=None, **kwargs):
        options = dict(manifest=self.manifest, binding=self.binding, entry_id=ENTRY, inventory_id=INVENTORY,
                       read_artifact=self.read, current_whole_grants=self.whole_now,
                       current_line_grants=self.line_now)
        return bridge.locate(target, self.observation, self.source() if source is None else source,
                             **(options | kwargs))

    def exact_line(self, lineno):
        artifact = self.native[PCB]
        parts = artifact.text().splitlines(keepends=True)
        codec = ("utf-16-le" if artifact.raw.startswith(b"\xff\xfe") else "utf-16-be") \
            if artifact.encoding == "utf-16" else "utf-8"
        start = len(artifact.raw) - len(artifact.text().encode(codec))
        offset = start + len("".join(parts[:lineno-1]).encode(codec))
        encoded = parts[lineno-1].encode(codec)
        assert artifact.raw[offset:offset+len(encoded)] == encoded
        return index.OriginalLocation(self.entries[PCB].binding, lineno, lineno, offset, len(encoded),
                                      sha256(encoded).hexdigest())

    def joint(self, site, item):
        # This in-memory fixture reads all three rights from one synthetic
        # control state. A production caller must use a coherent read.
        return bridge.PointerAuthorization(site, item, self.lines[site.binding.artifact_id], self.whole)

    def pointer(self, value):
        binding = index.OriginalBinding(PROJECT, REVISION, INVENTORY, self.inventory.sha256)
        return producer.InventoryItem(binding, value)


class PinGapSourcesTests(TestCase):
    def deny(self, result):
        self.assertEqual(result, bridge.Result("UNKNOWN"))
        self.assertIsNone(result.host_line)
        self.assertIsNone(result.inventory_pointer)

    def test_real_missing_host_is_a_line_but_expected_pin_is_a_distinct_pointer(self):
        case = Case()
        self.assertEqual(case.observation.status, "UNKNOWN")
        self.assertIn(adapters.Gap("missing_native_pin", f"{PCB}:2", "1"), case.observation.gaps)
        with (patch.object(producer, "inspect", wraps=producer.inspect) as actual,
              patch.object(source_locator, "locate", wraps=source_locator.locate) as navigation,
              patch.object(index, "locate_original", wraps=index.locate_original) as raw,
              patch("pathlib.Path.open", side_effect=AssertionError("never follow labels"))):
            result = case.locate()
        self.assertEqual(result, bridge.Result("LOCATED", host_line=case.exact_line(2)))
        actual.assert_called_once()
        navigation.assert_called_once()
        raw.assert_called_once()
        self.assertEqual(navigation.call_args.args, (case.observation, case.source()))
        self.assertIs(navigation.call_args.kwargs["include_bytes"], False)
        self.assertIs(raw.call_args.kwargs["include_bytes"], False)
        self.assertEqual({c.args[0].artifact_id for c in case.read.call_args_list},
                         {ENTRY, PCB, SCH, INVENTORY})

        fixed = case.pointer("/components/1/pins/1")
        pointer_auth = Mock(side_effect=lambda site, requested: case.joint(site, requested)
                            if requested == fixed else None)
        found = case.locate(allow_inventory_pointer=pointer_auth)
        self.assertEqual(found, bridge.Result("LOCATED", case.exact_line(2), fixed))
        pointer_auth.assert_called_once_with(case.exact_line(2), fixed)
        self.assertNotIsInstance(found.inventory_pointer, index.OriginalLocation)
        self.assertNotIn("raw", repr(found))
        self.assertNotIn(PCB, repr(found.host_line))  # no source label from RecordSource

    def test_same_pin_missing_on_two_parts_is_not_interchangeable(self):
        case = Case(fixture(b=("01",)))
        other = replace(TARGET, component_id=B, native_key=KEY_B)
        source_a, source_b = case.source(), case.source(native_id=KEY_B)
        only_a = case.pointer("/components/1/pins/1")
        authorize = lambda site, item: case.joint(site, item) if item == only_a else None
        self.assertEqual(case.locate(TARGET, source_a, allow_inventory_pointer=authorize),
                         bridge.Result("LOCATED", case.exact_line(2), only_a))
        self.assertEqual(case.locate(other, source_b, allow_inventory_pointer=authorize),
                         bridge.Result("LOCATED", case.exact_line(3)))
        self.assertEqual(case.locate(other, source_b, allow_inventory_pointer=case.joint).inventory_pointer,
                         case.pointer("/components/0/pins/0"))
        self.deny(case.locate(TARGET, source_b))
        self.deny(case.locate(other, source_a))
        self.deny(case.locate(replace(TARGET, native_key=KEY_B), source_b))

    def test_present_pin_and_schematic_same_raw_key_do_not_prove_pcb_host(self):
        case = Case()
        other = replace(TARGET, component_id=B, native_key=KEY_B)
        self.deny(case.locate(other, case.source(native_id=KEY_B)))
        self.deny(case.locate(other, case.source()))
        sibling_has_same_key = case.source(SCH)
        self.assertEqual(sibling_has_same_key.native_id, case.source().native_id)
        self.assertEqual(sibling_has_same_key.ticket, case.source().ticket)
        case.lines["sheet"] = index.OriginalGrant(case.entries[SCH].binding, 1, 100, 1, 16_000)
        with patch.object(source_locator, "locate", wraps=source_locator.locate) as located:
            self.deny(case.locate(TARGET, sibling_has_same_key))
        located.assert_called_once()
        self.assertEqual(case.locate(TARGET, case.source()).host_line, case.exact_line(2))
        self.deny(case.locate(replace(TARGET, document_id="schematic-doc"), sibling_has_same_key))

    def test_gap_or_pointer_shaped_as_line_is_never_sent_to_locator(self):
        case = Case()
        native = next(g for g in case.observation.gaps if g.locator == case.source().locator)
        pointer = next(g for g in case.observation.gaps if "#/components/" in g.locator)
        with (patch.object(source_locator, "locate", wraps=source_locator.locate) as located,
              patch.object(producer, "inspect", wraps=producer.inspect) as inspect):
            self.deny(case.locate(source=native))
            self.deny(case.locate(source=pointer))
            self.deny(case.locate(source=case.pointer("/components/1/pins/1")))
        located.assert_not_called()
        inspect.assert_not_called()

    def test_newest_ticket_and_client_are_checked_at_exact_utf16_line(self):
        def edit(rows):
            rows.append(row("COMPONENT", KEY_A, 20, dict(x=89, y=55, attrs={"Unique ID": A})))

        case = Case(fixture(a=("1",), pcb_changes=edit, encoding="utf-16"),
                    golden_inventory([{"native_id": A, "package": PKG, "pins": ["1", "01"]}, DECLARED[0]]))
        wrong = TARGET  # original string "1" is present; it is not "01"
        target = replace(TARGET, pin="01")
        source = case.source()
        line = int(source.locator.rsplit(":", 1)[1])
        self.assertNotEqual(line, 2)
        self.deny(case.locate(wrong, source))
        active = case.locate(target, source, allow_inventory_pointer=case.joint)
        self.assertEqual(active, bridge.Result("LOCATED", case.exact_line(line),
                                               case.pointer("/components/0/pins/1")))
        original = case.observation
        for false_source in (replace(source, ticket=2), replace(source, client="another-native-client"),
                             replace(source, locator=f"{PCB}:2")):
            case.observation = replace(original, records=(*original.records, false_source))
            self.deny(case.locate(target, false_source))

    def test_exact_integer_ticket_required_on_requested_and_observed_record(self):
        class TextAlias(str):
            pass

        for true_ticket in (0, 1):
            def edit(rows):
                rows[1] = row("COMPONENT", KEY_A, true_ticket, dict(x=11, y=22, attrs={"Unique ID": A}))

            case = Case(fixture(pcb_changes=edit))
            active = case.source()
            actual = case.observation
            self.assertIs(type(active.ticket), int)
            self.assertEqual(active.ticket, true_ticket)
            self.assertEqual(case.locate(source=active), bridge.Result("LOCATED", case.exact_line(2)))
            case.line_now.reset_mock()
            case.whole_now.reset_mock()
            case.read.reset_mock()
            aliases = [replace(active, ticket=value) for value in
                       (bool(true_ticket), float(true_ticket), Decimal(true_ticket), str(true_ticket), None, "", -1)]
            aliases += [replace(active, **{field: TextAlias(getattr(active, field))})
                        for field in ("kind", "native_id", "locator", "client")]
            with (patch.object(source_locator, "locate", wraps=source_locator.locate) as navigation,
                  patch.object(producer, "inspect", wraps=producer.inspect) as inspect):
                for malformed in aliases:
                    with self.subTest(real_ticket=true_ticket, plane="request", malformed=malformed):
                        case.observation = actual
                        self.deny(case.locate(source=malformed))
                    with self.subTest(real_ticket=true_ticket, plane="observation", malformed=malformed):
                        # Python membership could accept the original typed request
                        # against a numeric or string alias in the supplied projection.
                        case.observation = replace(actual, records=tuple(
                            malformed if record is active else record for record in actual.records))
                        self.deny(case.locate(source=active))
            navigation.assert_not_called()
            inspect.assert_not_called()
            case.line_now.assert_not_called()
            case.whole_now.assert_not_called()
            case.read.assert_not_called()

    def test_real_original_with_absent_or_null_ticket_has_no_admissible_source(self):
        good = Case()
        requested = good.source()
        self.assertEqual(good.locate(source=requested).status, "LOCATED")
        for remove in (True, False):
            def bad(rows):
                header, sep, data = rows[1].partition("||")
                fields = json.loads(header)
                if remove:
                    del fields["ticket"]
                else:
                    fields["ticket"] = None
                rows[1] = json.dumps(fields) + sep + data

            with self.subTest(omitted=remove):
                case = Case(fixture(pcb_changes=bad))
                self.assertEqual(case.observation.status, "UNKNOWN")
                self.assertIn(adapters.Gap("invalid_record", f"{PCB}:2"), case.observation.gaps)
                self.deny(case.locate(source=requested))
                case.read.assert_not_called()

    def test_same_label_and_host_line_cannot_hide_changed_full_artifact(self):
        first = Case()
        new = Case(fixture(b=("01",)))
        src = new.source()
        self.assertEqual(src, first.source())
        self.assertEqual(new.exact_line(2).fragment_sha256, first.exact_line(2).fragment_sha256)
        self.assertNotEqual(new.exact_line(2).binding.sha256, first.exact_line(2).binding.sha256)
        self.assertEqual(new.locate().status, "LOCATED")
        # Independently allowed current line B, but independently pinned whole
        # proof A: both individual observations valid, not the same artifact.
        self.deny(new.locate(binding=first.binding, current_whole_grants=first.whole_now,
                             read_artifact=first.read))
        self.deny(new.locate(read_artifact=first.read))
        self.deny(first.locate(manifest=new.manifest, current_line_grants=new.line_now))
        self.deny(first.locate(binding=replace(first.binding, revision="older")))

    def test_whole_and_line_permissions_are_not_substitutes(self):
        case = Case()
        with (patch.object(producer, "inspect", wraps=producer.inspect) as inspect,
              patch.object(index, "_line_bounds", wraps=index._line_bounds) as scan):
            self.deny(case.locate(current_line_grants=lambda *_: {}))
            self.deny(case.locate(current_whole_grants=lambda *_: ()))
            self.deny(case.locate(current_line_grants=lambda *_: {"board": case.whole[1]}))
            blank = case.lines["board"]
            self.deny(case.locate(current_line_grants=lambda *_: {"board": replace(blank, first_line=3)}))
        scan.assert_not_called()
        inspect.assert_not_called()
        case.read.assert_not_called()
        self.deny(case.locate(current_whole_grants=lambda *_: (case.lines["board"],)))
        case.read.assert_not_called()
        # Extra byte permission, if present in the current line grant, is
        # never exercised by this bridge.
        case.lines["board"] = replace(case.lines["board"], allow_bytes=True)
        with patch.object(index, "locate_original", wraps=index.locate_original) as raw:
            self.assertEqual(case.locate().status, "LOCATED")
        self.assertIs(raw.call_args.kwargs["include_bytes"], False)

    def test_revocation_after_index_or_during_authorized_whole_read_discards_both(self):
        case = Case()
        actual = source_locator.locate
        def after_index(*args, **kwargs):
            verified = actual(*args, **kwargs)
            self.assertIsNotNone(verified.location)
            case.lines.clear()
            return verified
        with (patch.object(source_locator, "locate", after_index),
              patch.object(producer, "inspect", wraps=producer.inspect) as inspect):
            self.deny(case.locate())
        inspect.assert_not_called()
        case.read.assert_not_called()

        for permission in ("whole", "line"):
            with self.subTest(permission=permission):
                case = Case()
                load = case.read
                def during_read(ref):
                    found = load(ref)
                    if ref.artifact_id == PCB:
                        if permission == "line":
                            case.lines["board"] = replace(case.lines["board"], first_line=3)
                        else:
                            case.whole = tuple(g for g in case.whole if g.binding.artifact_id != ENTRY)
                    return found
                pointer_auth = Mock(return_value=True)
                self.deny(case.locate(read_artifact=during_read, allow_inventory_pointer=pointer_auth))
                pointer_auth.assert_not_called()
                self.assertEqual({c.args[0].artifact_id for c in load.call_args_list}, {ENTRY, PCB})

    def test_pointer_publication_requires_one_final_coherent_authorization_read(self):
        case = Case()
        host = case.exact_line(2)
        pointer = case.pointer("/components/1/pins/1")
        expected = bridge.Result("LOCATED", host)
        order = []

        def lines(*_):
            order.append("line")
            return case.lines

        def whole(*_):
            order.append("whole")
            return case.whole

        def joint(site, item):
            order.append("coherent")
            self.assertEqual((site, item), (host, pointer))
            return case.joint(site, item)

        self.assertEqual(case.locate(allow_inventory_pointer=joint, current_line_grants=lines,
                                     current_whole_grants=whole), bridge.Result("LOCATED", host, pointer))
        self.assertEqual(order[-1], "coherent")
        self.assertEqual(order.count("coherent"), 1)

        proposed = case.joint(host, pointer)
        unproven = (None, True, replace(proposed, host_line=replace(host, first_line=3)),
                    replace(proposed, inventory_pointer=case.pointer("/components/0/pins/0")),
                    replace(proposed, line=replace(proposed.line, first_line=3)),
                    replace(proposed, whole=proposed.whole[:-1]))
        for claim in unproven:
            with self.subTest(claim=claim):
                self.assertEqual(case.locate(allow_inventory_pointer=lambda *_: claim), expected)
        self.assertEqual(case.locate(allow_inventory_pointer=Mock(side_effect=RuntimeError(INVENTORY))), expected)

    def test_pointer_revocation_at_return_does_not_remove_valid_host_or_release_pointer(self):
        case = Case()
        expected = bridge.Result("LOCATED", case.exact_line(2))
        pointer = case.pointer("/components/1/pins/1")
        pointer_granted = True
        asked = False

        def uncoordinated(site, item):
            nonlocal asked
            self.assertEqual((site, item), (expected.host_line, pointer))
            asked = True
            return pointer_granted

        def final_line(*_):
            nonlocal pointer_granted
            if asked:
                # The next independently valid native-line check may coincide
                # with a pointer-only revocation. A prior True is not a joint read.
                pointer_granted = False
            return case.lines

        self.assertEqual(case.locate(allow_inventory_pointer=uncoordinated, current_line_grants=final_line), expected)
        self.assertTrue(asked)
        self.assertFalse(pointer_granted)

        def coherent(site, item):
            # The coherent read sees the revoked pointer, not a stale True
            # assembled with a current native line authorization.
            return case.joint(site, item) if pointer_granted else None

        self.assertEqual(case.locate(allow_inventory_pointer=coherent), expected)

        def withdraw(_site, _item):
            case.lines.clear()
            return None

        self.deny(case.locate(allow_inventory_pointer=withdraw))
