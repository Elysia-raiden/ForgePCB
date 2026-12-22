"""Single-packet representation tests using the real hosted port readers."""
from copy import deepcopy
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import port_candidate_packet as packet
from forgepcb import port_candidate_resume as resume
from forgepcb.project import canonical, digest
from test_a50_port_candidate_resume import grant
from test_a69_port_candidate_first_read import FirstFixture, REQUEST


def wire(value):
    return (canonical(value) + "\n").encode()


def target(value):
    return value["selected"]["target"]


class PacketTests(TestCase):
    def test_both_representations_require_the_complete_native_envelope(self):
        f = FirstFixture(self)
        first = resume.read_initial(f.service, REQUEST, authorize=grant(f.scope()))
        updated = deepcopy(f.locked)
        updated["requirements"]["pullups"]["SCL"] = 5600
        f.confirm("packet-real-target-change", updated)
        current = resume.read(f.service, REQUEST | {"since": first["cursor"]}, authorize=grant(f.scope()))
        self.assertEqual(len(current["changes"]), 1)
        self.assertEqual(wire(packet.decode(packet.encode(current))), wire(current))

        def reject(native, edited):
            # Preserve the real source table and give this incomplete envelope
            # its own matching checksum. Validation must not depend on it.
            invalid = wire(edited)
            with self.assertRaises(ValueError):
                packet.encode(edited)
            with self.assertRaises(ValueError):
                packet.decode(invalid)
            compact = deepcopy(edited)
            table = target(json.loads(packet.encode(native)))["sources"]
            table["check"] = sha256(invalid).hexdigest()
            target(compact)["sources"] = table
            with self.assertRaises(ValueError):
                packet.decode(wire(compact))

        for original in (first, current):
            def change(route, key, value=None, *, remove=False):
                edited = deepcopy(original)
                obj = edited
                for step in route:
                    obj = obj[step]
                if remove:
                    del obj[key]
                else:
                    obj[key] = value
                with self.subTest(state=original["state"], path=route, field=key, removed=remove):
                    reject(original, edited)

            for route in (("cursor",), ("selected",), ("selected", "cut"),
                          ("selected", "dependency"), ("selected", "target"),
                          ("selected", "target", "lock", "source"),
                          ("selected", "candidate"), ("selected", "target", "assignment")):
                obj = original
                for step in route:
                    obj = obj[step]
                for key in obj:
                    if key in ("target", "sources"):
                        # A table cannot be substituted when its own container is missing.
                        edited = deepcopy(original)
                        del (edited["selected"] if key == "target" else target(edited))[key]
                        with self.assertRaises(ValueError):
                            packet.decode(wire(edited))
                        with self.assertRaises(ValueError):
                            packet.encode(edited)
                    else:
                        change(route, key, remove=True)
            for where, key, invalid in (
                (("selected", "cut"), "pin", "0"*64),
                (("selected", "cut"), "event_checkpoint", "0"*64),
                (("selected", "cut"), "generation", True),
                (("selected", "target"), "id", "port/console"),
                (("selected", "dependency"), "mode", "wrong"),
                (("selected", "dependency"), "intersections", []),
                (("selected", "candidate"), "signals", None),
                (("selected",), "read_only", 1),
                (("cursor",), "cursor_sha256", "0"*64),
            ):
                change(where, key, invalid)
            edited = deepcopy(original)
            cursor = edited["cursor"]
            cursor["scope"] = ["port/console"]
            cursor["cursor_sha256"] = digest({k: v for k, v in cursor.items() if k != "cursor_sha256"})
            reject(original, edited)
            if original is first:
                change((), "baseline", None)
                change((), "baseline", {})
                change(("baseline", REQUEST["target"]), "summary", None)
                change(("baseline", REQUEST["target"], "summary"), "instance", "wrong")
            else:
                change((), "changes", None)
                change((), "reasons", None)
                change((), "next_action", None)
                change(("changes", 0), "changes", [])
                change(("changes", 0), "event_id", remove=True)
                change(("changes", 0), "generation", 1)
                change(("changes", 0, "changes", 0), "scope", "port/console")
                change(("changes", 0, "changes", 0), "after", None)

        for invalid in ({"state": "HOLD", "cursor": None}, {"state": "REBUILD", "reason": "gap"},
                        {"state": "HOLD", "reason": None, "cursor": None}):
            with self.assertRaises(ValueError):
                packet.decode(wire(invalid))
            with self.assertRaises(ValueError):
                packet.encode(invalid)

    def test_real_initial_and_resume_with_distinct_occupancy_outcomes(self):
        for overlap in (False, True):
            with self.subTest(overlap=overlap):
                f = FirstFixture(self, overlap=overlap)
                access = grant(f.scope())
                before = f.stable_workspace()
                initial = resume.read_initial(f.service, REQUEST, authorize=access)
                self.assertEqual(initial["state"], "BASELINE")
                original = wire(initial)
                packed = packet.encode(initial)
                self.assertLess(len(packed), len(original))
                self.assertEqual(wire(initial), original)
                restored = packet.decode(packed)
                self.assertEqual(wire(restored), original)
                self.assertEqual(f.stable_workspace(), before)

                f.confirm("packet-unrelated-check", f.locked)
                before = f.stable_workspace()
                request = REQUEST | {"since": restored["cursor"]}
                current = resume.read(f.service, request, authorize=grant(f.scope()))
                self.assertEqual(current["state"], "CONTEXT")
                self.assertEqual(current["changes"], [])
                current_wire = packet.encode(current)
                self.assertLess(len(current_wire), len(wire(current)))
                self.assertEqual(wire(packet.decode(current_wire)), wire(current))
                self.assertEqual(wire(packet.decode(packed)), original)
                self.assertEqual(current["selected"]["dependency"]["state"],
                                 "DIRECT_OVERLAP" if overlap else "NO_DIRECT_OVERLAP_IN_SCOPE")
                self.assertIn("bus_level_and_receiver_limits_unverified", current["selected"]["limitations"])
                self.assertEqual(f.stable_workspace(), before)
                # A decoded old packet is not authority for the new cut.
                for refusal in (resume.read(f.service, request, authorize=access),
                                resume.read_initial(f.service, REQUEST),
                                resume.read(f.service, request)):
                    self.assertEqual(refusal["state"], "HOLD")
                    self.assertEqual(packet.encode(refusal), wire(refusal))
                    self.assertEqual(packet.decode(wire(refusal)), refusal)
                f.replace_premise()
                rebuild = resume.read(f.service, request, authorize=grant(f.scope()))
                self.assertEqual(rebuild["state"], "REBUILD")
                self.assertEqual(packet.encode(rebuild), wire(rebuild))
                self.assertEqual(packet.decode(wire(rebuild)), rebuild)

    def test_identity_and_locator_shapes_and_short_form(self):
        f = FirstFixture(self)
        reply = resume.read_initial(f.service, REQUEST, authorize=grant(f.scope()))
        source, lock = target(reply)["sources"][:2]
        for short in ([], [source], [source, lock]):
            trial = deepcopy(reply)
            target(trial)["sources"] = short
            self.assertEqual(packet.encode(trial), wire(trial))
            self.assertEqual(wire(packet.decode(wire(trial))), wire(trial))

        # Representation-only edge cases, not proposals or new workspace facts.
        without = {k: v for k, v in source.items() if k != "locator"}
        rows = target(reply)["sources"]
        rows.extend([without, source | {"locator": None}, source | {"locator": ""},
                     source | {"locator": "/元件/~1SDA"}, source | {"revision": "other"},
                     source | {"reference": "other"}, source | {"sha256": "a"*64},
                     lock | {"event_id": "b"*64}, lock | {"basis": "other"}, without])
        packed = packet.encode(reply)
        compact = target(json.loads(packed))["sources"]
        self.assertEqual(len(compact["meta"]), 7)
        self.assertEqual(len(compact["rows"]), len(rows))
        restored = packet.decode(packed)
        self.assertEqual(target(restored)["sources"], rows)
        self.assertEqual(wire(restored), wire(reply))
        self.assertNotIn("locator", target(restored)["sources"][-1])
        self.assertIsNone(target(restored)["sources"][-9]["locator"])
        # Values shared inside the table do not alias mutable row dictionaries.
        target(restored)["sources"][0]["revision"] = "edited"
        self.assertEqual(target(restored)["sources"][-1]["revision"], source["revision"])

    def test_malformed_or_partial_packets_never_yield_a_partial_result(self):
        f = FirstFixture(self)
        original = resume.read_initial(f.service, REQUEST, authorize=grant(f.scope()))
        encoded = packet.encode(original)
        compact = json.loads(encoded)
        table = target(compact)["sources"]
        for field in ("v", "rows", "meta", "check"):
            value = deepcopy(compact)
            del target(value)["sources"][field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                packet.decode(wire(value))
        for version in (0, 2, True, "1", 1.0):
            value = deepcopy(compact)
            target(value)["sources"]["v"] = version
            with self.subTest(version=version), self.assertRaises(ValueError):
                packet.decode(wire(value))
        for change in (
            lambda t: t["rows"].pop(),
            lambda t: t["rows"].reverse(),
            lambda t: t["rows"][-1].pop(),
            lambda t: t["rows"][-1].__setitem__(0, 1),  # Valid integer but wrong source.
            lambda t: t["meta"][0].pop("revision"),
            lambda t: t["meta"][0].update(locator="unexpected"),
            lambda t: t["meta"].append(dict(t["meta"][0])),
            lambda t: t.update(cache="not supported"),
        ):
            value = deepcopy(compact)
            change(target(value)["sources"])
            with self.assertRaises(ValueError):
                packet.decode(wire(value))
        for bad in ([], [True], [-1], [len(table["meta"])], ["0"], [0.0], [0, {}], [0, None, "extra"]):
            value = deepcopy(compact)
            target(value)["sources"]["rows"][-1] = bad
            with self.subTest(index=bad), self.assertRaises(ValueError):
                packet.decode(wire(value))
        changed = deepcopy(compact)
        changed["cursor"]["generation"] += 1
        for damaged in (wire(changed), encoded[:-3], encoded.replace(b'"v":1', b'"v":1,"v":1', 1)):
            with self.assertRaises(ValueError):
                packet.decode(damaged)
        self.assertEqual(wire(packet.decode(encoded)), wire(original))
