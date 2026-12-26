"""Holder-authorized client literals do not resolve ambiguous saved documents."""

from dataclasses import replace
from hashlib import sha256
import io
import json
from threading import Lock
from unittest import TestCase
from unittest.mock import patch

from forgepcb import client_netlists, project_host
import test_placement_binding as fixture


def export(role, *, value="1k", width=2, project="runtime", extra=None):
    props = {"Unique ID": "code", "Designator": "R1", "Device": role, "Footprint": "shared",
             "private": "not in preview"}
    if value is not ...:
        props["Value"] = value
    pins = {str(i): dict(number=str(i), net=f"net{i}") for i in range(1, width + 1)}
    data = {"projectId": project, "version": "2.0.0", "components": {
        "row-" + role: dict(props=props, pinInfoMap=pins)}}
    if extra:
        extra(data, props, pins)
    return json.dumps(data).encode()


class PinOwner:
    """Offline holder: install/revoke and sample one immutable state under a lock."""

    def __init__(self, scope, originals):
        self._lock = Lock()
        self.publish(client_netlists.Capture(scope, originals))
        self.before_sample = lambda: None
        self.samples = 0

    def publish(self, capture):
        with self._lock:
            self._capture = capture

    def sample(self):
        self.samples += 1
        self.before_sample()
        with self._lock:
            return self._capture


class PairTests(TestCase):
    def setUp(self):
        self.side = fixture.PlacementBindingTests()
        self.addCleanup(self.side.doCleanups)
        self.side.setUp()
        self.host = self.side.host
        self.load(export("s"), export("p"))

    def load(self, left, right):
        self.raw = left, right
        self.scope = client_netlists.Scope(self.host.key, self.host.cut.fingerprint, "board", "page",
                                          "runtime", tuple(sha256(x).hexdigest() for x in self.raw))

    def bind(self, current=None, read=None):
        self.host.bind_client_netlists(self.scope, current=current or (lambda: self.scope),
                                        read=read or (lambda: self.raw))

    def bind_pins(self):
        owner = PinOwner(self.scope, self.raw)
        self.host.bind_client_netlists(self.scope, current=lambda: self.scope, read=lambda: self.raw,
                                       pin_capture=owner.sample)
        return owner

    def query(self, **overrides):
        body = dict(op="client-nets", observation_id=self.host.key, document="board", uid="code")
        sink = io.StringIO()
        project_host.serve(self.host, [json.dumps(body | overrides)], sink)
        return json.loads(sink.getvalue())

    def test_owner_only_and_no_fallback_to_file_authority(self):
        self.assertEqual(self.query()["status"], "UNVERIFIED")
        calls = []
        self.bind(read=lambda: calls.append(True) or self.raw)
        for key in ("hashes", "scope", "path", "project_id", "approved", "page"):
            self.assertEqual(self.query(**{key: "guess"})["status"], "ERROR")
        self.assertEqual(self.query(document="elsewhere")["status"], "UNVERIFIED")
        self.assertFalse(calls)
        result = self.query()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["schematic"]["value"], {"state": "LITERAL", "text": "1k"})
        self.assertEqual(result["different_fields"], ["Device"])
        self.assertEqual(result["pair_changes"], {})
        self.assertIsNone(result["selected_library"])
        self.assertEqual(result["connectivity"], "UNVERIFIED")
        self.assertFalse(result["engineering_approval"])
        self.assertNotIn("not in preview", json.dumps(result))
        self.assertEqual(self.query(uid="absent")["status"], "UNVERIFIED")
        with self.assertRaises(ValueError):
            self.bind()
        self.host.request({"op": "observe"})
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_cross_cut_rejection_and_replaced_source(self):
        for changed in (dict(document="elsewhere"), dict(page="other"), dict(fingerprint="a"*64),
                        dict(observation_id="old")):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.host.bind_client_netlists(replace(self.scope, **changed),
                                                current=lambda: self.scope, read=lambda: self.raw)
        with self.assertRaises(ValueError):
            replace(self.scope, hashes=(self.scope.hashes[0],)*2)
        self.bind()
        self.raw = self.raw[::-1]
        result = self.query()
        self.assertEqual(result["status"], "UNVERIFIED")
        self.assertNotIn("pins", result)
        self.raw = export("s"), export("p", value="another")
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_reported_document_ids_alone_do_not_prove_primary_scope(self):
        entry = self.host.root / "demo.eprj3"
        doc = json.loads(entry.read_bytes())
        doc["profile"]["sheets"]["undeclared-peer"] = {}
        entry.write_text(json.dumps(doc), encoding="utf-8")
        self.host.request({"op": "observe"})
        self.load(*self.raw)
        with self.assertRaises(ValueError):
            self.bind()
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_full_pair_differences_are_not_preview_counts(self):
        def last(data, props, pins):
            pins["99"]["net"] = "changed"
            data["components"]["other"] = dict(props={"Unique ID": "extra", "Designator": "D5"},
                                                pinInfoMap={"1": dict(number="1", net="net1")})

        self.load(export("s", width=99), export("p", width=99, extra=last))
        self.bind()
        row = self.query()
        self.assertEqual((len(row["pins"]), row["omitted"], row["pin_differences"]), (16, 83, 1))
        self.assertNotIn("changed", json.dumps(row["pins"]))
        self.assertEqual(row["pair_changes"], {"net_rename": 1, "added": 1})

    def test_pin_views_find_a_difference_outside_the_default_preview(self):
        def change(data, props, pins):
            pins["99"]["net"] = "changed"

        self.load(export("s", width=99), export("p", width=99, extra=change))
        self.bind_pins()
        original = self.query()
        summary = self.query(pin_view="summary")
        changes = self.query(pin_view="changes")
        self.assertNotIn("pin_view", original)
        self.assertEqual(summary["pins"], [])
        self.assertEqual(summary["omitted"], 99)
        self.assertEqual(changes["pins"], [dict(number="99", schematic="net99", pcb="changed")])
        self.assertEqual(changes["omitted"], 98)
        self.assertIsNone(changes["next_pin_cursor"])
        for view in (changes, summary):
            for key, value in original.items():
                if key not in ("pins", "omitted"):
                    self.assertEqual(view[key], value, key)

    def test_pin_changes_follow_one_bound_target_and_expire_with_it(self):
        self.load(export("s", width=36), export("p", width=1))
        owner = self.bind_pins()
        args = dict(pin_view="changes")
        row = self.query(**args)
        cursor = row["next_pin_cursor"]
        self.assertEqual(row["pin_differences"], 35)
        self.assertIsNotNone(cursor)
        self.assertNotIn("pins", self.query(**args, pin_cursor=cursor + "0"))
        numbers = []
        for count in (16, 16, 3):
            self.assertEqual(len(row["pins"]), count)
            self.assertEqual(row["omitted"], 36 - count)
            self.assertTrue(all(p["pcb"] is None for p in row["pins"]))
            numbers.extend(p["number"] for p in row["pins"])
            if row["next_pin_cursor"] is not None:
                row = self.query(**args, pin_cursor=row["next_pin_cursor"])
        self.assertEqual(numbers, sorted(map(str, range(2, 37))))
        owner.publish(None)
        self.assertEqual(self.query(**args, pin_cursor=cursor), {"status": "STALE"})
        self.assertNotIn("pins", self.query(**args, pin_cursor=cursor))

    def test_pin_pages_cover_only_literal_differences_without_changing_pair_counts(self):
        numbers = ["02", "10", "2", "A1", "B2"] + [f"P{i}" for i in range(34)]
        page_sizes = {0: [0], 16: [16], 17: [16, 1], 33: [16, 16, 1]}
        for count, sizes in page_sizes.items():
            with self.subTest(count=count):
                changed = sorted(numbers)[:count]
                left = dict.fromkeys(numbers, "same")
                right = left.copy()
                if changed:
                    left[changed[0]] = ""
                    del right[changed[0]]
                    del left[changed[1]]
                    right[changed[1]] = ""
                    for number in changed[2:]:
                        right[number] = "different"

                def populate(pins_by_number, group):
                    def side(data, props, pins):
                        pins.clear()
                        pins.update({k: dict(number=k, net=v) for k, v in pins_by_number.items()})
                        data["components"]["other"] = dict(
                            props={"Unique ID": "other", "Designator": "R2", "Value": group,
                                   "Multi-Part Group": group},
                            pinInfoMap={"1": dict(number="1", net="same")})
                    return side

                self.host.request(dict(op="observe"))
                self.load(export("s", extra=populate(left, "first")),
                          export("p", extra=populate(right, "second")))
                self.bind_pins()
                baseline = self.query()
                summary = self.query(pin_view="summary")
                self.assertEqual(summary["pins"], [])
                self.assertEqual(summary["omitted"], len(numbers))
                self.assertIsNone(summary["next_pin_cursor"])
                self.assertEqual(summary["pair_property_differences"], 2)
                self.assertEqual(summary["multi_part_group"]["shared_uid_differences"], 1)
                args = dict(pin_view="changes")
                pages, actual = [], []
                for size in sizes:
                    reply = self.query(**args)
                    self.assertEqual(reply["pin_view"], "changes")
                    self.assertEqual(reply["pin_differences"], count)
                    self.assertEqual(len(reply["pins"]), size)
                    self.assertEqual(reply["omitted"], len(numbers) - size)
                    actual.extend(reply["pins"])
                    pages.append(reply)
                    args["pin_cursor"] = reply["next_pin_cursor"]
                self.assertIsNone(args["pin_cursor"])
                self.assertEqual(actual, [dict(number=k, schematic=left.get(k), pcb=right.get(k))
                                          for k in changed])
                shared = set(baseline) - {"pins", "omitted"}
                for reply in [summary, *pages]:
                    self.assertEqual({key: reply[key] for key in shared},
                                     {key: baseline[key] for key in shared})

    def test_bound_cursor_never_crosses_uid_board_or_observation(self):
        def second(data, props, pins):
            data["components"]["other"] = dict(props={"Unique ID": "other", "Designator": "R2"},
                                                pinInfoMap=pins.copy())

        self.load(export("s", width=34, extra=second), export("p", width=1, extra=second))
        self.bind_pins()
        mode = dict(pin_view="changes")
        first = self.query(**mode)
        request = mode | dict(pin_cursor=first["next_pin_cursor"])
        page = self.query(**request)
        self.assertEqual(self.query(**request), page)
        self.assertEqual(self.query(**mode), first)
        self.assertEqual(self.query(**mode, uid="other")["status"], "REFERENCE_ONLY")
        for override in (dict(document="other-board"), dict(uid="other"),
                         dict(pin_cursor="incorrect"), dict(pin_cursor="x"*1024)):
            rejected = self.query(**(request | override))
            self.assertEqual(rejected["status"], "UNVERIFIED")
            self.assertNotIn("pins", rejected)
        for override in (dict(pin_cursor=None), dict(pin_cursor=16), dict(pin_view="summary"),
                         dict(pin_view="other"), dict(hashes=["self-reported"]), dict(pin_offset=16)):
            rejected = self.query(**(request | override))
            self.assertEqual(rejected["status"], "ERROR")
            self.assertNotIn("pins", rejected)

        before = self.host.key
        self.host.request(dict(op="observe"))
        self.load(*self.raw)
        self.bind_pins()
        self.assertEqual(self.query(**request, observation_id=before), {"status": "STALE"})
        rejected = self.query(**request)
        self.assertEqual(rejected["status"], "UNVERIFIED")
        self.assertNotIn("pins", rejected)
        self.assertEqual(self.query(**mode)["status"], "REFERENCE_ONLY")

    def test_pin_continuation_checks_live_originals_and_late_withdrawal(self):
        self.load(export("s", width=34), export("p", width=1))
        owner = self.bind_pins()
        mode = dict(pin_view="changes")
        request = mode | dict(pin_cursor=self.query(**mode)["next_pin_cursor"])
        originals = self.raw
        for index in (0, 1):
            different = tuple(raw + b" " if i == index else raw for i, raw in enumerate(originals))
            owner.publish(client_netlists.Capture(self.scope, different))
            rejected = self.query(**request)
            self.assertEqual(rejected["status"], "UNVERIFIED")
            self.assertNotIn("pins", rejected)
        owner.publish(client_netlists.Capture(self.scope, originals))
        self.assertEqual(len(self.query(**request)["pins"]), 16)
        owner.samples = 0
        owner.before_sample = lambda: owner.publish(None) if owner.samples == 2 else None
        self.assertEqual(self.query(**request), {"status": "STALE"})
        self.assertIsNone(self.host.key)

    def test_final_joint_sample_rejects_changed_originals_grant_or_observation(self):
        actions = ("first-original", "second-original", "grant", "reobserve")
        for action in actions:
            with self.subTest(action=action):
                self.host.request(dict(op="observe"))
                self.load(export("s", width=34), export("p", width=1))
                owner = self.bind_pins()
                mode = dict(pin_view="changes")
                request = mode | dict(pin_cursor=self.query(**mode)["next_pin_cursor"])

                def late():
                    if owner.samples != 2:
                        return
                    if action == "reobserve":
                        self.host.request(dict(op="observe"))
                        return
                    scope, originals = self.scope, self.raw
                    if action == "grant":
                        scope = replace(scope, project_id="another")
                    else:
                        index = int(action == "second-original")
                        originals = tuple(raw + b" " if i == index else raw for i, raw in enumerate(originals))
                    owner.publish(client_netlists.Capture(scope, originals))

                owner.samples = 0
                owner.before_sample = late
                self.assertEqual(self.query(**request), {"status": "STALE"})
                self.assertIsNone(self.host.key)

    def test_legacy_binding_rejects_only_opt_in_views_without_reading(self):
        calls = []
        self.bind(read=lambda: calls.append("read") or self.raw)
        for mode in ("summary", "changes"):
            denied = self.query(pin_view=mode)
            self.assertEqual(denied["status"], "UNVERIFIED")
            self.assertNotIn("pins", denied)
        self.assertFalse(calls)
        original = self.query()
        self.assertEqual(original["status"], "REFERENCE_ONLY")
        self.assertNotIn("pin_view", original)
        self.assertEqual(calls, ["read"])

    def test_value_absent_null_empty_and_disagreement(self):
        for x, y, states in ((..., None, ("MISSING", "NULL")), ("", "0", ("EMPTY", "LITERAL")),
                              ("10k", "1k", ("LITERAL", "LITERAL"))):
            with self.subTest(states=states):
                self.host.request(dict(op="observe"))
                self.load(export("s", value=x), export("p", value=y))
                self.bind()
                result = self.query()
                self.assertEqual(tuple(result[k]["value"]["state"] for k in ("schematic", "pcb")), states)
                self.assertEqual(result["pair_property_differences"], 2)
                self.assertIn("Value", result["different_fields"])

    def test_invalid_pair_never_supplies_partial_rows(self):
        first = export("s")
        for other in (export("p", project="different"), export("p", value=False),
                      export("p", value={"invalid": 5}), export("p", width=0),
                      export("p", extra=lambda d, p, pins: pins["1"].update(number="01")),
                      export("p").replace(b'"Value":', b'"Value": 1, "Value":'),
                      first + b" ", b"malformed"):
            with self.subTest(other=other[:15]):
                self.host.request(dict(op="observe"))
                self.load(first, other)
                self.bind()
                reply = self.query()
                self.assertEqual(reply["status"], "UNVERIFIED")
                self.assertNotIn("schematic", reply)

    def test_current_grant_loss_or_authority_side_effects_do_not_read_old_bytes(self):
        calls = []

        def edit():
            self.side.board.write_bytes(self.side.board.read_bytes() + b"\n")
            return self.scope

        for current in (lambda: None, lambda: replace(self.scope, project_id="changed"), edit):
            self.host.request(dict(op="observe"))
            self.load(*self.raw)
            self.bind(current=current, read=lambda: calls.append(True) or self.raw)
            self.assertEqual(self.query(), {"status": "STALE"})
        self.assertFalse(calls)

    def test_withdrawal_and_reobserve_during_handoff(self):
        for action in ("withdraw", "reobserve", "edit"):
            self.host.request(dict(op="observe"))
            self.load(*self.raw)
            calls = []

            def authority():
                calls.append(1)
                if len(calls) == 4:
                    if action == "withdraw":
                        return None
                    if action == "edit":
                        self.side.board.write_bytes(self.side.board.read_bytes() + b"\n")
                    else:
                        self.host.request(dict(op="observe"))
                return self.scope

            self.bind(current=authority)
            self.assertEqual(self.query(), {"status": "STALE"})
            self.assertEqual(len(calls), 4)
            self.assertIsNone(self.host.key)

    def test_revoke_during_projection(self):
        original = client_netlists.summarize
        self.bind()

        def revoke(*args):
            result = original(*args)
            self.scope = None
            return result

        with patch.object(client_netlists, "summarize", revoke):
            self.assertEqual(self.query(), {"status": "STALE"})
