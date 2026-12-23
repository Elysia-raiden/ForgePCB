"""Holder-authorized client literals do not resolve ambiguous saved documents."""

from dataclasses import replace
from hashlib import sha256
import io
import json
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
