"""Z05：适配器明确拒绝后，在独立进程按单独固定的清单查原件。"""
from base64 import b64decode, b64encode
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from forgepcb import context_budget as cb
from forgepcb.source_checks import Source
from forgepcb.task_context_access import Access, Version
from forgepcb.task_context_original import Location, Manifest, OriginalFile, OriginalRequest, read_original
from tests.test_jlc_adapter import PROJECT, files, observe, row


def auth(request, *, bytes_=4096, channel="local_parser"):
    role = "parser" if channel == "local_parser" else "design"
    target = cb.Target(role, channel, "reader", "p02", "1")
    grant = cb.Grant(request.version.scope(request.selector), target, (request.object_id,),
                     (request.fact_id,), ("public",), max_bytes=bytes_, max_cost_micros=0)
    return Access(grant, 1, 100, False)


class OriginalTests(unittest.TestCase):
    def setUp(self):
        self.primitive = row("ARC", "opaque-77", {"layerId": 11, "renderHint": "弧"}, 77).encode()
        self.items = files(extra=self.primitive.decode())
        self.raw = self.items[1].raw
        self.hash = sha256(self.raw).hexdigest()
        self.version = Version(PROJECT, "r1", "f"*64, "run", "r0", "b"*64)
        self.loc = Location("opaque-77", "board-id", len(self.raw)-len(self.primitive), len(self.primitive))
        self.source = Source("fixed-original/drawing.epcb2", "r1", self.hash)
        self.file = OriginalFile("file-board-A", "pcb", self.source, (self.loc,), "public", 1, 100)
        self.req = OriginalRequest(self.version, self.file.artifact_id, "pcb", self.hash, self.loc)
        self.man = Manifest(self.version, (self.file,))
        self.access = auth(self.req)

    def read(self, request=None, **overrides):
        params = dict(current=self.version, manifest=self.man, expected_manifest=self.man.fingerprint,
                      blobs={self.hash: self.raw}, access=self.access, now=2)
        return read_original(request or self.req, **(params | overrides))

    def denied(self, reply, reason):
        self.assertEqual((reply["status"], reply["reason"], reply["data"], reply["writes"]),
                         ("DENIED", reason, None, 0))

    def test_unknown_primitive_does_not_prevent_independent_cold_original_read(self):
        adapter = observe(self.items)
        self.assertEqual(adapter.status, "UNKNOWN")
        self.assertTrue(any(o.native_id == self.loc.key for o in adapter.opaque))
        self.assertTrue(any(g.reason == "unsupported_primitive" for g in adapter.gaps))
        before = sha256(self.raw).hexdigest()
        program = r"""
import json, sys
from base64 import b64decode
from forgepcb.context_budget import Grant, Target
from forgepcb.source_checks import Source
from forgepcb.task_context_access import Access, Version
from forgepcb.task_context_original import Location, Manifest, OriginalFile, OriginalRequest, read_original
version, raw, data, expected, location = json.load(sys.stdin)
v = Version(**version)
file = OriginalFile(**(data | {"source": Source(**data["source"]),
                               "locations": tuple(Location(**r) for r in data["locations"])}))
m = Manifest(v, (file,))
request = OriginalRequest(v, file.artifact_id, file.region, file.source.sha256, Location(**location))
access = Access(Grant(v.scope(request.selector), Target("parser", "local_parser", "reader", "p02", "1"),
                      (request.object_id,), (request.fact_id,), ("public",), 4096, 0), 1, 100, False)
result = read_original(request, current=v, manifest=m, expected_manifest=expected,
                       blobs={file.source.sha256: b64decode(raw)}, access=access, now=2)
print(json.dumps(result))
"""
        inputs = [asdict(self.version), b64encode(self.raw).decode(), asdict(self.file),
                  self.man.fingerprint, asdict(self.loc)]
        proc = subprocess.run([sys.executable, "-B", "-c", program], input=json.dumps(inputs),
                              check=True, capture_output=True, text=True)
        got = json.loads(proc.stdout)
        self.assertEqual((got["status"], got["parse_status"]), ("READ", "NOT_EVALUATED"))
        self.assertEqual(b64decode(got["data"]), self.primitive)
        self.assertEqual((got["source"]["sha256"], got["location"], got["writes"]),
                         (self.hash, asdict(self.loc), 0))
        self.assertEqual(got, self.read())
        self.assertEqual(sha256(self.raw).hexdigest(), before)

    def test_withdrawn_expired_cross_version_or_parent_and_grant_denials(self):
        for v in (replace(self.version, project="other"), replace(self.version, revision="r2"),
                  replace(self.version, parent_identity_sha256="a"*64),
                  replace(self.version, parent_revision="earlier"), replace(self.version, mode="other")):
            with self.subTest(version=v):
                req = replace(self.req, version=v)
                self.denied(self.read(req, access=auth(req)), "original_version")
        for acl in (replace(self.access, withdrawn=True), replace(self.access, expires=2),
                    replace(self.access, starts=3)):
            self.denied(self.read(access=acl), "inactive_read_grant")
        self.denied(self.read(access=auth(self.req, channel="external_model")), "read_scope")
        outside = replace(self.access, grant=replace(self.access.grant, objects=("original/other",)))
        self.denied(self.read(access=outside), "original_read_scope")
        other_selector = replace(self.access,
                                 grant=replace(self.access.grant, scope=self.version.scope("different")))
        self.denied(self.read(access=other_selector), "read_scope")
        for invalid in (replace(self.file, withdrawn=True), replace(self.file, expires=2)):
            manifest = Manifest(self.version, (invalid,))
            self.denied(self.read(manifest=manifest, expected_manifest=manifest.fingerprint),
                        "inactive_original")
            self.denied(self.read(manifest=manifest), "manifest_digest")
        hidden = Manifest(self.version, (replace(self.file, classification="private"),))
        self.denied(self.read(manifest=hidden, expected_manifest=hidden.fingerprint), "original_read_scope")

    def test_exact_content_not_sibling_same_name_and_no_path_open(self):
        second_hash = sha256(b"unrelated").hexdigest()
        second = replace(self.file, artifact_id="file-board-B",
                         source=replace(self.source, sha256=second_hash))
        multi = Manifest(self.version, (self.file, second))
        res = self.read(manifest=multi, expected_manifest=multi.fingerprint,
                        blobs={self.hash: self.raw, second_hash: b"unrelated"})
        self.assertEqual(b64decode(res["data"]), self.primitive)
        base = replace(self.req, artifact_id="drawing.epcb2")
        self.denied(self.read(base, access=auth(base), manifest=multi, expected_manifest=multi.fingerprint),
                    "original_key_not_unique")
        duplicate = Manifest(self.version, (self.file, replace(second, artifact_id=self.file.artifact_id)))
        self.denied(self.read(manifest=duplicate, expected_manifest=duplicate.fingerprint),
                    "original_key_not_unique")
        with patch("builtins.open", side_effect=AssertionError("no file reads")):
            self.denied(self.read(blobs={self.hash: Path("/link-or-file")}), "original_bytes_digest")
            self.denied(self.read(blobs={self.hash: b"unrelated"}), "original_bytes_digest")
            self.denied(self.read(blobs={}), "original_bytes_digest")
            self.assertEqual(self.read()["status"], "READ")
        for key in ("/path/file", "../file", r"C:\location", "folder/key", ".."):
            with self.subTest(key=key), self.assertRaises(ValueError):
                replace(self.req, artifact_id=key)

    def test_unique_key_region_digest_byte_range_and_budget(self):
        for wrong in (replace(self.loc, page="other"), replace(self.loc, key="similar"),
                      replace(self.loc, byte_offset=self.loc.byte_offset-1),
                      replace(self.loc, byte_length=self.loc.byte_length-1)):
            req = replace(self.req, location=wrong)
            self.denied(self.read(req, access=auth(req)), "original_location")
        for req in (replace(self.req, sha256="a"*64), replace(self.req, region="different")):
            self.denied(self.read(req, access=auth(req)), "original_source_scope")
        repeated = Manifest(self.version, (replace(self.file, locations=(self.loc, self.loc)),))
        self.denied(self.read(manifest=repeated, expected_manifest=repeated.fingerprint), "original_location")
        past_end = replace(self.loc, byte_length=self.loc.byte_length + 1)
        oob = Manifest(self.version, (replace(self.file, locations=(past_end,)),))
        req = replace(self.req, location=past_end)
        self.denied(self.read(req, access=auth(req), manifest=oob, expected_manifest=oob.fingerprint),
                    "original_location")
        self.denied(self.read(access=auth(self.req, bytes_=8)), "read_budget")
        self.denied(self.read(access=auth(self.req, bytes_=len(self.primitive)*2)), "read_budget")
