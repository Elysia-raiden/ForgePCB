"""Cross-platform capture invariants on the real, existing two-page Coupon."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from forgepcb import terminals
import test_schematic_readability_flow as public


def metadata(info, **changes):
    fields = ("st_mode", "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    return SimpleNamespace(**({name: getattr(info, name) for name in fields} | changes))


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class ShortRead:
    """Expose the real handle/metadata but stop before its full byte count."""
    def __init__(self, handle):
        self.handle = handle

    def __enter__(self):
        self.handle.__enter__()
        return self

    def __exit__(self, *exc):
        return self.handle.__exit__(*exc)

    def fileno(self):
        return self.handle.fileno()

    def read(self, size):
        return self.handle.read(size)[:-1]


class SavedPageCaptureTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.fixture = public.Coupon(Path(temp.name), "capture-base")
        self.bindings = tuple(terminals.PageBinding(p.sheet, p.path, None, tuple(b.ref for b in p.bindings))
                              for p in public.PLAN.pages)
        self.held = {path.name: sha256(path.read_bytes()).hexdigest() for path in self.fixture.paths}
        self.inputs = terminals.expected(public.CIRCUIT, public.TIPS)

    def read(self, *, reverse=False, held=True):
        paths = self.fixture.paths
        return terminals.read_bound_pages(paths[::-1] if reverse else paths, root=self.fixture.root,
                                          bindings=self.bindings, expected_sha256=self.held if held else None)

    def test_stable_ctime_from_different_sources_is_not_file_drift(self):
        source = terminals.os.fstat
        first, second = self.fixture.paths
        for reverse in (False, True):
            seen = []
            def fstat(fd):
                actual = source(fd)
                seen.append(stamp(actual))
                # Model different stable path-stat/handle-fstat ctime only.
                return metadata(actual, st_ctime_ns=actual.st_ctime_ns + 101)
            with patch.object(terminals.os, "fstat", side_effect=fstat):
                result = self.read(reverse=reverse)
            self.assertEqual(len(seen), 4)
            self.assertEqual(seen[::2], seen[1::2])
            self.assertEqual([(row.path, row.sha256) for row in result], [(p.name, self.held[p.name]) for p in (first, second)])
            self.assertEqual(terminals.verify_bound_pages(result, self.inputs)["ends"], 6)

    def test_same_handle_ctime_drift_still_rejects_and_closes(self):
        source = terminals.os.fstat
        regular = Path.open
        handles, observations = [], []
        def opened(path, *args, **kwargs):
            handle = regular(path, *args, **kwargs)
            handles.append(handle)
            return handle
        def fstat(fd):
            actual = source(fd)
            observations.append(stamp(actual))
            # At the first probe, same cross-source ctime difference as a
            # good read. Between probes only the handle's own ctime changes.
            return metadata(actual, st_ctime_ns=actual.st_ctime_ns + len(observations))
        with (patch.object(Path, "open", opened), patch.object(terminals.os, "fstat", side_effect=fstat),
              self.assertRaisesRegex(ValueError, "读取期间变化")):
            self.read()
        self.assertEqual(len(observations), 2)
        self.assertEqual(observations[0], observations[1])
        self.assertEqual(len(handles), 1)
        self.assertTrue(handles[0].closed)

    def test_late_same_path_ctime_drift_still_rejects_after_both_reads_close(self):
        real_stat, real_open = Path.stat, Path.open
        first = self.fixture.paths[0]
        handles, seen = [], []
        def opened(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            handles.append(handle)
            return handle
        def path_stat(path, *args, **kwargs):
            actual = real_stat(path, *args, **kwargs)
            if path == first:
                seen.append((len(handles), stamp(actual)))
                if len(handles) == 2 and all(handle.closed for handle in handles):
                    return metadata(actual, st_ctime_ns=actual.st_ctime_ns + 1)
            return actual
        with (patch.object(Path, "open", opened), patch.object(Path, "stat", path_stat),
              self.assertRaisesRegex(ValueError, "整组读取期间变化")):
            self.read()
        self.assertEqual(seen[0], (0, seen[-1][1]))
        self.assertEqual(seen[-1][0], 2)
        self.assertTrue(all(handle.closed for handle in handles))

    def test_same_bytes_replacement_cannot_supply_opened_identity(self):
        first = self.fixture.paths[0]
        replacement = first.with_name("replacement-fixture.esch2")
        replacement.write_bytes(first.read_bytes())
        os_time = terminals.os.utime
        original = first.stat()
        os_time(replacement, ns=(original.st_atime_ns, original.st_mtime_ns))
        self.assertNotEqual(replacement.stat().st_ino, original.st_ino)
        opened = Path.open
        handles = []
        def install(path, *args, **kwargs):
            if path == first:
                replacement.replace(first)
            stream = opened(path, *args, **kwargs)
            handles.append(stream)
            return stream
        with patch.object(Path, "open", install), self.assertRaisesRegex(ValueError, "读取期间变化"):
            self.read()
        self.assertTrue(handles and all(handle.closed for handle in handles))
        self.assertEqual(sha256(first.read_bytes()).hexdigest(), self.held[first.name])

    def test_size_and_shared_mtime_are_not_ignored(self):
        source = terminals.os.fstat
        for field in ("st_size", "st_mtime_ns"):
            with self.subTest(field=field):
                def fstat(fd):
                    actual = source(fd)
                    return metadata(actual, **{field: getattr(actual, field) + 1})
                with (patch.object(terminals.os, "fstat", side_effect=fstat),
                      self.assertRaisesRegex(ValueError, "读取期间变化")):
                    self.read()

    def test_short_payload_and_stale_digest_are_not_accepted(self):
        real_open = Path.open
        handles = []
        def short(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            handles.append(handle)
            return ShortRead(handle)
        with patch.object(Path, "open", short), self.assertRaisesRegex(ValueError, "读取期间变化"):
            self.read()
        self.assertTrue(handles and handles[0].closed)
        first = self.fixture.paths[0]
        original = first.read_bytes()
        changed = original.replace(b'"endX":720', b'"endX":660', 1)
        self.assertNotEqual(changed, original)
        self.assertEqual(len(changed), len(original))
        first.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "留存版本不符"):
            self.read()
        result = self.read(held=False)
        self.assertEqual(result[0].sha256, sha256(changed).hexdigest())
        self.assertNotEqual(result[0].sha256, self.held[first.name])

    def test_reported_zero_file_index_is_not_a_file_identity(self):
        real_stat = Path.stat
        first = self.fixture.paths[0]
        def path_stat(path, *args, **kwargs):
            actual = real_stat(path, *args, **kwargs)
            return metadata(actual, st_ino=0) if path == first else actual
        with (patch.object(Path, "stat", path_stat), self.assertRaisesRegex(ValueError, "文件身份")):
            self.read()
