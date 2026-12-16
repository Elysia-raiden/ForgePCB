from contextlib import closing
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import project


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.parent = Path(temp.name) / "工程 #1"
        self.root = self.parent / "输入"
        self.state = self.parent / "版本.forgepcb"
        self.out = self.parent / "恢复"
        self.root.mkdir(parents=True)
        self.entry = self.root / "demo.eprj3"
        self.entry.write_text(json.dumps({"name": "测试", "format": "folder",
                                         "profile": {"sheets": {"a": {}}, "pcbs": {"b": {}}}}),
                              encoding="utf-8")
        self.pcb = self.root / "板.epcb2"
        self.pcb.write_bytes(b"board\r\n")
        (self.root / "page.esch2").write_bytes(b"page\n")
        (self.root / "notes.txt").write_text("local only", encoding="utf-8")
        self.initial = project.init(self.root, self.state, "复查原始版本")

    def test_restore_earlier_version_and_deduplicate(self):
        self.pcb.write_bytes(b"board2")
        changed = project.resume(self.root, self.state)
        self.assertEqual(changed["status"], "STALE")
        self.assertEqual(changed["changed"], [self.pcb.name])
        with closing(project.open_state(self.state, write=True)) as db:
            new = project.save(db, self.root, "核对二版", changed["revision"], changed["observed"])
            self.assertEqual(new["parent"], self.initial["revision"])
            self.assertEqual(db.execute("SELECT count(*) FROM objects").fetchone()[0], 4)
        project.restore(self.state, self.out, self.initial["revision"])
        self.assertEqual((self.out / self.pcb.name).read_bytes(), b"board\r\n")
        self.assertFalse((self.out / "notes.txt").exists())
        second = self.parent / "second"
        project.restore(self.state, second)
        self.assertEqual(project.resume(second, self.state)["status"], "CURRENT")
        self.assertEqual(project.resume(second, self.state)["task"], "核对二版")

    def test_stale_writer_cannot_replace_head(self):
        with closing(project.open_state(self.state, write=True)) as writer, \
                closing(project.open_state(self.state, write=True)) as delayed:
            old = self.initial
            new = project.save(writer, self.root, "新任务", old["revision"], old["fingerprint"])
            with self.assertRaisesRegex(ValueError, "新检查点"):
                project.save(delayed, self.root, "迟到", old["revision"], old["fingerprint"])
            self.assertEqual(project.revision(writer)["revision"], new["revision"])

    def test_external_edit_between_review_and_commit(self):
        self.pcb.write_bytes(b"unreviewed")
        with closing(project.open_state(self.state, write=True)) as db:
            with self.assertRaisesRegex(ValueError, "指纹"):
                project.save(db, self.root, "不应写入", self.initial["revision"], self.initial["fingerprint"])
            self.assertEqual(db.execute("SELECT count(*) FROM objects").fetchone()[0], 3)

    def test_mutation_during_capture_rolls_back(self):
        original = project.validate

        def mutate(root, files):
            name = original(root, files)
            self.pcb.write_bytes(b"racing save")
            return name

        with patch.object(project, "validate", mutate), closing(project.open_state(self.state, True)) as db:
            with self.assertRaisesRegex(ValueError, "发生变化"):
                project.save(db, self.root, "不应写入", self.initial["revision"], self.initial["fingerprint"])
            self.assertEqual(project.revision(db)["revision"], self.initial["revision"])

    def test_corrupt_content_is_not_published(self):
        with closing(project.open_state(self.state, True)) as db, db:
            db.execute("UPDATE objects SET data=?", (b"broken",))
        with self.assertRaisesRegex(ValueError, "损坏"):
            project.restore(self.state, self.out)
        self.assertFalse(self.out.exists())

    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            project.init(self.root, self.state, "覆盖")
        with self.assertRaises(ValueError):
            project.restore(self.state, self.root)
        self.assertEqual(project.resume(self.root, self.state)["task"], "复查原始版本")

    def test_incomplete_input_is_not_a_checkpoint(self):
        self.pcb.unlink()
        new = self.parent / "bad.forgepcb"
        with self.assertRaisesRegex(ValueError, "文件数"):
            project.init(self.root, new, "坏输入")
        self.assertFalse(new.exists())
        self.assertEqual(project.resume(self.root, self.state)["status"], "STALE")
