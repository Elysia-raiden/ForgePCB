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

    def test_resume_checks_current_objects_not_only_the_manifest(self):
        for i, sql in enumerate(("UPDATE objects SET data=x'00'", "UPDATE objects SET data='not a blob'",
                                 "DELETE FROM objects")):
            with self.subTest(sql=sql):
                state = self.parent / f"damaged-{i}.forgepcb"
                state.write_bytes(self.state.read_bytes())
                with closing(project.open_state(state, True)) as db, db:
                    db.execute(sql + " WHERE data=?", (self.pcb.read_bytes(),))
                with self.assertRaisesRegex(ValueError, "^工程内容损坏$"):
                    project.resume(self.root, state)

    def test_checkpoint_rejects_missing_parent_before_reinserting_shared_content(self):
        with closing(project.open_state(self.state, True)) as db:
            db.execute("DELETE FROM objects WHERE data=?", (self.pcb.read_bytes(),))
            db.commit()
            with self.assertRaisesRegex(ValueError, "损坏"):
                project.save(db, self.root, "不能自行补回", self.initial["revision"], self.initial["fingerprint"])
            self.assertEqual(db.execute("SELECT count(*) FROM objects").fetchone()[0], 2)
            self.assertEqual(project.revision(db)["revision"], self.initial["revision"])

    def test_checkpoint_requires_recoverable_parent_even_for_replaced_board(self):
        with closing(project.open_state(self.state, True)) as db:
            db.execute("UPDATE objects SET data=x'00' WHERE data=?", (self.pcb.read_bytes(),))
            db.commit()
            self.pcb.write_bytes(b"new board")
            with self.assertRaisesRegex(ValueError, "损坏"):
                project.save(db, self.root, "新板不能掩盖父版损坏", self.initial["revision"],
                             project.digest(project.snapshot(self.root)))
            self.assertEqual(project.revision(db)["revision"], self.initial["revision"])

    def test_reusing_damaged_historical_object_rolls_back_new_objects(self):
        with closing(project.open_state(self.state, True)) as db:
            original = self.pcb.read_bytes()
            self.pcb.write_bytes(b"second board")
            second = project.save(db, self.root, "第二版", self.initial["revision"],
                                  project.digest(project.snapshot(self.root)))
            db.execute("UPDATE objects SET data=x'00' WHERE data=?", (original,))
            db.commit()
            self.assertEqual(project.resume(self.root, self.state)["status"], "CURRENT")
            project.restore(self.state, self.out)
            self.assertEqual((self.out / self.pcb.name).read_bytes(), b"second board")
            self.pcb.write_bytes(original)
            (self.root / "page.esch2").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "损坏"):
                project.save(db, self.root, "重新引用初版板", second["revision"],
                             project.digest(project.snapshot(self.root)))
            self.assertEqual(project.revision(db)["revision"], second["revision"])
            self.assertEqual(db.execute("SELECT count(*) FROM objects").fetchone()[0], 4)
