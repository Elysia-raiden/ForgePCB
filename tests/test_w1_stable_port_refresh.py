"""W1: production callbacks over genuine authored SQLite Workspace and CLI."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import _draft_from_configuration
from a08_si5l_fixture import Si5lWorkspace
from test_a09_workbench_draft import _Window


def project(test, root):
    workspace = Si5lWorkspace(test, root)
    draft = workspace.draft(pair=('USART2', 'I2C1'))
    draft['requirements']['ports']['console']['instances'] = ['USART1', 'USART2']
    source = workspace.write('w1-initial', draft)
    workspace.confirm(source, workspace.preview(source), 'w1 test', 'w1-initial')
    service = ConfigurationService.open(workspace.db, workspace.origin)
    return SimpleNamespace(workspace=workspace, service=service, window=_Window(service))


class StablePortRefreshTests(TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.area = Path(area.name)
        root = self.area / "first"
        root.mkdir()
        self.p = project(self, root)
        self.board = self.p.window
        self.board.port.set("console")
        self.board.select_port()

    def confirm(self, *, rename=False):
        p = self.p
        draft = _draft_from_configuration(p.service.show()["configuration"])
        ports = draft["requirements"]["ports"]
        if rename:
            ports["console_sibling"] = ports.pop("console")
            for group in draft["requirements"]["modes"].values():
                group[:] = ["console_sibling" if k == "console" else k for k in group]
        else:
            ports["console"]["instances"] = ["USART1"]
            ports["sensor"]["instances"] = ["I2C2"]
        source = p.workspace.write("w1-next", draft)
        p.workspace.confirm(source, p.workspace.preview(source), "w1 test", "w1-next")
        return p.service.show()

    def test_surviving_port_clears_detail_and_explicitly_reads_new_assignment(self):
        b = self.board
        b.query_selected_port()
        self.assertIn('"instance": "USART2"', b.query_result.get())
        follow = self.confirm()
        with patch.object(ConfigurationService, "query", autospec=True,
                          side_effect=AssertionError("refresh queried details")):
            b.refresh()
        self.assertEqual(b.snapshot["pin"], follow["pin"])
        self.assertEqual(b.port.get(), "console")
        self.assertIn("尚未查询", b.query_result.get())
        self.assertNotIn("USART2", b.query_result.get())
        b.query_selected_port()
        self.assertIn('"instance": "USART1"', b.query_result.get())
        print("W1 surviving console: USART2 → unqueried → USART1")

    def test_removed_port_does_not_select_a_neighbor_with_equivalent_signals(self):
        b = self.board
        b.query_selected_port()
        follow = self.confirm(rename=True)
        with patch.object(ConfigurationService, "query", autospec=True,
                          side_effect=AssertionError("refresh queried details")):
            b.refresh()
        self.assertEqual(b.snapshot["pin"], follow["pin"])
        self.assertIn("console_sibling", b.options)
        print(f"W1 replaced console: selected={b.port.get()!r}, target={b.query_target.get()!r}")
        self.assertEqual(b.port.get(), "")
        self.assertNotIn("port/console", b.query_target.get())
        self.assertEqual(b.query_port_button.state, "disabled")
        self.assertIn("尚未查询", b.query_result.get())

    def test_removed_saved_key_no_longer_queries_even_with_unapplied_editor_input(self):
        b = self.board
        b.query_selected_port()
        b.instances.selection_clear(0, "end")
        b.instances.selection_set(b.options["console"].index("USART2"))
        b.dirty_form = True
        intent = b._unapplied_form()
        self.assertEqual(intent, ("console", {"instances": ["USART2"]}))
        self.confirm(rename=True)
        with patch.object(ConfigurationService, "query", autospec=True,
                          side_effect=AssertionError("stale draft key queried")):
            b.refresh()
            b.query_selected_port()
        self.assertEqual(b._unapplied_form(), intent)
        self.assertEqual(b.query_port_button.state, "disabled")
        self.assertNotIn("port/console", b.query_target.get())
        self.assertIn("尚未查询", b.query_result.get())
        print("W1 removed saved key: retained unapplied edit but disabled its query shortcut")

    def test_late_reply_is_ignored_after_refresh_or_workspace_replacement(self):
        b = self.board
        raw = ConfigurationService.query
        newer = self.area / "second"
        newer.mkdir()
        other = project(self, newer)
        for phase in ("refresh", "open"):
            with self.subTest(phase=phase):
                seen = []

                def after_query(service, target, **kwargs):
                    old = raw(service, target, **kwargs)
                    self.assertEqual(old["status"], "OK")
                    if phase == "refresh":
                        self.confirm()
                        b.refresh()
                    else:
                        self.assertTrue(b.open_workspace(other.workspace.db, other.workspace.origin))
                    seen.append((b.snapshot, b.query_result.get()))
                    self.assertNotEqual(b.snapshot["pin"], old["pin"])
                    return old

                with patch.object(ConfigurationService, "query", autospec=True, side_effect=after_query):
                    b.port.set("console")
                    b.select_port()
                    b.query_selected_port()
                self.assertEqual(len(seen), 1)
                self.assertIs(b.snapshot, seen[0][0])
                self.assertEqual(b.query_result.get(), seen[0][1])
                self.assertIn("尚未查询", b.query_result.get())
                print(f"W1 discarded late genuine response: {phase}")
