"""One existing A24 synthetic fragment with independently fixed A/B/C edits."""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path

from forgepcb import board, native_files
import test_a24_native_file_pads as retained
import test_pcb_preflight as saved


PROJECT = "a28-residual-figures"
PCB = "p-b"
PAD_IDENTITIES = (
    ("uid-b", "1", "local:uid-b", "e8"),
    ("uid-d", "1", "local:uid-d", "e6"),
    ("uid-d", "02", "local:uid-d", "e8"),
)
A, B, C = tuple(board.normalized(json.dumps(["PAD_NET", owner, pin, local]))
                for _, pin, owner, local in PAD_IDENTITIES)
TRACES = ("track:0", "track:1")
MODE = "saved-normal"
VARIANT = "synthetic-populated"


@dataclass(frozen=True)
class Cut:
    root: Path
    files: native_files.NativeFileSet
    identity: native_files.NativeFileIdentity

    def capture(self):
        report, snapshot = native_files._inspect(self.files, expected=self.identity)
        if report.identity_state != "MATCH" or snapshot is None:
            raise AssertionError(report)
        return snapshot


class ResidualFixture:
    def __init__(self, case):
        self.held = retained.CapturedPadTests()
        self.held.setUp()
        case.addCleanup(self.held.doCleanups)

    def make(self, revision, *, retired=False, middle=False, reverse=False, library_first=True,
             restore_raw_pad=False, metadata_revision=False):
        root, files = self.held.make_files(library_first=library_first)

        def footprint(rows):
            for header, body in rows:
                if header["id"] == "e6" and middle:
                    body.update(centerX=60, centerY=0)  # saved board (360,220), distinct from true junction
                if header["id"] == "e8":
                    body.update(centerX=0, centerY=-120)  # saved board (480,160)
            if retired and not restore_raw_pad:
                rows[:] = [(header, body) for header, body in rows if header["id"] != "e8"]

        def pcb(rows):
            line_points = ((60,160,480,160), (360,220,360,160)) if middle else (
                           (60,160,360,160), (360,160,480,160))
            for header, body in rows:
                key = board.normalized(header["id"])
                if key == C:
                    body["padNet"] = "A"
                if key in TRACES:
                    x, y, u, v = line_points[TRACES.index(key)]
                    if reverse and key == TRACES[0]:
                        x, y, u, v = u, v, x, y
                    body.update(layerId=2, netName="A", width=10, locked=False,
                                startX=x, startY=y, endX=u, endY=v)
                    if metadata_revision and key == TRACES[0]:
                        body["zIndex"] = 17  # Real new cut, unchanged copper and intent.
            if retired:
                rows[:] = [(header, body) for header, body in rows if board.normalized(header["id"]) != C]

        saved.edit(files.pcb, "FOOTPRINT", saved.edge.PACKAGES[3], footprint)
        saved.edit(files.pcb, "PCB", PCB, pcb)
        return self.repin(root, files, revision)

    @staticmethod
    def repin(root, files, revision):
        leaves = tuple(native_files.ExpectedNativeFile(
            path.relative_to(root).as_posix(), role, doc, sha256(path.read_bytes()).hexdigest())
            for path, role, doc in ((files.entry, "ENTRY", None), (files.pages[0], "SCHEMATIC", "not-opened"),
                                    (files.pcb, "PCB", PCB)))
        return Cut(root, files, native_files.NativeFileIdentity(PROJECT, revision, "stage", leaves))
