"""Compose two controlled recovery directories with the offline archive contract."""
from dataclasses import dataclass
from pathlib import Path

from . import assembly_cut as cut, assembly_disk_source as disk, assembly_dual_archive as dual
from . import assembly_window_contract as window, board_netlists

_TRACE = "source-capture.log"


@dataclass(frozen=True, slots=True)
class RecoveryWindow:
    """An independently registered archived window and its local recovery root."""
    root: Path
    held: window.HeldAssemblyWindow
    registration: board_netlists.BoardPair
    companions: tuple[cut.Stamp, ...]


def _trace_pin(operands, expected):
    disk._require(type(operands.companions) is tuple and
                  all(type(s) is cut.Stamp for s in operands.companions), "expected disk archive companions required")
    matches = [s for s in operands.companions if s.name == _TRACE]
    disk._require(len(matches) == 1 and matches[0].sha256 == expected.trace_sha256,
                  "both recovery windows require the independently held sequence trace")


def _distinct_roots(first, second):
    if isinstance(first, disk._Recovery) and isinstance(second, disk._Recovery):
        a, b = first.root, second.root
        left, right = first.snapshot[1]["."][:2], second.snapshot[1]["."][:2]
    else:
        try:
            a, b = disk._anchor(Path(first)), disk._anchor(Path(second))
            x, y = a.lstat(), b.lstat()
            left, right = (x.st_dev, x.st_ino), (y.st_dev, y.st_ino)
        except OSError:
            raise disk.DiskSourceError("cannot open the two controlled recovery roots") from None
    disk._require(not a.is_relative_to(b) and not b.is_relative_to(a) and left[1] != 0 and right[1] != 0 and left != right,
                  "two distinct non-overlapping physical recovery roots required")
    return left, right


def _hold(operand, artifact_files, controlled_offline):
    return disk._hold_recovery(operand.root, held=operand.held, artifact_files=artifact_files,
                               companions=operand.companions, controlled_offline=controlled_offline)


def compare_offline_recovery_windows(expected, first, second, *, artifact_files, controlled_offline=False):
    """Use a single, private capture per window for both assembly validators.

    The sequence pin, two window/board registrations and common role layout
    are supplied independently, not reconstructed from the recovery folders.
    Both folders must be local, distinct, controlled and exclusive until this
    call returns. Metadata fences detect observed drift; they are neither
    writer exclusion nor authentication of a file's historic producer.
    """
    disk._require(controlled_offline is True, "controlled exclusive offline recovery copies required")
    disk._require(type(expected) is dual.HeldArchiveSequence and type(first) is RecoveryWindow and
                  type(second) is RecoveryWindow, "independent sequence and two disk window registrations required")
    for operand in (first, second):
        disk._require(type(operand.held) is window.HeldAssemblyWindow and
                      type(operand.registration) is board_netlists.BoardPair,
                      "invalid disk archive window registration")
        _trace_pin(operand, expected)
    disk._require(first.held.session != second.held.session and
                  (first.held.session, second.held.session) == (expected.first_session, expected.second_session) and
                  first.registration.session == first.held.session and second.registration.session == second.held.session,
                  "disk window roles do not match the independently held ordered sessions")
    physical_roots = _distinct_roots(first.root, second.root)
    left = _hold(first, artifact_files, controlled_offline)
    right = _hold(second, artifact_files, controlled_offline)
    disk._require(_distinct_roots(left, right) == physical_roots, "recovery root identity changed during capture")
    trace = left.companions[_TRACE]
    disk._require(trace == right.companions[_TRACE], "recovery windows carry different sequence trace bytes")
    disk._recheck(left)
    disk._recheck(right)
    # The dual consumer invokes both guarded single-window reviews and computes
    # its report from these same privately owned byte maps. No disk reader is
    # called by it and no file contents are read again in the final fence.
    result = dual.compare_closed_archive_windows(expected,
        dual.ArchiveWindow(first.held, first.registration, left.files, left.artifacts, left.journal),
        dual.ArchiveWindow(second.held, second.registration, right.files, right.artifacts, right.journal),
        trace=trace)
    disk._recheck(left)
    disk._recheck(right)
    return result
