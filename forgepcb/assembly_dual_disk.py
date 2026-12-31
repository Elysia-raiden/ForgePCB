"""Compose two controlled recovery directories with the offline archive contract."""
from contextlib import ExitStack
import ctypes as ct
from dataclasses import dataclass
import json
import os
from pathlib import Path

from . import assembly_cut as cut, assembly_disk_source as disk, assembly_dual_archive as dual
from . import assembly_material as material
from . import assembly_window_contract as window, board_netlists

_TRACE = "source-capture.log"
_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 1
_OPEN_EXISTING = 3
_OPEN_REPARSE_POINT = 0x00200000


class MemberHoldError(disk.DiskSourceError):
    """A registered ordinary member could not be held by the offline launcher."""

    def __init__(self, member, error):
        super().__init__("cannot hold registered recovery member for read sharing only: " + member)
        self.member = member
        self.winerror = error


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


def _preflight(expected, first, second, controlled_offline):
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
    return _distinct_roots(first.root, second.root)


def _material_report(first, second, left, right):
    """Project the admitted archive operands, never load a new observation."""
    operands = tuple(material.MaterialWindow(operand.held, operand.registration,
                                             capture.files, capture.artifacts, capture.journal)
                     for operand, capture in ((first, left), (second, right)))
    report = material.compare_material_windows(*operands)
    disk._require(report.get("status") == "REFERENCE_ONLY" and
                  all(report.get(k) == "UNVERIFIED" for k in ("physical_identity", "procurement_identity")) and
                  all(report.get(k) is False for k in ("live_grant", "engineering_approval",
                                                      "authorizes_write", "authorizes_release")),
                  "material comparison attempted unsupported authority")
    sources = []
    for role, label, operand in zip(("FIRST", "SECOND"), ("baseline", "current"), operands, strict=True):
        held = operand.held
        stamps = {stamp.name: stamp.sha256 for stamp in held.artifact_roles}
        summary = report[label]
        disk._require(summary.get("session") == held.session and
                      summary.get("saved_snapshot_sha256") == held.saved_snapshot_sha256 and
                      summary.get("journal_sha256") == held.journal_sha256 and
                      summary.get("artifact_sha256") == {k: stamps[k] for k in ("PRE_SCH", "PRE_PCB", "BOM")},
                      "material comparison does not match the held archive role")
        sources.append(dict(role=role, session=held.session, saved_snapshot_sha256=held.saved_snapshot_sha256,
                            journal_sha256=held.journal_sha256,
                            pages=[dict(page=page, page_sha256=stamps["PAGE:"+page],
                                        schematic_sha256=stamps["PAGE_SCH:"+page]) for page in held.page_order]))
    return dict(comparison=report, source_windows=sources)


def _compare(expected, first, second, left, right, physical_roots, *, include_material=False):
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
    if include_material:
        result["material_report"] = _material_report(first, second, left, right)
    disk._recheck(left)
    disk._recheck(right)
    return result


def compare_offline_recovery_windows(expected, first, second, *, artifact_files, controlled_offline=False):
    """Compare two caller-exclusive offline copies from private byte captures.

    Metadata fences detect observed drift, not writers or historic provenance.
    This existing comparison performs no delivery or Win32 member locking.
    """
    roots = _preflight(expected, first, second, controlled_offline)
    left = _hold(first, artifact_files, controlled_offline)
    right = _hold(second, artifact_files, controlled_offline)
    return _compare(expected, first, second, left, right, roots)


def _lock_member(api, plan, member, stack):
    import msvcrt

    cap, _, size = plan.declared[member]
    path, original = disk._member_path(plan.root, member, plan.snapshot[0][member], cap, size)
    handle = api.CreateFileW(str(path), _GENERIC_READ, _FILE_SHARE_READ, None,
                             _OPEN_EXISTING, _OPEN_REPARSE_POINT, None)
    if not handle or handle == ct.c_void_p(-1).value:
        raise MemberHoldError(member, ct.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        api.CloseHandle(handle)
        raise
    try:
        source = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    stack.enter_context(source)
    opened = os.fstat(source.fileno())
    disk._plain(opened, False, member)
    disk._require(disk._identity(opened) == disk._identity(original) and disk._shape(path.lstat()) == plan.snapshot[0][member],
                  "recovery member identity changed during hold: " + member)
    return source


def deliver_offline_recovery_windows(expected, first, second, *, artifact_files, sink, controlled_offline=False):
    """Deliver one offline report to a trusted synchronous text sink on Windows.

    Acquire both directory leases and hold all registered ordinary files with
    read-only sharing before reading either window. Read the already-held
    handles once, then keep them and both root leases through write and flush.
    New directory entries and streams outside the registered default streams
    are not locked. Neither source authority nor a live grant is issued.
    """
    disk._require(os.name == "nt" and callable(getattr(sink, "write", None)) and callable(getattr(sink, "flush", None)),
                  "Windows and a synchronous archive sink required")
    from . import board_domain as domain

    roots = _preflight(expected, first, second, controlled_offline)
    ordered_roots = sorted((Path(first.root), Path(second.root)), key=lambda p: str(p).casefold())
    with ExitStack() as stack:
        leases = [stack.enter_context(domain.exclusive_root(path)) for path in ordered_roots]
        plans = tuple(disk._plan_recovery(a.root, held=a.held, artifact_files=artifact_files,
                                         companions=a.companions, controlled_offline=controlled_offline)
                      for a in (first, second))
        api = domain._kernel()
        sources = {plan.root: {member: _lock_member(api, plan, member, stack) for member in sorted(plan.declared)}
                   for plan in sorted(plans, key=lambda p: str(p.root).casefold())}
        left, right = (disk._read_recovery(plan, sources=sources[plan.root]) for plan in plans)
        result = _compare(expected, first, second, left, right, roots, include_material=True)
        disk._require(all(lease.current() for lease in leases), "recovery root lease retired")
        wire = json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n"
        disk._require(sink.write(wire) == len(wire), "incomplete archive delivery")
        sink.flush()
        return result
