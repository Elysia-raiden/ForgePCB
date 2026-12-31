"""Same-window archive contract; never relabel two captures or issue live authority."""
from dataclasses import dataclass
import json
from pathlib import PurePosixPath

from . import assembly_cut as cut, assembly_workbook as workbooks, board_netlists as enets
from . import client_netlists, native_board_selection as boards, native_files as nf, page_roles, nets

CHECKPOINTS = ("BEFORE", "PRE_SAVED_BEFORE", "PRE_SAVED_AFTER", "AFTER_PAGES", "BEFORE_ASSEMBLY",
               "AFTER_BOM", "AFTER_PNP", "POST_SAVED_BEFORE", "POST_SAVED_AFTER", "BEFORE_CLOSE", "AFTER")
ARTIFACTS = ("PRE_SCH", "PRE_PCB", "PCB_MIDDLE", "BOM", "PNP", "POST_SCH", "POST_PCB")
JOURNAL_LIMIT = 1_000_000
PAGE_LIMIT = 32


class WindowMismatch(cut.CutMismatch):
    """Missing or inconsistent independent single-window evidence."""


def _need(ok, message):
    if not ok:
        raise WindowMismatch(message)


@dataclass(frozen=True, slots=True)
class HeldAssemblyWindow:
    """Pre-existing independent expected journal and bytes, not a self-issued witness."""
    requested: boards.Chain
    project_id: str
    session: str
    copy_entry_path: str
    saved_snapshot_sha256: str
    saved_members: tuple[cut.Stamp, ...]
    page_order: tuple[str, ...]
    artifact_roles: tuple[cut.Stamp, ...]
    workbook_roster: tuple[cut.Instance, ...]
    journal_sha256: str


def _object(value):
    try:
        return json.loads(value.decode("utf-8", "strict"), object_pairs_hook=nets.unique_object,
                          parse_constant=client_netlists._invalid, parse_float=client_netlists._finite)
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise WindowMismatch("invalid retained JSON") from exc


def _exact_order(pages):
    return ("BEFORE", "OPEN", "PRIMED", "PRE_SAVED_BEFORE", "PRE_SCH", "PRE_PCB", "PRE_SAVED_AFTER",
            *("PAGE:"+p for p in pages),
            "AFTER_PAGES", "PCB_MIDDLE", "ROSTER", "BEFORE_ASSEMBLY", "BOM", "AFTER_BOM",
            "PNP", "AFTER_PNP", "POST_SAVED_BEFORE", "POST_SCH", "POST_PCB", "POST_SAVED_AFTER", "BEFORE_CLOSE",
            "CLOSED", "AFTER")


def _focus(held, document):
    q = held.requested
    return dict(doc=document, project=held.project_id, tab=f"{document}@{held.project_id}",
                board=q.board, pcb=q.pcb, schematic=q.sch)


def _blob_witness(stamp):
    return dict(bytes=stamp.size, sha256=stamp.sha256)


def _journal(held, raw, members, artifacts):
    _need(type(raw) is bytes and 0 < len(raw) <= JOURNAL_LIMIT, "independent window journal is missing or oversized")
    _need(cut._hex64(held.journal_sha256) and cut._sha(raw) == held.journal_sha256,
          "independent window journal digest mismatch")
    value = _object(raw)
    _need(type(value) is dict and set(value) == {"format", "events"}
          and value["format"] == "forgepcb.assembly-window-observation/1"
          and type(value["events"]) is list and len(value["events"]) <= PAGE_LIMIT+24,
          "unsupported recorded window journal")
    order = _exact_order(held.page_order)
    events = value["events"]
    _need(all(type(e) is dict and type(e.get("event")) is str for e in events), "malformed window event")
    actual = tuple(e["event"] for e in events)
    absent = [k for k in order if k not in actual]
    _need(not absent, "missing ordered live evidence: " + ", ".join(absent))
    _need(actual == order, "window event duplicated, reordered, or unsupported")
    snapshot = sorted((x.name, x.size, x.sha256) for x in members.values())
    stamps = [list(r) for r in snapshot]
    for i, e in enumerate(events, 1):
        name = e["event"]
        common = dict(event=name, seq=i, session=held.session, copy_entry_path=held.copy_entry_path)
        if name in CHECKPOINTS:
            expected = common | dict(members=stamps, snapshot_sha256=held.saved_snapshot_sha256)
        elif name == "OPEN":
            expected = common | dict(mode="OFFLINE", status="opened")
        elif name == "CLOSED":
            expected = common | dict(status="closed")
        elif name == "PRIMED":
            _need(e.get("barrier") is True, "explicit primed barrier required")
            expected = common | dict(barrier=True, ordered_tabs=[_focus(held,p)["tab"] for p in held.page_order])
        elif name == "ROSTER":
            f = _focus(held, held.requested.pcb)
            expected = common | dict(before=f, after=f, roster=[list(row) for row in sorted(
                (r.uid,r.ref,r.primitive) for r in held.workbook_roster)])
        else:
            page = name.removeprefix("PAGE:") if name.startswith("PAGE:") else None
            if page is not None: document, method = page, "page_and_schematic_export"
            elif name.endswith("_SCH"): document, method = held.requested.page, "SCH_ManufactureData.getNetlistFile"
            elif name.endswith("_PCB") or name=="PCB_MIDDLE": document, method = held.requested.pcb, "PCB_ManufactureData.getNetlistFile"
            elif name=="BOM": document, method = held.requested.pcb, "PCB_ManufactureData.getBomFile"
            else: document, method = held.requested.pcb, "PCB_ManufactureData.getPickAndPlaceFile"
            focus = _focus(held,document)
            expected = common | dict(before=focus, after=focus, method=method,
                                     artifact=_blob_witness(artifacts[name]))
            if page is not None: expected["schematic_artifact"]=_blob_witness(artifacts["PAGE_SCH:"+page])
        message = "window evidence does not fit expected event: "+name
        # Keep the exact event gate; the two messages describe only fully
        # localized held witness mismatches, never record values or paths.
        if type(e.get("seq")) is int:
            if (name == "PNP" and e == (expected | dict(
                    method="PCB_ManufactureData.getBomFile", artifact=_blob_witness(artifacts["BOM"])))):
                message += "; producer method does not match required PNP role"
            elif (name == "AFTER_PNP" and cut._hex64(e.get("snapshot_sha256"))
                  and e["snapshot_sha256"] != expected["snapshot_sha256"]
                  and e == (expected | dict(snapshot_sha256=e["snapshot_sha256"]))):
                message += "; retained checkpoint snapshot mismatch"
        _need(type(e.get("seq")) is int and e == expected, message)


def review_single_window(held, registration, *, files, artifacts, journal):
    """Consume independently pinned archives only; the separate two-window API remains distinct."""
    try:
        return _review(held,registration,files,artifacts,journal)
    except (KeyError, TypeError, AttributeError) as exc:
        raise WindowMismatch("invalid held single-window inputs") from exc


def _review(held, registration, files, artifacts, journal):
    _need(type(held) is HeldAssemblyWindow, "independent single-window pin required; two-session binding is not eligible")
    _need(type(registration) is enets.BoardPair and type(registration.inventory) is boards.Pin and
          type(held.requested) is boards.Chain and held.requested == registration.inventory.request and
          held.session == registration.session and held.project_id == registration.project_id and
          nf._label(held.project_id) and nf._label(held.session), "registered ENET is outside the held window")
    path=held.copy_entry_path
    candidate=PurePosixPath(path)
    _need(type(path) is str and 0 < len(path) <= 600 and path.isprintable() and
          candidate.is_absolute() and candidate.as_posix()==path and ".." not in candidate.parts and
          candidate.name==registration.inventory.entry and "\\" not in path,
          "explicit isolated copy entry path required")
    members=cut._stamps(held.saved_members)
    _need(sum(x.size for x in members.values()) <= cut.MAX_SAVED_BYTES and
          cut._snapshot_digest(members) == held.saved_snapshot_sha256,
          "full saved copy expected snapshot mismatch")
    _need(type(files) is dict and type(artifacts) is dict, "original file and artifact maps required")
    files=files.copy(); artifacts=artifacts.copy()
    cut._check_bytes(members,files,"same-window saved copy")
    docs=registration.inventory.documents
    pages={d.uid for d in docs if d.role=="page" and d.parent==held.requested.sch}
    _need(type(held.page_order) is tuple and 0 < len(held.page_order) <= PAGE_LIMIT and
          len(held.page_order)==len(pages) and set(held.page_order)==pages, "ordered page census is incomplete")
    roles=(*ARTIFACTS,*("PAGE:"+p for p in held.page_order),*("PAGE_SCH:"+p for p in held.page_order))
    try:
        expected = cut._stamps(held.artifact_roles, roles=roles)
    except cut.CutMismatch as error:
        # This message is reached only after the individual retained stamp
        # records were validated; name only absent known workbook roles.
        if str(error) == "wrong retained export roles":
            provided = {stamp.name for stamp in held.artifact_roles}
            missing = [role for role in ("BOM", "PNP") if role not in provided]
            if missing:
                raise cut.CutMismatch(str(error) + "; missing independently retained workbook roles: " +
                                      ", ".join(missing)) from None
        raise
    for role in ARTIFACTS:
        maximum=workbooks.LIMITS["archive_bytes"] if role in ("BOM","PNP") else nf._FILE_LIMIT
        _need(expected[role].size<=maximum,"artifact role size unsupported: "+role)
    _need(sum(expected[r].size for r in roles)<=48_000_000, "retained artifacts exceed aggregate limit")
    _need(all(expected[role+p].size<=nf._FILE_LIMIT for p in pages for role in ("PAGE:","PAGE_SCH:")),"retained page exceeds size limit")
    absent=sorted(set(roles)-artifacts.keys())
    _need(not absent,"missing independently retained artifacts: "+", ".join(absent))
    cut._check_bytes(expected,artifacts,"single-window role")
    _need((expected["PRE_SCH"].sha256,expected["PRE_PCB"].sha256)==
          (registration.schematic_sha256,registration.pcb_sha256),
          "beginning ENET pair is not the registered board pair")
    _need(artifacts["PRE_SCH"]==artifacts["POST_SCH"] and artifacts["PRE_PCB"]==artifacts["POST_PCB"],
          "bracketing ENET byte drift: do not infer a single retained comparison cut")
    _need(artifacts["PCB_MIDDLE"]==artifacts["PRE_PCB"] and
          all(artifacts["PAGE_SCH:"+p]==artifacts["PRE_SCH"] for p in held.page_order),
          "mid-window ENET drift within retained bracket")
    roster=cut._roster(held.workbook_roster)
    _journal(held,journal,members,expected)
    required={registration.inventory.entry,*(d.path for d in docs)}
    _need(required<=files.keys(),"saved carrier inventory does not cover registered board")
    same={k:files[k] for k in required}
    originals=(artifacts["PRE_SCH"],artifacts["PRE_PCB"])
    raw_pages={u:artifacts["PAGE:"+u] for u in held.page_order}
    hashes={u:expected["PAGE:"+u].sha256 for u in held.page_order}
    report=page_roles.review_board(registration,held.requested,same,held.session,originals,raw_pages,hashes)
    try:
        coverage = workbooks.compare_workbook_references(registration, held.requested, same, held.session, originals,
                                                         bom_raw=artifacts["BOM"], pnp_raw=artifacts["PNP"])
    except workbooks.WorkbookError as error:
        # Location is only public here: all independent artifact roles, bytes
        # and window journal have already passed. Do not reinterpret a table.
        coordinate = getattr(error, "_source_coordinate", None)
        if (type(coordinate) is tuple and len(coordinate) == 4
                and coordinate[0] == "PNP" and type(coordinate[1]) is int
                and 2 <= coordinate[1] <= workbooks.LIMITS["rows"]
                and type(coordinate[2]) is str and coordinate[2] in workbooks.COORD
                and type(coordinate[3]) is str
                and coordinate[3] == workbooks.colname(workbooks.PNP_HEAD.index(coordinate[2]) + 1) + str(coordinate[1])):
            role, row, column, cell = coordinate
            raise workbooks.WorkbookError(f"{error} [role={role}, row={row}, column={column}, cell={cell}]") from None
        location = getattr(error, "_source_row", None)
        if (type(location) is tuple and len(location) == 2 and location[0] in ("BOM", "PNP")
                and type(location[1]) is int and 2 <= location[1] <= workbooks.LIMITS["rows"]):
            role, row = location
            raise workbooks.WorkbookError(f"{error} [role={role}, row={row}]") from None
        role = getattr(error, "_source_header_role", None)
        if (type(error) is workbooks.WorkbookError and type(role) is str and role in ("BOM", "PNP")
                and error.args == ("BOM/PNP header unsupported, reordered, duplicated or missing",)):
            raise workbooks.WorkbookError(f"{error} [role={role}]") from None
        raise
    pcb_file,=[d.path for d in docs if d.role=="pcb" and d.uid==held.requested.pcb]
    places=cut._saved_positions(pcb_file,files[pcb_file],held.requested.pcb)
    _need(roster=={ref:(p["uid"],p["primitive"]) for ref,p in places.items()},"saved placements differ from in-window roster")
    a,b=({p["Designator"]:(uid,p) for uid,p in client_netlists._read(raw,held.project_id)[2].items()}
         for raw in originals)
    _need(all({r:v[0] for r,v in x.items()}=={r:p["uid"] for r,p in places.items()} for x in (a,b)),
          "in-window ENET identity differs from retained saved PCB")
    return dict(status="REFERENCE_ONLY",scope="one_independently_held_closed_archive_window_literals",
        cut_binding="MATCH_INDEPENDENT_WINDOW_ARTIFACTS",session=held.session,copy_entry_path=held.copy_entry_path,
        page_order=held.page_order,saved_snapshot_sha256=held.saved_snapshot_sha256,
        bracketed_raw_enets_match=True,board_census=report["board_census"],coverage=coverage,
        placement=cut._placement(places,workbooks.parse_pick_place(artifacts["PNP"])),
        part_numbers=cut._part_numbers(workbooks.parse_bom(artifacts["BOM"]),a,b),
        physical_identity="UNVERIFIED",procurement_identity="UNVERIFIED",live_grant=False,
        engineering_approval=False,authorizes_write=False,authorizes_release=False)
