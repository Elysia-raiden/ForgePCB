"""Read assembly, artwork and drill references against one saved single-board cut."""

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path

from . import board, cam_artwork, cam_drill
from . import single_board_assembly_reference as assembly
from . import single_board_reference as carrier


def _bind(members, gerber, assembly_pin, artwork_pin, drill_pin):
    paths = assembly._paths(assembly_pin)
    if type(members) is not dict or set(members) != set(paths.values()):
        raise ValueError("assembly originals must preserve all five saved files")
    if type(artwork_pin) is not dict or type(drill_pin) is not dict:
        raise ValueError("artwork and drill each require an explicit expectation")
    pcb = members[paths["pcb"]]
    if (type(pcb) is not bytes or not 0 < len(pcb) <= cam_artwork.MAX_SOURCE
            or type(gerber) is not bytes or not 0 < len(gerber) <= cam_artwork.MAX_SOURCE):
        raise ValueError("saved PCB or CAM archive outside input bounds")
    pcb_hash, zip_hash = sha256(pcb).hexdigest(), sha256(gerber).hexdigest()
    if not pcb_hash == assembly_pin["files"]["pcb"]["sha256"] == artwork_pin.get("pcb_sha256") == drill_pin.get("pcb_sha256"):
        raise ValueError("assembly, artwork and drill must select the same saved PCB")
    if not zip_hash == artwork_pin.get("gerber_sha256") == drill_pin.get("zip_sha256"):
        raise ValueError("artwork and drill must select the same CAM archive")
    return pcb, {"pcb_sha256": pcb_hash, "gerber_sha256": zip_hash, "same_native_session": "NOT_ASSERTED"}


def _assembly_holds(report):
    counts, coverage, place, parts = (report[k] for k in ("counts", "coverage", "placement", "part_numbers"))
    saved = counts["saved"]
    holds = []
    if (not 0 < saved == counts["bom_quantity"] == counts["pick_place"] == place["compared_refs"]
            or not counts["bom_groups"] or any(coverage[k] for k in ("missing_bom_refs", "extra_bom_refs"))
            or any(place[k] for k in ("missing_workbook_refs", "extra_workbook_refs"))):
        holds.append("ASSEMBLY_COVERAGE_INCOMPLETE")
    if any(place[k] for k in ("coordinate_conflicts", "face_conflicts", "angle_conflicts")):
        holds.append("PLACEMENT_LITERAL_DIFFERENCE")
    if any(parts[side]["literal_matches"] != 2 * saved or any(parts[side][k] for k in (
            "literal_conflicts", "one_side_has_literal", "neither_side_has_literal")) for side in ("schematic", "pcb")):
        holds.append("PART_LITERALS_DIFFER_OR_UNVERIFIED")
    return holds


def inspect(*, members, captures, gerber, assembly_pin, artwork_pin, drill_pin):
    """Reuse the three readers; pin equality establishes shared bytes, not provenance."""
    pcb, binding = _bind(members, gerber, assembly_pin, artwork_pin, drill_pin)
    a = assembly.inspect(members=members, captures=captures, pin=assembly_pin)
    artwork = cam_artwork.inspect(gerber, pcb, artwork_pin)
    drill = cam_drill.inspect(gerber, pcb, drill_pin)
    if (a["status"], a["identity"]) != ("REFERENCE_ONLY", "UNBOUND"):
        raise ValueError("unexpected assembly reference contract")
    holds = _assembly_holds(a)
    if artwork["state"] != "OBSERVED":
        holds.append("SELECTED_ARTWORK_UNRESOLVED")
    if drill["state"] != "OBSERVED":
        holds.append("DRILL_REFERENCE_UNRESOLVED")
    return {
        "state": "HOLD" if holds else "OBSERVED", "scope": "saved_single_board_archive_reference",
        "identity": "UNBOUND", "binding": binding, "holds": holds,
        "assembly": a, "artwork": artwork, "drill": drill,
        "sources": "UNVERIFIED", "physical_identity": "UNVERIFIED", "procurement_identity": "UNVERIFIED",
        "engineering_approval": False, "authorizes_write": False, "authorizes_dispatch": False,
        "authorizes_fabrication": False, "authorizes_release": False,
    }


def main(argv=None):
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, required=True)
    cli.add_argument("--capture", type=Path, required=True)
    cli.add_argument("--gerber", type=Path, required=True)
    cli.add_argument("--assembly-expect", type=Path, required=True)
    cli.add_argument("--artwork-expect", type=Path, required=True)
    cli.add_argument("--drill-expect", type=Path, required=True)
    args = cli.parse_args(argv)

    def expected(path):
        return board.decode(cam_artwork._limited_read(path, 65_536))

    try:
        a_pin = expected(args.assembly_expect)
        members = {n: carrier._local_read(args.root, n, carrier.board.LIMIT)
                   for n in assembly._paths(a_pin).values()}
        captures = {n: carrier._local_read(args.capture, n, assembly._MAX) for n in assembly._CAPTURE}
        report = inspect(members=members, captures=captures, gerber=cam_artwork._limited_read(args.gerber),
                         assembly_pin=a_pin, artwork_pin=expected(args.artwork_expect), drill_pin=expected(args.drill_expect))
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        cli.exit(2, f"Single-board archive reference unavailable: {exc}\n")
    print(json.dumps(report, ensure_ascii=True))
    return 0 if report["state"] == "OBSERVED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
