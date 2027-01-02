"""Compare selected net terminations from a saved board and a retained native export pair."""

from argparse import ArgumentParser
import json
from pathlib import Path

from . import assembly_cut, client_part
from .single_board_assembly_reference import _saved_schematic_owners
from . import single_board_reference as carrier


_SCHEMA = "forgepcb.single-board-net-reference/1"


def _selection(pin):
    carrier._need(type(pin) is dict and set(pin) == {"schema", "files", "captures", "nets"}
                  and pin["schema"] == _SCHEMA, "net_reference_pin_shape")
    names = pin["nets"]
    carrier._need(type(names) is list and 1 <= len(names) <= 16
                  and all(carrier._label(n) for n in names) and len(names) == len(set(names)),
                  "net_reference_requires_distinct_named_nets")
    return names


def _memberships(parts, selected):
    by_net = {name: set() for name in selected}
    for uid, part in parts.items():
        for number, name in part.pins.items():
            if name in by_net:
                by_net[name].add((uid, part.ref, number))
    return by_net


def _saved_memberships(path, raw, ident, positions, selected):
    primary, = (s for s in carrier.saved._sections(((path, raw),), {ident: "PCB"}) if s[:2] == ("PCB", ident))
    owners = {row["primitive"]: (row["uid"], ref) for ref, row in positions.items()}
    pins, pad_ids = set(), set()
    by_net = {name: {} for name in selected}
    for line, header, body in carrier.saved._rows(primary):
        if header["type"] != "PAD_NET" or body is None:
            continue
        key = carrier.board.parsed(header["id"])
        carrier._need(type(key) is list and len(key) == 4 and key[0] == "PAD_NET"
                      and all(carrier._label(x) for x in key[1:]) and key[1] in owners
                      and client_part._local_board_row(body) and body.get("parentId") in (None, ""),
                      "saved_pad_net_owner_unverified")
        _, owner, number, pad_id = key
        net = body.get("padNet")
        carrier._need(type(net) is str and (net == "" or carrier._label(net))
                      and (owner, number) not in pins and (owner, pad_id) not in pad_ids,
                      "saved_pad_net_assignment_unverified")
        pins.add((owner, number))
        pad_ids.add((owner, pad_id))
        if net in by_net:
            by_net[net][(*owners[owner], number)] = {"pad_id": pad_id, "saved_record_line": line}
    return by_net


def _terminal(endpoint, **saved):
    uid, ref, number = endpoint
    return {"uid": uid, "ref": ref, "number": number} | saved


def inspect(*, members, captures, pin):
    """Compare full UID/ref/number sets per requested name; never infer copper or a model."""
    try:
        names = _selection(pin)
        paths, raw = carrier._cut_originals(pin, members, captures)
        role, panel, rec, (_, sch, sch_props), (_, pcb, _), rows = carrier._cut_exports(paths, raw, captures)
        census, _ = carrier._census(rows, sch_props)
        _saved_schematic_owners(paths["schematic"], raw["schematic"], role["pages"][0]["id"], census)
        board_id = role["pcb"]["id"]
        positions = assembly_cut._saved_positions(paths["pcb"], raw["pcb"], board_id)
        roster = {q["uid"]: ref for ref, q in positions.items()}
        carrier._need(roster == {u: p.ref for u, p in sch.items()} == {u: p.ref for u, p in pcb.items()},
                      "net_reference_component_roster_mismatch")
        sch_nets, pcb_nets = _memberships(sch, names), _memberships(pcb, names)
        disk_nets = _saved_memberships(paths["pcb"], raw["pcb"], board_id, positions, names)
        results = {}
        for name in names:
            a, b, c = sch_nets[name], pcb_nets[name], disk_nets[name]
            carrier._need(max(len(a), len(b), len(c)) <= 512, "net_reference_endpoint_limit")
            state = ("AGREE" if a else "ABSENT") if a == b == c.keys() else "DIFFER"
            results[name] = {"state": state,
                             "schematic_export": [_terminal(x) for x in sorted(a)],
                             "pcb_export": [_terminal(x) for x in sorted(b)],
                             "saved_pcb_pad_net": [_terminal(x, **c[x]) for x in sorted(c)]}
    except (AttributeError, IndexError, KeyError, TypeError, RecursionError, UnicodeError, carrier.saved._Gap) as exc:
        raise ValueError("invalid_net_reference_evidence") from exc
    return {"state": "OBSERVED" if all(x["state"] == "AGREE" for x in results.values()) else "HOLD",
            "scope": "saved_single_board_selected_net_literals", "identity": "UNBOUND",
            "recorded_renderer": rec["renderer"], "panel": {"id": panel, "state": "EMPTY"},
            "files": pin["files"], "nets": results, "sources": "UNVERIFIED",
            "copper_connectivity": "UNVERIFIED", "operating_model": "NOT_EVALUATED",
            "engineering_approval": False, "authorizes_write": False, "authorizes_dispatch": False,
            "authorizes_release": False}


def main(argv=None):
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, required=True)
    cli.add_argument("--capture", type=Path, required=True)
    cli.add_argument("--expect", type=Path, required=True)
    args = cli.parse_args(argv)
    try:
        with args.expect.open("rb") as stream:
            data = stream.read(65_537)
        carrier._need(len(data) <= 65_536, "net_reference_expect_size")
        pin = carrier.board.parsed(data)
        _selection(pin)
        paths = [carrier.board.rel(pin["files"][role]["path"], ext).as_posix()
                 for role, ext in carrier._MEMBERS.items()]
        members = {p: carrier._local_read(args.root, p, carrier.board.LIMIT) for p in paths}
        captures = {p: carrier._local_read(args.capture, p, carrier._CAPTURE_MAX) for p in carrier._CAPTURE}
        report = inspect(members=members, captures=captures, pin=pin)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        cli.exit(2, f"Single-board net reference unavailable: {exc}\n")
    print(json.dumps(report, ensure_ascii=True))
    return 0 if report["state"] == "OBSERVED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
