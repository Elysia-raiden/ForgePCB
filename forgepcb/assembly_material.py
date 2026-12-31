"""Report literal assembly conflicts by verified instance, never by ref alone."""
from dataclasses import dataclass

from . import assembly_cut as cut, assembly_window_contract as window, assembly_workbook as books, client_netlists
from .board_netlists import BoardPair

FIELDS = ("Value", "Manufacturer Part", "Supplier Part", "Manufacturer", "Supplier")
SOURCES = (("schematic", "pcb"), ("schematic", "bom"), ("pcb", "bom"))
_ARTIFACTS = {"schematic": "PRE_SCH", "pcb": "PRE_PCB", "bom": "BOM"}
_KNOWN = frozenset(("LITERAL", "EMPTY"))
_CONFLICTS = frozenset(("LITERAL_CONFLICT", "EXPLICIT_EMPTY_VS_LITERAL"))
_GUARD = dict(physical_identity="UNVERIFIED", procurement_identity="UNVERIFIED",
              live_grant=False, engineering_approval=False,
              authorizes_write=False, authorizes_release=False)


class MaterialMismatch(cut.CutMismatch):
    """The supplied material comparison lacks a verified assembly boundary."""


@dataclass(frozen=True, slots=True)
class MaterialWindow:
    """Original independently held single-window operands; review does not issue pins."""
    held: window.HeldAssemblyWindow
    registration: BoardPair
    files: dict[str, bytes]
    artifacts: dict[str, bytes]
    journal: bytes


def _require(ok, reason):
    if not ok:
        raise MaterialMismatch(reason)


def _check_operand(a):
    _require(type(a) is MaterialWindow and type(a.held) is window.HeldAssemblyWindow
             and type(a.registration) is BoardPair and type(a.files) is dict
             and type(a.artifacts) is dict, "original independently held material window required")


def _identity(held):
    req = held.requested
    return dict(project=held.project_id, board=req.board, schematic=req.sch, pcb=req.pcb)


def _relation(a, b):
    x, y = a["state"], b["state"]
    if x not in _KNOWN or y not in _KNOWN:
        return "UNVERIFIED"
    if x == y == "EMPTY":
        return "EXPLICIT_EMPTY_BOTH"
    if x != y:
        return "EXPLICIT_EMPTY_VS_LITERAL"
    return "LITERAL_MATCH" if a["value"] == b["value"] else "LITERAL_CONFLICT"


def _view(raw, held):
    _, _, props = client_netlists._read(raw, held.project_id)
    return props


def _enfield(values, role, uid, name):
    return cut._prop(values, name) | dict(role=role, uid=uid, property=name)


def _bomfield(group, col, name):
    if group is None:
        return dict(state="NO_BOM_ROW", role="BOM", column=name)
    cell = group.cells[col]
    # assembly_cut provides the literal/missing/blank distinctions for the
    # strict native workbook format. Do not substitute PnP or a definition.
    return cut._cell(cell) | dict(role="BOM", column=name, row=group.row)


def _report(operand):
    _check_operand(operand)
    h, reg = operand.held, operand.registration
    files, artifacts = operand.files.copy(), operand.artifacts.copy()
    checked = window.review_single_window(h, reg, files=files, artifacts=artifacts, journal=operand.journal)
    _require(checked["status"] == "REFERENCE_ONLY" and checked["session"] == h.session
             and checked["cut_binding"] == "MATCH_INDEPENDENT_WINDOW_ARTIFACTS",
             "material operands were not admitted within one closed window")
    sc, pc = (_view(artifacts[_ARTIFACTS[side]], h) for side in ("schematic", "pcb"))
    roster = cut._roster(h.workbook_roster)
    by_uid = {uid: (ref, primitive) for ref, (uid, primitive) in roster.items()}
    _require(len(by_uid) == len(roster) and set(by_uid) == sc.keys() == pc.keys(),
             "material identity coverage differs from the admitted instance roster")
    board_path, = (d.path for d in reg.inventory.documents if d.role == "pcb" and d.uid == h.requested.pcb)
    sheet = books.parse_bom(artifacts["BOM"])
    groups = {ref: item for item in sheet.groups for ref in item.refs}
    columns = {f: books.BOM_HEAD.index(f) for f in FIELDS}
    artifact_hashes = {p.name: p.sha256 for p in h.artifact_roles}
    out = {}
    findings = []
    missing_evidence = []
    for uid, (ref, primitive) in sorted(by_uid.items()):
        _require(sc[uid]["Designator"] == pc[uid]["Designator"] == ref,
                 "material reference does not match the admitted instance UID")
        group = groups.get(ref)
        record = dict(uid=uid, ref=ref, saved_pcb=dict(path=board_path, primitive=primitive),
                      bom_binding="HELD_REF_COVERAGE_ONLY" if group is not None else "NO_BOM_ROW",
                      fields={})
        for field, index in columns.items():
            observed = dict(schematic=_enfield(sc[uid], "PRE_SCH", uid, field),
                            pcb=_enfield(pc[uid], "PRE_PCB", uid, field),
                            bom=_bomfield(group, index, field))
            relations = {f"{a}:{b}": _relation(observed[a], observed[b]) for a, b in SOURCES}
            record["fields"][field] = dict(observed=observed, relations=relations)
            for a, b in SOURCES:
                relation = relations[f"{a}:{b}"]
                if relation in _CONFLICTS or relation == "UNVERIFIED":
                    finding = dict(uid=uid, ref=ref, field=field, sides=(a, b), relation=relation,
                                   observations={a:observed[a], b:observed[b]})
                    (findings if relation in _CONFLICTS else missing_evidence).append(finding)
        out[uid] = record
    return dict(status="REFERENCE_ONLY", scope="held_instance_material_literals",
                session=h.session, identity=_identity(h), saved_snapshot_sha256=h.saved_snapshot_sha256,
                journal_sha256=h.journal_sha256, cut_binding=checked["cut_binding"],
                artifact_sha256={a:artifact_hashes[a] for a in _ARTIFACTS.values()},
                bom_sheet=sheet.sheet, instances=out, findings=findings, unverified=missing_evidence,
                unbound_bom_refs=sorted(groups.keys()-roster.keys()),
                counts=dict(instances=len(out),bom_bound_instances=len(roster.keys()&groups.keys()),
                            conflicts=len(findings),unverified=len(missing_evidence)),
                **_GUARD)


def review_material_window(operand):
    """Compare the captured text and preserved missing/empty states, never select a part."""
    return _report(operand)


def _literal(atom):
    return atom["state"], atom.get("value")


def _signature(atoms, a, b):
    return _literal(atoms[a]), _literal(atoms[b])


def _lifecycle(old, new, old_atoms, new_atoms, a, b):
    left, right = old in _CONFLICTS, new in _CONFLICTS
    if left and right:
        if _signature(old_atoms, a, b) == _signature(new_atoms, a, b):
            return "PRE_EXISTING_UNCHANGED"
        return "PRE_EXISTING_CHANGED"
    if right:
        if old is None:
            return "CURRENT_CONFLICT_INSTANCE_NOT_IN_BASELINE"
        if old == "UNVERIFIED":
            return "CURRENT_CONFLICT_BASELINE_UNVERIFIED"
        return "NEW_CONFLICT_AGAINST_KNOWN_BASELINE"
    if left:
        if new is None:
            return "PRIOR_CONFLICT_INSTANCE_NOT_IN_CURRENT"
        if new == "UNVERIFIED":
            return "PRIOR_CONFLICT_NOW_UNVERIFIED"
        if new == "EXPLICIT_EMPTY_BOTH":
            return "PRIOR_CONFLICT_NOW_BOTH_EXPLICITLY_EMPTY"
        return "LITERAL_CONFLICT_RESOLVED"
    return None


def _code_cut(record, field):
    """Project literal availability, not whether a part is purchasable."""
    if record is None:
        return dict(coverage="INSTANCE_NOT_PRESENT", ref=None, saved_pcb=None,
                    bom_binding=None, observed=None, relations=None,
                    empty_sources=[], unobserved_sources=[], literal_sources=[])
    item = record["fields"][field]
    observed = item["observed"]
    empty = [s for s in _ARTIFACTS if observed[s]["state"] == "EMPTY"]
    literals = [s for s in _ARTIFACTS if observed[s]["state"] == "LITERAL"]
    missing = [s for s in _ARTIFACTS if observed[s]["state"] not in _KNOWN]
    if missing:
        coverage = "INCOMPLETE_OBSERVATION"
    elif len(empty) == len(_ARTIFACTS):
        coverage = "ALL_EXPLICIT_EMPTY"
    elif empty:
        coverage = "PARTIAL_EXPLICIT_EMPTY"
    else:
        coverage = "COMPLETE_LITERAL"
    return dict(coverage=coverage, ref=record["ref"], saved_pcb=record["saved_pcb"],
                bom_binding=record["bom_binding"], observed=observed,
                relations=item["relations"], empty_sources=empty,
                unobserved_sources=missing, literal_sources=literals)


def _code_availability(old, new):
    """Separate missing-code display from the unchanged conflict/change history.

    Only part-number fields are included. A missing or empty observation is
    retained even when stable; fully literal observations on both cuts need
    no availability row. An absent instance is not an empty observed code.
    """
    rows = []
    for uid in sorted(old.keys() | new.keys()):
        for field in ("Manufacturer Part", "Supplier Part"):
            a, b = (_code_cut(v.get(uid), field) for v in (old, new))
            if a["coverage"] == b["coverage"] == "COMPLETE_LITERAL":
                continue
            left, right = a["observed"], b["observed"]
            if left is None or right is None:
                stability = "INSTANCE_NOT_IN_BOTH_WINDOWS"
            elif all(_literal(left[s]) == _literal(right[s]) for s in _ARTIFACTS):
                stability = "UNCHANGED_OBSERVATIONS"
            else:
                stability = "CHANGED_OBSERVATIONS"
            rows.append(dict(uid=uid, field=field, observation_stability=stability,
                             baseline=a, current=b))
    return rows


def compare_material_windows(baseline, current):
    """Compare caller-labelled baseline/current windows only; no history issuer or causation claim."""
    _check_operand(baseline)
    _check_operand(current)
    _require(baseline.held.session != current.held.session,
             "two distinct admitted windows required for a baseline comparison")
    a, b = _report(baseline), _report(current)
    _require(a["identity"] == b["identity"], "baseline and current do not describe the same project board")
    old, new = a["instances"], b["instances"]
    former, later = ({i["ref"]:uid for uid,i in v.items()} for v in (old,new))
    replaced_refs = [dict(ref=r, baseline_uid=former[r], current_uid=later[r])
                     for r in sorted(former.keys() & later.keys()) if former[r]!=later[r]]
    renamed = [dict(uid=u, baseline_ref=old[u]["ref"], current_ref=new[u]["ref"])
               for u in sorted(old.keys() & new.keys()) if old[u]["ref"]!=new[u]["ref"]]
    lifecycle = []
    changes = []
    for uid in sorted(old.keys() | new.keys()):
        x, y = old.get(uid), new.get(uid)
        common = dict(uid=uid, baseline_ref=x["ref"] if x else None, current_ref=y["ref"] if y else None)
        for k in FIELDS:
            p, q = (v["fields"][k] if v is not None else None for v in (x,y))
            left, right = (v["observed"] if v is not None else None for v in (p,q))
            if left is not None and right is not None:
                for side in _ARTIFACTS:
                    if _literal(left[side])!=_literal(right[side]):
                        changes.append(dict(common,field=k,source=side,baseline=left[side],current=right[side]))
            for s,t in SOURCES:
                name = f"{s}:{t}"
                o, n = (v["relations"][name] if v is not None else None for v in (p,q))
                state = _lifecycle(o,n,left,right,s,t)
                if state is not None:
                    lifecycle.append(dict(common,field=k,sides=(s,t),lifecycle=state,
                                          baseline_relation=o,current_relation=n,
                                          baseline={s:left[s],t:left[t]} if left is not None else None,
                                          current={s:right[s],t:right[t]} if right is not None else None))
    def summary(result):
        names=("session","saved_snapshot_sha256","journal_sha256","artifact_sha256","counts","unbound_bom_refs")
        return {n:result[n] for n in names}
    return dict(status="REFERENCE_ONLY", scope="caller_ordered_baseline_current_material_literals",
                chronology="NOT_ESTABLISHED_BY_THIS_COMPARISON", identity=a["identity"],
                baseline=summary(a),current=summary(b),same_reference_different_uid=replaced_refs,
                same_uid_reference_changes=renamed, baseline_only_uids=sorted(old.keys()-new.keys()),
                current_only_uids=sorted(new.keys()-old.keys()),literal_or_observation_changes=changes,
                conflict_lifecycle=lifecycle,code_availability=_code_availability(old, new),**_GUARD)
