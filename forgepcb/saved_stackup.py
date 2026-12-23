"""Literal saved LAYER_PHYS records for a supported two-copper-layer board."""

from decimal import Decimal
from hashlib import sha256

from . import native_files as nf, native_poses as poses


def _raw(value):
    if value is None:
        return None
    if type(value) not in (Decimal, int) or not Decimal(value).is_finite() or value < 0:
        raise ValueError("invalid physical layer number")
    text = str(value)
    if len(text) > 64:
        raise ValueError("physical layer number outside display scope")
    return text


def _material(body):
    if "material" not in body:
        return "MISSING"
    value = body["material"]
    if value is None:
        return "NULL"
    if value == "":
        return "EMPTY"
    return "DECLARED" if nf._label(value) else "INVALID"


def _rows(saved):
    records = saved.project(poses=True)
    poses._layers(records)
    declarations = {poses._layer_number(key, "LAYER", body): saved.board[key]
                    for key, body in records["LAYER"].items()}
    result = []
    for key, body in records["LAYER_PHYS"].items():
        layer = poses._layer_number(key, "LAYER_PHYS", body)
        decl, physical = declarations[layer], saved.board[key]
        # A disabled drawing layer can have an explicit physical record. Report
        # both facts; do not use the flag to decide physical applicability.
        result.append(dict(layer_id=layer, role=decl.body["layerType"], use=decl.body["use"],
                           layer_line=decl.line, layer_ticket=decl.ticket,
                           physical_line=physical.line, physical_ticket=physical.ticket,
                           z_index=body["zIndex"], material_state=_material(body),
                           # Keep the raw slots stable; absence is not an explicit JSON null.
                           omitted_quantities=[field for field in ("thickness", "permittivity", "lossTangent")
                                               if field not in body],
                           thickness_raw=_raw(body.get("thickness")),
                           permittivity_raw=_raw(body.get("permittivity")),
                           loss_tangent_raw=_raw(body.get("lossTangent"))))
    return sorted(result, key=lambda row: row["z_index"])


def observe(entry_name, entry_bytes, board_name, board_bytes, document):
    """Read the board's explicit physical rows, without inferring units or a fabrication profile."""
    base = dict(scope="saved_physical_rows_only", engineering_approval=False,
                thickness_unit="UNVERIFIED", manufacturing_stackup="UNVERIFIED")
    try:
        if not nf._reference_key(document):
            return base | dict(status="UNVERIFIED", reason="invalid_target")
        entry = nf.NativeFile(entry_name, "ENTRY", None, sha256(entry_bytes).hexdigest(), entry_bytes)
        _, expected = nf._profile(entry)
        if ("PCB", document) not in expected:
            return base | dict(status="UNVERIFIED", reason="board_not_declared")
        layers = _rows(poses._read_saved(board_bytes, document, strict_layer_keys=True))
        return base | dict(status="REFERENCE_ONLY", document=document, file=board_name, layers=layers)
    except nf._ERRORS:
        return base | dict(status="UNVERIFIED", reason="saved_physical_rows_unverified")
