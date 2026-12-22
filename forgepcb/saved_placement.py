"""Read one placement in the saved PCB, separately from its reference text."""

from hashlib import sha256

from . import native_files as nf, native_poses as poses


def _coordinate(value):
    # The native parser preserves decimals. Keep their precision over JSON.
    text = str(poses._number(value))
    if len(text) > 64:
        raise ValueError("coordinate outside display scope")
    return text


def _label_position(saved, component, ref):
    missing = dict(state="UNVERIFIED")
    options = [row for row in saved.board.values()
               if row.kind == "ATTR" and row.body and row.body.get("key") == "Designator"
               and row.body.get("parentId") == component]
    if len(options) != 1:
        return missing
    attr = options[0]
    data = attr.body
    if (not nf._reference_key(attr.key) or data.get("value") != ref
            or type(data.get("layerId")) is not int or data["layerId"] not in (3, 4)
            or data.get("partitionId") or data.get("groupId") or data.get("groupID")):
        return missing
    try:
        return dict(state="OBSERVED", local_id=attr.key, line=attr.line, ticket=attr.ticket,
                    x_mil=_coordinate(data["x"]), y_mil=_coordinate(data["y"]), layer_id=data["layerId"])
    except nf._ERRORS:
        return missing


def observe(entry_name, entry_bytes, board_name, board_bytes, document, component):
    """Literal document/local-key lookup; not a verified export or a component history."""
    base = dict(scope="saved_board_placement_only", engineering_approval=False,
                live_match="UNVERIFIED", connectivity="UNVERIFIED")
    try:
        if not nf._reference_key(document) or not nf._reference_key(component):
            return base | dict(status="UNVERIFIED", reason="invalid_target")
        entry = nf.NativeFile(entry_name, "ENTRY", None, sha256(entry_bytes).hexdigest(), entry_bytes)
        _, expected = nf._profile(entry)
        if ("PCB", document) not in expected:
            return base | dict(status="UNVERIFIED", reason="board_not_declared")
        saved = poses._read_saved(board_bytes, document)
        records = saved.project(poses=True)
        poses._layers(records)
        instances = poses._saved_components(records)
        matches = [(ref, uid, body) for ref, (uid, key, body) in instances.items() if key == component]
        if len(matches) != 1 or component in saved.component_deletions:
            return base | dict(status="UNVERIFIED", reason="component_identity_unverified")
        ref, uid, body = matches[0]
        if not nf._reference_key(uid) or not nf._label(ref):
            return base | dict(status="UNVERIFIED", reason="component_identity_unverified")
        row = saved.board[component]
        x, y, angle, layer, locked = poses._pose(body, "layerId", "angle")
        return base | dict(status="REFERENCE_ONLY", document=document, file=board_name,
                           local_id=component, uid=uid, designator=ref, line=row.line, ticket=row.ticket,
                           placement=dict(x_mil=_coordinate(x), y_mil=_coordinate(y), angle_mdeg=angle,
                                          layer_id=layer, side=poses._ROLES[layer], locked=locked),
                           designator_position=_label_position(saved, component, ref))
    except nf._ERRORS:
        return base | dict(status="UNVERIFIED", reason="saved_board_placement_unverified")
