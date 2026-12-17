"""同一 P02 页的有限表达。不补画、变换或合成未观察到的工程事实。"""
from .project import canonical
from .task_context_access import labels
from .cli_context_inputs import shape, typed


def frame_for(row, capture):
    if row is None:
        return None
    shape(row, ("coordinate_ref", "units", "axes", "layer_order"))
    names = typed(tuple[str, ...], row["layer_order"])
    labels(row["coordinate_ref"], *names)
    stack = capture.readback.physical.stack
    actual = tuple(layer.layer_id for layer in stack.layers) if stack is not None else ()
    # P03/1 只支持按已声明的正轴读回，不进行静默的翻转、换单位或推定层序。
    if (row["coordinate_ref"] != capture.coordinate_ref or row["units"] != "nm"
            or row["axes"] != {"x": "right", "y": "down", "layers": "top_to_bottom"}
            or names != actual):
        raise ValueError("坐标单位、轴、坐标系或层序与支持的读回声明不一致")
    return row


def represent(rows, variant, capture, frame, originals):
    """共用同一页的身份/出处/缺口，变体不重新选数。"""
    index = {"copper/" + t.copper_id: t.layer_id for t in capture.readback.physical.traces or ()}
    facts, gaps, topology, geometry, text, losses = [], [], [], [], [], []
    layers = set()
    for row in rows:
        if row["kind"] == "gap":
            gaps.append(row)
            continue
        key, data = row["object_id"], row["data"]
        common = {k: row[k] for k in ("object_id", "value_ref", "source", "locator", "reasons", "original")}
        if row["original"] is not None and (ref := originals.get(canonical(row["original"]))):
            common["original_ref"] = ref
        facts.append(common)
        # 层名仅当 P02 为此事实授权返回该关联时展开。
        layer = index.get(key)
        if layer is not None and not any(
                link["key"] == "layer/" + layer and link["relation"] == "layer" for link in row["links"]):
            layer = None
        if key.startswith("layer/"):
            layers.add(key[6:])
        if layer is not None:
            layers.add(layer)
        spatial = any(k in data for k in ("x_nm", "vertices_nm", "bounds_nm"))
        if spatial and (frame is None or data.get("coordinate_ref") != frame["coordinate_ref"]
                        or data.get("units") != "nm" or (key in index and layer is None)):
            losses.append(dict(object_id=key, reason="coordinate_frame_or_layer_missing"))
            data = {k: v for k, v in data.items() if k not in (
                "x_nm", "y_nm", "face", "angle_mdeg", "vertices_nm", "width_nm", "bounds_nm")}
        if row["value_ref"] == "missing":
            losses.append(dict(object_id=key, reason="unobserved"))
        normalized = dict(data=data, links=row["links"])
        if layer is not None:
            normalized["layer"] = layer
        if variant == "text":
            text.append([key, canonical(normalized)])
        elif variant in ("structured", "topology"):
            topology.append(dict(object_id=key, **normalized))
        elif variant == "coordinates":
            geometry.append(dict(object_id=key, **normalized))
        if variant == "coordinates" and not spatial:
            losses.append(dict(object_id=key, reason="no_geometry_for_fact"))
    if frame is not None:
        # 层叠声明用于核对顺序；不扩大可见范围至整板隐藏层。
        frame = frame | dict(layer_order=[name for name in frame["layer_order"] if name in layers],
                             complete_layer_order=len(frame["layer_order"]) == len(layers),
                             angle_units="mdeg")
    value = dict(facts=facts, gaps=gaps, frame=frame, losses=losses)
    if variant == "text":
        return value | dict(lines=text)
    if variant in ("topology", "structured"):
        return value | dict(nodes=topology)
    if variant == "coordinates":
        return value | dict(objects=geometry)
    return value
