"""Compare declarations with saved identity, literal pad names and mount face.

No coordinates, package aliases, installation observations or table lineage
are inferred here. In particular a saved object does not prove the DNP/fit
status of a board which someone actually assembled.
"""

_SCOPE = "declared_vs_saved_identity_pins_footprint_face"


def _text(value):
    return type(value) is str and bool(value) and value.strip() == value and value.isprintable()


def _pointer(value):
    return value.replace("~", "~0").replace("/", "~1")


def _issue(state, reason, field, locator, *, uid=None, related_locator=None, number=None):
    actions = {
        "uid": "select_same_version_stable_identity",
        "pins": "recheck_literal_pin_inventory_and_pad_net_rows",
        "footprint": "verify_retained_footprint_name_or_supply_independent_alias_binding",
        "face": "verify_declared_face_and_saved_component_layer_roles",
        "disposition": "verify_one_explicit_disposition_per_declared_uid",
        "assembly": "provide_independently_retained_same_version_declaration",
    }
    detail = dict(state=state, reason=reason, field=field, uid=uid, locator=locator,
                  next_action=actions[field])
    if related_locator is not None:
        detail["related_locator"] = related_locator
    if number is not None:
        detail["number"] = number
    return detail


def unavailable(reason, locator=None):
    return dict(state="UNVERIFIED", scope=_SCOPE, objects=(),
                issues=(_issue("UNVERIFIED", reason, "assembly", locator),))


def _result_state(issues):
    return ("MISMATCH" if any(i["state"] == "MISMATCH" for i in issues) else
            "UNVERIFIED" if issues else "MATCH")


def _field(state, declared=None, saved=None, *, locator=None):
    return dict(state=state, declared=declared, saved=saved, locator=locator)


def _disposition_valid(item):
    if (not {"state", "installation"} <= item.keys()
            or not item.keys() <= {"object_id", "state", "installation", "layer"}):
        return False
    state, install = item["state"], item["installation"]
    return (state == "FIT" and install in ("hand", "machine")
            or state in ("DNP", "PAD") and install is None)


def _item_inventory(items, wanted, saved, *, locator, pcb_locator, saved_complete):
    """Account for each explicit row independently of the declared parts list."""
    item_list = locator + "#/assembly/items"
    seen, per_uid, issues = {}, {}, []
    if type(items) is not list:
        issues.append(_issue("UNVERIFIED", "assembly_disposition_inventory_unverified", "disposition", item_list))
        items = ()
    for index, row in enumerate(items):
        path = f"{item_list}/{index}"
        if type(row) is not dict or not _text(row.get("object_id")):
            issues.append(_issue("UNVERIFIED", "assembly_disposition_uid_unverified", "disposition",
                                 path + "/object_id"))
            continue
        uid = row["object_id"]
        entries = seen.setdefault(uid, [])
        entries.append((row, path))
        local = per_uid.setdefault(uid, [])
        declared = wanted.get(uid)
        file_row = saved.get(uid)
        if declared is None or (saved_complete and file_row is None):
            if not saved_complete:
                reason, state, where = "assembly_item_uid_without_saved_inventory", "UNVERIFIED", pcb_locator
            elif declared is None and file_row is None:
                reason, state, where = "assembly_item_uid_unclaimed", "MISMATCH", locator + "#/parts"
            elif declared is None:
                reason, state = "assembly_item_uid_not_declared", "MISMATCH"
                where = file_row["pcb_component"]["locator"]
            else:
                reason, state, where = "assembly_item_uid_not_saved", "MISMATCH", pcb_locator
            local.append(_issue(state, reason, "disposition", path + "/object_id", uid=uid,
                                related_locator=where))
        if not _disposition_valid(row):
            local.append(_issue("UNVERIFIED", "assembly_disposition_unverified", "disposition",
                                path, uid=uid))
    for uid, rows in seen.items():
        if len(rows) > 1:
            for _, path in rows:
                per_uid[uid].append(_issue("UNVERIFIED", "duplicate_assembly_disposition", "disposition",
                                          path, uid=uid, related_locator=item_list))
    for uid, (_, path) in wanted.items():
        if uid not in seen:
            per_uid.setdefault(uid, []).append(
                _issue("UNVERIFIED", "missing_assembly_disposition", "disposition", item_list,
                       uid=uid, related_locator=path + "/object_id"))
    return seen, per_uid, issues


def compare(declared, native, metadata, *, locator, pcb_locator, fingerprint):
    """Use only the calling module's independently pinned declaration and saved cut."""
    plan = declared.get("assembly") if type(declared) is dict else None
    if (type(plan) is not dict or declared.get("revision") != fingerprint
            or plan.get("revision") != fingerprint or not _text(declared.get("variant"))
            or plan.get("variant") != declared["variant"]):
        return unavailable("assembly_declared_candidate_binding_unverified", locator)
    parts, items = declared.get("parts"), plan.get("items")
    if type(parts) is not list:
        return unavailable("assembly_declared_object_inventory_unverified", locator + "#/parts")
    saved_complete = native["state"] == "READ"
    saved = {part["uid"]: part for part in native["components"]} if saved_complete else {}
    saved_by_ref = {}
    for part in saved.values():
        saved_by_ref.setdefault(part["designator"], []).append(part)
    wanted, refs = {}, set()
    for index, part in enumerate(parts):
        path = f"{locator}#/parts/{index}"
        if (type(part) is not dict or not _text(part.get("object_id")) or not _text(part.get("id"))
                or part["object_id"] in wanted or part["id"] in refs):
            return unavailable("assembly_declared_object_identity_unverified", path)
        wanted[part["object_id"]] = part, path
        refs.add(part["id"])

    selections, disposition_issues, inventory_issues = _item_inventory(
        items, wanted, saved, locator=locator, pcb_locator=pcb_locator, saved_complete=saved_complete)
    if not saved_complete:
        result = unavailable("saved_endpoint_inventory_unverified", pcb_locator)
        result["issues"] += tuple(inventory_issues) + tuple(
            issue for rows in disposition_issues.values() for issue in rows)
        return result

    issues, objects, diagnostic_targets = [], [], set()
    for uid, (part, path) in sorted(wanted.items()):
        ref = part["id"]
        current = saved.get(uid)
        loc_saved = current["pcb_component"]["locator"] if current is not None else None
        rows = selections.get(uid, ())
        item, item_path = rows[0] if len(rows) == 1 else ({}, locator + "#/assembly/items")
        disposition = (dict(state="DECLARED_ONLY", value=item["state"], installation=item["installation"],
                            locator=item_path)
                       if _disposition_valid(item) else dict(state="UNVERIFIED", locator=item_path))
        fields, local = {}, []

        def add(state, reason, field, here, related=None, number=None):
            local.append(_issue(state, reason, field, here, uid=uid, related_locator=related, number=number))

        if current is None:
            hits = saved_by_ref.get(ref, ())
            # Same designator is only an explanation of the failed identity;
            # never use it to read or compare this declaration's other fields.
            hit = hits[0] if len(hits) == 1 and hits[0]["uid"] not in wanted else None
            if hit is not None:
                diagnostic_targets.add(hit["uid"])
                loc_saved = hit["pcb_component"]["locator"]
            fields["uid"] = _field("MISMATCH", uid, hit["uid"] if hit else None, locator=loc_saved)
            add("MISMATCH", "saved_object_uid_mismatch" if hit else "declared_object_missing_from_saved",
                "uid", path + "/object_id", loc_saved)
            for field in ("pins", "footprint", "face"):
                fields[field] = _field("UNVERIFIED")
        else:
            meta = metadata.get(uid, {})
            fields["uid"] = _field("MATCH", uid, uid, locator=loc_saved)
            if ref != current["designator"]:
                add("MISMATCH", "saved_object_designator_mismatch", "uid", path + "/id", loc_saved)
            elif disposition["state"] == "DECLARED_ONLY" and part.keys() & {
                    "state", "installation", "assembly", "dnp"}:
                # The explicit item is not the only declaration for this part.
                disposition = dict(state="UNVERIFIED", locator=item_path)
                add("UNVERIFIED", "assembly_disposition_unverified", "disposition", path, item_path)
            pins = part.get("pins")
            file_pins = {p["number"]: p["pad_net_source"]["locator"] for p in current["pins"]}
            if type(pins) is not dict or not pins or not all(_text(number) for number in pins):
                fields["pins"] = _field("UNVERIFIED", saved=tuple(sorted(file_pins)), locator=loc_saved)
                add("UNVERIFIED", "assembly_declared_pin_roster_unverified", "pins", path + "/pins", loc_saved)
            else:
                missing, extra = sorted(pins.keys() - file_pins.keys()), sorted(file_pins.keys() - pins.keys())
                fields["pins"] = _field("MISMATCH" if missing or extra else "MATCH",
                                        tuple(sorted(pins)), tuple(sorted(file_pins)), locator=loc_saved)
                for number in missing:
                    add("MISMATCH", "missing_saved_pin", "pins", path + "/pins/" + _pointer(number),
                        loc_saved, number)
                for number in extra:
                    add("MISMATCH", "unexpected_saved_pin", "pins", file_pins[number], path + "/pins", number)

            fp = part.get("footprint")
            name = fp.get("name") if type(fp) is dict else None
            fp_loc = meta.get("footprint_locator") or loc_saved
            # The literal name is comparable in this format. A declaration
            # which introduces an alias/foreign identifier needs its own
            # mapping; do not compare package nicknames by inference.
            if (not _text(name) or not _text(current["footprint"])
                    or not set(fp) <= {"name", "pads", "body"}):
                fields["footprint"] = _field("UNVERIFIED", saved=current["footprint"], locator=fp_loc)
                add("UNVERIFIED", "assembly_footprint_name_basis_unverified", "footprint",
                    path + "/footprint", fp_loc)
            else:
                same = name == current["footprint"]
                fields["footprint"] = _field("MATCH" if same else "MISMATCH", name, current["footprint"],
                                              locator=fp_loc)
                if not same:
                    add("MISMATCH", "saved_footprint_name_mismatch", "footprint",
                        path + "/footprint/name", fp_loc)

            face = item.get("layer")
            file_face = meta.get("face")
            face_loc = meta.get("layer_locator") or loc_saved
            if face not in ("T", "B") or file_face not in ("T", "B"):
                fields["face"] = _field("UNVERIFIED", face if face in ("T", "B") else None,
                                         file_face, locator=face_loc)
                if face not in ("T", "B"):
                    # There is no layer field to point to without a unique
                    # disposition row containing the field.
                    where = item_path + "/layer" if len(rows) == 1 and "layer" in item else item_path
                    add("UNVERIFIED", "assembly_declared_mount_face_unverified", "face", where, loc_saved)
                else:
                    add("UNVERIFIED", "saved_mount_face_unverified", "face", loc_saved, item_path + "/layer")
            else:
                fields["face"] = _field("MATCH" if face == file_face else "MISMATCH", face, file_face,
                                         locator=face_loc)
                if face != file_face:
                    add("MISMATCH", "saved_mount_face_mismatch", "face", item_path + "/layer", loc_saved)

        row = dict(uid=uid, designator=ref, state=_result_state(local + disposition_issues.get(uid, [])),
                   declared_locator=path,
                   saved_locator=loc_saved, fields=fields, declared_disposition=disposition,
                   position_state="UNVERIFIED")
        if current is not None and metadata.get(uid, {}).get("saved_angle_deg") is not None:
            row["saved_angle_deg"] = metadata[uid]["saved_angle_deg"]
        objects.append(row)
        issues.extend(local)

    for uid in sorted(saved.keys() - wanted.keys() - diagnostic_targets):
        current = saved[uid]
        where = current["pcb_component"]["locator"]
        issues.append(_issue("MISMATCH", "saved_object_not_declared", "uid", where,
                             uid=uid, related_locator=locator + "#/parts"))
        objects.append(dict(uid=uid, designator=current["designator"], state="MISMATCH", declared_locator=None,
                            saved_locator=where, fields=dict(uid=_field("MISMATCH", saved=uid, locator=where)),
                            declared_disposition=dict(state="UNVERIFIED"), position_state="UNVERIFIED"))

    issues.extend(inventory_issues)
    for rows in disposition_issues.values():
        issues.extend(rows)
    return dict(state=_result_state(issues), scope=_SCOPE, objects=tuple(objects), issues=tuple(issues))
