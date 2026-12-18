"""Scoped explanations of the interface-lock gate, not a second gate."""

from dataclasses import asdict
import re

from . import interface_locks as locks_api


_SHA256 = re.compile(r"[0-9a-f]{64}")
_CONNECTOR_KINDS = {"ref", "pose", "device", "binding"}


def _selector(connector):
    if (type(connector) is not tuple or len(connector) != 2
            or type(connector[0]) is not tuple
            or any(type(s) is not str or not s.strip()
                   for s in (*connector[0], connector[1]))):
        raise ValueError("connector requires an instance path and a persistent ID")
    return connector


def _location(view, part, fingerprint):
    # This is an address in the checked normalized observation. It is not an
    # offset, raw record locator, or proof that the producer read native bytes.
    return dict(kind="normalized_observation", source=view.source, revision=view.revision,
                fingerprint=fingerprint, instance=list(part.instance), page_id=part.page_id,
                native_id=part.native_id)


def _observation(value, source, pin):
    return dict(state=value.get("state", "connected"), net_id=value["net_id"],
                signal=value["signal"], location=source | dict(pin=pin))


def _different_fields(a, b):
    fields = [field for field in ("state", "net_id") if a[field] != b[field]]
    x, y = a["signal"], b["signal"]
    if x is None or y is None:
        if x != y:
            fields.append("signal")
    else:
        fields.extend("signal." + field for field in x if x[field] != y[field])
    return fields


def _change_locations(change, sources):
    kind, uid = change["kind"], change["object_id"]
    if kind in _CONNECTOR_KINDS:
        return {side: source | dict(field=kind) for side, source in sources.items()}
    field = {"page_name": "page_name", "net_name": "net_name", "net": "network"}[kind]
    return {side: {k: source[k] for k in ("kind", "source", "revision", "fingerprint")}
            | dict(field=field, object_id=uid) for side, source in sources.items()}


def _scope_changes(changes, connector, pages, nets):
    for change in changes:
        kind, uid = change["kind"], change["object_id"]
        if kind in _CONNECTOR_KINDS and (tuple(change["instance"]), uid) == connector:
            yield change
        elif (kind == "page_name" and uid in pages) or (kind == "net_name" and uid in nets):
            yield change
        elif kind == "net" and uid in nets:
            # A whole-net whitelist failure may matter to this pin, but other
            # devices' endpoints are neither required nor included here.
            projected = dict(change)
            for side in ("before", "after"):
                projected[side] = dict(signal=change[side]["signal"])
            projected["endpoint_change"] = change["before"]["endpoints"] != change["after"]["endpoints"]
            yield projected


def explain(before, after, locks, limits, *, connector, history, candidate, now,
            before_fingerprint=None, after_fingerprint=None, permit=None,
            trusted_migrations=(), require=()):
    """Explain one protected connector using the actual historical preflight.

    The caller chooses the connector by (instance, persistent ID), and supplies
    two independently checked expected InterfaceView fingerprints, not copied
    from the observations being explained or from a permit. View fingerprints
    bind the normalized facts (including revision, mode and source); we do not
    authenticate the producing instrument, grant access to native artifacts, or
    derive original file/line addresses. Per-pin locators name checked facts
    within the views and the lock contract. No files are read.

    `status` is EXPLAINED or UNKNOWN; the separate `preflight` verdict and
    blockers are the actual whole-scope gate, even if no pin facts can be
    explained. An explained FAIL is not a successful lock check. This function
    never grants permission, opens a lock, or certifies physical behavior.
    Invalid normalized inputs still follow preflight's validation contract.
    """
    instance, persistent_id = _selector(connector)
    checked = locks_api.preflight(before, after, locks, limits, history=history,
                                  candidate=candidate, now=now, permit=permit,
                                  trusted_migrations=trusted_migrations, require=require)
    gate = {k: checked[k] for k in ("status", "blockers", "permit_status", "checked_at")}
    result = dict(status="UNKNOWN", project_id=checked["project_id"], mode=checked["mode"],
                  parent=checked["parent"], revision=checked["revision"],
                  connector=dict(instance=list(instance), persistent_id=persistent_id),
                  preflight=gate, issues=[], pins=[], changes=[], categories=None,
                  write_authorized=False, authorizes_execution=False,
                  physical_verification="UNKNOWN")

    for side, fingerprint in (("before", before_fingerprint), ("after", after_fingerprint)):
        if fingerprint is None:
            result["issues"].append(side + "_fingerprint_missing")
        elif type(fingerprint) is not str or not _SHA256.fullmatch(fingerprint):
            result["issues"].append(side + "_fingerprint_invalid")
    if result["issues"]:
        return result

    rows = [row for row in checked["pins"] if
            (tuple(row["instance"]), row["persistent_id"]) == connector]
    if not rows:
        result["issues"].append("connector_not_protected" if checked["pins"]
                                else "preflight_pin_facts_unavailable")
        return result
    for side, view, expected in (("before", before, before_fingerprint),
                                 ("after", after, after_fingerprint)):
        if view.fingerprint() != expected:
            result["issues"].append(side + "_fingerprint_mismatch")
    if result["issues"]:
        return result

    # Only an admitted history mapping may connect the two normalized native
    # observations to these pin results. A display ref is never this join key.
    mappings = [row for row in checked["identity"]["mappings"] if
                (tuple(row["instance"]), row["persistent_id"]) == connector]
    if len(mappings) != 1:
        result["issues"].append("connector_identity_unavailable")
        return result
    mapping = mappings[0]
    sources, parts = {}, {}
    for side, view, uid, fingerprint in (("before", before, mapping["native_id"], before_fingerprint),
                                         ("after", after, mapping["after_id"], after_fingerprint)):
        matches = [p for p in view.logical.components if (p.instance, p.native_id) == (instance, uid)]
        if len(matches) != 1:
            result["issues"].append("connector_identity_unavailable")
            return result
        parts[side] = matches[0]
        sources[side] = _location(view, parts[side], fingerprint)

    nets = {value["net_id"] for row in rows for value in (row["expected"], row["before"], row["after"])
            if value["net_id"] is not None}
    changes = list(_scope_changes(checked["changes"], connector, {p.page_id for p in parts.values()}, nets))
    changes = [c | dict(locations=_change_locations(c, sources)) for c in changes]
    changed_kinds = {c["kind"] for c in changes}
    assessed_net_signals = {c["object_id"] for c in changes if c["kind"] == "net"
                            and c["before"]["signal"] != c["after"]["signal"]}
    for row in rows:
        pin = row["pin"]
        expected = _observation(row["expected"], dict(
            kind="interface_contract", source=checked["interface_source"],
            revision=checked["parent_revision"], instance=list(instance),
            persistent_id=persistent_id), pin)
        old, new = (_observation(row[side], sources[side], pin) for side in ("before", "after"))
        reasons = ["pinout"] if row["status"] == "FAIL" else []
        if ("external_net_signal" in gate["blockers"]
                and expected["net_id"] in assessed_net_signals):
            reasons.append("external_net_signal")
        result["pins"].append(dict(
            pin=pin, status=row["status"], expected=expected, before=old, after=new, blockers=reasons,
            before_against_lock=_different_fields(expected, old),
            after_against_lock=_different_fields(expected, new),
            changed_fields=_different_fields(old, new)))

    result["connector"].update(
        identity_basis=mapping["basis"], identity_source=mapping.get("source"),
        before=dict(location=sources["before"], ref=parts["before"].ref,
                    pose=asdict(before.poses[instance, mapping["native_id"]]),
                    device=asdict(before.devices[instance, mapping["native_id"]])),
        after=dict(location=sources["after"], ref=parts["after"].ref,
                   pose=asdict(after.poses[instance, mapping["after_id"]]),
                   device=asdict(after.devices[instance, mapping["after_id"]])))
    before_device, after_device = (result["connector"][side]["device"] for side in ("before", "after"))
    # Point to the actual applicable boundary fact, never present a submitted
    # permit (including a stale one) as the source of observed or granted facts.
    if fact := checked.get("write_fact"):
        gate["write_fact_location"] = dict(
            kind="boundary_fact", source=fact["source"], revision=checked["parent_revision"],
            mode=checked["mode"], group=fact["group"], key=fact["key"], state=fact["state"])
    result.update(status="EXPLAINED", changes=changes, categories=dict(
        label=bool(changed_kinds & {"ref", "page_name", "net_name"}),
        pin_meaning=any(p["changed_fields"] for p in result["pins"]),
        network=bool(changed_kinds & {"net"}), pose="pose" in changed_kinds,
        assembly=before_device["assembly"] != after_device["assembly"],
        device="device" in changed_kinds, binding="binding" in changed_kinds))
    return result
