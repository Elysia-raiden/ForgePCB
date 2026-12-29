"""Saved pin / wire incidence on one exact page. No inference of connectivity."""
from collections import defaultdict
from dataclasses import dataclass

from . import saved_pin_observation as pins, _wire_observation as wires


@dataclass(frozen=True)
class Incidence:
    pin: pins.Pin
    ends: tuple[wires.EndRef, ...]
    junctions: tuple[wires.Source, ...]
    state: str


@dataclass(frozen=True)
class Panel:
    status: str
    reason: str
    rows: tuple[Incidence, ...] = ()
    connectivity: str = "UNKNOWN"


def read(page, raw, target, *, rotation_basis=None):
    # Derive both observations again instead of accepting a client-assembled join.
    pin_view = pins.observe(raw, target, rotation_basis=rotation_basis)
    if pin_view.status != "REFERENCE_ONLY" or not pin_view.pins:
        return Panel("UNVERIFIED", "pin_evidence_missing")
    try:
        wire_view = wires.observe(page, raw)
    except (ValueError, TypeError, AttributeError, KeyError, ArithmeticError, RecursionError):
        return Panel("UNVERIFIED", "wire_page_or_original_unverified")
    cut, wanted = wire_view.cut, pin_view.target.cut
    if (cut.path, cut.uuid, cut.sha256) != (wanted.file, wanted.page, wanted.sha256):
        return Panel("UNVERIFIED", "different_page_or_revision")
    if wire_view.canvas_axis != pin_view.instance.y_axis:
        return Panel("UNVERIFIED", "coordinate_frame_not_proven")
    by_point, dots = defaultdict(list), defaultdict(list)
    comparable = {s.source for s in wire_view.segments if s.comparable}
    for end in wire_view.ends:
        if end.ref.line in comparable and end.point is not None and end.axis == wire_view.canvas_axis:
            by_point[end.point].append(end.ref)
    for dot in wire_view.junctions:
        if dot.point is not None and dot.axis == wire_view.canvas_axis:
            dots[dot.point].append(dot.source)
    rows = []
    for pin in pin_view.pins:
        ends = tuple(by_point[pin.saved_point])
        marked = pin.nc.state == "EXPLICIT_AT_SAVED_PIN"
        if marked:
            state = "NC_AND_ENDPOINT" if ends else "EXPLICIT_NC"
        else:
            state = "ENDPOINT_OBSERVED" if ends else "NO_OBSERVED_ENDPOINT"
        rows.append(Incidence(pin, ends, tuple(dots[pin.saved_point]), state))
    # Even an exact coordinate match is not evidence of a common net. Nor
    # does an absent endpoint exclude a mid-segment contact or a label.
    if wire_view.gaps:
        return Panel("UNVERIFIED", "wire_evidence_incomplete", tuple(rows))
    return Panel("REFERENCE_ONLY", "saved_coordinates_only", tuple(rows))


def read_bound(paths, *, root, bindings, expected_sha256, target, rotation_basis=None):
    """One declared two-page capture; do not reopen a file to retrieve a pin."""
    from . import terminals

    if (type(target) is not pins.Target or type(target.cut) is not pins.Cut
            or type(expected_sha256) is not dict or type(target.cut.file) is not str
            or expected_sha256.get(target.cut.file) != target.cut.sha256):
        return Panel("UNVERIFIED", "target_revision_required")
    try:
        pages, raw = terminals._capture_bound_pages(
            paths, root=root, bindings=bindings, expected_sha256=expected_sha256.copy(),
            retain=target.cut.file)
        page, = (p for p in pages if p.path == target.cut.file)
        if page.uuid != target.cut.page or page.sha256 != target.cut.sha256:
            return Panel("UNVERIFIED", "target_revision_required")
        return read(page, raw, target, rotation_basis=rotation_basis)
    except (ValueError, TypeError, KeyError, OSError, AttributeError, ArithmeticError, RecursionError):
        return Panel("UNVERIFIED", "bound_pages_unavailable")
