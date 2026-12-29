"""Pair explicitly anchored physical pin inventories without consulting net names."""
from collections import defaultdict
from dataclasses import dataclass


ROLES = ("schematic", "pcb_live", "pcb_saved")


def _literal(value):
    return (type(value) is str and 0 < len(value) <= 512
            and value == value.strip() and value.isprintable())


@dataclass(frozen=True, order=True)
class InstanceKey:
    uid: str
    document: str
    channel: str
    object_id: str
    source_key: str


@dataclass(frozen=True, order=True)
class Pin:
    number: str
    object_id: str


@dataclass(frozen=True)
class Instance:
    key: InstanceKey
    designator: str
    pins: tuple[Pin, ...]


@dataclass(frozen=True)
class Relation:
    """Caller-retained explicit anchors, not a ref/path inference rule."""
    schematic: InstanceKey
    pcb_live: InstanceKey
    pcb_saved: InstanceKey


@dataclass(frozen=True)
class MatchedPin:
    uid: str
    number: str
    schematic: tuple[InstanceKey, Pin]
    pcb_live: tuple[InstanceKey, Pin]
    pcb_saved: tuple[InstanceKey, Pin]


@dataclass(frozen=True, order=True)
class Issue:
    reason: str
    role: str
    uid: str
    pin: str = ""
    detail: tuple[str, ...] = ()


@dataclass(frozen=True)
class Pairing:
    pins: tuple[MatchedPin, ...]
    coverage_issues: tuple[Issue, ...]
    naming_issues: tuple[Issue, ...]

    @property
    def complete(self):
        return bool(self.pins) and not self.coverage_issues


def _fields(key):
    return key.uid, key.document, key.channel, key.object_id, key.source_key


def pair_pins(*, schematic, pcb_live, pcb_saved, relations):
    """Use only exact, separately supplied role anchors and physical pin numbers.

    A caller must authenticate its source cuts and build the explicit relation
    independently. This pure comparison neither discovers a relation nor
    validates electrical equivalence or permits operational sign-off.
    """
    coverage, naming, matches = set(), set(), []
    indexes, refs, unsafe = {}, {}, {}
    for role, inventory in zip(ROLES, (schematic, pcb_live, pcb_saved), strict=True):
        by_uid, by_ref, alias, bad = defaultdict(list), defaultdict(set), defaultdict(list), set()
        for inst in inventory:
            if type(inst) is not Instance or type(inst.key) is not InstanceKey:
                raise TypeError("expected explicit Instance and InstanceKey")
            k = inst.key
            if not all(map(_literal, _fields(k))):
                coverage.add(Issue("invalid_instance_anchor", role, k.uid if _literal(k.uid) else ""))
                if _literal(k.uid):
                    bad.add(k.uid)
                continue
            by_uid[k.uid].append(inst)
            for label, value in (("object", (k.document, k.object_id)),
                                 ("source_key", (k.document, k.source_key)),
                                 ("channel", (k.document, k.channel))):
                alias[(label, value)].append(k.uid)
            if _literal(inst.designator):
                by_ref[inst.designator].add(k.uid)
            else:
                naming.add(Issue("invalid_designator", role, k.uid))
        for uid, found in by_uid.items():
            if len(found) != 1:
                coverage.add(Issue("ambiguous_uid", role, uid))
                bad.add(uid)
        for (label, _), users in alias.items():
            if len(set(users)) > 1:
                for uid in users:
                    coverage.add(Issue("ambiguous_" + label, role, uid))
                    bad.add(uid)
        for ref, users in by_ref.items():
            if len(users) > 1:
                naming.add(Issue("duplicate_designator", role, "", detail=(ref, *sorted(users))))
        indexes[role], refs[role], unsafe[role] = by_uid, by_ref, bad

    for role in ROLES[1:]:
        for ref in refs["schematic"].keys() & refs[role].keys():
            a,b = refs["schematic"][ref], refs[role][ref]
            if a != b:
                naming.add(Issue("shared_designator_different_uids", role, "",
                                 detail=(ref, *sorted(a), "=>", *sorted(b))))

    wanted = defaultdict(list)
    for relation in relations:
        if type(relation) is not Relation:
            raise TypeError("expected explicit Relation")
        triple = relation.schematic, relation.pcb_live, relation.pcb_saved
        if not all(type(k) is InstanceKey and all(map(_literal, _fields(k))) for k in triple):
            coverage.add(Issue("invalid_relation_anchor", "relation", ""))
            continue
        uid = triple[0].uid
        if any(k.uid != uid for k in triple):
            coverage.add(Issue("relation_uid_conflict", "relation", uid))
            continue
        if any(k.channel != triple[0].channel for k in triple):
            coverage.add(Issue("relation_channel_conflict", "relation", uid))
            continue
        if triple[1].document != triple[2].document:
            coverage.add(Issue("relation_pcb_location_conflict", "relation", uid))
            continue
        wanted[uid].append(triple)

    declared_uids = set(wanted)
    for role, index in indexes.items():
        for uid in index.keys() - declared_uids:
            coverage.add(Issue("unmapped_instance", role, uid))
    for uid, declarations in sorted(wanted.items()):
        if len(declarations) != 1:
            coverage.add(Issue("ambiguous_relation", "relation", uid))
            continue
        expected = declarations[0]
        found = []
        for role, anchor in zip(ROLES, expected, strict=True):
            if uid in unsafe[role]:
                continue
            candidates = indexes[role].get(uid, [])
            if not candidates:
                coverage.add(Issue("missing_instance", role, uid))
            elif candidates[0].key != anchor:
                changed = tuple(n for n in ("document", "channel", "object_id", "source_key")
                                if getattr(candidates[0].key, n) != getattr(anchor,n))
                coverage.add(Issue("instance_anchor_conflict", role, uid, detail=changed))
            else:
                found.append(candidates[0])
        if len(found) != len(ROLES):
            continue
        labels = tuple(i.designator if _literal(i.designator) else "" for i in found)
        if len(set(labels)) != 1:
            naming.add(Issue("designator_conflict", "relation", uid, detail=labels))

        role_pins = []
        for role, inst in zip(ROLES, found, strict=True):
            nums, keys = defaultdict(list), defaultdict(set)
            for p in inst.pins:
                if type(p) is not Pin or not _literal(p.number) or not _literal(p.object_id):
                    coverage.add(Issue("invalid_pin_anchor", role, uid))
                    continue
                nums[p.number].append(p)
                keys[p.object_id].add(p.number)
            if not nums:
                coverage.add(Issue("no_physical_pins", role, uid))
            conflicts = {p for n in keys.values() if len(n) > 1 for p in n}
            for p, candidates in nums.items():
                if len(candidates) != 1 or p in conflicts:
                    coverage.add(Issue("ambiguous_pin_anchor", role, uid, p))
            role_pins.append((nums, conflicts))

        for number in sorted(set().union(*(nums for nums, _ in role_pins))):
            exact = []
            for role, inst, (nums, conflicts) in zip(ROLES, found, role_pins, strict=True):
                rows = nums.get(number, [])
                if not rows:
                    coverage.add(Issue("missing_physical_pin", role, uid, number))
                elif len(rows) == 1 and number not in conflicts:
                    exact.append((inst.key, rows[0]))
            if len(exact) == len(ROLES):
                matches.append(MatchedPin(uid, number, *exact))
    return Pairing(tuple(matches),tuple(sorted(coverage)),tuple(sorted(naming)))
