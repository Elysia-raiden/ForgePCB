"""逐父版、失败封闭的器件身份账本，输入限已规范化的只读事实。

用法：History.bootstrap(独立核实的根版)；revision.parent 必须指向当前 Head，
再调用 history.advance(revision, trusted_migrations=...)。成功返回新账本，失败
返回原账本和诊断。dumps/loads 不接触文件；冷重载须另行提供已信任的当前 Head，
不能从待验证的 JSON 自取锚点。本模块不验证 EDA 来源、签发锁或授予写权限。
"""
from collections import defaultdict
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from types import MappingProxyType

from .identity import (Component, Pin, Snapshot, _describe, _identifier, _index,
                       _key, _report, _signature)


_FORMAT = 1
_DIGEST = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class Head:
    """账本检查点；摘要覆盖当前记录、其证据和逐级父版摘要。"""

    project_id: str
    version: str
    generation: int
    digest: str


@dataclass(frozen=True)
class Revision:
    """父版与代次来自源观察，不可在缺版时改填账本当前值。根版代次为 1。"""

    version: str
    generation: int
    parent: Head | None
    snapshot: Snapshot

    def fingerprint(self) -> str:
        """候选事实摘要，不是账本检查点、授权或来源真实性证明。"""
        row, _, issues = _observation(self)
        if issues:
            raise ValueError("无法为不完整或歧义的观察绑定迁移证据")
        return _hash("observation", row)


@dataclass(frozen=True)
class Migration:
    """调用方独立核实的相邻版身份映射，仅作用于指定工程、观察摘要和层次实例。

    before_id 是当前父版活跃的原生 ID。confirmed_aliases 仅核实本条证据明确
    涵盖且出现在候选中的别名。source 是可审查出处，不会使候选自报的关系可信。
    """

    parent: Head
    target_fingerprint: str
    instance: tuple[str, ...]
    before_id: str
    after_id: str
    source: str
    confirmed_aliases: tuple[str, ...] = ()


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _hash(domain, value):
    return sha256(_encode([domain, _FORMAT, value]).encode("ascii")).hexdigest()


def _digest(value):
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise ValueError("需要明确的 SHA-256 摘要")


def _generation(value):
    if type(value) is not int or value < 1:
        raise ValueError("版次必须是自 1 起的整数代次")


def _head(value):
    if type(value) is not Head:
        raise ValueError("需要独立的完整账本检查点")
    _identifier(value.project_id)
    _identifier(value.version)
    _generation(value.generation)
    _digest(value.digest)


def _observation(revision):
    if type(revision) is not Revision or type(revision.snapshot) is not Snapshot:
        raise ValueError("需要规范化快照和明确的版本")
    _identifier(revision.version)
    _generation(revision.generation)
    if revision.parent is not None:
        _head(revision.parent)
    s = revision.snapshot
    if (type(s.pages) is not dict or type(s.nets) is not dict
            or type(s.components) is not tuple
            or any(type(p) is not Component or type(p.pins) is not dict for p in s.components)):
        raise ValueError("快照结构不规范")
    issues = []
    parts, _ = _index(s, "after", issues)
    row = dict(version=revision.version, generation=revision.generation,
               parent=asdict(revision.parent) if revision.parent else None,
               snapshot=dict(project_id=s.project_id, pages=dict(s.pages), nets=dict(s.nets),
                             components=[]))
    for key, p in sorted(parts.items()):
        row["snapshot"]["components"].append(_key(key) | dict(
            page_id=p.page_id, ref=p.ref, package=p.package, aliases=sorted(p.aliases),
            pins={number: asdict(pin) for number, pin in p.pins.items()}))
        if not p.pins or any(pin.state == "unresolved" for pin in p.pins.values()):
            issues.append(_key(key) | dict(side="after", basis="unresolved_endpoints"))
    return row, parts, issues


def _migration_record(proof):
    if type(proof) is not Migration or type(proof.instance) is not tuple \
            or type(proof.confirmed_aliases) is not tuple:
        raise ValueError("迁移证据格式不规范")
    _head(proof.parent)
    _digest(proof.target_fingerprint)
    for value in (*proof.instance, proof.before_id, proof.after_id, proof.source,
                  *proof.confirmed_aliases):
        _identifier(value)
    if len(set(proof.confirmed_aliases)) != len(proof.confirmed_aliases):
        raise ValueError("迁移证据包含重复别名")
    return asdict(proof) | dict(confirmed_aliases=sorted(proof.confirmed_aliases))


def _migration_edge(proof):
    return dict(before_id=proof.before_id, after_id=proof.after_id, source=proof.source,
                confirmed_aliases=sorted(proof.confirmed_aliases))


def _migration_conflicts(groups, side, diagnostics):
    """输出冲突的整组边，包括重复证据；绝不按先后顺序消解。"""
    for key, proofs in sorted(groups.items()):
        if len(proofs) < 2:
            continue
        opposite = {m.after_id if side == "before" else m.before_id for m in proofs}
        # 同一对 ID 的重复证据已在父版那侧报告。
        if side == "after" and len(opposite) == 1:
            continue
        conflict = ("duplicate_edge" if len(opposite) == 1 else
                    "one_to_many" if side == "before" else "many_to_one")
        edges = sorted((_migration_edge(m) for m in proofs),
                       key=lambda e: (e["before_id"], e["after_id"], e["source"],
                                      e["confirmed_aliases"]))
        diagnostics.append(_key(key) | dict(side=side, basis="conflicting_migrations",
                                           conflict=conflict, candidates=sorted(opposite), edges=edges))


def _fields(value, *keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError("账本字段与格式不符")
    return value


def _list(value):
    if type(value) is not list:
        raise ValueError("账本数组与格式不符")
    return value


def _parse_head(value):
    h = Head(**_fields(value, "project_id", "version", "generation", "digest"))
    _head(h)
    return h


def _parse_observation(value):
    row = _fields(value, "version", "generation", "parent", "snapshot")
    s = _fields(row["snapshot"], "project_id", "pages", "nets", "components")
    parts = []
    for part in _list(s["components"]):
        p = _fields(part, "instance", "native_id", "page_id", "ref", "package", "pins", "aliases")
        if type(p["pins"]) is not dict:
            raise ValueError("账本缺少规范引脚")
        pins = {k: Pin(**_fields(v, "net_id", "state")) for k, v in p["pins"].items()}
        parts.append(Component(tuple(_list(p["instance"])), p["native_id"], p["page_id"],
                               p["ref"], p["package"], pins, tuple(_list(p["aliases"]))))
    parent = None if row["parent"] is None else _parse_head(row["parent"])
    return Revision(row["version"], row["generation"], parent,
                    Snapshot(s["project_id"], s["pages"], s["nets"], tuple(parts)))


def _parse_migration(value):
    m = _fields(value, "parent", "target_fingerprint", "instance", "before_id",
                "after_id", "source", "confirmed_aliases")
    return Migration(_parse_head(m["parent"]), m["target_fingerprint"],
                     tuple(_list(m["instance"])), m["before_id"], m["after_id"], m["source"],
                     tuple(_list(m["confirmed_aliases"])))


def _unique_json(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("账本包含重复 JSON 字段")
        result[k] = v
    return result


@dataclass(frozen=True, init=False, eq=False)
class History:
    """单工程的不可变线性账本，只能通过可信根版或独立检查点构造。"""

    head: Head
    _records: tuple[str, ...]
    _versions: frozenset
    _active: MappingProxyType
    _owners: MappingProxyType
    _native_ever: frozenset

    def __init__(self):
        raise TypeError("请使用 History.bootstrap 或 History.loads")

    @classmethod
    def _append(cls, prior, row, parts, active, migrations):
        record = dict(observation=row, migrations=migrations)
        project = row["snapshot"]["project_id"]
        state = object.__new__(cls)
        object.__setattr__(state, "head", Head(project, row["version"], row["generation"],
                                               _hash("history", record)))
        object.__setattr__(state, "_records", (prior._records if prior else ()) + (_encode(record),))
        object.__setattr__(state, "_versions", (prior._versions if prior else frozenset()) | {row["version"]})
        object.__setattr__(state, "_active", MappingProxyType(dict(active)))
        owners = dict(prior._owners) if prior else {}
        for (path, native_id), part in parts.items():
            stable_id = active[path, native_id]
            for name in (native_id, *part.aliases):
                key = path, name
                owners[key] = owners.get(key, frozenset()) | {stable_id}
        object.__setattr__(state, "_owners", MappingProxyType(owners))
        object.__setattr__(state, "_native_ever", (prior._native_ever if prior else frozenset()) | frozenset(parts))
        return state

    @classmethod
    def bootstrap(cls, revision: Revision) -> "History":
        """显式信任独立核实的首版原生 ID 和别名；拒绝歧义及未知引脚。"""
        row, parts, issues = _observation(revision)
        if revision.parent is not None or revision.generation != 1 or issues:
            raise ValueError("根版必须完整、无歧义、没有父版且代次为 1")
        active = {key: _hash("identity", [revision.snapshot.project_id, revision.version, *key])
                  for key in parts}
        return cls._append(None, row, parts, active, [])

    def bindings(self, expected: Head):
        """只在独立指定的当前版解析身份，不能用旧版的裸原生 ID 读取当前绑定。"""
        _head(expected)
        if expected != self.head:
            raise ValueError("检查点不是当前父版")
        return [_key(key) | dict(persistent_id=stable_id) for key, stable_id in sorted(self._active.items())]

    def advance(self, revision: Revision, *, trusted_migrations: tuple[Migration, ...] = ()):
        """验证并推进一步，返回 (账本, 报告)。逻辑 FAIL 仍可记录可信身份变更。

        重复、矛盾、越版及未知事实不推进。封装与完整端点始终只是候选。
        仅匹配可信原生 ID、父版仍持有的已记录别名或单步独立证据。不推断新增/
        删除器件、实例路径重命名或跨实例移动。不操作原生文件、锁或授权。
        """
        row, _, issues = _observation(revision)
        report = _report(self.head.project_id)
        report.update(parent=asdict(self.head), candidate_version=revision.version,
                      candidate_generation=revision.generation, candidates=[], blockers=[],
                      added_pages=[], removed_pages=[], recorded=False, write_authorized=False)

        def hold(reason):
            report["blockers"].append(reason)
            return self, report

        if revision.snapshot.project_id != self.head.project_id:
            return hold("project_mismatch")
        if revision.parent != self.head or revision.generation != self.head.generation + 1:
            return hold("current_parent_required")
        if revision.version in self._versions:
            return hold("version_already_recorded")
        if issues:
            report["ambiguities"].extend(issues)
            return hold("incomplete_or_duplicate_facts")

        prior = _parse_observation(json.loads(self._records[-1])["observation"])
        candidate = _parse_observation(row)
        a, _ = _index(prior.snapshot, "before", [])
        b, _ = _index(candidate.snapshot, "after", [])
        stable_keys = {stable_id: key for key, stable_id in self._active.items()}
        matches, reverse, trusted, claims = {}, {}, {}, {}
        diagnostics = report["ambiguities"]

        if type(trusted_migrations) is not tuple:
            raise ValueError("可信迁移证据必须是元组")
        fingerprint = _hash("observation", row)
        proofs = [(_migration_record(m), m) for m in trusted_migrations]
        records = []
        by_before, by_after = defaultdict(list), defaultdict(list)
        for record, m in sorted(proofs, key=lambda x: _encode(x[0])):
            records.append(record)
            left, right = (m.instance, m.before_id), (m.instance, m.after_id)
            if (m.parent != self.head or m.target_fingerprint != fingerprint
                    or left not in a or right not in b or not set(m.confirmed_aliases) <= set(b[right].aliases)):
                diagnostics.append(_key(right) | dict(basis="migration_scope") | _migration_edge(m))
            else:
                by_before[left].append(m)
                by_after[right].append(m)

        _migration_conflicts(by_before, "before", diagnostics)
        _migration_conflicts(by_after, "after", diagnostics)
        if diagnostics:
            return hold("ambiguous_identity")

        for left, (m,) in sorted(by_before.items()):
            right = (m.instance, m.after_id)
            matches[left], reverse[right] = (right, "trusted_migration"), left
            trusted[left] = m

        for right in sorted(b.keys() - reverse.keys()):
            if right in a:
                # 精确当前父版已确认的唯一活跃归属可以连续使用；历史占用
                # 不能覆盖它，也不允许将这条连续性扩展到休眠 ID。
                left, basis = right, "native_id"
            else:
                owners = self._owners.get(right, frozenset())
                if not owners:
                    continue
                if right in self._native_ever or len(owners) != 1:
                    diagnostics.append(_key(right) | dict(basis="historical_native_reuse",
                                                         owners=sorted(owners)))
                    continue
                left = stable_keys[next(iter(owners))]
                if right[1] not in a[left].aliases:
                    continue
                basis = "recorded_alias"
                claims[left] = [right[1]]
            if left in matches:
                diagnostics.append(_key(right) | dict(basis="contradictory_claim",
                                                     before_id=left[1]))
            else:
                matches[left], reverse[right] = (right, basis), left

        for left, (right, _) in sorted(matches.items()):
            stable_id = self._active[left]
            proof = trusted.get(left)
            for alias in sorted(b[right].aliases):
                owners = self._owners.get((right[0], alias), frozenset())
                previously_bound = alias == left[1] or alias in a[left].aliases
                attested = proof is not None and alias in proof.confirmed_aliases
                if owners - {stable_id} or not (previously_bound or attested):
                    diagnostics.append(_key(right) | dict(basis="unproved_or_conflicting_alias",
                                                         claim=alias, owners=sorted(owners)))

        left, right = a.keys() - matches.keys(), b.keys() - reverse.keys()
        report["unmatched_before"] = [_key(k) for k in sorted(left)]
        report["unmatched_after"] = [_key(k) for k in sorted(right)]
        signatures = defaultdict(list)
        for k in sorted(right):
            if (signature := _signature(b[k])) is not None:
                signatures[signature].append(k)
        by_candidate = defaultdict(list)
        options = {}
        for k in sorted(left):
            if candidates := signatures.get(_signature(a[k])):
                options[k] = candidates
                for c in candidates:
                    by_candidate[c].append(k)
        for k, candidates in options.items():
            after_ids = [candidate[1] for candidate in candidates]
            unique = len(candidates) == 1 and len(by_candidate[candidates[0]]) == 1
            report["candidates"].append(_key(k) | dict(
                basis="package_endpoints", after_ids=after_ids, unique=unique))
            if len(candidates) > 1:
                diagnostics.append(_key(k) | dict(side="before", basis="package_endpoints",
                                                  candidates=after_ids))
        for k, candidates in sorted(by_candidate.items()):
            if len(candidates) > 1:
                diagnostics.append(_key(k) | dict(side="after", basis="package_endpoints",
                                                  candidates=[c[1] for c in candidates]))
        if diagnostics:
            return hold("ambiguous_identity")
        if left or right:
            return hold("identity_anchor_required")

        _describe(prior.snapshot, candidate.snapshot, a, b, left, right, matches, report)
        report["added_pages"] = sorted(candidate.snapshot.pages.keys() - prior.snapshot.pages.keys())
        report["removed_pages"] = sorted(prior.snapshot.pages.keys() - candidate.snapshot.pages.keys())
        active = {}
        for mapping, (left, (right, _)) in zip(report["mappings"], sorted(matches.items())):
            active[right] = mapping["persistent_id"] = self._active[left]
            if left in trusted:
                mapping["source"] = trusted[left].source
                mapping["target_fingerprint"] = fingerprint
            elif left in claims:
                mapping["claims"] = claims[left]
        for field in ("name_changes", "page_changes", "endpoint_changes", "package_changes"):
            for change in report[field]:
                if "native_id" in change:
                    key = tuple(change["instance"]), change["native_id"]
                    change["persistent_id"] = self._active[key]
        state = self._append(self, row, b, active, records)
        report.update(recorded=True, head=asdict(state.head))
        return state, report

    def dumps(self) -> str:
        """导出封闭格式的账本数据；另从可信渠道保存 head 作为检查点。"""
        return '{"format":%d,"records":[%s]}' % (_FORMAT, ",".join(self._records))

    @classmethod
    def loads(cls, payload: str, *, expected: Head) -> "History":
        """严格验证格式和所有父版并重放，拒绝重排、缺版、歧义或错误检查点。"""
        _head(expected)
        if type(payload) is not str:
            raise ValueError("账本必须是 JSON 文本")
        row = _fields(json.loads(payload, object_pairs_hook=_unique_json), "format", "records")
        if type(row["format"]) is not int or row["format"] != _FORMAT:
            raise ValueError("不支持的账本格式版本")
        records = _list(row["records"])
        if len(records) != expected.generation:
            raise ValueError("账本代次与检查点不符")
        state = None
        for raw in records:
            record = _fields(raw, "observation", "migrations")
            revision = _parse_observation(record["observation"])
            if revision.snapshot.project_id != expected.project_id:
                raise ValueError("账本工程与检查点不符")
            proofs = tuple(_parse_migration(m) for m in _list(record["migrations"]))
            if state is None:
                if proofs:
                    raise ValueError("根版不得含迁移证据")
                state = cls.bootstrap(revision)
            else:
                state, diff = state.advance(revision, trusted_migrations=proofs)
                if not diff["recorded"]:
                    raise ValueError("账本历史不完整或存在未决身份")
        if state.head != expected:
            raise ValueError("账本头与独立检查点不符")
        return state
