"""R09p：比较已提供的同工况跨域观测，不计算实板、预测 EMI 或签发放行。

上游负责真实铺铜、模型适用性和证据登记。读回、数值、风险筛查和台架实测
为互不替代的输入；合成资料只能支持合成比较。
"""
from dataclasses import asdict, dataclass
import re

from .project import digest
from .source_checks import Source


UNITS = {"loaded_voltage": "uV", "delay": "us", "eye_margin": "uV"}


def _names(*values):
    if any(type(v) is not str or not v or v != v.strip() for v in values):
        raise ValueError("需要规范化的非空标识")


def _hash(value):
    if type(value) is not str or not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("需要 SHA-256 摘要")


def _index(rows, cls, key):
    if type(rows) is not tuple or len(rows) > 4096 or any(type(r) is not cls for r in rows):
        raise ValueError("记录类型或长度不符")
    result = {key(r): r for r in rows}
    if len(rows) != len(result):
        raise ValueError("记录重复")
    return result


def _pairs(rows, types):
    d = _index(rows, tuple, lambda r: r[0])
    for name, value in d.values():
        _names(name)
        if type(value) not in types:
            raise ValueError("工况值类型不符")
    return tuple(sorted(d.values()))


def _proof(source, locator):
    _names(locator)
    if type(source) is not Source:
        raise ValueError("需原件引用、版本与摘要")


@dataclass(frozen=True)
class Scene:
    id: str
    mode: str
    conditions: tuple[tuple[str, str | bool | int], ...]
    loads_ua: tuple[tuple[str, int], ...]  # 同时加载的完整向量，不按端点独立拼极值。
    source: Source
    locator: str

    def __post_init__(self):
        _names(self.id, self.mode)
        _proof(self.source, self.locator)
        object.__setattr__(self, "conditions", _pairs(self.conditions, (str, bool, int)))
        loads = _pairs(self.loads_ua, (int,))
        if any(value < 0 for _, value in loads):
            raise ValueError("负载电流应为非负整数微安")
        object.__setattr__(self, "loads_ua", loads)

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Frame:
    project: str
    revision: str
    native_hash: str
    stack: str
    assembly: str
    origin: str
    fill_state: str
    fill_hash: str | None

    def __post_init__(self):
        _names(self.project, self.revision, self.stack, self.assembly)
        _hash(self.native_hash)
        if (self.origin not in ("synthetic", "actual")
                or self.fill_state not in ("filled", "outline", "unknown")
                or (self.fill_state == "filled") != (self.fill_hash is not None)):
            raise ValueError("需区分铺铜、仅边界和未知的原件覆盖")
        if self.fill_hash is not None:
            _hash(self.fill_hash)

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Proof:
    frame_hash: str
    scene_hash: str
    origin: str
    kind: str
    source: Source
    locator: str
    method_version: str
    complete: bool

    def __post_init__(self):
        _hash(self.frame_hash)
        _hash(self.scene_hash)
        _names(self.method_version)
        _proof(self.source, self.locator)
        if (self.origin not in ("synthetic", "actual") or type(self.complete) is not bool
                or self.kind not in ("numeric", "channel", "risk_screen", "measurement")):
            raise ValueError("证据须明确来源级别与覆盖")


@dataclass(frozen=True)
class Limit:
    id: str
    scene: str
    subject: str
    metric: str
    lower: int | None
    upper: int | None
    source: Source
    locator: str

    def __post_init__(self):
        _names(self.id, self.scene, self.subject)
        _proof(self.source, self.locator)
        bounds = [b for b in (self.lower, self.upper) if b is not None]
        if (self.metric not in UNITS or not bounds or any(type(b) is not int for b in bounds)
                or bounds != sorted(bounds)):
            raise ValueError("需声明已规范化的量纲与边界")

    @property
    def key(self):
        return self.scene, self.id

    def margin(self, value):
        margins = []
        if self.lower is not None:
            margins.append(value - self.lower)
        if self.upper is not None:
            margins.append(self.upper - value)
        return min(margins)


@dataclass(frozen=True)
class Channel:
    scene: str
    id: str
    endpoints: tuple[str, str]
    source: Source
    locator: str

    def __post_init__(self):
        _names(self.scene, self.id)
        _proof(self.source, self.locator)
        if type(self.endpoints) is not tuple or len(self.endpoints) != 2 or self.endpoints[0] == self.endpoints[1]:
            raise ValueError("要求两处不同的通道端点")
        _names(*self.endpoints)

    @property
    def key(self):
        return self.scene, self.id


@dataclass(frozen=True)
class Reading:
    site: tuple[str, str]  # (场景 ID, 数值限值 ID)
    subject: str
    value: int | None
    unit: str
    proof: Proof
    within_model: bool | None  # 仅数值模型声明；实测 None，不能冒充模型输出。

    def __post_init__(self):
        if type(self.site) is not tuple or len(self.site) != 2 or type(self.proof) is not Proof:
            raise ValueError("需绑定观测对象和来源")
        _names(*self.site, self.subject, self.unit)
        if ((self.value is not None and type(self.value) is not int)
                or (self.within_model is not None and type(self.within_model) is not bool)):
            raise ValueError("使用显式整数或未知")


@dataclass(frozen=True)
class Return:
    site: tuple[str, str]  # (场景 ID, 通道 ID)
    endpoints: tuple[str, str]
    topology: str
    reference: str
    paths: tuple[tuple[str, ...], ...]  # 已读回路径的对象序列。
    stubs: tuple[str, ...]
    reason: str
    proof: Proof

    def __post_init__(self):
        if (type(self.site) is not tuple or len(self.site) != 2 or type(self.endpoints) is not tuple
                or len(self.endpoints) != 2 or type(self.proof) is not Proof
                or self.topology not in ("CONNECTED", "DISCONNECTED", "UNKNOWN")
                or self.reference not in ("COVERED", "GAP", "UNKNOWN")):
            raise ValueError("回流和拓扑必须分别声明")
        _names(*self.site, *self.endpoints, self.reason)
        paths = _index(self.paths, tuple, lambda r: r)
        for row in paths:
            if len(row) < 2 or (row[0], row[-1]) != self.endpoints:
                raise ValueError("路径须从预期起点到终点")
            _names(*row)
        if self.endpoints[0] == self.endpoints[1] or (self.topology == "CONNECTED") != bool(paths):
            raise ValueError("路径与端点或连通状态不一致")
        if self.reference == "COVERED" and self.topology != "CONNECTED":
            raise ValueError("无通道不可宣告参考连续")
        object.__setattr__(self, "paths", tuple(sorted(paths)))
        stubs = _index(self.stubs, str, lambda s: s)
        _names(*stubs)
        object.__setattr__(self, "stubs", tuple(sorted(stubs)))


@dataclass(frozen=True)
class Risk:
    site: tuple[str, str]
    level: str
    rationale: str
    proof: Proof

    def __post_init__(self):
        if (type(self.site) is not tuple or len(self.site) != 2 or type(self.proof) is not Proof
                or self.level not in ("flagged", "none_observed", "unknown")):
            raise ValueError("EMI 筛查只接受风险状态")
        _names(*self.site, self.rationale)


@dataclass(frozen=True)
class View:
    frame: Frame
    numeric: tuple[Reading, ...]
    channels: tuple[Return, ...]
    risks: tuple[Risk, ...] = ()
    measurements: tuple[Reading, ...] = ()
    route_length_nm: int | None = None

    def __post_init__(self):
        if type(self.frame) is not Frame or (self.route_length_nm is not None and (
                type(self.route_length_nm) is not int or self.route_length_nm < 0)):
            raise ValueError("物理快照或软指标无效")


def _evidence(proof, frame, scene, expected, kind):
    if (proof.frame_hash, proof.scene_hash, proof.origin) != (frame.fingerprint, scene.fingerprint, frame.origin):
        return "binding_mismatch"
    if not proof.complete:
        return "incomplete_evidence"
    if proof.kind != kind:
        return "evidence_kind_mismatch"
    if kind != "measurement" and frame.fill_state != "filled":
        return "missing_filled_copper"
    if proof.source.reference == expected.reference or proof.source.sha256 == expected.sha256:
        return "not_independent"
    return ""


def _read(row, limit, frame, scene, *, measurement=False):
    if row is None:
        return None, "missing_observation"
    gap = _evidence(row.proof, frame, scene, limit.source, "measurement" if measurement else "numeric")
    if gap:
        return None, gap
    if (row.subject, row.unit) != (limit.subject, UNITS[limit.metric]):
        return None, "subject_or_unit_mismatch"
    if measurement:
        if row.proof.origin != "actual" or row.within_model is not None:
            return None, "physical_measurement_missing"
    elif row.within_model is not True:
        return None, "model_domain_unconfirmed"
    if row.value is None:
        return None, "value_unknown"
    return dict(value=row.value, unit=row.unit, margin=limit.margin(row.value), evidence=asdict(row.proof)), ""


def compare(before: View, after: View, *, scenes, limits, channels, complete: bool):
    """改版前后必须同工程、叠层、装配和联合工况；单版证据不能串用。

    数值或通道劣化单列阻断；缩短线长不改变门禁。EMI 与实测独立记录，
    不消除数值或拓扑缺口，也不据此作法规、生产或放行结论。
    """
    if type(complete) is not bool:
        raise ValueError("须定明必检清单的完备性")
    frames = before.frame, after.frame
    a, b = frames
    if ((a.project, a.stack, a.assembly, a.origin) != (b.project, b.stack, b.assembly, b.origin)
            or a.revision == b.revision):
        raise ValueError("不允许比较混工程、混过程域、同版本或异类来源")
    scenario = _index(scenes, Scene, lambda s: s.id)
    bounds = _index(limits, Limit, lambda r: r.key)
    needs = _index(channels, Channel, lambda r: r.key)
    if any(key[0] not in scenario for key in bounds.keys() | needs.keys()):
        raise ValueError("必检项引用了未声明工况")
    observations = [_index(v.numeric, Reading, lambda r: r.site) for v in (before, after)]
    routes = [_index(v.channels, Return, lambda r: r.site) for v in (before, after)]
    measurements = [_index(v.measurements, Reading, lambda r: r.site) for v in (before, after)]
    risks = [_index(v.risks, Risk, lambda r: r.site) for v in (before, after)]
    issues, numeric_rows, channel_rows, physical_rows, risk_rows = [], [], [], [], []
    groups = {}
    loaded = {scene: set() for scene in scenario}
    for limit in bounds.values():
        if limit.metric == "loaded_voltage":
            loaded[limit.scene].add(limit.subject)
    channel_scenes = {needed.scene for needed in needs.values()}

    def issue(code, key=None, side=None, *, failure=False):
        issues.append(dict(code=code, key=key, side=side, state="FAIL" if failure else "UNKNOWN"))

    if not complete or not scenario:
        issue("coverage_incomplete")
    if a.fill_hash is not None and a.fill_hash == b.fill_hash:
        issue("fill_not_refreshed")
    for s in sorted(scenario.values(), key=lambda s: s.id):
        if not loaded[s.id]:
            issue("loaded_endpoint_manifest_missing", s.id)
        if s.id not in channel_scenes:
            issue("channel_manifest_missing", s.id)
        for load in sorted(set(dict(s.loads_ua)) - loaded[s.id]):
            issue("loaded_endpoint_omitted", (s.id, load))
    for label, rows, intended in (("numeric", observations, bounds), ("channel", routes, needs),
                                  ("measurements", measurements, bounds), ("risk", risks, needs)):
        for i, table in enumerate(rows):
            if table.keys() - intended.keys():
                issue("unexpected_" + label + "_scope", side=i)

    for key, limit in sorted(bounds.items()):
        s = scenario[limit.scene]
        if limit.metric == "loaded_voltage" and limit.subject not in dict(s.loads_ua):
            issue("load_not_declared", key)
            continue
        pair, physical_pair = [], []
        for i, frame in enumerate(frames):
            row, gap = _read(observations[i].get(key), limit, frame, s)
            pair.append(row)
            if gap:
                issue(gap, key, i)
            physical_value, physical_gap = _read(measurements[i].get(key), limit, frame, s, measurement=True)
            if row is not None and physical_value is not None and (
                    observations[i][key].proof.source.sha256 == measurements[i][key].proof.source.sha256
                    or observations[i][key].proof.source.reference == measurements[i][key].proof.source.reference):
                physical_value, physical_gap = None, "measurement_not_independent"
            physical_pair.append(physical_value if physical_value is not None else dict(gap=physical_gap))
        prior, latest = pair
        delta = latest["margin"] - prior["margin"] if latest is not None and prior is not None else None
        row = dict(key=key, mode=s.mode, subject=limit.subject, metric=limit.metric,
                   expectation=dict(lower=limit.lower, upper=limit.upper, unit=UNITS[limit.metric],
                                    source=asdict(limit.source), locator=limit.locator),
                   before=prior, after=latest, delta_margin=delta)
        numeric_rows.append(row)
        measured_before, measured_after = physical_pair
        physical_rows.append(dict(key=key, before=measured_before, after=measured_after))
        if "margin" in measured_after and measured_after["margin"] < 0:
            issue("measured_limit", key, 1, failure=True)
        if ("margin" in measured_before and "margin" in measured_after
                and measured_after["margin"] < measured_before["margin"]):
            issue("measured_margin_regression", key, 1, failure=True)
        groups.setdefault((s.id, limit.metric), []).append(row)
        if latest is not None and latest["margin"] < 0:
            issue("numeric_limit", key, 1, failure=True)
        if delta is not None and delta < 0:
            issue("margin_regression", key, 1, failure=True)

    for key, needed in sorted(needs.items()):
        s = scenario[needed.scene]
        pair, screen = [], []
        for i, frame in enumerate(frames):
            route = routes[i].get(key)
            gap = (_evidence(route.proof, frame, s, needed.source, "channel") if route is not None else "missing_channel")
            if not gap and route.endpoints != needed.endpoints:
                gap = "endpoint_mismatch"
            item = asdict(route) if not gap else dict(topology="UNKNOWN", reference="UNKNOWN", gap=gap)
            pair.append(item)
            if gap:
                issue(gap, key, i)
            else:
                for field, failure in (("topology", "DISCONNECTED"), ("reference", "GAP")):
                    if item[field] == "UNKNOWN":
                        issue(field + "_unknown", key, i)
                    elif item[field] == failure and i == 1:
                        issue("channel_disconnected" if field == "topology" else "reference_gap",
                              key, i, failure=True)
            risk = risks[i].get(key)
            risk_gap = (_evidence(risk.proof, frame, s, needed.source, "risk_screen")
                        if risk is not None else "screen_not_available")
            screen.append(asdict(risk) if not risk_gap else dict(level="unknown", gap=risk_gap))
        channel_rows.append(dict(key=key, mode=s.mode, endpoints=needed.endpoints, before=pair[0], after=pair[1]))
        risk_rows.append(dict(key=key, before=screen[0], after=screen[1]))

    def worst(key, rows, side):
        if key[1] == "loaded_voltage" and {row["subject"] for row in rows} != set(dict(scenario[key[0]].loads_ua)):
            return None
        if not rows or any(row[side] is None for row in rows):
            return None
        row = min(rows, key=lambda r: (r[side]["margin"], r["key"]))
        return dict(subject=row["subject"], margin=row[side]["margin"], unit=row[side]["unit"])

    result = ("REJECT" if any(i["state"] == "FAIL" for i in issues) else "UNKNOWN" if issues
              else "SYNTHETIC_ONLY" if a.origin == "synthetic" else "REVIEWABLE")
    return dict(status=result, origin=a.origin, before=asdict(a), after=asdict(b),
                scenes=tuple(asdict(scenario[k]) for k in sorted(scenario)),
                numeric=tuple(numeric_rows), channels=tuple(channel_rows),
                worst=tuple(dict(scene=k[0], metric=k[1], before=worst(k, rows, "before"),
                                 after=worst(k, rows, "after")) for k, rows in sorted(groups.items())),
                risk_screen=tuple(risk_rows), measurements=tuple(physical_rows),
                emi_compliance="UNKNOWN", hardware_verdict="UNKNOWN", release_authorized=False,
                route_length_nm=(before.route_length_nm, after.route_length_nm), issues=tuple(issues))
