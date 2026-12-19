"""R04a：把已核实的规范化输入投影到事件域，不监视文件或执行事务。

调用方向 record_commit 明确交付已提交的完整前后版与源序号，不从日志头猜测
父版或补齐断号。逻辑域采用独立稳定的电路/器件 ID；原生域采用身份账本的
持久绑定。两种 ID 不自动互认。本入口只覆盖单图签、单叠层的合成软件工程。
"""
from dataclasses import asdict, dataclass, replace
import json

from .circuit_evidence import Case, Circuit, Model, Part, logical_facts
from .event_native import PhysicalReadback
from .events import EngineeringEvent, EventLog, Fact, Snapshot
from .identity_history import Head, History
from .project import canonical, digest
from .source_checks import PinTable
from .stackup import Stackup


def _rows(rows, cls):
    if type(rows) is not tuple or any(type(row) is not cls for row in rows):
        raise ValueError(f"需要规范化的 {cls.__name__} 元组")


def _stack_inputs_present(stack):
    # 仅读取依赖是否已声明；层序、工艺和适用域仍由 stackup 检查。
    scope, mask = stack.scope, stack.mask
    copper = {layer.layer_id for layer in stack.layers if layer.kind == "copper"}
    core = [layer for layer in stack.layers if layer.kind == "dielectric"]
    if not scope.reference_layers or not core or mask is None:
        return False
    if mask.present and None in (mask.thickness_nm, mask.er_ppm, mask.material):
        return False
    return ({scope.signal_layer, *scope.reference_layers} <= copper
            and all(layer.er_ppm is not None for layer in core))


@dataclass(frozen=True)
class LogicalDesign:
    """逻辑提取物。此适配器约定每个模型对应一张库脚表，scope 为稳定模型 ID。

    电路、场景与模型保持原 logical_facts 契约。脚表供封装核对使用，不是
    理想仿真输入；叠层供通道核对使用；图签只影响出图。这里不执行任何核对。
    """
    project_id: str
    revision: str
    title: str
    circuits: tuple[Circuit, ...]
    models: tuple[Model, ...]
    cases: tuple[Case, ...]
    libraries: tuple[PinTable, ...]
    stackup: Stackup
    configuration: str | None = None

    def snapshot(self):
        _rows(self.circuits, Circuit)
        _rows(self.models, Model)
        _rows(self.cases, Case)
        _rows(self.libraries, PinTable)
        for circuit in self.circuits:
            _rows(circuit.parts, Part)
        if type(self.title) is not str or not self.circuits or type(self.stackup) is not Stackup:
            raise ValueError("需要图签、电路和叠层")
        scope = self.stackup.scope
        if (scope.project_id, scope.revision) != (self.project_id, self.revision):
            raise ValueError("叠层不属于本工程本版")

        # 缺模型时 logical_facts 用占位值表达；不能当作已知的叶节点复用。
        pending = {"model/" + m.id for m in self.models if m.state != "reviewed"}
        rows = [replace(f, depends_on=None) if f.value_ref == "missing" or f.object_id in pending else f
                for f in logical_facts(self.circuits, self.models, self.cases)]
        rows += [Fact("library/" + p.scope, p.fingerprint, () if p.complete else None)
                 for p in self.libraries]
        drawing = []
        for circuit in self.circuits:
            if not circuit.complete or not circuit.parts:
                raise ValueError("缺少完整电路提取物")
            for part in circuit.parts:
                key = circuit.id + "/" + part.id
                # 脚序和图面均不依赖仿真模型版本，避免经 part 扩大失效范围。
                drawing.append((key, part.value, part.unit, part.pins))
                rows.append(Fact("package/" + key, digest([part.model, part.pins]),
                                 ("library/" + part.model,)))

        # 修订号已由快照绑定，不把上层版本号变动当成材料或工艺改变。
        stack = asdict(self.stackup)
        del stack["scope"]["revision"]
        rows.extend((Fact("title", digest(self.title), ()),
                     Fact("drawing", digest(sorted(drawing)), ("title",)),
                     Fact("stackup", digest(stack), () if _stack_inputs_present(self.stackup) else None),
                     Fact("channel/" + scope.object_id, "channel:1", ("stackup",))))
        if self.configuration is not None:
            if type(self.configuration) is not str:
                raise ValueError("配置须为规范 JSON 对象文本")
            configuration = json.loads(self.configuration)
            if type(configuration) is not dict or canonical(configuration) != self.configuration:
                raise ValueError("配置须为规范 JSON 对象文本")
            json.dumps(configuration, allow_nan=False)
            rows.append(Fact("configuration", digest(configuration), ()))
        return Snapshot(self.project_id, self.revision, "logical", tuple(rows))


@dataclass(frozen=True)
class NativeReadback:
    """使用独立身份头及物理捕获锚点；单有身份账本或普通保存记录不能提交。"""
    history: History
    expected: Head
    physical: PhysicalReadback
    expected_physical_sha256: str

    def observation(self):
        if type(self.history) is not History or type(self.expected) is not Head:
            raise ValueError("需要身份账本及独立检查点")
        doc = json.loads(self.history.dumps())
        if doc["format"] != 1:
            raise ValueError("未知身份账本格式")
        return doc["records"][-1]["observation"]

    def snapshot(self):
        observation = self.observation()
        if (type(self.physical) is not PhysicalReadback or self.physical.identity != self.expected
                or (observation["parent"] is None) != (self.physical.parent_sha256 is None)):
            raise ValueError("原生物理读回必须绑定同一工程、修订、身份头与父版")
        data = observation["snapshot"]
        ids = {(tuple(b["instance"]), b["native_id"]): b["persistent_id"]
               for b in self.history.bindings(self.expected)}
        rows = [Fact("identity-head", self.expected.digest, ()),
                Fact("physical-readback", self.expected_physical_sha256, ())]
        components = {}
        rows += [Fact("page/" + k, digest(v), ()) for k, v in data["pages"].items()]
        rows += [Fact("net/" + k, digest(v), ()) for k, v in data["nets"].items()]
        for c in data["components"]:
            stable = ids[tuple(c["instance"]), c["native_id"]]
            components[stable] = c["pins"]
            nets = {"net/" + pin["net_id"] for pin in c["pins"].values()
                    if pin["net_id"] is not None}
            component = "component/" + stable
            rows.append(Fact(component, digest([c["package"], c["pins"]]), tuple(nets)))
            rows.append(Fact("symbol/" + stable, digest([c["ref"], c["native_id"], c["aliases"]]),
                             (component, "page/" + c["page_id"])))
        rows += self.physical.facts(components=components, nets=data["nets"],
                                    expected_sha256=self.expected_physical_sha256)
        return Snapshot(self.expected.project_id, self.expected.version, "native", tuple(rows))


def record_commit(log: EventLog, before, after, *, kind, operation_id, cause_id,
                  sequence, parent_event_id, whitelist=()):
    """返回 (事件, 影响)；重复投递的影响为 None。白名单仅作偏差报告，不授予写权。

    kind 来自上游的提交/独立读回确认，普通 save、计划和文件通知均非事件。
    调用方负责认证来源及提交状态；本层只核验事实、身份、顺序与父链。
    原生事件的 identity-head 和 physical-readback 是审计绑定，非工程变更本身；
    真实变化发生后，两者仍保留在事件前后引用中供逐版核对。
    """
    if type(before) is not type(after):
        raise ValueError("不得跨域提交")
    kinds = {LogicalDesign: "logic_committed", NativeReadback: "native_readback"}
    if type(kind) is not str or kinds.get(type(after)) != kind:
        raise ValueError("需明确的逻辑提交或已确认原生读回")
    old, new = before.snapshot(), after.snapshot()
    if kind == "native_readback":
        if after.observation()["parent"] != asdict(before.expected):
            raise ValueError("原生读回非相邻身份版")
        if after.physical.parent_sha256 != before.expected_physical_sha256:
            raise ValueError("原生读回非相邻物理捕获版")
        audit = ("identity-head", "physical-readback")
        if tuple(f for f in old.facts if f.object_id not in audit) == tuple(
                f for f in new.facts if f.object_id not in audit):
            raise ValueError("仅账本或读回版本推进不是工程变化")
    event_id = digest(["commit:1", kind, operation_id, cause_id, sequence, parent_event_id,
                       old.fingerprint, new.fingerprint])
    event = EngineeringEvent(event_id, operation_id, sequence, cause_id, old, new, parent_event_id)
    return event, log.append(event, whitelist=whitelist)
