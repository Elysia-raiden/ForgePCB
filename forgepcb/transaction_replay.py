"""事务重放。只有 record_commit 能改变工程头；计划、未确认副本及任务更替均不产事件。"""
from dataclasses import replace

from .event_inputs import LogicalDesign, NativeReadback, record_commit
from .events import EventLog, impact
from .project import canonical, digest
from .transaction_inputs import Approval, TaskPackage, decode, encode, input_digest, parse, review_text


def image(origin, copy_id, value):
    return canonical(dict(format="forgepcb.isolated/1", origin=origin, copy_id=copy_id,
                          native=encode(value)))


def _configuration_operation(payload):
    fields = ("pin", "operation_id", "actor", "preview_digest")
    if (set(payload) != {*fields, "draft"} or type(payload["draft"]) is not dict
            or any(type(payload[key]) is not str or not payload[key].strip() for key in fields)):
        raise ValueError("配置确认需草稿、父版、操作 ID、操作者和预览摘要")
    return payload["operation_id"]


class Replay:
    def __init__(self, origin, root):
        if root["format"] not in ("forgepcb.workspace/2", "forgepcb.workspace/3") or root["origin"] != origin:
            raise ValueError("工程身份或格式错误")
        self.origin = origin
        self.inputs = {}
        self.files = {}
        if root["logical"] is not None:
            self.inputs["logical"] = decode(LogicalDesign, root["logical"])
            if self.inputs["logical"].configuration is not None:
                raise ValueError("初始配置只能通过确认事务产生")
        if root["native"] is not None:
            value = decode(NativeReadback, root["native"])
            if value.expected.generation != 1:
                raise ValueError("不可跳过前版历史认领原生工程")
            self.inputs["native"] = value
            self.files["base"] = image(origin, "base", value)
        self.log = EventLog(*(v.snapshot() for v in self.inputs.values()))
        self.active = None
        self.ready = False
        self.operations = {}
        self.commit_results = {}
        self.configuration_confirmation = None
        self.outcomes = {}
        self.versions = []
        self.pin = None
        task = decode(TaskPackage, root["task"])
        self.first_checks = None
        if root["format"] == "forgepcb.workspace/3":
            from .configuration_transition import FirstChecks
            if set(self.inputs) != {"logical"} or "first_checks" not in root:
                raise ValueError("新格式需要明确的首次逻辑配置合同")
            self.first_checks = decode(FirstChecks, root["first_checks"])
            self.first_checks.validate(task, self.inputs["logical"])
        if task.generation != 1:
            raise ValueError("缺少任务前版历史")
        self._version(task, None)

    def _version(self, task, event):
        task.check(self.inputs)
        if self.versions and task.generation != self.task.generation + 1:
            raise ValueError("任务代次必须连续推进")
        self.task = task
        self.versions.append(dict(task=task, inputs=self.inputs.copy(), parent_pin=self.pin,
                                  event=event, checkpoint=self.log.checkpoint))

    def _prepare(self, payload, domain):
        approval = decode(Approval, payload["approval"])
        if (self.active or self.task.blockers or approval.pin != self.pin
                or approval.operation_id in self.operations):
            raise ValueError("单写占用、任务阻塞、父版过期或操作重复")
        if (domain not in self.inputs or approval.requirement_id not in dict(self.task.requirements)
                or approval.evidence not in dict(self.task.sources)):
            raise ValueError("缺少域、需求或决策依据")
        before = self.inputs[domain]
        after = decode(type(before), payload["target"])
        if domain == "logical" and after.configuration != before.configuration:
            raise ValueError("工程配置必须使用独立的配置确认入口")
        if input_digest(after) != approval.target:
            raise ValueError("改版与批准内容不一致")
        self.task.check(self.inputs | {domain: after})
        allowed = approval.whitelist
        if any((domain, key) not in self.task.rules for key in allowed):
            raise ValueError("白名单超出改版规则")
        decision = review_text(self.task, before, after, operation_id=approval.operation_id,
                               requirement_id=approval.requirement_id, rationale=approval.rationale,
                               whitelist=allowed)
        if dict(self.task.sources)[approval.evidence] != decision:
            raise ValueError("决策原件不覆盖本代任务、范围和完整前后版")
        if domain == "native":
            allowed += ("identity-head", "physical-readback")
        delta = impact(self.log.head(domain), after.snapshot(), whitelist=allowed)
        if delta.outside_whitelist or any(d == domain and k in delta.observe_ids
                                          for d, k, _ in self.task.locks):
            raise ValueError("超白名单或涉及锁定对象")
        self.operations[approval.operation_id] = approval
        return after, approval, allowed

    def _record(self, log, after, operation_id, cause_id, allowed):
        domain = after.snapshot().snapshot_kind
        return record_commit(log, self.inputs[domain], after,
                             kind="native_readback" if domain == "native" else "logic_committed",
                             operation_id=operation_id, cause_id=cause_id,
                             sequence=len(log.events) + 1,
                             parent_event_id=log.events[-1].event_id if log.events else None,
                             whitelist=allowed)

    def _commit(self, after, operation_id, cause_id, allowed):
        event, delta = self._record(self.log, after, operation_id, cause_id, allowed)
        self.inputs[event.after.snapshot_kind] = after
        self._version(replace(self.task, generation=self.task.generation + 1), event)
        self.outcomes[operation_id] = "COMMITTED"
        return dict(state="COMMITTED", event=event.record(), impact=encode(delta))

    def _commit_approved(self, after, approval, allowed):
        return self._commit(after, approval.operation_id, digest(encode(approval)), allowed)

    def _confirm_configuration(self, payload, op):
        allowed = ("configuration",)
        if self.active or self.task.blockers or payload["pin"] != self.pin or op in self.operations:
            raise ValueError("单写占用、任务阻塞、父版过期或操作重复")
        before = self.inputs.get("logical")
        if before is None or ("logical", "configuration") not in self.task.rules:
            raise ValueError("当前工程没有配置改版权限")

        # 在排他事务内和冷读重放中，均用可信父版重新评估；不接受调用方提交的目标或差异。
        from .configuration_workflow import evaluate

        result = evaluate(self.task, before, payload["draft"])
        if (result.get("status") != "READY" or result.get("preview_digest") != payload["preview_digest"]
                or type(result.get("configuration")) is not dict):
            raise ValueError("配置预览未就绪或摘要与当前父版不符")
        configuration = canonical(result["configuration"])
        if configuration == before.configuration:
            raise ValueError("配置没有实际变化")
        confirmation = {key: payload[key] for key in ("operation_id", "actor", "pin", "preview_digest")}
        confirmation["preview"] = result
        cause_id = digest(confirmation)
        revision = digest(["forgepcb.configuration/1", before.revision, cause_id])
        stackup = replace(before.stackup, scope=replace(before.stackup.scope, revision=revision))
        after = replace(before, revision=revision, stackup=stackup, configuration=configuration)
        self.task.check(self.inputs | {"logical": after})
        delta = impact(self.log.head("logical"), after.snapshot(), whitelist=allowed)
        if delta.changed_ids != allowed or any(d == "logical" and key in delta.observe_ids
                                              for d, key, _ in self.task.locks):
            raise ValueError("配置确认超白名单或涉及锁定对象")

        if self.first_checks is not None:
            from .configuration_transition import first_check_blocker
            blocker = first_check_blocker(self.task, before, result["configuration"], self.first_checks,
                                          after=after)
            if blocker is not None:
                raise ValueError("首次配置检查未满足：" + blocker["code"])
        committed = self._commit(after, op, cause_id, allowed)
        previous_configuration = parse(before.configuration) if before.configuration is not None else None
        committed = parse(canonical(committed | dict(configuration=result["configuration"],
                                                      previous_configuration=previous_configuration,
                                                      confirmation=confirmation)))
        self.operations[op] = committed["confirmation"]
        self.configuration_confirmation = committed
        return committed

    def _observe(self, payload):
        op = payload["operation_id"]
        if self.active is None or self.active["approval"].operation_id != op:
            raise ValueError("无对应在途操作")
        active = self.active
        key = active["copy_id"]
        text = payload["copy"]
        # 对完整规范字节（含工程、隔离身份和全量版本）进行独立比较；不能只比版号。
        parent = image(self.origin, key, self.inputs["native"])
        target = image(self.origin, key, active["target"])
        # 未持久登记写者已就绪前，调用方绝不能写目标；未生成副本可由磁盘证实。
        missing_before_arm = not active["armed"] and payload["absent"] is True and text is None
        if not missing_before_arm and text not in ((parent, target) if active["armed"] else (parent,)):
            return dict(state="READBACK_REQUIRED")
        if payload["parents"] != self.files or active["generation"] != self.task.generation:
            state = "STALE"
        elif missing_before_arm or text == parent:
            state = "NOT_APPLIED"
        else:
            observed = decode(NativeReadback, parse(text)["native"])
            result = self._commit_approved(observed, active["approval"], active["allowed"])
            self.files[key] = text
            self.active = None
            return result
        self.active = None
        self.outcomes[op] = state
        return dict(state=state)

    def _operation(self, action, payload):
        return (_configuration_operation(payload) if action == "configuration"
                else decode(Approval, payload["approval"]).operation_id)

    def duplicate_commit(self, action, payload):
        op = self._operation(action, payload)
        if op in self.commit_results:
            prior_action, request, result = self.commit_results[op]
            if action != prior_action or canonical(payload) != request:
                raise ValueError("同操作 ID 的逻辑请求载荷不一致")
            return result
        if op in self.operations:
            raise ValueError("操作 ID 已用于原生事务")
        return None

    def apply(self, action, payload):
        if action == "initialize":
            if self.ready or payload["files"] != self.files:
                raise ValueError("初始化文件未通过独立核对，或已初始化")
            self.ready = True
            return dict(state="READY")
        if not self.ready:
            raise ValueError("初始化尚未完成，须重试原始创建请求")
        if self.first_checks is not None and self.configuration_confirmation is None and action != "configuration":
            raise ValueError("首次配置尚未确认，不能先换任务或改版")
        if action == "task":
            if payload["pin"] != self.pin:
                raise ValueError("任务包父版已经过期")
            self._version(decode(TaskPackage, payload["task"]), None)
            return dict(state="REBOUND")
        if action in ("logical", "configuration"):
            op = self._operation(action, payload)
            if action == "logical":
                result = self._commit_approved(*self._prepare(payload, action))
            else:
                result = self._confirm_configuration(payload, op)
            self.commit_results[op] = action, canonical(payload), result
            return result
        if action == "native":
            value, approval, allowed = self._prepare(payload, action)
            # 在一次性副本上核验身份链、物理父版和真正工程变化，不能污染已提交事件流。
            preview = EventLog.loads(self.log.dumps(), expected=self.log.checkpoint)
            self._record(preview, value, approval.operation_id, digest(encode(approval)), allowed)
            key = digest([self.origin, approval.operation_id, payload["nonce"]])
            self.active = dict(copy_id=key, target=value, approval=approval,
                               generation=self.task.generation, allowed=allowed, armed=False)
            return dict(state="READBACK_REQUIRED", copy_id=key)
        if action == "arm_native":
            active = self.active
            if (not active or active["armed"] or active["copy_id"] != payload["copy_id"]
                    or active["generation"] != self.task.generation or payload["parents"] != self.files
                    or payload["copy"] != image(self.origin, active["copy_id"], self.inputs["native"])):
                raise ValueError("隔离父版未核实或写者失效")
            active["armed"] = True
            return dict(state="ARMED")
        if action == "observe":
            return self._observe(payload)
        raise ValueError("未知事务动作")
