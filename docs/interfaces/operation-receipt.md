# 提交后断线：按原操作取回回执

逻辑宿主支持只读请求 `operation-receipt`。用于配置确认或普通逻辑改版已经发出、客户端没收到应答的情况。它只回答“能否证明这一次操作已提交”，**不重发、不决定能不能重试**。

## 宿主接入

1. 发送前独立保留原请求及其存放位置。配置用 `ApprovedAttempt(position, pending)`；普通改版用 `LogicalAttempt(position, workspace_origin, reader, approval)`，保留原批准的完整内容。不能拿当前历史列表生成原请求。
2. 接收者重开时，由可信控制端独立核实工作区、读者、操作类型、许可位置、操作编号和当前 `FactCut`，据此构造 `ReceiptPermission`。只把一个会话交给被授权的读者，切换读者或操作时重新授权。
3. 将会话传入已有的 `LogicalHost`，例如：

```python
from forgepcb.operation_receipt import ReceiptPermission, ReceiptSession
from forgepcb.project_host import LogicalHost

permission = ReceiptPermission(origin, reader, "configuration", slot, operation_id, current_cut)
session = ReceiptSession(permission, retained_attempt)
host = LogicalHost(db, origin_file, current_cut.pin, receipt_session=session)
observation = host.request({"op": "observe"})
answer = host.request({"op": "operation-receipt",
                       "observation_id": observation["observation_id"]})
session.retire()
```

普通改版的类型为 `logical`。宿主串行处理请求，只接受上述两个请求字段。不得由客户端传入文件路径、操作者、操作号、授权或历史状态。普通命令行没有持有者时返回 `HOLD`。原有 `confirmation-readback` 的协议保持不变。

## 返回值

- `CONFIRMED`：只返回本次操作类型、观察标识、只读和禁止重试标记，以及 `confirmation` 中的操作号、事件号、顺序、代次、与当前版本的关系。普通改版分 `CURRENT` 和 `HISTORICAL`；配置确认沿用原有的历史任务或历史设计分类。
- `STALE`：观察号已失效。`UNVERIFIED`：未能证明当前可读的那一次提交，可能是权限失效、事务尚未落盘、工程变化或原件不符；不能推断提交失败。两者都不附带旧回执。

权限撤回通过 `session.retire()` 生效，不复用已撤回的许可。为避免在最后一次读库与交付之间发生提交，宿主需要可取得 SQLite 写者排斥的本地连接，但不修改工程行、不增加事件。工程检查未通过不妨碍核实历史，仍不得领取受阻作业。直接调用的保护范围止于构造返回值；通过 `serve` 时延续到本机输出流写入及刷新。输出端应及时消费，不能从同一次输出回调里同步撤回会话。

该机制假定数据库和独立锚点由可信本地宿主管理，不为绕过宿主的文件替换提供跨进程文件锁，也不承诺远端已收到应答。不能用回执作工程批准。
