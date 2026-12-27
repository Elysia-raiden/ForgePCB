# 配置命令：开工程、试配、确认、冷读

`python -m forgepcb config` 操作一个本地、持久的逻辑工作区。它与旧的 `assign` 并列：`assign` 继续对文件做资源分配，不创建工作区，也不会确认项目配置。

| 命令 | 额外参数 | 结果 |
|---|---|---|
| `init` | `--bundle <JSON>` | 创建 SQLite 工程，并把工程锚点写到另一文件；不生产配置事件。 |
| `preview` | `--draft <JSON>` | 试配并返回当前 `pin`、`preview_digest`、资源配置或有定位的冲突，以及未核项。撤回时不调用确认即可。 |
| `confirm` | `--draft <JSON> --pin <尾针> --preview-digest <摘要> --operation-id <ID> --actor <标识>` | 用当前持久父版重算预览，只接受相符且可提交的修改；提交一条工程事件。精确重试取回原回执，更换操作人或内容不是重试。 |
| `show` | 可选 `--pin <可信最新尾针>` | 从磁盘恢复版本、事件和最后确认的配置、来源、检查策略及身份。 |

四个命令都必须显式传 `--db <SQLite>` 和 `--origin <锚点文件>`。初始化需要两个不存在的文件，所在目录须已存在；其他命令拒绝缺失或不匹配的文件，不创建替代工作区。把锚点和最后确认的可信尾针保存在独立位置：锚点用于识别工程，尾针用于拒绝整个数据库回退到较早的备份。初始化的两个文件不是跨文件原子发布；如果起步中断且没有收到完整确认，不要从目标数据库自行抄出一个“可信”锚点。

执行命令输出一行 JSON。退出码 `0` 表示创建、查询、可确认试配或确认成功；`1` 表示试配不可确认（见 `status`、`conflicts` 和 `confirmation_blockers`）；`2` 表示输入、恢复或提交被拒绝，命令响应给出 `status: "ERROR"` 和原因。命令语法错误及 `--help` 使用普通帮助输出。试配的 `READY` 只表示候选配置可行，能否提交还需看 `can_confirm`；`verification.gate` 区分未核、阻断等检查状态。

## 输入从哪里来

- 初始文件是 UTF-8 JSON `{"task": …, "logical": …}`；两项分别取 [TaskPackage 和 LogicalDesign 的完整序列化](../../forgepcb/transaction_inputs.py)。初始工程不得预填已确认配置。允许加入配置事实时，任务规则须声明 `["logical", "configuration"]`。
- 任务原件 `task.sources` 中必须有且只有一份引用名为 `forgepcb.configuration-policy` 的版本化 JSON，它指定库的 `reference/revision/sha256`、按端口锁定的实例，以及各检查项的 `required/default`。库原件也必须来自这一任务包，其内容散列要与任务和策略一致。CLI 不联网取信，也不把草稿文件路径当作来源。
- 草稿是 `{"requirements": …, "library": {"reference": …, "revision": …, "sha256": …}, "checks": {…}}`。需求结构与 [assign 的输入](../../examples/control/board.json)相同；`checks` 可以省略单条覆盖，仍须给出对象（可为 `{}`）。可选值为 `AUTO`、`MANUAL`、`DISABLED`，不能通过草稿去掉政策规定的必检。

## 从仓库根目录复演（PowerShell 7）

下列命令假定 `python` 是有效的仓库运行解释器。首行准备器只写入预先定义的公开合成任务和草稿，既不运行分配，也不构造确认回执：

```powershell
$siRoot = Join-Path ([IO.Path]::GetTempPath()) ("forgepcb-si1-" + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path "$siRoot/project" -Force
python -X utf8 -B -c 'import sys; sys.path.insert(0, "tests"); from test_configuration_cli import prepare_fixture; prepare_fixture(sys.argv[1])' "$siRoot/inputs"
$siDb = "$siRoot/project/work.sqlite"
$siOrigin = "$siRoot/origin.txt"
$siReady = "$siRoot/inputs/ready.json"

$siInitial = python -m forgepcb config init --db $siDb --origin $siOrigin --bundle "$siRoot/inputs/bundle.json" | ConvertFrom-Json
python -m forgepcb config preview --db $siDb --origin $siOrigin --draft "$siRoot/inputs/conflict.json"
# 退出 1；console 排除锁定的 USART2，冲突指向 /locks/console 和对应草稿字段。
python -m forgepcb config show --db $siDb --origin $siOrigin --pin $siInitial.pin
# 草稿撤回：上述 show 仍无配置和事件。
$siPreview = python -m forgepcb config preview --db $siDb --origin $siOrigin --draft $siReady | ConvertFrom-Json
python -m forgepcb config confirm --db $siDb --origin $siOrigin --draft $siReady --pin $siPreview.pin --preview-digest $siPreview.preview_digest --operation-id first --actor local-reviewer
# 精确重试：相同回执，事件不增长。
python -m forgepcb config confirm --db $siDb --origin $siOrigin --draft $siReady --pin $siPreview.pin --preview-digest $siPreview.preview_digest --operation-id first --actor local-reviewer
# 旧父新操作：退出 2，不改当前工程。
python -m forgepcb config confirm --db $siDb --origin $siOrigin --draft $siReady --pin $siPreview.pin --preview-digest $siPreview.preview_digest --operation-id old-parent --actor local-reviewer
python -m forgepcb config show --db $siDb --origin $siOrigin
```

最终 `show` 中应只有一条事件：`last_confirmation.event` 保留前后版，`last_confirmation.impact` 列出事实差异，`last_confirmation.previous_configuration` 是上次配置值（首次为 `null`），`last_confirmation.confirmation` 保留操作人、操作 ID、父针和预览。锁定的 `console` 使用 `USART2`；可选 `spice` 已关闭；必检 `timing` 仍为手动且缺证，门禁阻断。如果后来换了任务包或逻辑版本，`show` 的 `HISTORICAL_CONFIRMATION` 表示这些来源和检查结论是历史确认记录，不是以当前输入重验的结果。

定向测试还覆盖真实分配器定位的物理 pad 冲突、数据库字节和文件时间未变化、第二次确认的前值、无写入范围的拒绝，以及旧 `assign` 入口：

```powershell
python -X utf8 -B -m unittest discover -s tests -p test_configuration_cli.py -v
```

该入口不会排队、调用检查器或占用预算；输出中的零计数只覆盖这次配置预览，不能用作全工程的执行账本。命令记录调用方提供的操作者标识，不做身份认证，也不判断固件、实板、制造或工程放行。

提交后丢失响应时，可信逻辑宿主可[按原操作核对回执](operation-receipt.md)，无需重新确认。

### 核对缺失的检查计划

配置确认后，工作区换代可能需要重新登记规划原件。只读取本次可恢复的信息：

```sh
python -m forgepcb config plan-recovery --db DB --origin ORIGIN --pin PIN
```

尾针须独立取得并与当前工作区匹配。报告列出要重新取得的登记原件，以及仍有确认依据、无需重提的设置。`status: OK` 只表示报告可读，能否规划看 `plan.status`，工程门禁看 `plan.gate`。此命令不写工作区、不重提配置、不派发检查。
