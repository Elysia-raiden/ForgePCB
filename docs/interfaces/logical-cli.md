# 同一逻辑工程：登记任务换代、提交已审批改参

先完成 [SI1 配置确认](configuration-cli.md)。后续命令继续显式使用同一个 `--db` 和同一个独立的 `--origin` 文件。

| 命令 | 输入 | 持久影响 |
|---|---|---|
| `config show --pin P --include-logical` | 可信的当前尾针 | 只读；附带完整 `LogicalDesign`，供独立审查对照。 |
| `config replace-task --task TASK.json --pin P` | 候选任务包和当前尾针 | 任务推进一代，返回 `REBOUND`；不改逻辑版，也不产生逻辑事件。 |
| `config commit-logical --target TARGET.json --approval APPROVAL.json --pin P` | 完整逻辑目标、独立审批，以及与审批一致的当前尾针 | 追加一次逻辑事件，返回 `COMMITTED` 和变更影响。 |

三种 JSON 都使用 [版本事务编码](../../forgepcb/transaction_inputs.py)，即 `transaction_inputs.encode` 的对象，不能只提交一组改参字段。任务换代须保留当前输入仍引用的原件，并提供齐全的新规则、锁、需求、批准原件；改逻辑须保留当前工程配置。操作者先独立审查完整父版、目标和改动范围，按 `review_text` 约定制作 `forgepcb.review/1` 原件并纳入新任务包，再为确认过的换代尾针提供外部 `Approval`。CLI 不生成审批、签名或工程证据。

换代回执不返回尾针；新进程 `show` 后，审批者须核对头、代次、父版是否符合预期，再把尾针填入审批。若另一写者抢先推进，以事务层实际的父针、已登记原件和目标核验为准。对同一个已提交请求用同样的目标、审批、操作 ID 和旧父针精确重试，会返回原回执而不追加事件。换代重试、改用旧父提交新操作、改变相同操作 ID 的载荷、审批缺失或不匹配均被拒绝。执行结果沿用一行 JSON；拒绝返回退出码 2，有效查询和回执返回 0。

如果逻辑输入缺少模型声明，或模型处于未复核或撤回状态，命令拒绝不完整输入（退出码 2）。错误中的 `input_revision` 和 `model_gaps` 定位到被拒的输入，例如 `{"object_id":"model/r","state":"withdrawn"}`；缺失声明为 `missing`，未复核为 `proposed`。失败的提交不会新增事件。此前已成功的任务换代仍然有效，冷读显示的仍是上次提交的设计，不是被拒的目标。运行时找不到已声明模型是另一种情况。

## 电路计划如何接入

若逻辑编辑后的新版本要读取电路规则计划，在显式换代的新任务包内放入唯一一条 `forgepcb.configuration-plan` 原件，格式 `forgepcb.configuration-plan/1`。除了规则、目录摘要、预算、执行细节、政策锚点和工程作用域，原件还须给出改参**提交后**的 `generation` 与 `revision`，以及 `confirmation_event`、`configuration_sha256`、`library`、`locks`。若当前代次为 N，显式换代到 N+1 且下一步逻辑提交推进到 N+2，则计划锚定 N+2；换代后尚未提交时不能用作当前计划。

冷读时原配置确认仍是历史确认；`verification_plan.binding` 单独记录改参后的版本、代次、引用的历史确认，以及计划原件在哪一代登记。当前逻辑工况下的电路对象形如 `case/<circuit>/<id>`。合成示例把可选电路检查设为自动时会投影一个 `circuit.early_sim`（`r09a:1`）候选，关闭时则无自动候选；手动必检仍待核。该命令只读，不排队、运行仿真、领取任务或形成工程放行。

## 公开合成复演（PowerShell 7）

在仓库根目录用可用的 Python 运行。准备脚本在测试侧模拟独立资料提供者和审批者，只写用户输入文件；工作区的配置、尾针、逻辑提交、事件和计划都由产品命令生成。

```powershell
$siRoot = Join-Path ([IO.Path]::GetTempPath()) ("forgepcb-si2a-" + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $siRoot
$siBase = "$siRoot/base"
$siDb = "$siRoot/work.sqlite"
$siOrigin = "$siRoot/origin.txt"
$siDraft = "$siBase/ready.json"
$siReview = "$siRoot/edit-1"
$siHelper = 'import sys; sys.path.insert(0, "tests"); from test_logical_cli import '

python -X utf8 -B -c ($siHelper + 'prepare_bootstrap; prepare_bootstrap(sys.argv[1])') $siBase
$siInit = python -X utf8 -B -m forgepcb config init --db $siDb --origin $siOrigin --bundle "$siBase/bundle.json" | ConvertFrom-Json
$siPreview = python -X utf8 -B -m forgepcb config preview --db $siDb --origin $siOrigin --draft $siDraft | ConvertFrom-Json
python -X utf8 -B -m forgepcb config confirm --db $siDb --origin $siOrigin --draft $siDraft --pin $siInit.pin --preview-digest $siPreview.preview_digest --operation-id si1-config --actor fixture-operator

$siHead = python -X utf8 -B -m forgepcb config show --db $siDb --origin $siOrigin | ConvertFrom-Json
python -X utf8 -B -m forgepcb config show --db $siDb --origin $siOrigin --pin $siHead.pin --include-logical | Set-Content -LiteralPath "$siRoot/before.json" -Encoding utf8
python -X utf8 -B -c ($siHelper + 'prepare_review; prepare_review(*sys.argv[1:], operation="edit-1", resistance=65)') "$siBase/task.json" "$siRoot/before.json" $siReview

python -X utf8 -B -m forgepcb config replace-task --db $siDb --origin $siOrigin --task "$siReview/task.json" --pin $siHead.pin
$siParent = python -X utf8 -B -m forgepcb config show --db $siDb --origin $siOrigin | ConvertFrom-Json
# 合成审查者在确认原逻辑版和新代次后，才把实际尾针纳入审批。
if ($siParent.revision -cne $siHead.revision -or $siParent.generation -ne ($siHead.generation + 1)) { throw "Task head changed" }
python -X utf8 -B -c ($siHelper + 'prepare_approval; prepare_approval(*sys.argv[1:])') "$siReview/approval-template.json" $siParent.pin "$siReview/approval.json"
python -X utf8 -B -m forgepcb config commit-logical --db $siDb --origin $siOrigin --target "$siReview/target.json" --approval "$siReview/approval.json" --pin $siParent.pin
python -X utf8 -B -m forgepcb config show --db $siDb --origin $siOrigin
```

最后一次输出应为代次 4、两条历史工程事件、计划锚定 `reviewed-edit-1` 和自动候选根 `case/test/dc`。定向用例还核对同工程重复改参时的新版输入摘要、旧父与审批反例、关闭可选检查的对照：

```powershell
python -X utf8 -B -m unittest discover -s tests -p test_logical_cli.py -v
```
