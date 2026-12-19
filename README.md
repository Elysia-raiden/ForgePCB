# ForgePCB

面向嘉立创 EDA 专业版的硬件设计与验证工具。你可以在画板前检查 MCU 引脚冲突，改版后比较网表和贴装坐标，或把当前工程保存成可恢复的检查点。

**现在可以直接用的是命令行工具。** 引脚分配、已导出数据的对照、工程检查点等操作不需要 AI。两套模板可在指定外部环境下生成工程，目前还不能从任意需求自动交付可投产的 PCB。

[快速开始](#快速开始) · [检查已有工程](#检查已有工程) · [定时器仿真](#定时器仿真) · [项目进度](#项目进度) · [设计方向](#设计方向)

## 快速开始

先用随仓库提供的 STM32G030 控制板检查引脚分配。只需 **Python 3.11 或更高版本**，无需安装第三方 Python 包、EDA 客户端或配置 AI 服务。

```sh
git clone https://github.com/Elysia-raiden/ForgePCB.git
cd ForgePCB
python -m forgepcb assign examples/control/board.json --library examples/control/stm32g030f6p6.json --firmware examples/control/firmware.json --out outputs/assignment.json
```

终端会输出一行 JSON。重点看这几个字段：

```json
{
  "status": "PASS",
  "selected": {
    "console": "USART2",
    "debug": "SWD",
    "sensor": "I2C1"
  },
  "firmware_issues": []
}
```

**为什么串口没有选首选的 USART1？** 在这份 [TSSOP20 引脚表](examples/control/stm32g030f6p6.json) 中，USART1 和 I²C1 都需要物理脚 20 和 1。保留 I²C 和调试接口后，串口改用 USART2，TX、RX 分别落在脚 9 和 10。

打开 `outputs/assignment.json`：`assignments` 列出引脚、复用编号和网络，`rejected` 解释淘汰了哪些方案。后者非空不代表最终分配失败。[固件配置](examples/control/firmware.json) 检查的是复位、运行模式下的声明，不是芯片实测。

<details>
<summary>试一次冲突：如果串口只能用 USART1 呢？</summary>

把 [board.json](examples/control/board.json) 复制为 `outputs/conflict.json`，将 `ports.console.instances` 改为 `["USART1"]`，其他字段不变。再运行：

```sh
python -m forgepcb assign outputs/conflict.json --library examples/control/stm32g030f6p6.json --firmware examples/control/firmware.json --out outputs/conflict-report.json
```

这次应返回 `FAIL`，退出码为 1。查看 `rejected` 中的 `resource`、`first` 和 `second`，即可定位争用同一个物理脚的两项功能。

</details>

以下命令都在仓库根目录执行。**重复运行时换一个新的输出文件名或目录**，以免覆盖已有结果。用 `python -m forgepcb --help` 查看全部命令，或用 `python -m forgepcb assign --help` 查看单个命令的参数。

## 检查已有工程

| 我想做什么 | 命令 | 需要的输入 |
|---|---|---|
| 看哪些器件移动、换面或旋转了 | `positions` | 修改前后的两份贴装坐标表 |
| 检查走线宽度和允许层 | `routes` | 原生 `.epcb2` 文件和[规则 JSON](examples/rc/widths.json) |
| 保存现场、查看变化、恢复副本 | `init`、`resume`、`checkpoint`、`restore` | 文件夹格式的原生工程 |
| 核对原理图与 PCB 连接、查某个网络、比较两版 | `check`、`inspect`、`diff` | ForgePCB 导出的双网表 JSON |
| 从客户端取得双网表和设计规则检查结果 | `export` | 原生工程、已就绪的专业版客户端及外部脚本 |

### 对比贴装坐标和检查线宽

将示例文件名替换为自己的路径。这两条命令都可以离线运行。

```sh
python -m forgepcb positions before.tsv after.tsv --limit 10
python -m forgepcb routes board.epcb2 examples/rc/widths.json --measure
```

- 坐标表使用制表符分隔，包含 `Designator`、`Mid X`、`Mid Y`、`Layer`、`Rotation`。坐标需带单位，面别为 `T` 或 `B`。默认按位号比较；如果重新编号，加上 `--nets before.json after.json`，用各版网表中的稳定 ID 匹配。
- 示例规则针对双层 RC 电路，包含指定网络 `SENSE`。请按自己的板子修改层数、网络和限制。`routes` 检查有网名的铜层直线，不检查阻抗、过孔工艺或整板连通性。

### 保存和恢复工程

这里的 `my-board` 是根目录恰好包含一个文件夹格式 `.eprj3` 入口的工程目录。检查点放在工程以外。

```sh
python -m forgepcb init my-board --state outputs/board.forgepcb --task "复核传感器接口"
python -m forgepcb resume my-board --state outputs/board.forgepcb
python -m forgepcb restore --state outputs/board.forgepcb --out outputs/restored
```

`resume` 返回 `CURRENT` 表示现场与记录一致；`STALE` 表示文件已变化，先查看 `changed`。确认变更后，用 `checkpoint` 的 `--parent` 和 `--expect` 分别传入该次检查返回的 `revision` 和 `observed`，保存新版本。

`restore` 写入新目录，不覆盖原工程。检查点只收录 `.eprj3`、`.esch2`、`.epcb2`、`.ecfg`、`.evar`，不包含项目中其他附件。

### 导出和核对网表

`export` 需要 Node.js、可连接的嘉立创 EDA 专业版和外部 `easyeda-eprj3` 脚本目录（含 `eda.js`）。将路径换成本机实际位置。拿到双网表后，后两条命令可以离线执行。

```sh
python -m forgepcb export my-board --scripts "path/to/easyeda-eprj3/scripts" --drc --out outputs/nets.json
python -m forgepcb check outputs/nets.json --project my-board
python -m forgepcb inspect outputs/nets.json --net GND --limit 5
```

`check` 的 `connectivity` 回答两侧引脚连接是否一致，`properties` 单独报告器件属性。加上 `--project` 可发现网表与现场版本不一致。比较两版原理图连接时，运行 `python -m forgepcb diff before.json after.json`。

## 定时器仿真

[TLC555 示例](examples/timer/1hz.json) 从频率要求选择阻容，再用 ngspice 测量输出波形。需要与 Python 同架构的 ngspice **共享库**，不是命令行可执行文件。把下面的 DLL 路径换成本机实际路径。

```sh
python -m forgepcb timer examples/timer/1hz.json --model examples/timer/tlc555.json --ngspice "path/to/ngspice.dll" --tolerance examples/timer/tight.json --out outputs/one
```

在 Windows、Python 3.12、ngspice 46 环境中，这份输入的标称测量值约 **0.9901 Hz**。按 [R1、R2 各 ±1%，C1 ±5%](examples/timer/tight.json) 的上下限组合仿真，8 组均通过，范围约 **0.9346–1.0537 Hz**。这是[行为模型](examples/timer/tlc555.json)的结果，不是实板测量。

| 输出 | 用途 |
|---|---|
| `circuit.json`、`nominal.cir` | 查看选值和实际送入仿真器的网表 |
| `wave.json`、`simulation.json` | 查看波形、最后五个周期和标称结果 |
| `corners.json`、`corners/` | 定位容差组合、最差情况及其波形 |

没有模型或共享库时，仍可查看选值和预测频率，但仿真状态为 `UNKNOWN`。

<details>
<summary>进阶：生成可编辑的控制板或定时器工程</summary>

这两条是特定模板的生成入口。除上述客户端和 Node.js 外，还需 `easyeda-eprj3/scripts` 中的 `build.js`、`eda.js` 和 `easyeda-format` 中的 `validate.js`、`validate-source.js`。外部工具不随仓库分发。

```sh
python -m forgepcb control examples/control/board.json --library examples/control/stm32g030f6p6.json --layout examples/control/layout.json --firmware examples/control/firmware.json --scripts "path/to/easyeda-eprj3/scripts" --format-dir "path/to/easyeda-format" --out outputs/control
python -m forgepcb timer examples/timer/1hz.json --model examples/timer/tlc555.json --ngspice "path/to/ngspice.dll" --scripts "path/to/easyeda-eprj3/scripts" --format-dir "path/to/easyeda-format" --out outputs/timer-board
```

成功后打开输出目录 `project/` 下的 `.eprj3`。查看 `board.json` 中的生成和复验结果，以及 `nets.json` 中的原生网表和规则检查明细。

`fabrication` 另需与项目版本绑定的显式装配声明。上述模板默认不提供这份声明，不能直接把输出当作已核准的生产资料。

</details>

## 如何读检查结果

命令默认向标准输出写 JSON。加 `--measure` 可在标准错误中单独获得耗时和数据量。

| 结果 | 下一步 |
|---|---|
| `PASS` | 已通过本次声明范围内的检查。继续看独立的属性、仿真或制造结论。 |
| `FAIL` | 已找到可定位的问题。查看冲突、违规对象或失败工况。 |
| `UNKNOWN` | 缺少模型、输入或检查覆盖。补齐后重跑。 |
| `STALE` | 文件或证据版本不一致。重新读取工程或导出网表。 |
| `ERROR` | 输入格式、路径或工具执行出错。先看 `reason`。 |

退出码 0 表示命令完成，不代表全部检查都通过；1 表示检查未通过、未知或过期；2 表示参数、输入或执行错误。

## 项目进度

**2026-12-20 · 开发预览版，当前重点是系统集成**　[主线提交记录](https://github.com/Elysia-raiden/ForgePCB/commits/main/) · [开发分支](https://github.com/Elysia-raiden/ForgePCB/tree/dotdev)

| 能力 | 当前进度 |
|---|---|
| 命令行工具 | 可使用引脚分配、检查点、双网表、坐标对照、走线规则和定时器仿真。 |
| [持续验证队列](forgepcb/verification_service.py) | 已验证提交后排队、缺模型时等待、取消、迟到结果隔离和全量复核。当前是 Python 模块，不会在打开工程时自动运行。 |
| [双面位姿](forgepcb/mechanical.py)与[跨层连通](forgepcb/clearance.py) | 已在合成板上验证双面矩形贴片焊盘的连通性，以及贯通孔与两面铜箔的净距。装配声明接入生成流程目前只验证了顶面。 |
| 尚缺的联合验证 | 让同一份含正反面器件的多页工程贯穿生成、逐脚引出、保存文件读回和装配核对。目前不能仅凭各分项通过就认定整条流程可用。 |
| 下一步计划 | 先让同一逻辑工程从配置、改参走到自动仿真、问题定位和修复复验，再接原生保存读回与用户工作台。[开发计划](docs/architecture/roadmap.md) · [验收矩阵](docs/acceptance/matrix.md) |

v0.5 是**架构计划**，不是软件发行号。原有 30 个工作包中，12 项在各自的软件范围内通过、1 项部分通过、14 项待验、3 项后置。新增 6 项均待验。工作包大小不同，不能据此折算产品完成度。

[最近一次软件验收基线](https://github.com/Elysia-raiden/ForgePCB/commit/4a82fe9f45efd6e3483907fb8a502b8bf4f0f74b) 在 Windows 上运行 2,194 项测试，2,190 项通过，4 项跳过。结果只覆盖该版软件，不代表上述工程流程或实板已通过。

```sh
python -m unittest discover -s tests
```

如需运行仿真测试，先将环境变量 `FORGEPCB_NGSPICE` 设为共享库的完整路径。未设置时，相应测试会跳过。

## 设计方向

未来希望让用户决定工程需要什么，让模型负责设计取舍，让程序给出可复核的结果。

| 在哪里工作 | 计划中的用法 |
|---|---|
| Codex、Claude Code 等外部应用 | 告诉模型设计目标。模型借助 Skill 和 CLI 查资料、给出具体电路及布线路径，遇到反复失败时重新评估选型或布局。 |
| ForgePCB 图形工作台（规划中） | 自己填写预算、工艺和接口，或让模型代配；查看冲突、选型差异和检查证据。不需要通过聊天查每个参数。 |
| 嘉立创 EDA 专业版 | 手工画图和修改 PCB；模型自动修改也需通过适配器执行，再核对实际保存的工程。 |

例如，只想给简单控制板分配串口和 I²C，现在即可用上面的 `assign` 命令，不需要安装仿真器。未来用户可按工程选择仿真或 EMI 分析；如果已经要求验证上电顺序，关闭自动运行只会留下待验证项，不会变成“通过”。

参赛话题：#嘉立创EDA AI生态热身赛
