# ForgePCB

**复杂硬件全流程 AI 开发与验证工作流** · 嘉立创 EDA 专业版 · AI Agent 赛道

ForgePCB 面向独立硬件开发者和小型研发团队。目标是让工程师从一份需求开始，得到可编辑的原理图、PCB、制造资料和一组能复查的验证结果。即使更换模型或中断会话，下一步也能从工程文件和项目记录中恢复。

**当前阶段：M3 多页控制板。** 已打通定时器案例从需求到本地制造文件核对的主流程。控制板从 MCU 资源分配和模式核验开始。

## 控制板：先验证引脚资源

~~~sh
python -m forgepcb assign examples/control/board.json --library examples/control/stm32g030f6p6.json --firmware examples/control/firmware.json --out outputs/assignment.json
~~~

[封装与功能表](examples/control/stm32g030f6p6.json)依据 [ST 数据手册 DS12991 Rev 6，图 4、表 12–14](https://www.st.com/resource/en/datasheet/stm32g030f6.pdf)。只列入本例使用的复用组合，未列出的映射不自动推断。示例保留 SWD，串口优先 USART1，但它与 I²C1 同占第 20、1 脚。搜索整组退回 USART2（9、10 脚）；把 console.instances 锁为仅 USART1 就会拒绝。PB3 与 PB6 名称不同，也共用第 20 脚。

按请求顺序回溯，物理连接不因软件模式互斥而自动解除。报告中的 rejected 是被淘汰的候选，非最终方案的错误。检查对端方向与开漏上拉是否存在，尚不核算总线电容和上升时间。可选的 firmware 配置逐模式声明使能外设、GPIO 复用编号、驱动方式与其余脚高阻的前提。这里只对比声明，不验证实际启动、寄存器、切换时序或外设电气特性。

### 生成双页控制板

使用下面定时器案例所述的外部工具和已就绪的客户端，输出到新目录：

~~~sh
python -m forgepcb control examples/control/board.json --library examples/control/stm32g030f6p6.json --layout examples/control/layout.json --firmware examples/control/firmware.json --scripts "路径/easyeda-eprj3/scripts" --format-dir "路径/easyeda-format" --out outputs/control
~~~

控制板使用外部 3.3 V 输入，假定内部时钟，不接独立电池或晶体。去耦、复位与 TSSOP20 焊盘分别参考 [ST 图 9、19 和 32](https://www.st.com/resource/en/datasheet/stm32g030f6.pdf)。第一张图为 MCU、旁路、复位和总线上拉，第二张为五组手焊接线区。J1 从 1 脚起为 3.3 V、复位、SWDIO、SWCLK、地；J2 为控制板 TX、RX、地；J3 为 SDA、3.3 V、地、SCL。J4/J5 为其余物理脚引出，IO 后的编号指 MCU 封装脚号，并非 GPIO 编号。

布局约束使用毫米，原点在左下角。按轴对齐器件外接框检查禁放区、板边和相互间距；禁放区不等于禁布铜。五组焊盘位置与方向由 layout.json 锁定。双排封装的内侧引出通道和交错过孔位置只作搜索预留，用完即释放，不强制每脚打孔。示例约束为信号 8 mil、电源 10 mil、铜间距 6 mil。

在客户端 4.1.128 上生成 36 × 28 mm 双层板，11 件、53 脚、20 网。检查原生文件中的引脚引出线和跨页端口，再重开核对双网表、锁定状态、姿态、底面地铜和严格 DRC。首版基线 111 段线、23 个过孔，零飞线。删除第二页 CON_RX 端口，即使导线网名未变，仍会报告 J2.2。版图、端口和客户端证据见输出目录的 board.json、nets.json。尚未验证立体包络、实板启动或控制板制造资料。

## 从频率要求出发

在仓库根目录，用 Python 3.11+ 和可信的 ngspice 共享库运行。示例输出路径必须是新目录。

~~~sh
python -m forgepcb timer examples/timer/1hz.json --model examples/timer/tlc555.json --ngspice "路径/ngspice.dll" --out outputs/one
python -m forgepcb timer examples/timer/2hz.json --model examples/timer/tlc555.json --ngspice "路径/ngspice.dll" --out outputs/two
~~~

输入为 5 V、0.5–10 Hz、板框尺寸及左侧接线位置（毫米）。读取 [TI TLC555 数据手册](https://www.ti.com/lit/ds/symlink/tlc555.pdf) 的表 4-1、图 6-5 和式 3，按无稳态连接选择 E24 电阻和标称电容，优先满足误差预算，再取接近 55% 的输出高电平占空比。J1 的 1/2/3 脚为 VCC、OUT、GND。用独立端点表核对每一脚。

| 输入 | 选值 R1 / R2 / C1 | ngspice-46 首次标称测频 |
| --- | --- | --- |
| 1 Hz | 62 kΩ / 300 kΩ / 2.2 μF | 0.9901 Hz |
| 2 Hz | 160 kΩ / 680 kΩ / 470 nF | 2.0202 Hz |

输出为 circuit.json（设计）、nominal.cir（实际仿真输入）、wave.json（时间、输出和定时节点波形）、simulation.json（五个周期和验收结果）。测量输出上升沿间隔，要求最后五周期均频误差 ≤10%、最长与最短周期比 ≤1.02，另查停振和摆幅。去掉 --model 参数应返回 UNKNOWN，不能用选型预测替代实跑。设置环境变量 FORGEPCB_NGSPICE 指向共享库后执行单元测试，额外验证定时电容减半时测频翻倍并被拒绝。

本项目的[简化模型](examples/timer/tlc555.json)仅适用于 RESET 接高、触发与阈值输入相连的标称定时分析。开关由定时电容电压控制，阈值为电源的 1/3 和 2/3；开关电阻为建模假设。观测输出采用等效上拉，控制电压理想化，不模拟器件传播延迟、输出负载能力、去耦效果或温漂。不是厂家宏模型，也不是实测。

### 用元件容差检验标称结果

~~~sh
python -m forgepcb timer examples/timer/1hz.json --model examples/timer/tlc555.json --ngspice "路径/ngspice.dll" --tolerance examples/timer/tight.json --out outputs/corners
~~~

容差是相对比例。按 R1、R2、C1 顺序独立取下限 L 或上限 H，每组都重新执行瞬态仿真。simulation.json 只代表标称结果；corners.json 给出八组测量，corners/LLH 等目录保留各组实际网表和波形。请求容差检查时，任一组超限或证据不全都会阻止后续布板；不传该选项时只验标称。

| 假设（电阻均为 ±1%） | 1 Hz 实跑范围 | 2 Hz 实跑范围 | 满足 ±10% 的组合数 |
| --- | --- | --- | --- |
| [C1 ±5%](examples/timer/tight.json) | 0.9346–1.0537 Hz | 1.9037–2.1459 Hz | 各 8/8 |
| [C1 ±20%](examples/timer/wide.json) | 0.8170–1.2506 Hz | 1.6667–2.5497 Hz | 各 0/8 |

示例仅改变这三项标称参数，未纳入电容偏压、温度、老化或芯片阈值离散。组合数不是良率。

### 生成并复验可编辑工程

原生模式还需要本机嘉立创 EDA 专业版客户端、Node.js、外部 easyeda-eprj3 的 scripts 目录和 easyeda-format 的校验目录，均不在仓库内。先确认客户端已就绪。下面的命令只在新目录工作，缺少模型或仿真未通过时不会继续生成 PCB。

~~~sh
python -m forgepcb timer examples/timer/1hz.json --model examples/timer/tlc555.json --ngspice "路径/ngspice.dll" --scripts "路径/easyeda-eprj3/scripts" --format-dir "路径/easyeda-format" --out outputs/board1
~~~

打开输出目录中 project 下的 .eprj3。design.json 保存布局、原理图连线和铜线几何；board.json 保存展开状态数、连续净距、文档校验、覆铜前警告、客户端版本与复验结果。nets.json 保留双网表和原生 DRC 明细。也可单独执行：

~~~sh
python -m forgepcb export outputs/board1/project --scripts "路径/easyeda-eprj3/scripts" --drc --out outputs/recheck.json
~~~

原理图以固定的定时器功能块为模板，按实际符号端点绘线。SOIC-8 焊盘采用 [TI 的 D0008A 封装示例](https://www.ti.com/lit/ds/symlink/tlc555.pdf)，J1 是三块接线焊盘。板上元件跟随板框中心和左侧接线位置，不是通用自动布局。当前仅支持矩形双层板、顶面轴对齐贴片、贯通孔。搜索保留来向和层，按网络顺序接入已有树；无解时不自动放松净距。格点之外另查连续线段、孔和焊盘的净距及连通性。几何检查针对铺铜前；底面地铜由客户端生成，保存后重新打开检查填充、严格 DRC 和飞线。

即使两侧网表一致，也要检查引脚表、阻容值和器件引用。仅在严格 DRC 布尔检查通过、两侧详情均为空且没有飞线时通过原生检查。候选工程通过不等于工厂可生产，不验证实物封装、器件公差、地平面回流质量或焊接。

在客户端 4.1.128 上从两个空目录分别生成并复验：1 Hz（35 × 25 mm，接线高度 12.5 mm）为 45 段走线；2 Hz（40 × 28 mm，高度 17 mm）为 48 段。各 6 个过孔、8 件、23 脚、6 网，底面地铜读回非空，两侧严格 DRC 通过且零飞线。一个反例：PCB 遗漏通道 ID 时，连接和数值仍相同、飞线为零，但客户端拒绝了网表。生成时因此显式绑定两侧通道。

### 核对本地制造文件

~~~sh
python -m forgepcb fabrication outputs/board1 --scripts "路径/easyeda-eprj3/scripts" --out outputs/fab1
~~~

输入为上一步的完整目录。先比对当前原生文件和客户端验收时的指纹，再从隔离副本导出。原始文件为 gerber.zip、board.ipc、positions.tsv 和 bom.tsv。成功时生成 verification.json，记录文件哈希、检查范围及待复核事项。只有原始文件而没有通过报告，不算成功。

- 核对本案例的 4:6 毫米光绘格式、矩形板框、两面走线和过孔、顶层焊盘与阻焊和锡膏的闪光中心、底层填充区记录。两份钻孔文件分别对照同一组孔，不相加。不是通用光绘解析器，未还原全部实铜轮廓。
- 按实际顶层丝印文字笔画（含线宽）到圆角阻焊开窗外接矩形的距离复查，示例门槛为 0.10 mm。1 Hz 旧版在严格 DRC 通过时仍有 106 段笔画未达标；移动位号并补充供电、输出和 1 脚标记后，251 段笔画对 23 个开窗的最小保守净距约 0.372 mm。段数不是器件数；不覆盖任意图形、文字互距或裸露过孔。
- 核对 IPC-D-356A 的端点、网络、焊盘位置与尺寸、过孔；核对贴装位号、面、位置、角度、数量、封装和元件值。当前仅处理示例的单件单行 BOM。
- **J1 是手焊接线区。** 客户端原始表将其视为器件，assembly-bom.tsv 和 assembly-positions.tsv 从装配副表排除 J1，保留其余 7 件。原始锡膏层仍有 J1 开口，不能直接用作已核准的钢网数据。文件核对通过与制造放行分开，后者仍为 REVIEW。

## 保存后的走线满足哪些约束？

用下方 RC 探针生成板文件后，运行：

~~~sh
python -m forgepcb routes outputs/rc-01/project/pcb/PCB1.epcb2 examples/rc/widths.json --measure
~~~

[规则示例](examples/rc/widths.json) 只供演示，不是板厂承诺。预期 2 个网络、6 段直线通过。将规则另存，把 SENSE 的 min 提高到 11mil，会定位 3 段过窄的走线；若再把全局 max 设为 10mil，则 SENSE 根本没有可行线宽，返回 conflict 而不是选择其中一条规则。

- `layers` 必须等于板上有效铜层数。`allow` 使用从顶向底的物理铜层序号，始于 1，不是编辑器层 ID。线宽以 mm、mil、um、nm 表示，min/max 均包含边界。检查实际宽度时保留原始小数，不先取整。
- 每条规则必须声明唯一 id、来源 source、作用网络 nets（星号或精确名称数组）以及至少一项限制。对同一网络取所有限制的交集；未命中的必选网络或误拼字段报错。规则冲突以网络计，线宽与层违规以线段计。给出的行号指向板文件，默认每类显示 5 条样例。
- 只检查 PCB 文档内有网名的铜层 LINE。按文档、记录 ID、票据和客户端合并静态记录，拒绝不支持的协同状态。未覆盖的网络、铜层圆弧或多段线等使结论为 UNKNOWN；若已有确定违规则优先返回 FAIL。二者均退出 1，输入错误退出 2。PASS 仅指声明的直线约束；未检查铜间距、过孔工艺、连通性、阻抗或其他制造条件。

## 保存工作现场，换目录后继续

若还没有工程，先执行下方的 [RC 探针](#运行首批测试)。以下命令在工程外创建本地检查点，不修改输入。

~~~sh
python -m forgepcb init outputs/rc-01/project --state outputs/rc.forgepcb --task "核对恢复后的引脚"
python -m forgepcb resume outputs/rc-01/project --state outputs/rc.forgepcb
python -m forgepcb restore --state outputs/rc.forgepcb --out outputs/rc-copy
python -m forgepcb resume outputs/rc-copy --state outputs/rc.forgepcb
~~~

两个目录内容一致时，任务卡均显示 CURRENT。外部修改会返回 STALE、变化文件数量和前五个路径（退出码 1）。确认变更后，才把上一次 resume 的 revision 和 observed 分别传给下条命令；它们约束父版本与当前磁盘内容，任一变化都拒绝追加：

~~~sh
python -m forgepcb checkpoint outputs/rc-copy --state outputs/rc.forgepcb --parent <revision> --expect <observed> --task "检查修改后的布局"
~~~

检查点在本地 SQLite 文件中按 SHA-256 去重保存五类原生文件和任务记录，包含完整设计，请勿公开。初始化需要支持硬链接的文件系统。restore 默认取最新版，传 `--revision` 可另存历史版本；校验内容后只发布到新目录。CURRENT 只说明已保存的原生文件与清单一致，不代表编辑器未保存的内容、外部库、仿真资料或电气验收。只在已保存的自包含单板工程上使用。

## 原理图和 PCB 是否接对了同一批引脚？

先按下一节生成 RC 工程，也可以使用已保存的单板文件夹工程。导出时只在临时副本中启动编辑器；不会读取未保存的画布。适用范围是仅依赖 .eprj3、.esch2、.epcb2、.ecfg、.evar 的自包含项目。完整双网表保存在本地，后续三个命令不调用编辑器或模型。

~~~sh
python -m forgepcb export outputs/rc-01/project --scripts "路径/easyeda-eprj3/scripts" --out outputs/nets.json
python -m forgepcb check outputs/nets.json
python -m forgepcb inspect outputs/nets.json --net GND --offset 0 --limit 5
python -m forgepcb diff outputs/nets.json outputs/nets.json
~~~

**确认网表仍对应当前工程**：新导出的 JSON 带有工程文件指纹、编辑器版本和内容摘要。比较已保存的文件时加 `--project`，不需要打开客户端。重复查询可加 `--index`：

~~~sh
python -m forgepcb check outputs/nets.json --project outputs/rc-01/project
python -m forgepcb inspect outputs/nets.json --net GND --project outputs/rc-01/project --index outputs/rc.forgeidx
~~~

首次建立索引显示 BUILT，后续命中显示 HIT；每次仍核对网表文件散列。索引只用于加速查询，不作为验收证据。换网表后另取新索引路径；损坏的本地索引可从原网表重建。检查现场需要额外读取工程文件。CURRENT 表示文件指纹匹配；不匹配时返回 STALE、退出 1 且不返回旧端点。未指定现场时为 OFFLINE，缺少绑定的历史网表为 UNBOUND，仅支持离线分析。摘要不是数字签名。

- `export` 和 `check` 分开报告引脚连接与库属性。RC 示例的 GND 应含 C1.2、R1.2。首次实跑双侧连接一致，但 Device 标识有两处差异（REVIEW），不能据此放行物料。缺失的引脚与存在但未命名的引脚分开处理。
- `diff` 最后一行是同一快照自检，预期 counts 为空。将第二个文件换成下一版，可区分器件增删、位号变化、端点集合不变的改名、引脚改网与属性变化。依赖跨版稳定的 Unique ID；不靠相似位号猜测身份。不比较 PCB 几何或实际铜层。
- 支持 JLCEDA 2.0.0 双网表，要求同一快照两侧 projectId 相同。拒绝重复位号或身份，不自动合并分单元记录。每类默认展示 5 条，omitted 给出未展示总数。退出码 0 表示所查连接无差异或查询完成，1 表示某版两侧不一致，2 表示输入或执行错误。属性复核独立于连接退出码。

## 哪些器件移动了？

对照两份采用同一原生坐标系的贴装表。只读取位号、中点、面别和角度，不比较铜线、轮廓或焊接质量。

~~~sh
python -m forgepcb positions old.tsv new.tsv --limit 5 --offset 0 --measure
python -m forgepcb positions old.tsv new.tsv --nets old.json new.json
~~~

默认按位号匹配；重编号时提供每版配套的完整双网表，检查两侧连接和位号覆盖后按 Unique ID 比较。仍需自行确保输入属于相应版本，位号一致本身不能证明同版。输入为 UTF-8 或带 BOM 的 UTF-16，列名为 Designator、Mid X、Mid Y、Layer、Rotation。坐标须带 mm、mil、um 或 nm，面别用 T/B，角度以度表示。结果为整数纳米和毫度，不对底面二次镜像。缺单位、精度损失和重复位号会报错。

查询可加 `--measure`：标准输出仍只有结果，标准错误另给出命令、退出码、直接输入文件总字节（不含工程目录扫描和索引读写）、结果 JSON 的 UTF-8 字节数（不含换行）及进程内耗时。无法统计时字节数为 null。两项字节数分别描述文件体积和返回量，不等于模型 token 或费用。

## 运行首批测试

在仓库根目录使用 Python 3.11+ 执行，无需安装 Python 第三方包：

~~~sh
python -m unittest discover -s tests -v
~~~

完整探针另需 Node.js、可连接的嘉立创 EDA 专业版、已安装的 easyeda-eprj3 工具脚本（含 build.js 和 eda.js）及与 Python 同架构的 ngspice 共享库。以下路径替换为本机可信工具的实际位置。输出目录必须不存在。

~~~sh
python -m forgepcb.probe --scripts "路径/easyeda-eprj3/scripts" --ngspice "路径/ngspice.dll" --out outputs/rc-01
~~~

若 Node.js 不在 PATH，可加 `--node` 指定可执行文件。程序在新目录写入工程、生成器报告、客户端原理图网表、波形及 summary.json，不编辑已有工程。未指定工具为 UNKNOWN，调用异常为 ERROR，检查不合格为 FAIL；只有三项探针全部通过才返回 0。连接失败时先确认客户端正在运行且 CLI 已连接，再换新目录重试。

| 探针 | 判据 | 首次本机验证 |
| --- | --- | --- |
| 编辑器往返 | 根据 [RC 示例](examples/rc/design.json) 的显式图纸和走线生成工程；本地核对原理图与 PCB，客户端重新打开并导出原理图，检查每个引脚 | 专业版 4.1.128，2 个器件、4 脚、2 网；保留 W001（未画地符号）、D006（无铺铜） |
| RC 放电 | 10 kΩ、100 nF、初值 1 V；以 5 个时间常数内的解析解为基准，最大绝对误差不超过 100 μV | ngspice-46，511 点，最大误差约 2.94 μV；缺少 spinit 的警告保留在结果中 |
| 约束冲突 | 下限 0.12 mm 高于上限 4 mil，必须拒绝并指出来源 | 内层规则 FAIL、外层反例测试 PASS |

测试环境为 Windows、Python 3.12、Node.js 24。RC 网表由探针单独构造，尚非自动提取；使用 [ngspice 共享库接口](https://github.com/ngspice/ngspice/blob/master/src/include/ngspice/sharedspice.h)。示例用于验证工具连接，不含供电接口，也不代表原生 PCB DRC 或实板验收。外部工具和器件库不随项目分发。

## 一次设计如何推进

1. **管理项目**：整理需求、器件依据、成本和工艺约束，记录里程碑、版本、设计取舍与待验证项。
2. **设计电路**：规划供电、时钟和接口资源，检查符号、引脚与封装映射，绘制多页原理图并核对连接。
3. **布局布线**：结合板框、机械净空、叠层和制造能力安排布局，先试布关键通道，再完成普通网络、覆铜和规则检查。
4. **仿真与修订**：提取电路和铜层参数，运行工况扫描。对超限项生成候选修改，保存后重新读取，比较改动及其对其他网络的影响。
5. **交付与追踪**：核验制造文件、物料表和贴装坐标，把实板测量与对应的工程版本关联起来。

计划通过嘉立创 EDA CLI 和原生 `.eprj3` 工程接入编辑器。Agent 和 Skills 负责需求理解与方案选择；工程工具负责几何计算、仿真调度和验收判定。完整结果保留在本地，模型按需查询差异、异常和证据位置。

## 计划验收

| 案例 | 正常场景 | 异常或变更场景 |
| --- | --- | --- |
| 555 定时电路 | 从供电和频率要求生成原理图与双层板，检查仿真波形和制造输出 | 修改频率后重新选值；缺模型时标记未验证 |
| 微控制器控制板 | 从接口清单生成多页设计，保存后恢复任务 | 更换接口，发现引脚冲突或漏接，保持锁定对象不变 |
| 电源板 | 按实际铜路估算用端压降，执行负载扫描 | 负载提升后定位瓶颈并复算；约束无解时不放行 |

公开案例应能在不依赖私有工程的环境中复现。复杂多层板用于额外的规模和迁移测试。原生规则检查、模型估算、仿真和实板测量分别记录，不互相替代。

## 开发入口

使用 VS Code 打开 [ForgePCB.code-workspace](ForgePCB.code-workspace)，或直接打开仓库根目录。

参赛话题：#嘉立创EDA AI生态热身赛
