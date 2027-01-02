# 单板原生网表参考

`forgepcb.single_board_reference` 用来复看已归档的嘉立创 EDA Pro 同会话原始网表。当前范围是一板、一原理图页、一个明确的空 PANEL，保留 ECFG。它不打开 EDA，不把项目转成多板，不改变普通宿主、受管来源或同步入口。

```text
python -m forgepcb.single_board_reference --root archived-cut --capture archived-observation --expect reference-pin.json
```

`--root` 指向归档工程切点；`--capture` 指向同一会话的已留存采集记录。`--expect` 从已保全的原件索引取得，不能借当前待验材料重建丢失的记录。

| 输入 | 需要保留的内容 |
| --- | --- |
| `schema` / `target_uid` | 版本 `forgepcb.single-board-reference/1`，以及要观察的实例 UID |
| `files` | `entry`、`schematic`、`pcb`、`panel`、`config` 五个角色，各自的相对 `path`、`sha256`、`bytes` |
| `captures` | `result.json`、`sch-native-original.reply.json`、`pcb-native-original.reply.json`、`sch-native-raw.json`、`pcb-native-raw.json`，各自的 `sha256` 和 `bytes` |

观察器核对完整五角色、原窗口事件、两端导出前后的文档绑定，并比较导出回执携带的文件字节。不是把已经解析的网表重新保存成 JSON。它校验已留存记录的一致性；这些摘要不是发行签名或采集者授权。

一次真实采集中，原生组件清单有 16 行，网表有 15 件。额外的图框没有 UID 或位号，因此单列，不算缺少器件，也不删原清单。目标的**保存内联与外置声明**、**实时观察值**和**导出有效值**分别显示。两处保存声明互相冲突时明确报告，不让一处空值盖过另一处；同页不同属主重复声明同一 UID 或位号则拒绝归属。直接 `Footprint` 为空而运行态与双端导出使用同一封装，是一项观察事实；不据此回填原件或认定封装库来源。

- `0 / REFERENCE_ONLY`：归档参考成立，即使发现料号或值差异也不等于同步通过。材料提示只比较嵌入定义、旧料号和当前字面，不能确认采购身份。
- `2`：缺件、角色不符、混版、回包不符或现有解析不能解释证据，不输出部分报告。

报告的 `identity` 固定为 `UNBOUND`，来源未验证，永不授权工程写入、派发或发布。

独立的 `forgepcb.value_sync_preflight.review` 接受显式 `ValueIntent(uid, pcb_before, schematic_expected)` 和同一批原件。它只给出暂缓原因：例如真改值却保留与旧定义相同的料号、未观察到请求值，或捕获不属于同一切点。该函数不会执行同步，也不会在未发现旧料冲突时给出通过；它尚未接入正式写入口。
