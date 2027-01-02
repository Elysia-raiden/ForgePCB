# 单板命名网络归档对账

`forgepcb.single_board_net_reference` 比较同一保存切点上三份记录：原理图原生网表、PCB 原生网表，以及保存 PCB 主段的 `PAD_NET`。用完整的实例 UID、位号和脚号集合比较，不用数量或显示顺序代替连接声明。PCB 每项同时列出保存记录行号和其中声明的焊盘 ID。

```text
python -m forgepcb.single_board_net_reference --root saved-project --capture native-read-archive --expect net-selection.json
```

预期文件的 `schema` 为 `forgepcb.single-board-net-reference/1`。独立留存的 `files` 与 `captures` 沿用[单板原生网表参考](single-board-reference.md)的五个工程角色和五个捕获原件；用 `nets` 代替 `target_uid`，填 1–16 个互异的非空网络名。匹配区分大小写，不把空网络当 NC。只接受单板单页、显式空 PANEL、可核对直属实例和有效保存焊盘关系的一次冷读归档；多焊盘共脚号、重复或非直属的保存关系不在范围内。

- `0 / OBSERVED`：每个所选名字在三份记录中都有相同的非空端点集合。
- `1 / HOLD`：某个所选名字的记录不一致（`DIFFER`）或三处均没有（`ABSENT`）；保留每一侧的端点。
- `2`：缺原件、混版、属主无法绑定或证据不属于该输入合同；不返回部分观察。

真实 F103 同版验证覆盖九个命名网络、46 个端点；`NRST` 只有 U1.7、C8.1、J2.5。该出口解释保存和网表中的声明，不解析铜、孔径或机械焊盘几何，不验证外接负载、电源上升沿或片内上拉模型。它不返回仿真/实测判断，不给出来源、工程写入、任务派发或发布授权。
