# 单板装配和出图归档对账

一次复查保存单板的装配表、选定光绘目标和 PTH 钻孔记录。沿用独立的 [装配参考](single-board-assembly-reference.md)、[光绘观察](cam-artwork-observation.md) 和 [钻孔对账](cam-drill-observation.md) 预期清单。读取五件保存工程、原生装配归档和一份出图 ZIP，不打开或修改 EDA 工程。

```powershell
python -m forgepcb.single_board_archive_reference --root <保存工程根> --capture <装配原证目录> --gerber <原生ZIP> --assembly-expect <装配预期.json> --artwork-expect <光绘预期.json> --drill-expect <钻孔预期.json>
```

三个预期须绑定同一个保存 PCB，光绘和钻孔须绑定同一份 ZIP。随后仍校验整个装配归档，不能因 PCB 相同而混用另一版原理图。只证明共享保存板内容以及各观察结果；不主张出图与装配来自同一个运行会话。

选定字段对齐返回 `OBSERVED` / 0。有装配覆盖缺口、料号或坐标差异、选定光绘或钻孔观测未闭合时返回 `HOLD` / 1，三份观察分列。混用或缺失原证、角色不明、格式无法解释时返回 2，不返回部分结果。所有路径都不提供正式来源、写入、采购、派单、制造或发行授权。
