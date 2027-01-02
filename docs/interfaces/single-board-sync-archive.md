# 单板改值尝试与备份对账

把明确指定的改值尝试、另一次冷读和原始备份一起复查。复用 [单板参考](single-board-reference.md) 的五件工程及同会话原始双网表；读取归档，不开 EDA、不回滚、不同步。两次冷读各自绑定实际会话，必须对应同一保存板/页声明和器件属主。

```text
python -m forgepcb.single_board_sync_archive
  --attempt-root <尝试五件根> --attempt-capture <尝试归档> --attempt-expect <尝试预期>
  --recovered-root <恢复五件根> --recovered-capture <恢复归档> --recovered-expect <恢复预期>
  --backup-root <原备份五件根> --backup-expect <独立备份预期>
  --uid <保存实例UID> --before-value <原PCB字面值> --attempted-value <计划的SCH字面值>
```

备份预期的 `schema` 为 `forgepcb.single-board-sync-baseline/1`，`files` 按 `entry`、`schematic`、`pcb`、`panel`、`config` 固定相对路径、字节长度和 SHA-256。必须用独立封存的备份预期，不能拿恢复本反填。返回分列旧料号拒绝原因、保存文件与原行差异、恢复副本和备份的字节比较，以及各原生网表除运行项目号外的变化。行数不同不会自动猜测行对齐。

退出 0 表示在可绑定的两次记录中核到目标改值及备份字节、冷读基线同一，不证明在位回滚。绑定成立而备份或冷读不符时退出 1；错版或格式不明时退出 2，无部分报表。**有结果也始终是 `WITHHELD`**，不提供来源、采购、同步、派单、写入或发行许可。
