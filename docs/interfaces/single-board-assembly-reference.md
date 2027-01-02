# 单板装配参考报表

读取同一个已关闭的嘉立创原生会话所保存的 SCH、PCB 网表和 BOM、坐标 XLSX；对照该工程的保存姿态与字面料号。适用于有单 PCB、单原理图页和显式空 PANEL 的文件夹工程。它不连接 EDA，不写回工程。

```powershell
python -m forgepcb.single_board_assembly_reference --root <五件工程根> --capture <原证目录> --expect <预期清单.json>
```

预期清单为 `forgepcb.single-board-assembly-reference/1`。`files` 中列出 `entry`、`schematic`、`pcb`、`panel`、`config` 的相对路径、字节长度和 SHA-256；`captures` 固定 `result.json`、两份 `*-read.reply.json`、两份 `*-netlist.json`、`bom.xlsx` 和 `pnp.xlsx` 的原字节。两种清单都应从已独立封存的证据选择，不能只凭文件名认作同一导出。

报表只在读窗无待保存、五件前后与关闭一致、同会话四个 File 及其角色对得上时生成。它逐参考位号比较装配面、旋转、参考位置及 MPN/SKU 字面，并分列缺漏、额外记录和冲突。`REFERENCE_ONLY` 表示参考报表可读；`UNBOUND` 表示没有取得可信来源或授予写入许可。报表也不证明焊盘实物位置、公差、供货、采购或制造。

输入不能绑定到同一快照时返回退出码 2，不给部分报表。同一个 PCB 文件搭配另一个版本的原理图仍算错版。工作台及受管写入流程另有入口，不从此处继承许可。
