# SI1：按稳定目标查询工作区

`config query` 适用于已有的[持久逻辑工程](configuration-cli.md)。使用独立保存的工程锚点和当前可信尾针；不能用旧尾针读取已变更的工作区。

```powershell
python -m forgepcb config query --db $siDb --origin $siOrigin --pin $siCurrentPin --target port/console
python -m forgepcb config query --db $siDb --origin $siOrigin --pin $siCurrentPin --target check/timing --since-revision $siEarlierRevision
python -m forgepcb config query --db $siDb --origin $siOrigin --pin $siCurrentPin --target part/test/load
```

- `port/<ID>` 返回该端口的需求、有效候选、锁和已提交分配。保留直接关联的上拉和本端口的启用工况；同一工况里的其他端口不因此算作关联，也不根据网名或位号推断原生或电路对应。`cross_port_relations_not_inferred` 表明 `OK` 仅确认这些已证行，未穷尽其它端口的候选资源依赖或争用。
- `check/<ID>` 返回该检查的已确认策略及缺证义务，不将策略等同于真实检查回执。
- 逻辑事实用规范快照的精确 ID，例如 `part/test/load`、`case/test/dc`。只展开已声明的上游依赖。部分事实有规范化值；其余仅返回已绑定的值引用和依赖。原件是当前任务登记的引用、版本、摘要和已知定位；例如器件所属电路的原件定位不等于该器件逐行定位。没有独立定位就明确保留缺口，不返回原件文本。显式选择 `configuration` 才返回整个已确认配置事实。

`comparison` 默认以上一逻辑版为基准，初始化未有提交时与自身比较。可用 `--since-revision` 指定同工程可唯一定位的已提交逻辑版。比较只包含选中范围的前后值摘要与对应的真实提交事件 ID、序号和前后版本。旧值不随查询返回；先改后恢复时，净变化为空但相关事件仍列出。换任务不被算作工程变更；历史配置不冒充当前任务同版确认。

显式资源锁的用户意向与任务登记的策略、库原件是不同的证据。查询用冷恢复的原始确认事务核对实际父版、已提交草稿摘要和目标端口的精确指针，输出原始事件 ID 与定位，不回传整份草稿。后续确认未重提锁、但逐版完整保留同一绑定时，原来源继续有效。无法核对意向或绑定出现断点时，保留已证的当前配置字段和来源缺口。锁内容没有改变，仅重新绑定到新确认封套，不算端口值改变。

退出码 `0` 表示找到了当前目标，可仍有 `gaps`；`1` 对应 `UNKNOWN`，如未确认、目标缺失或当前任务已替换；`2` 对应输入、恢复或版本校验错误。命令以只读方式打开 SQLite，按既有 Workspace 重放确认记录，不创建新草稿、事务、派发、预算占用或原生输出。它不提供 P02/P03 完整分页、原件回退或工程放行。

```powershell
python -X utf8 -B -m unittest discover -s tests -p test_configuration_query.py -v
```
