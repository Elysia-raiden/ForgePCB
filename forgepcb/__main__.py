"""工程核验入口。详细文件留在本地，默认只返回分组摘要。"""
import argparse
import csv
import json
from contextlib import closing
from math import isfinite
import sqlite3
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter

from . import export_coverage, export_guard, index, nets, oscillator, placement, project, routing
from .project import snapshot
from .probe import run


class ExportEvidenceError(ValueError):
    """A refused export with diagnostic facts, never a sealed receipt."""

    def __init__(self, reason, native, netlist):
        failed = ", ".join(side for side in ("schematic", "layout") if native[side] is False)
        super().__init__(f"{reason}；已证原生 DRC 失败：{failed}")
        self.report = {"status": "FAIL", "native": native,
                       **{key: netlist[key] for key in ("connectivity", "properties")}}


def export(args):
    try:
        root = args.project.resolve(strict=True)
        out = export_guard.output_path(args.out, root)
        adapter = [args.node, str(args.scripts.resolve(strict=True) / "eda.js")]
    except OSError:
        raise ValueError("导出路径不可用：原工程、工具目录或输出") from None
    options = {"drc": getattr(args, "drc", False), "ground": getattr(args, "ground", False)}
    if getattr(args, "ground_geometry", False):
        if not options["drc"] or not options["ground"]:
            raise ValueError("覆铜几何需同一份地铜和 DRC 导出")
        options["ground_geometry"] = True
    if getattr(args, "ground_target", None) is not None:
        options["ground_target"] = export_coverage.ground_request(
            args.ground_target, geometry=options.get("ground_geometry", False))
    if options["ground"] and not options["drc"]:
        raise ValueError("地铜计数需同一份 DRC 导出")
    frozen = export_guard.capture(root, "原始快照")
    if sum(key.lower().endswith(".eprj3") for key in frozen) != 1:
        raise ValueError("原始快照必须包含唯一 .eprj3 入口")

    # 解码同时拒绝非标准常量及指数溢出，不能等封存后再判断。
    def finite_number(token):
        number = float(token)
        if not isfinite(number):
            raise ValueError("无效就绪回包数值")
        return number

    try:
        doctor = json.loads(run([*adapter, "doctor"]), object_pairs_hook=nets.unique_object,
                            parse_float=finite_number, parse_constant=finite_number)
        value = doctor.get("value") if type(doctor) is dict else None
        if type(value) is not dict or doctor.get("ok") is not True or value.get("ok") is not True:
            raise ValueError("客户端未就绪")
        editor = value.get("version")
        if type(editor) is not str or not editor or editor.strip() != editor or not editor.isprintable():
            raise ValueError("无效客户端版本")
    except (OSError, TypeError, ValueError, OverflowError, RuntimeError, subprocess.SubprocessError):
        raise RuntimeError("导出工具检查失败：客户端未就绪") from None
    js = Path(__file__).with_name("export-nets.js").resolve()
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / "project"
        copied = export_guard.capture(root, "复制阶段", dest=copy)
        export_guard.compare(frozen, copied, "复制期间原工程")
        export_guard.check(frozen, root, copy, "复制后")
        export_guard.validate_copy(copy, frozen)
        flags = ["--args", json.dumps(options)] if options["drc"] else []
        export_guard.check(frozen, root, copy, "送读前")
        try:
            payload = run([*adapter, "run", "--dir", str(copy), "--file", str(js),
                           "--timeout", "150000", *flags])
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            export_guard.check(frozen, root, copy, "重开")
            raise RuntimeError("重开副本的客户端导出失败") from None
        export_guard.check(frozen, root, copy, "重开")

        raw = json.loads(payload, object_pairs_hook=nets.unique_object)
        if "forgepcb" in raw:
            raise ValueError("拒绝重封已有导出证据")

        def retain_failure(error, native, results):
            if any(native[side] is False for side in ("schematic", "layout")):
                export_guard.check(frozen, root, copy, "诊断前")
                raise ExportEvidenceError(str(error), native, results) from None

        try:
            sch, pcb, _ = nets.decode(payload, diagnose_empty=options["drc"])
        except nets.EmptyComponents as error:
            # A known DRC failure survives the rejected export, not a seal or a
            # connectivity verdict. Never borrow a result from another capture.
            native = nets.review_empty_export(raw["value"].get("drc"))
            retain_failure(error, native, dict(connectivity="UNKNOWN", properties="UNKNOWN"))
            raise ValueError(str(error)) from None
        count = export_coverage.ground_count(raw["value"]) if options["ground"] else None
        if options.get("ground_geometry"):
            from .pour_evidence import require_saved_export_ground

            export_coverage.ground_geometry(raw["value"], count,
                                            target=options.get("ground_target"), sides=(sch, pcb))
            require_saved_export_ground(copy, frozen, payload, raw["value"]["groundGeometry"])
        report = nets.check(sch, pcb, args.limit)
        if options["drc"]:
            drc = raw["value"]["drc"]
            try:
                report["native"] = nets.review(drc)
            except ValueError as error:
                retain_failure(error, nets.review_domains(drc), report)
                raise
            if options["ground"]:
                report["ground_fills"] = count
            report["status"] = ("PASS" if report["native"]["status"] == report["connectivity"] == "PASS"
                                else "FAIL")

        export_guard.verify_target(out, root)
        export_guard.check(frozen, root, copy, "封存前")
        # 只生成内存中的候选摘要。只有通过发布前再核且独占发布后才交出证据。
        evidence = nets.seal(raw, project.digest(frozen), editor)
        raw["forgepcb"] = evidence
        def ready_to_publish():
            export_guard.verify_target(out, root)
            export_guard.check(frozen, root, copy, "发布前")

        export_guard.publish(out, project.canonical(raw), verify=ready_to_publish)
        return report | evidence


def _workbench(args, *, si3_authorize=None, anomaly_authorize=None, continuation_authorize=None,
               requested_source_factory=None):
    from .configuration_service import ConfigurationService
    from .workbench_gui import launch

    initial = (args.db, args.origin) if args.db is not None else None

    def open_service(db, origin):
        return ConfigurationService.open(db, origin)

    def open_initial(db, origin):
        service = ConfigurationService.open(db, origin, expected_pin=args.pin)
        if args.pin is None:
            return service
        # Render the same independently pinned snapshot; do not reread it unpinned.
        return service, service.show(expected_pin=args.pin)

    options = {"si3_authorize": si3_authorize} if si3_authorize is not None else {}
    if anomaly_authorize is not None:
        from .workbench_anomaly import hosted_anomaly_reader
        options["anomaly_reader"] = hosted_anomaly_reader(authorize=anomaly_authorize)
    if continuation_authorize is not None:
        options["continuation_authorize"] = continuation_authorize
    if requested_source_factory is not None and initial is not None and args.pin is not None:
        from .workbench_requested_entry import attach

        prepared = open_initial(*initial)
        binding = attach(requested_source_factory, prepared[0], args.pin)
        used = False

        def take_pinned_initial(db, origin):
            nonlocal used
            if used or (db, origin) != initial:
                if binding is not None:
                    binding.retire()
                raise ValueError("已固定的初始工作区被更换")
            used = True
            return prepared

        def ordinary_open(db, origin):
            if binding is not None:
                binding.retire()
            return open_service(db, origin)

        if binding is not None:
            options.update(binding.readers)
            options["current_request_pin_guard"] = binding.keep_for
        try:
            launch(open_service=ordinary_open, initial=initial, open_initial=take_pinned_initial, **options)
        finally:
            if binding is not None:
                binding.retire()
    else:
        launch(open_service=open_service, initial=initial, open_initial=open_initial, **options)
    return {"status": "OK"}


def execute(args, *, si3_authorize=None, anomaly_authorize=None, continuation_authorize=None,
            feedback_authorize=None, requested_source_factory=None):
    if args.command == "control":
        from . import control
        return control.build(args,export)
    if args.command == "host":
        from . import project_host
        return project_host.command(args)
    if args.command == "assign":
        from . import resources
        return resources.command(args)
    if args.command == "workbench":
        grants = {k: v for k, v in (("si3_authorize", si3_authorize), ("anomaly_authorize", anomaly_authorize),
                                     ("continuation_authorize", continuation_authorize))
                  if v is not None}
        if requested_source_factory is not None:
            grants["requested_source_factory"] = requested_source_factory
        return _workbench(args, **grants)
    if args.command == "config":
        from . import configuration_cli
        grants = {k: v for k, v in (("si3_authorize", si3_authorize), ("anomaly_authorize", anomaly_authorize),
                                     ("continuation_authorize", continuation_authorize))
                  if v is not None}
        if feedback_authorize is not None and args.config_action == "facts":
            grants["feedback_authorize"] = feedback_authorize
        return configuration_cli.command(args, **grants)
    if args.command == "circuit":
        from . import circuit_cli
        return circuit_cli.command(args)
    if args.command == "native-files":
        from . import native_files
        files = native_files.NativeFileSet(args.entry[0], tuple(args.page), args.pcb[0], tuple(getattr(args, "panel", None) or ()))
        paths = {name + "_path": (getattr(args, name) or [None])[0]
                 for name in ("evidence", "pin_inventory", "schematic_netlist", "pcb_netlist", "assembly_intent",
                              "pose_observation", "pose_reference")}
        identity_path = None if args.identity is None else args.identity[0]
        diagnostic = {"diagnose_saved_font": True} if getattr(args, "diagnose_saved_font", False) else {}
        multipage = getattr(args, "diagnose_multipage_pins", False)
        multipage_option = {"diagnose_multipage_pins": True} if multipage else {}
        if getattr(args, "require", None):
            for name in ("verification_report", "bom", "positions", "assembly_bom", "assembly_positions",
                         "board_outline", "clearance_rules", "copper_terminals", "residual_relation",
                         "residual_intent", "parent_identity"):
                paths[name + "_path"] = (getattr(args, name) or [None])[0]
            if "saved-residual" in args.require and args.parent_entry and args.parent_page and args.parent_pcb:
                paths["parent_files"] = native_files.NativeFileSet(args.parent_entry[0], tuple(args.parent_page),
                                                                 args.parent_pcb[0])
            from . import native_file_strict
            return native_file_strict.inspect(files, required=args.require, identity_path=identity_path,
                                              **paths, **diagnostic, **multipage_option)
        report = (native_files.inspect(files, **diagnostic) if identity_path is None else
                  native_files.inspect_retained(files, identity_path=identity_path, **paths, **diagnostic,
                                                **multipage_option))
        output = report.record()
        if multipage:
            from .native_multipage_pins import attach

            attach(output, report)
        return output
    if args.command == "fabrication":
        from . import fabrication
        return fabrication.build(args)
    if args.command == "timer":
        if bool(args.scripts) != bool(args.format_dir):
            raise ValueError("生成工程需同时指定 --scripts 与 --format-dir")
        result = oscillator.build(args)
        if args.scripts and result["status"] == "PASS":
            from . import timer_board
            return timer_board.build(args, result, export)
        return result
    if args.command == "routes":
        return routing.check(args.source, args.target, args.limit)
    if args.command == "init":
        return project.init(args.project, args.state, args.task)
    if args.command == "resume":
        return project.resume(args.project, args.state, args.limit)
    if args.command == "checkpoint":
        with closing(project.open_state(args.state, write=True)) as db:
            return project.save(db, args.project, args.task, args.parent, args.expect)
    if args.command == "restore":
        return project.restore(args.state, args.out, args.revision)
    if args.command == "export":
        return export(args)
    if args.command == "positions":
        left, right = args.nets or (None, None)
        return placement.compare(placement.read(args.source, left), placement.read(args.target, right),
                                 limit=args.limit, offset=args.offset, by_uid=bool(args.nets))
    if args.command == "inspect":
        return index.inspect(args.source.read_bytes(), args.net, args.offset, args.limit,
                             args.project, args.index)
    sch, pcb, evidence = nets.decode(args.source.read_bytes())
    if args.command == "check":
        binding = index.guard(evidence, args.project)
        if binding.get("status") == "STALE":
            return binding
        return nets.check(sch, pcb, args.limit) | binding
    if args.command == "diff":
        after, after_pcb = nets.load(args.target)
        report = nets.compare(sch, after, args.limit)
        report["cross_checks"] = [nets.check(a, b, 0)["connectivity"]
                                  for a, b in ((sch, pcb), (after, after_pcb))]
        return report
    raise ValueError("未知命令")


def main(argv=None, *, si3_authorize=None, anomaly_authorize=None, continuation_authorize=None,
         feedback_authorize=None, requested_source_factory=None):
    from . import circuit_cli, configuration_cli

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    from . import project_host
    project_host.add_parser(commands)
    p = commands.add_parser("control", help="分配接口，生成双页 MCU 控制板并进行客户端复验")
    p.add_argument("source", type=Path)
    for field in ("library","layout","scripts","format-dir","out"):
        p.add_argument("--"+field, type=Path, required=True)
    p.add_argument("--firmware", type=Path)
    p.add_argument("--node", default="node")
    p.add_argument("--measure", action="store_true")
    p = commands.add_parser("assign", help="按物理封装和接口需求分配复用功能")
    p.add_argument("source", type=Path)
    p.add_argument("--library", type=Path, required=True)
    p.add_argument("--firmware", type=Path, help="逐模式核对声明的 GPIO 复用和外围模块使能")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--measure", action="store_true")
    configuration_cli.add_parser(commands)
    p = commands.add_parser(
        "workbench", help="打开离线中文逻辑配置工作台",
        description="打开已初始化的逻辑工作区。也可不带参数打开窗口，再选择数据库和对应的独立来源锚。",
        epilog=("没有工作区时，先准备独立提供的工程包，再用 python -m forgepcb config init --db DB --origin ORIGIN "
                "--bundle BUNDLE 初始化。打开文件不会授权读取独立结果或建议。"))
    source = p.add_mutually_exclusive_group()
    source.add_argument("--db", type=Path, help="已有本地逻辑工作区数据库")
    source.add_argument("--workspace", dest="db", type=Path, help="--db 的别名")
    p.add_argument("--origin", type=Path, help="单独保存的工程锚点文件")
    p.add_argument("--pin", help="独立保存的可信工作区尾针，可用于拒绝历史回退")
    circuit_cli.add_parser(commands)
    native = commands.add_parser("native-files", help="离线观察明确指定的嘉立创工程文件，不调用客户端")
    native_actions = native.add_subparsers(dest="native_files_action", required=True)
    n = native_actions.add_parser("inspect", help="只读列出文件、声明文档身份及未核领域",
        epilog=("示例：python -m forgepcb native-files inspect --entry board/project.eprj3 "
                "--page board/page1.esch2 --page board/page2.esch2 --pcb board/layout.epcb2 "
                "--identity retained.json --evidence evidence.json --schematic-netlist sch.json "
                "--pcb-netlist pcb.json --require dual-netlist"))
    n.add_argument("--entry", required=True, action="append", type=Path, help="工程根目录下唯一的 .eprj3")
    n.add_argument("--page", required=True, action="append", type=Path, help="明确提供每一已声明 .esch2 页，可重复")
    n.add_argument("--pcb", required=True, action="append", type=Path, help="明确提供唯一的 .epcb2")
    n.add_argument("--panel", action="append", type=Path,
                   help="Explicit empty .epan2 carrier for ordinary observation only")
    n.add_argument("--identity", action="append", type=Path, help="独立留存的比对 JSON，不是授权")
    n.add_argument("--evidence", action="append", type=Path, help="同版独立坐标与补充原件摘要的 JSON")
    n.add_argument("--pin-inventory", action="append", type=Path, help="显式指定独立引脚表 JSON")
    n.add_argument("--schematic-netlist", action="append", type=Path, help="显式指定原理图网表原件 JSON")
    n.add_argument("--pcb-netlist", action="append", type=Path, help="显式指定 PCB 网表原件 JSON")
    n.add_argument("--assembly-intent", action="append", type=Path, help="显式指定装配意向原件 JSON，不核实际装配")
    n.add_argument("--pose-observation", action="append", type=Path, help="显式指定独立留存的同版原位姿观测")
    n.add_argument("--pose-reference", action="append", type=Path, help="显式指定独立留存的同版位姿与锁参考")
    n.add_argument("--verification-report", action="append", type=Path, help="独立留存的同版 verification.json；摘要由 --evidence 提供")
    n.add_argument("--bom", action="append", type=Path, help="显式指定全件 BOM 原始 TSV")
    n.add_argument("--positions", action="append", type=Path, help="全件位置原始 TSV")
    n.add_argument("--assembly-bom", action="append", type=Path, help="机贴 BOM 原始 TSV")
    n.add_argument("--assembly-positions", action="append", type=Path, help="机贴位置原始 TSV")
    n.add_argument("--board-outline", action="append", type=Path, help="可选独立留存板框，不能替代厚度或工艺证据")
    n.add_argument("--clearance-rules", action="append", type=Path,
                   help="仅 saved-clearance 使用的独立同版有限净距规则原件；摘要由 --evidence 提供")
    n.add_argument("--copper-terminals", action="append", type=Path,
                   help="仅 saved-copper-path 使用的独立同版端点对原件；摘要由 --evidence 提供")
    n.add_argument("--parent-entry", action="append", type=Path, help="仅 saved-residual 使用的父版 .eprj3")
    n.add_argument("--parent-page", action="append", type=Path, help="仅 saved-residual 使用的父版显式页，可重复")
    n.add_argument("--parent-pcb", action="append", type=Path, help="仅 saved-residual 使用的父版 .epcb2")
    n.add_argument("--parent-identity", action="append", type=Path, help="独立留存的父版原件清单")
    n.add_argument("--residual-relation", action="append", type=Path,
                   help="仅 saved-residual 使用的独立父子关系原件；摘要由 --evidence 提供")
    n.add_argument("--residual-intent", action="append", type=Path,
                   help="仅 saved-residual 使用的独立两版端点及保留意图；摘要由 --evidence 提供")
    n.add_argument("--diagnose-saved-font", action="store_true",
                   help="仅诊断已选 PCB 保存字节的 FONT/STRING 候选键，不作为校验通过依据")
    n.add_argument("--diagnose-multipage-pins", action="store_true",
                   help="仅诊断本次已读取的双网表和保存文件的显式多页脚身份，不更改原判定")
    from .native_file_strict import DOMAINS
    n.add_argument("--require", action="append", choices=DOMAINS,
                   help="只核指定域，可重复：dual-netlist 比对两份独立网表；saved-endpoints 核已存端点与独立网表。"
                        "saved-pcb-nets 仅核保存板 PAD_NET 与同版 PCB 网表，不证明原理图或实际导通。"
                        "saved-poses 核保存位姿和锁；assembly 核装配声明与已存件，不证明实体装配。"
                        "assembly-tables 对账原始装配表；saved-position-tables 核保存位姿与位置表；"
                        "embedded-pads 核局部关联，endpoint-pad-crosscheck 交叉核对保存端点与嵌入焊盘；"
                        "board-frame 核独立板框，rectangular-copper 核受支持的矩形焊盘铜形，"
                        "layer-thickness 只核保存逐层记录；clearance-inputs 只读保存走线/通孔，净距不判。"
                        "saved-clearance 只核所选支持图元的板边、铜间距和贯通孔尺寸，不判连通或 DRC；"
                        "saved-copper-path 只核独立声明的一对端点之间保存的裸铜路径；"
                        "saved-residual 只读复核同工况父子保存原件，不给删除许可。"
                        "缺证或矛盾返回非零；默认仅观察")
    p = commands.add_parser("fabrication", help="从定时器候选版本导出并核对本地制造资料")
    p.add_argument("source", type=Path, help="timer 原生模式输出目录")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--scripts", type=Path, required=True)
    p.add_argument("--node", default="node")
    p.add_argument("--measure", action="store_true")
    p = commands.add_parser("timer", help="按频率选择 555 阻容并测量 ngspice 波形")
    p.add_argument("source", type=Path, help="定时器需求 JSON")
    p.add_argument("--model", type=Path, help="定时器行为模型参数")
    p.add_argument("--tolerance", type=Path, help="对 R1、R2、C1 按指定容差执行八角点仿真")
    p.add_argument("--ngspice", type=Path, help="本地可信的 ngspice 共享库")
    p.add_argument("--scripts", type=Path, help="生成原生工程所需的外部写入脚本目录")
    p.add_argument("--format-dir", type=Path, help="含 validate.js 和 validate-source.js 的目录")
    p.add_argument("--node", default="node")
    p.add_argument("--out", type=Path, required=True, help="新的输出目录")
    p.add_argument("--measure", action="store_true")
    for name, label in [("init", "保存首个原生工程检查点"), ("resume", "核对现场并恢复任务卡"),
                        ("checkpoint", "为已复核的工程追加检查点"), ("restore", "恢复到新的工程目录")]:
        p = commands.add_parser(name, help=label)
        p.add_argument("--state", required=True, type=Path, help="本地 .forgepcb 文件")
        if name == "restore":
            p.add_argument("--out", required=True, type=Path)
            p.add_argument("--revision", help="默认恢复最后一个检查点")
        else:
            p.add_argument("project", type=Path)
        if name in ("init", "checkpoint"):
            p.add_argument("--task", required=True, help="下次继续的任务")
        if name == "checkpoint":
            p.add_argument("--parent", required=True, help="上次 resume 返回的 revision")
            p.add_argument("--expect", required=True, help="上次 resume 返回的 observed")
        p.add_argument("--limit", type=int, default=5, help="变化文件显示上限")
        p.add_argument("--measure", action="store_true")
    for name, label in [("export", "导出原理图和 PCB 原生网表并核对"),
                        ("check", "核验双网表"), ("diff", "按稳定身份比较两版原理图连接"),
                        ("routes", "按外部规则核对原生 PCB 直线走线"),
                        ("positions", "对照两版原生贴装坐标表"),
                        ("inspect", "分页查询原理图网络端点")]:
        p = commands.add_parser(name, help=label)
        p.add_argument("--measure", action="store_true", help="在标准错误单独输出耗时和字节数")
        p.add_argument("--limit", type=int, default=5, help="每类最多展示的条数")
        if name == "export":
            p.add_argument("project", type=Path)
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--scripts", type=Path, required=True)
            p.add_argument("--node", default="node")
            p.add_argument("--drc", action="store_true", help="同时检查原理图和 PCB 严格 DRC 与飞线")
        else:
            p.add_argument("source", type=Path)
        if name in ("diff", "positions", "routes"):
            p.add_argument("target", type=Path)
        if name == "positions":
            p.add_argument("--nets", type=Path, nargs=2, help="两版对应双网表，按稳定 ID 比较")
        if name in ("check", "inspect"):
            p.add_argument("--project", type=Path, help="比对导出时和现场的工程指纹")
        if name == "inspect":
            p.add_argument("--net", required=True)
            p.add_argument("--index", type=Path, help="可复用的本地 .forgeidx 文件")
        if name in ("inspect", "positions"):
            p.add_argument("--offset", type=int, default=0)
    args = parser.parse_args(argv)
    if args.command == "native-files" and (len(args.entry) != 1 or len(args.pcb) != 1
                                             or len(args.identity or ()) > 1):
        parser.error("native-files inspect 需要恰好一个 --entry 和 --pcb，以及至多一个 --identity")
    if args.command == "native-files":
        if args.panel and (len(args.panel) != 1 or args.identity or args.require or
                           args.diagnose_saved_font or args.diagnose_multipage_pins):
            parser.error("--panel supports one explicit empty panel in ordinary observation only")
        evidence_args = (args.evidence, args.pin_inventory, args.schematic_netlist, args.pcb_netlist,
                         args.assembly_intent, args.pose_observation, args.pose_reference)
        table_args = (args.verification_report, args.bom, args.positions, args.assembly_bom,
                      args.assembly_positions)
        if any(len(value or ()) > 1 for value in (*evidence_args, *table_args, args.board_outline,
                                                   args.clearance_rules, args.copper_terminals, args.parent_entry,
                                                   args.parent_pcb, args.parent_identity, args.residual_relation,
                                                   args.residual_intent)):
            parser.error("每种补充原件至多显式指定一次")
        if ({"assembly-tables", "saved-position-tables"}.intersection(args.require or ()) and any(table_args) and
                (not args.identity or not args.evidence)):
            parser.error("表格核对原件需同版 --identity 及 --evidence")
        if ({"embedded-pads", "board-frame", "rectangular-copper", "clearance-inputs", "saved-clearance"}.intersection(args.require or ())
                and args.board_outline and (not args.identity or not args.evidence)):
            parser.error("板框原件需同版 --identity 及 --evidence")
        if "saved-clearance" in (args.require or ()) and args.clearance_rules and (not args.identity or not args.evidence):
            parser.error("独立净距规则需同版 --identity 及 --evidence")
        if "saved-copper-path" in (args.require or ()) and args.copper_terminals and (not args.identity or not args.evidence):
            parser.error("独立铜路径端点需同版 --identity 及 --evidence")
        if (any(evidence_args) and not args.identity) or (any(evidence_args[1:]) and not args.evidence):
            parser.error("补充原件需同版 --identity 及 --evidence")
    if args.command == "config" and args.config_action == "seed" and args.draft_only:
        return configuration_cli.run_seed_draft_only(args)
    if args.command == "config" and args.config_action == "query" and args.mode is not None:
        return configuration_cli.run_mode_port_query(args)
    if args.command == "workbench" and ((args.db is None) != (args.origin is None)
                                        or (args.pin is not None and args.db is None)):
        parser.error("工作台需一并指定 --db 和 --origin；--pin 只能用于显式打开工作区")
    if getattr(args, "limit", 1) < 1 or getattr(args, "offset", 0) < 0 or getattr(args, "net", "x").strip() == "":
        parser.error("limit 必须为正，offset 不能为负，网络名不能为空")
    started = perf_counter()
    measure = getattr(args, "measure", False)
    try:
        inputs = [getattr(args, k, None) for k in ("source", "target", "library", "firmware", "layout", "tolerance", "model")]
        inputs.extend(getattr(args, "nets", None) or [])
        size = (sum(p.stat().st_size for p in inputs if p)
                if measure and any(inputs) and all(p.is_file() for p in inputs if p) else None)
        if hasattr(args, "state") and args.state.suffix != ".forgepcb":
            raise ValueError("本地检查点文件必须使用 .forgepcb 扩展名")
        grants = {k: v for k, v in (("si3_authorize", si3_authorize), ("anomaly_authorize", anomaly_authorize),
                                     ("continuation_authorize", continuation_authorize))
                  if v is not None}
        if feedback_authorize is not None and args.command == "config" and args.config_action == "facts":
            grants["feedback_authorize"] = feedback_authorize
        if requested_source_factory is not None and args.command == "workbench":
            grants["requested_source_factory"] = requested_source_factory
        data = execute(args, **grants)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, csv.Error,
            sqlite3.Error, subprocess.TimeoutExpired) as exc:
        data = {"status": "ERROR", "reason": str(exc)}
        if args.command == "config":
            from .transaction_inputs import IncompleteLogicalInput
            if isinstance(exc, IncompleteLogicalInput) and exc.model_gaps:
                data.update(input_revision=exc.input_revision, model_gaps=exc.model_gaps)
        size = None
        code = 2
    else:
        config_refused = args.command == "config" and (data.get("can_confirm") is False
                          or (args.config_action == "facts" and data.get("status") == "HOLD")
                          or (args.config_action == "continuation"
                              and data.get("status") in {"HOLD", "UNVERIFIED"})
                          or (args.config_action == "results"
                              and data.get("status") in {"HOLD", "UNVERIFIED"}))
        if args.command == "host":
            if data is None:
                return 0
            code = int(data["status"] not in ("OBSERVED", "COPIED"))
        elif args.command == "circuit":
            code = circuit_cli.exit_code(args, data)
        elif args.command == "native-files":
            code = (int(data["strict"]["state"] != "MATCH") if "strict" in data
                    else int(data["state"] != "OBSERVED"))
        else:
            code = int(config_refused or data.get("status") in {"STALE", "FAIL", "UNKNOWN"}
                       or data.get("connectivity") == "FAIL" or "FAIL" in data.get("cross_checks", []))
    if args.command == "workbench" and code == 0:
        return 0
    # Machine-facing commands also work when redirected to a legacy Windows codepage.
    line = json.dumps(data, ensure_ascii=args.command in ("config", "circuit", "workbench", "native-files", "host"), separators=(",", ":"))
    print(line)
    if measure:
        print(json.dumps({"command": args.command, "exit": code, "input_file_bytes": size,
                          "json_utf8_bytes": len(line.encode("utf-8")),
                          "elapsed_ms": round((perf_counter() - started) * 1000, 3)}), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
