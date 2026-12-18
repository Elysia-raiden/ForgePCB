"""独立导出专用门禁：只核固定原生字节清单，既不修文件也不锁外部写者。"""
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile

from . import project


def _category(path):
    if path:
        suffix = Path(path).suffix.lower()
        if suffix in project.EXTENSIONS:
            return suffix
    return "原生工程清单"


def _directory(folder):
    info = folder.lstat()
    return (stat.S_ISDIR(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def capture(folder, stage, *, dest=None):
    """不回显绝对路径、文件名或来源内容；已有公用快照仍按原始字节取摘要。"""
    try:
        if not _directory(folder):
            raise ValueError("不是普通工程目录")
        return project.snapshot(folder, dest)
    except (OSError, ValueError) as error:
        category = _category(getattr(error, "filename", None))
        raise ValueError(f"{stage}无法读取：{category}") from None


def compare(expected, observed, stage):
    differences = {}
    for compare_keys, kind in ((expected.keys() - observed.keys(), "缺失"),
                               (observed.keys() - expected.keys(), "新增"),
                               ((key for key in expected.keys() & observed.keys()
                                 if expected[key] != observed[key]), "字节变化")):
        categories = sorted({_category(key) for key in compare_keys})
        if categories:
            differences[kind] = "/".join(categories)
    if differences:
        detail = "，".join(kind + ":" + cat for kind, cat in differences.items())
        raise ValueError(f"{stage}已变化，拒绝导出（{detail}）")


def _copy_inventory(copy, expected, stage):
    """副本由 ForgePCB 新建，只容许输入清单和其必要父目录。

    未登记文件/目录只核类型与是否存在，不读内容。工具自己的临时工件必须在
    送读工程之外；不能依据文件名猜某项增补无关。源仍沿用原生快照合同。
    """
    directories = {parent.as_posix() for key in expected for parent in PurePosixPath(key).parents}
    pending, extra = [copy], set()
    try:
        if not _directory(copy):
            raise ValueError(f"{stage}无法读取：原生工程目录")
        while pending:
            folder = pending.pop()
            for path in folder.iterdir():
                info = path.lstat()
                kind = path.relative_to(copy).as_posix()
                if (stat.S_ISLNK(info.st_mode)
                        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                    raise ValueError(f"{stage}无法读取：{_category(path)}（非常规对象）")
                if stat.S_ISDIR(info.st_mode):
                    if kind in directories:
                        pending.append(path)
                    else:
                        extra.add("未登记目录")
                elif not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"{stage}无法读取：{_category(path)}（非常规对象）")
                elif path.suffix.lower() not in project.EXTENSIONS:
                    extra.add("未登记文件")
    except OSError as error:
        category = _category(getattr(error, "filename", None))
        raise ValueError(f"{stage}无法读取：{category}") from None
    if extra:
        raise ValueError(f"{stage}已变化，拒绝导出（新增:{'/'.join(sorted(extra))}）")


def check(expected, root, copy, stage):
    """分别比对源与实际交给客户端的同一目录，不以网络导出结果回填。"""
    for folder, label in ((root, "原工程"), (copy, "副本")):
        where = stage + label
        if folder == copy:
            _copy_inventory(copy, expected, where)
        compare(expected, capture(folder, where), where)


def validate_copy(copy, expected):
    try:
        project.validate(copy, expected)
    except (OSError, KeyError, TypeError, ValueError):
        raise ValueError("送读前副本未通过 .eprj3 入口及原理图/PCB 清单校验") from None


def output_path(target, source):
    resolved = target.resolve()
    if target.exists() or target.is_symlink() or resolved.is_relative_to(source):
        raise ValueError("输出需为工程目录外的新文件")
    return resolved


def verify_target(target, source):
    """再次拒绝目标占用或重定向；最后仍由独占创建保证不覆盖。"""
    if target.exists() or target.is_symlink():
        raise FileExistsError("导出目标已存在，未覆盖")
    if target.resolve() != target or target.is_relative_to(source):
        raise ValueError("导出目标位置已变化")


def publish(target, payload, *, verify):
    """同卷草稿，核对后独占发布；异常没有可用新文件，也不移除已有目标。

    verify 只是两份最终观测。不能锁住独立编辑器、发现两次观测间的 A→B→A，
    或保证观察之后没有写入；摘要仍明确绑定留存的原始输入字节。
    """
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent) as temp:
            draft = Path(temp) / "unpublished"
            draft.write_bytes(payload.encode("utf-8"))
            verify()
            os.link(draft, target)
    except FileExistsError:
        raise FileExistsError("导出目标已存在，未覆盖") from None
    except OSError:
        raise OSError("导出结果未能独占发布") from None
