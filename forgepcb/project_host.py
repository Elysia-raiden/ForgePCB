"""Single-process local project host. Observations are not grants or approvals."""
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import secrets
import sqlite3
import stat
import sys
import tempfile

from . import native_files as nf, native_file_strict as strict, project
from .nets import unique_object


def _stamp(root, key):
    # Empty variant/config files are legitimate opaque sidecars, not empty
    # schematic pages. Do not relax the native document reader.
    path = root / key
    if path.suffix.lower() in (".evar", ".ecfg"):
        info = path.lstat()
        if not info.st_size:
            if not stat.S_ISREG(info.st_mode) or nf._is_link(info) or info.st_nlink != 1:
                raise ValueError("无效的工程附属文件")
            return (nf._ident(root.lstat()), (), nf._ident(info), 0,
                    info.st_mtime_ns, info.st_ctime_ns)
    return nf._stamp(root, key, limit=nf._FILE_LIMIT)


def _bytes(root, key, stamp):
    if stamp[3]:
        return nf._selected_bytes(root, key, stamp, limit=nf._FILE_LIMIT)
    if _stamp(root, key) != stamp:
        raise ValueError("附属文件已变化")
    return b""


def _inventory(root, *, panel=None):
    if nf._is_link(root.lstat()) or not root.is_dir():
        raise ValueError("请选择真实工程目录")
    paths = tuple(project.native_files(root))
    if panel is not None:
        if not nf._relative(panel.as_posix()) or panel.suffix.lower() != ".epan2":
            raise ValueError("PANEL 须为工程根内的相对 .epan2 路径")
        panel = root / panel
    if len(paths) > 3 * nf._PAGE_LIMIT + 2:
        raise ValueError("超出本地单板观察范围")
    entries = [p for p in paths if p.suffix.lower() == ".eprj3"]
    pages = tuple(p for p in paths if p.suffix.lower() == ".esch2")
    boards = [p for p in paths if p.suffix.lower() == ".epcb2"]
    if len(entries) != 1 or entries[0].parent != root or len(boards) != 1:
        raise ValueError("要求一个根入口和一块 PCB，不自动选择候选")
    panels = () if panel is None else (panel,)
    files = nf.NativeFileSet(entries[0], pages, boards[0], panels)
    nf._selected(files)
    names = tuple(p.relative_to(root).as_posix() for p in (*paths, *panels))
    if not all(nf._relative(k) for k in names) or len({k.casefold() for k in names}) != len(names):
        raise ValueError("原生路径不唯一或不受支持")
    stamps = {k: _stamp(root, k) for k in names}
    if sum(v[3] for v in stamps.values()) > nf._SET_LIMIT:
        raise ValueError("本次原件总量超过限制")
    return files, stamps


@dataclass(frozen=True)
class _Cut:
    files: nf.NativeFileSet
    stamps: dict
    hashes: dict

    @classmethod
    def capture(cls, root, *, panel=None):
        files, stamps = _inventory(root, panel=panel)
        hashes = {k: sha256(_bytes(root, k, s)).hexdigest()
                  for k, s in stamps.items()}
        if _inventory(root, panel=panel)[1] != stamps:
            raise ValueError("捕获期间文件集已变更")
        return cls(files, stamps, hashes)

    @property
    def fingerprint(self):
        return project.digest(self.hashes)

    def current(self):
        try:
            root = self.files.entry.parent
            panel = self.files.panels[0].relative_to(root) if self.files.panels else None
            return self == self.capture(root, panel=panel)
        except (OSError, ValueError):
            return False


def export_copy(root, destination, expected):
    """Copy native originals only, never workspaces, sidecar reports or credentials."""
    from .builder import _promote_preflight

    root, destination = root.absolute(), destination.absolute()
    if (destination.exists() or destination.is_symlink() or
            destination.resolve().is_relative_to(root.resolve(strict=True))):
        raise ValueError("导出须选择原工程之外的新目录")
    cut = _Cut.capture(root)
    if cut.fingerprint != expected:
        raise ValueError("工程指纹已变化，拒绝导出")
    project.validate(root, cut.hashes)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp)
        for name, stamp in cut.stamps.items():
            output = stage / name
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as stream:
                stream.write(_bytes(root, name, stamp))
        if project.snapshot(stage) != cut.hashes or not cut.current():
            raise ValueError("原件或导出副本变化")
        _promote_preflight(stage, destination)
    return dict(status="COPIED", scope="native_files_only", fingerprint=expected,
                files=len(cut.hashes), engineering_approval=False)


def _sources(manifest):
    if manifest is None:
        return {}
    raw = nf._json_input(manifest, limit=nf._RECORD_LIMIT)[3]
    doc = json.loads(raw, object_pairs_hook=unique_object)
    if (type(doc) is not dict or set(doc) != {"format", "files"}
            or doc["format"] != "forgepcb.host-sources/1" or type(doc["files"]) is not dict):
        raise ValueError("来源目录格式错误")
    allowed = {"identity_path"} | {k for _, roles in strict._CHECKS.values() for k in roles}
    result = {}
    for role, key in doc["files"].items():
        slot = role + "_path"
        if slot not in allowed or not nf._relative(key):
            raise ValueError("未知来源或非法相对路径")
        result[slot] = manifest.absolute().parent / key
    return result



def _reference_view(cut, state, ref):
    """Reconstruct literal occurrences, never a netlist, library choice or UID alias."""
    from . import jlc_adapter

    hits, count, skipped = [], 0, []
    for key, stamp in cut.stamps.items():
        suffix = Path(key).suffix.lower()
        if suffix not in (".esch2", ".epcb2"):
            continue
        raw = _bytes(cut.files.entry.parent, key, stamp)
        evidence = jlc_adapter._Evidence()
        artifact = jlc_adapter.artifact(raw, location=key)
        doc = jlc_adapter._records(artifact, evidence, read_pad_nets=False, composite=True)
        if not doc or doc[0][0] != ("PCB" if suffix == ".epcb2" else "SCH_PAGE"):
            skipped.append(key)
            continue
        (kind, uid), records, _, _ = doc
        attributes = {}
        for attr in records.get("ATTR", ()):
            data = attr.body or {}
            if data.get("key") == "Designator" and nf._label(data.get("parentId")):
                attributes.setdefault(data["parentId"], []).append((data.get("value"), attr.source.locator))
        for part in records.get("COMPONENT", ()):
            local = part.header["id"]
            refs = list(attributes.get(local, ()))
            inline = (part.body or {}).get("attrs")
            if type(inline) is dict and "Designator" in inline:
                refs.append((inline["Designator"], part.source.locator))
            if not any(value == ref for value, _ in refs):
                continue
            count += 1
            if len(hits) < 32:
                hits.append(dict(file=key, domain=kind, document=uid, local_id=local,
                                 source=part.source.locator, ticket=part.source.ticket,
                                 designation_source=next(loc for v, loc in refs if v == ref),
                                 conflicting=any(v != ref for v, _ in refs)))
    return dict(status="REFERENCE_ONLY", native_state=state, designator=ref, items=hits,
                total_observed=count, omitted=count-len(hits), skipped=skipped,
                connectivity="UNVERIFIED", selected_library=None, engineering_approval=False)


class ProjectHost:
    """One owner, one project and one current observation per stdio session."""

    def __init__(self, root, *, sources=None, parent_root=None):
        self.root = root.absolute()
        self.sources = _sources(sources)
        self.manifest = sources
        self.parent_root = parent_root
        self.closed = False
        self._observation_epoch = 0
        self._declaration_operation = None
        self._retire()

    def _retire(self):
        self.key = self.cut = self.native_state = None
        self._placement_change = None
        self._client_drc = self._client_board = None
        self._client_nets = self._client_pin_key = self._client_pin_capture = None
        self._checkpoint_change = None
        self._endpoint_pose_recheck = None
        self._checkpoint_review = None
        self._checkpoint_value = None
        self._checkpoint_value_set = None

    def bind_checkpoint_review(self, previous, before, after, *, current):
        from .checkpoint_change import bind_review

        bind_review(self, previous, before, after, current)

    def bind_checkpoint_value_v2(self, *, sample):
        """Install a synthetic, owner-only declaration reader, never a wire grant."""
        from .native_value_readback import bind_checkpoint

        bind_checkpoint(self, sample)

    def bind_checkpoint_value_pair_v2(self, previous, *, sample):
        """Install one joint before/after holder on the same read-only view."""
        from .native_value_readback import bind_checkpoint

        bind_checkpoint(self, sample, previous)

    def prepare_checkpoint_value_set(self, previous, *, plan):
        """Freeze a trusted local plan before the synthetic output root exists."""
        from .protected_declarations import prepare

        return prepare(self, previous, plan)

    def bind_checkpoint_value_set(self, previous, *, operation, sample):
        """Bind an independently linked, current joint sample, never a wire grant."""
        from .protected_declarations import bind

        bind(self, previous, operation, sample)

    def bind_checkpoint_change(self, previous, *, current):
        from .checkpoint_change import bind

        bind(self, previous, current)

    def bind_endpoint_pose_recheck(self, previous, *, current):
        """Return a withdrawal function for this observation.

        Requests/observations are serial. For concurrent withdrawal, call
        the returned function before replacing the retained pair or authority.
        It waits for any admitted stdio delivery to finish flushing.
        """
        from .native_endpoint_pose_review import bind

        return bind(self, previous, current)

    def bind_client_drc(self, scope, *, current, read):
        """Only the local owner may register a retained client check for this observation."""
        from .client_drc import Scope

        if (self.closed or self.cut is None or self._client_drc is not None or type(scope) is not Scope
                or not callable(read) or not callable(current) or self.key != scope.observation_id
                or self.root != self.cut.files.entry.parent
                or self.cut.fingerprint != scope.fingerprint or self._client_board != scope.document):
            raise ValueError("需要当前板及独立客户端检查依据")
        self._client_drc = scope, current, read, self.cut

    def bind_client_netlists(self, scope, *, current, read, pin_capture=None):
        """Register a separate retained pair. One page, one board, no native approval.

        The optional trusted pin_capture returns a Capture (or None) from one
        owner snapshot of the same live grant and the exact retained originals.
        The holder must sample them jointly, not compose current() and read().
        Legacy owners keep the four-key operation, not the opt-in pin views.
        """
        from .client_netlists import Scope, matches_documents

        if (self.closed or self.cut is None or self._client_nets is not None or type(scope) is not Scope
                or not callable(read) or not callable(current)
                or (pin_capture is not None and not callable(pin_capture)) or self.key != scope.observation_id
                or self.root != self.cut.files.entry.parent or self.cut.fingerprint != scope.fingerprint
                or self._client_board != scope.document
                or not self.cut.current()):
            raise ValueError("需要当前观察的独立客户端双表依据")
        entry = self.cut.files.entry.name
        documents = ((key, _bytes(self.root, key, stamp)) for key, stamp in self.cut.stamps.items()
                     if Path(key).suffix.lower() in (".esch2", ".epcb2"))
        if (not matches_documents(scope, entry, _bytes(self.root, entry, self.cut.stamps[entry]), documents)
                or not self.cut.current()):
            raise ValueError("客户端双表的页板归属未核实")
        self._client_pin_key = secrets.token_bytes(32) if pin_capture is not None else None
        self._client_pin_capture = pin_capture
        self._client_nets = scope, current, read, self.cut

    def _client_report(self, document, get_link, summarize, *, pin_capture=None):
        link = get_link()
        if link is None:
            return dict(status="UNVERIFIED"), None
        scope, current, read, cut = link

        def attached():
            return (not self.closed and get_link() is link and self.cut is cut
                    and self.root == cut.files.entry.parent and self.key == scope.observation_id)

        if not attached():
            return dict(status="STALE"), None
        if scope.document != document:
            return dict(status="UNVERIFIED"), None

        if pin_capture is not None:
            from .client_netlists import Capture

            def sample():
                if not attached() or not cut.current():
                    return None
                try:
                    captured = pin_capture()
                except Exception:
                    return None
                if (type(captured) is Capture and type(captured.scope) is type(scope)
                        and captured.scope == scope and type(captured.originals) is tuple
                        and all(type(raw) is bytes for raw in captured.originals)
                        and cut.current() and attached()):
                    return captured.originals
                return None

            originals = sample()
            if originals is None:
                return dict(status="STALE"), None
            try:
                result = summarize(scope, originals)
            except Exception:
                result = None

            def retained():
                # Validate the same bytes and authority at one final owner
                # sample. Saved cut and attachment still have separate fences.
                return sample() == originals

            if result is None:
                return dict(status="UNVERIFIED"), retained
            return dict(result, native_state=self.native_state), retained

        def live():
            try:
                grant = current()
            except Exception:
                return False
            return type(grant) is type(scope) and grant == scope and attached()

        if not live() or not cut.current() or not attached():
            return dict(status="STALE"), None
        try:
            raw = read()
            # The optional instance review crosses a second boundary: do not
            # inspect saved declarations after losing the original grant.
            if getattr(scope, "page_reply_sha256", None) is not None:
                if not live() or not cut.current() or not attached():
                    return dict(status="STALE"), None
            result = summarize(scope, raw)
        except Exception:
            result = None
        if not live():
            return dict(status="STALE"), None

        def retained():
            # The last read-only owner sample is the handoff, not a lease.
            # Corroborate that sample with the saved files on both sides and
            # reject a session switch even if the new files are identical.
            return live() and cut.current() and live() and cut.current() and attached()

        if result is None:
            return dict(status="UNVERIFIED"), retained
        return dict(result, native_state=self.native_state), retained

    def bind_placement_change(self, previous, before, after, *, current):
        """Trusted in-process owner only. Observe again before changing the selection."""
        from .placement_binding import _valid_scope

        if (self.closed or self.cut is None or self._placement_change is not None
                or type(previous) is not ProjectHost or previous is self or previous.closed
                or previous.cut is None or self.parent_root is None
                or self.parent_root.absolute() != previous.root or previous.root == self.root):
            raise ValueError("需要两份当前观察及预设的前序工程")
        pair = current()
        if (type(pair) is not tuple or len(pair) != 2 or not all(map(_valid_scope, pair))
                or previous.key != pair[0].observation_id or self.key != pair[1].observation_id):
            raise ValueError("授权与当前观察不匹配")
        self._placement_change = previous, before, after, current, pair, previous.root, self.root

    def _change(self, document, local_id):
        from .placement_binding import preview_change, _valid_scope

        link = self._placement_change
        if link is None:
            return dict(status="UNVERIFIED"), None
        previous, before, after, provider, pair, old_root, new_root = link
        if (document, local_id) != (pair[1].document, pair[1].target.component_key):
            return dict(status="UNVERIFIED"), None

        def same_link():
            return (self._placement_change is link and not self.closed and not previous.closed
                    and self.key == pair[1].observation_id and previous.key == pair[0].observation_id
                    and previous.root == old_root and self.root == new_root
                    and isinstance(self.parent_root, Path) and self.parent_root.absolute() == old_root)

        def current():
            try:
                live = provider()
            except Exception:
                live = None
            if (type(live) is tuple and len(live) == 2 and all(map(_valid_scope, live))
                    and live == pair and same_link()):
                return pair
            # A transient loss is a retirement, not a request to try again.
            if self._placement_change is link:
                self._placement_change = None
            return None

        def retained():
            # The late owner sample is the handoff point. Check the two
            # capture contents on both sides and the live sessions last.
            left, right = previous.cut, self.cut
            return (current() is not None and left.current() and right.current()
                    and current() is not None and right.current() and left.current()
                    and previous.cut is left and self.cut is right and same_link())

        result = preview_change(previous, before, self, after, current=current)
        if self._placement_change is not link:
            return dict(status="STALE"), None
        if result["status"] == "REFERENCE_ONLY":
            result = dict(result, document=document, local_id=local_id)
        return result, retained

    def _observe(self):
        self._observation_epoch += 1
        self._retire()
        cut = _Cut.capture(self.root)
        report = nf.inspect(cut.files)
        if not cut.current():
            return dict(status="STALE")
        self.key, self.cut, self.native_state = secrets.token_hex(16), cut, report.state
        native = report.record()
        boards = [r["document_id"] for r in native["files"] if r["role"] == "PCB"]
        self._client_board = boards[0] if len(boards) == 1 else None
        return dict(status=report.state, observation_id=self.key,
                    fingerprint=cut.fingerprint, native=native,
                    scope="reference_only", engineering_approval=False)

    def _sources_current(self):
        # Compare role mappings, not JSON formatting or Windows path aliases.
        try:
            current = _sources(self.manifest)
        except (OSError, ValueError, TypeError, RecursionError):
            return False
        return (current.keys() == self.sources.keys() and
                all(str(path) == str(self.sources[role]) for role, path in current.items()))

    def _check(self, domains):
        if type(domains) is not list or not domains or any(d not in strict.DOMAINS for d in domains):
            raise ValueError("请选择受支持的检查域")
        slots = {"identity_path"} | {s for d in domains for s in strict._CHECKS[d][1]}
        paths = {s: p for s, p in self.sources.items() if s in slots}
        parent = None
        if "parent_files" in slots and self.parent_root is not None:
            parent = self.parent_root.absolute()
            paths["parent_files"], parent_stamps = _inventory(parent)
        rechecks = []
        report = strict.inspect(self.cut.files, required=domains, _keep_check=rechecks.append, **paths)
        answer = dict(status=report["strict"]["state"], result=report,
                      unconfigured_roles=sorted(s.removesuffix("_path") for s in slots - paths.keys()))
        # A retained observation has exactly one joint fence, even with
        # multiple domains. Unbound diagnostics need no retained payload.
        retained = report["state"] == "OBSERVED" and report["identity_state"] == "MATCH"
        if not rechecks and not retained and answer["status"] == "UNVERIFIED":
            return answer, None
        if len(rechecks) != 1 or not callable(rechecks[0]):
            return {"status": "STALE"}, None
        recheck = rechecks[0]
        if parent is None:
            return answer, recheck

        def current_pair():
            if not recheck():
                return False
            # The reader fences admitted originals, not files added after
            # enumeration. A second native page changes the predecessor.
            try:
                return _inventory(parent)[1] == parent_stamps
            except (ValueError, OSError):
                return False

        return answer, current_pair

    def request(self, msg):
        if self.closed:
            return dict(status="CLOSED")
        if type(msg) is not dict:
            raise ValueError("请求须为对象")
        if msg == {"op": "close"}:
            self.closed = True
            self._retire()
            return dict(status="CLOSED")
        if msg == {"op": "observe"}:
            return self._observe()
        if self.cut is None or msg.get("observation_id") != self.key:
            return dict(status="STALE")
        if not self.cut.current():
            self._retire()
            return dict(status="STALE")
        recheck = None
        checking = msg.get("op") == "check"
        if checking and set(msg) == {"op", "observation_id", "required"}:
            if not self._sources_current():
                self._retire()
                return dict(status="STALE")
            answer, recheck = self._check(msg["required"])
        elif msg.get("op") == "checkpoint-review" and set(msg) == {"op", "observation_id", "document", "local_id"}:
            if self._checkpoint_review is None:
                answer = dict(status="UNVERIFIED")
            else:
                answer, recheck = self._checkpoint_review(msg["document"], msg["local_id"])
        elif (msg.get("op") == "checkpoint-review" and msg.get("view") == "page_external_v2"
              and set(msg) == {"op", "observation_id", "document", "local_id", "view"}):
            reader, cut, key = self._checkpoint_value, self.cut, self.key
            if reader is None:
                return {"status": "UNVERIFIED", "reason": "holder_unverified"}
            answer, recheck = reader(msg["document"], msg["local_id"])
            if (answer["status"] == "STALE" or self.cut is not cut or not cut.current()
                    or (recheck is not None and not recheck()) or self.key != key or self.cut is not cut
                    or self._checkpoint_value is not reader):
                if self._checkpoint_value is reader:
                    self._checkpoint_value = None
                return {"status": "STALE"}
            # Unlike the generic footer, this restricted view does not expose
            # a fingerprint that depends on the private page declaration.
            return dict(answer, observation_id=key)
        elif (msg.get("op") == "checkpoint-review" and msg.get("view") == "page_external_set"
              and set(msg) == {"op", "observation_id", "document", "local_id", "view"}):
            reader, cut, key = self._checkpoint_value_set, self.cut, self.key
            if reader is None:
                return {"status": "UNVERIFIED", "reason": "holder_unverified"}
            answer, recheck = reader(msg["document"], msg["local_id"])
            if (answer["status"] == "STALE" or self.cut is not cut or not cut.current()
                    or (recheck is not None and not recheck()) or self.key != key or self.cut is not cut
                    or self._checkpoint_value_set is not reader):
                if self._checkpoint_value_set is reader:
                    self._checkpoint_value_set = None
                return {"status": "STALE"}
            return dict(answer, observation_id=key)
        elif msg.get("op") == "checkpoint-change" and set(msg) == {"op", "observation_id"}:
            if self._checkpoint_change is None:
                answer = dict(status="UNVERIFIED")
            else:
                answer, recheck = self._checkpoint_change()
        elif msg.get("op") == "endpoint-pose-recheck":
            if (set(msg) != {"op", "observation_id", "target_persistent_id"}
                    or not nf._label(msg["target_persistent_id"])):
                raise ValueError("需要当次观察和目标持久件键")
            reader = self._endpoint_pose_recheck
            return {"status": "UNVERIFIED"} if reader is None else reader(msg["target_persistent_id"])
        elif msg.get("op") == "client-drc" and set(msg) == {"op", "observation_id", "document"}:
            from . import client_drc

            answer, recheck = self._client_report(msg["document"], lambda: self._client_drc, client_drc.summarize)
        elif msg.get("op") == "client-nets" and set(msg) in (
                {"op", "observation_id", "document", "uid"},
                {"op", "observation_id", "document", "uid", "pin_view"},
                {"op", "observation_id", "document", "uid", "pin_view", "pin_cursor"}):
            from . import client_netlists

            uid = msg["uid"]
            if not nf._label(uid) or not nf._label(msg["document"]):
                raise ValueError("需要准确板标识和客户端器件 ID")
            pin_view = msg.get("pin_view")
            cursor = msg.get("pin_cursor")
            if ("pin_view" in msg and pin_view not in ("summary", "changes")
                    or "pin_cursor" in msg and (pin_view != "changes" or type(cursor) is not str)):
                raise ValueError("引脚续页只能用于 changes 视图")
            cut, key = self.cut, self._client_pin_key

            def summarize(scope, raw):
                offset = 0 if cursor is None else client_netlists.pin_offset(key, scope, uid, cursor)
                if offset is None:
                    return None
                options = {} if pin_view is None else dict(pin_view=pin_view, pin_offset=offset)
                if scope.page_reply_sha256 is None:
                    result = client_netlists.summarize(scope, raw, uid, **options)
                else:
                    documents = ((name, _bytes(cut.files.entry.parent, name, stamp))
                                 for name, stamp in cut.stamps.items()
                                 if Path(name).suffix.lower() in (".esch2", ".epcb2"))
                    result = client_netlists.summarize(scope, raw, uid, documents, **options)
                if result is not None and pin_view is not None:
                    end = offset + len(result["pins"])
                    result["pin_view"] = pin_view
                    result["next_pin_cursor"] = (client_netlists.pin_cursor(key, scope, uid, end)
                                                 if pin_view == "changes" and end < result["pin_differences"]
                                                 else None)
                return result

            if pin_view is None:
                answer, recheck = self._client_report(msg["document"], lambda: self._client_nets, summarize)
            elif self._client_pin_capture is None:
                answer = dict(status="UNVERIFIED")
            else:
                answer, recheck = self._client_report(msg["document"], lambda: self._client_nets, summarize,
                                                       pin_capture=self._client_pin_capture)
        elif msg.get("op") == "placement-change" and set(msg) == {"op", "observation_id", "document", "local_id"}:
            answer, recheck = self._change(msg["document"], msg["local_id"])
        elif msg.get("op") == "saved-stackup" and set(msg) == {"op", "observation_id", "document"}:
            from . import saved_stackup

            entry = self.cut.files.entry.name
            pcb = self.cut.files.pcb.relative_to(self.root).as_posix()
            answer = saved_stackup.observe(entry, _bytes(self.root, entry, self.cut.stamps[entry]),
                                           pcb, _bytes(self.root, pcb, self.cut.stamps[pcb]), msg["document"])
        elif msg.get("op") == "saved-placement" and set(msg) == {"op", "observation_id", "document", "local_id"}:
            from . import saved_placement

            entry = self.cut.files.entry.name
            pcb = self.cut.files.pcb.relative_to(self.root).as_posix()
            answer = saved_placement.observe(entry, _bytes(self.root, entry, self.cut.stamps[entry]),
                                             pcb, _bytes(self.root, pcb, self.cut.stamps[pcb]),
                                             msg["document"], msg["local_id"])
        elif msg.get("op") == "saved-symbol-pins" and set(msg) == {"op", "observation_id", "document", "local_id"}:
            from . import saved_symbol_pins

            documents = ((key, _bytes(self.root, key, stamp)) for key, stamp in self.cut.stamps.items()
                         if Path(key).suffix.lower() in (".esch2", ".epcb2"))
            entry = self.cut.files.entry.name
            answer = saved_symbol_pins.observe(entry, _bytes(self.root, entry, self.cut.stamps[entry]),
                                               documents, msg["document"], msg["local_id"])
        elif msg.get("op") == "references" and set(msg) == {"op", "observation_id", "designator"}:
            if not nf._label(msg["designator"]):
                raise ValueError("请给出精确位号")
            answer = _reference_view(self.cut, self.native_state, msg["designator"])
        else:
            raise ValueError("不支持该操作")
        if (answer.get("status") == "STALE" or not self.cut.current()
                or (recheck is not None and not recheck())
                or (checking and not self._sources_current())):
            self._retire()
            return dict(status="STALE")
        return dict(answer, observation_id=self.key, fingerprint=self.cut.fingerprint)


class LogicalHost:
    """A separate pinned Workspace, not an inferred binding to any board."""

    def __init__(self, db, origin, pin, *, feedback_authorize=None, renewal_authorize=None,
                 fragment_authorize=None, port_review_authorize=None, port_location_observe=None,
                 port_candidate_authorize=None, confirmation_readback_authorize=None,
                 receipt_session=None, si3_authorize=None):
        from .configuration_service import ConfigurationService

        if not isinstance(pin, str) or len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
            raise ValueError("逻辑会话需要独立保存的可信尾针")
        self.service = ConfigurationService.open(db, origin, expected_pin=pin)
        self.pin = pin
        self._feedback_authorize = feedback_authorize
        self._renewal_authorize = renewal_authorize
        self._fragment_authorize = fragment_authorize
        self._port_review_authorize = port_review_authorize
        self._port_location_observe = port_location_observe
        self._port_candidate_authorize = port_candidate_authorize
        self._si3_authorize = si3_authorize
        self._receipt_session = receipt_session
        self._confirmation_readback_authorize = confirmation_readback_authorize
        from .logical_candidate_review import DisclosureGate

        self._candidate_review_position = DisclosureGate()
        self._candidate_review = None
        self._fragment_selection = None
        self._fragment_page = None
        self.key = None
        self.closed = False

    def _renewal(self, changes):
        from .configuration_renewal import _read_for_host
        key, service, pin = self.key, self.service, self.pin
        owner = self._renewal_authorize

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._renewal_authorize is owner)

        def authorize(workspace, cut, requested):
            if not current():
                return None
            grant = owner(self, key, workspace, cut, requested)
            return grant if current() else None

        result = _read_for_host(service, changes, pin, authorize) if callable(owner) else None
        if not current():
            return dict(status="STALE")
        if result is None:
            self.key = None
            return dict(status="HOLD")
        return dict(status="PREVIEWED", observation_id=key, comparison=result, gate="BLOCKED",
                    authorizes_dispatch=False, can_confirm=False, authorizes_write=False,
                    runtime_accounting="NOT_READ", engineering_approval=False,
                    authorizes_engineering_release=False)

    def _feedback(self, target):
        """Ask the trusted owner for this observation only; never read a grant off the wire."""
        from .feedback_facts import read_feedback
        from .logical_object_facts import present

        key, service, pin = self.key, self.service, self.pin
        owner = self._feedback_authorize

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._feedback_authorize is owner)

        def authorize(workspace, cut, requested):
            if not current() or requested != target:
                return None
            grant = owner(self, key, workspace, cut, requested)
            return grant if current() else None

        page = read_feedback(service, target, expected_pin=pin,
                             authorize=authorize if callable(owner) else None)
        if not current():
            return dict(status="STALE")
        if page.status == "HOLD" or page.next_page is not None:
            self.key = None
            return dict(status="HOLD")
        return dict(status=page.status, observation_id=key, result=present(page),
                    engineering_approval=False)

    def bind_candidate_review(self, session):
        """Attach separate local authority to an already observed position."""
        from .logical_candidate_review import CandidateReviewSession

        with self._candidate_review_position.hold():
            if (type(session) is not CandidateReviewSession or self.closed or self.key is None
                    or session.observation_id != self.key):
                raise ValueError("需要已观察位置的独立两候选读取许可")
            self._candidate_review = session

    def _deliver_candidate_review(self, msg, stack):
        from .logical_candidate_review import CandidateReviewSession, selection

        chosen = selection(msg)
        key, service, pin, session = self.key, self.service, self.pin, self._candidate_review
        if not key or key != msg["observation_id"]:
            return {"status": "STALE"}
        if type(session) is not CandidateReviewSession:
            return {"status": "HOLD"}

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._candidate_review is session)

        return session.deliver(service, key, pin, chosen, current, self._candidate_review_position, stack)

    def _receipt(self, msg, stack):
        from .operation_receipt import ReceiptSession

        if set(msg) != {"op", "observation_id"} or not nf._label(msg["observation_id"]):
            raise ValueError("回执查询只接受当前观察")
        key, service, pin, session = self.key, self.service, self.pin, self._receipt_session
        if not key or key != msg["observation_id"]:
            return {"status": "STALE"}
        if type(session) is not ReceiptSession:
            return {"status": "HOLD"}

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._receipt_session is session)

        return session.deliver(service, pin, key, current, stack)

    def _confirmation_readback(self, msg):
        from . import configuration_confirmation_readback as readback
        from .logical_object_facts import FactCut

        if set(msg) != {"op", "observation_id"} or not nf._label(msg["observation_id"]):
            raise ValueError("确认读回只接受当前观察")
        key, service, pin, owner = self.key, self.service, self.pin, self._confirmation_readback_authorize
        if not key or msg["observation_id"] != key:
            return {"status": "STALE"}
        if not callable(owner):
            return {"status": "HOLD"}

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._confirmation_readback_authorize is owner)

        sampled = None

        def authorize(workspace):
            nonlocal sampled
            if not current():
                return None
            # The retained attempt and current read cut come only from this holder.
            grant = owner(self, key, workspace)
            if (not current() or type(grant) is not readback.ReadbackAccess
                    or grant.workspace is not workspace or type(grant.current_cut) is not FactCut
                    or grant.current_cut.pin != pin):
                return None
            sampled = grant
            return grant

        result = readback.read(service, authorize=authorize)
        if not current():
            return {"status": "STALE"}
        if result["state"] != "CONFIRMED" or sampled is None or sampled.retired.is_set():
            return {"status": "UNVERIFIED"}
        return dict(status="CONFIRMED", observation_id=key, result=result)

    def _port_candidate(self, msg):
        from . import port_candidate_resume as resume
        from .logical_object_facts import FactCut
        from .port_candidate_dependencies import CandidateAccess, CandidateScope, _valid_selection

        initial = msg["op"] == "port-candidate-initial"
        fields = {"target", "candidate"} if initial else {"target", "candidate", "since"}
        if (set(msg) != fields | {"op", "observation_id"} or not nf._label(msg["observation_id"])
                or not _valid_selection(msg["target"], msg["candidate"])
                or (not initial and type(msg["since"]) is not dict)):
            raise ValueError("需要明确的端口候选只读请求")
        key, service, pin, owner = self.key, self.service, self.pin, self._port_candidate_authorize
        if not key or msg["observation_id"] != key:
            return {"status": "STALE"}
        if not callable(owner):
            return {"status": "HOLD"}

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._port_candidate_authorize is owner)

        sampled = None

        def authorize(workspace):
            nonlocal sampled
            if not current():
                return None
            access = owner(self, key, workspace)  # No selector or historical cursor reaches the holder.
            if (not current() or type(access) is not resume.ResumeAccess
                    or type(access.candidate) is not CandidateAccess):
                return None
            grant = access.candidate
            if (grant.workspace is not workspace or type(grant.scope) is not CandidateScope
                    or type(grant.scope.cut) is not FactCut or grant.scope.cut.pin != pin):
                return None
            sampled = access
            return access

        reader = resume.read_initial if initial else resume.read
        result = reader(service, {field: msg[field] for field in fields}, authorize=authorize)
        if not current():
            return {"status": "STALE"}
        state = result["state"]
        if state not in ("BASELINE", "CONTEXT"):
            return {"status": "REBUILD" if state == "REBUILD" else "HOLD"}
        if sampled is None or resume._lifetime(sampled) is not None:
            return {"status": "HOLD"}
        return dict(status=state, observation_id=key, result=result)

    def _port_location(self, msg):
        import re

        from . import port_external_source as external

        fields = {"op", "observation_id", "target", "role", "external_endpoint", "constraint_kind"}
        if (set(msg) not in (fields, fields | {"candidate"}) or not nf._label(msg["observation_id"])
                or ("candidate" in msg and msg["candidate"] is None)):
            raise ValueError("需要明确的板外位置选择")
        selection = external.Selection(msg["target"], msg["role"], msg["external_endpoint"],
                                       msg["constraint_kind"], msg.get("candidate"))
        if not external._valid(selection):
            raise ValueError("无效的板外位置选择")
        key, service, pin, owner = self.key, self.service, self.pin, self._port_location_observe
        if not key or msg["observation_id"] != key:
            return {"status": "STALE"}
        if not callable(owner):
            return {"status": "HOLD"}

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._port_location_observe is owner)

        sampled = None

        def observe(workspace):
            nonlocal sampled
            if not current():
                return None
            view = owner(self, key, workspace)  # No selector or request fields reach the holder.
            if (not current() or type(view) is not external.HostObservation
                    or view.workspace is not workspace or type(view.cut) is not external.FactCut
                    or view.cut.pin != pin):
                return None
            sampled = view
            return view

        result = external.read_location(service, selection, observe=observe)
        if not current():
            return {"status": "STALE"}
        if result["state"] != "LOCATED" or sampled is None or not external._live(sampled):
            return {"status": "HOLD"}
        location = result["location"]
        # The wire uses logical source identifiers, never filesystem paths.
        labels = (location["source"]["reference"], location["source"]["revision"])
        if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}", label)
               or re.match(r"^[A-Za-z]:", label) for label in labels):
            return {"status": "HOLD"}
        return dict(status="LOCATED", observation_id=key, location=location, gaps=result["gaps"])

    def _port_review(self, msg):
        from .logical_port_review import read_port_review, valid_selection

        if (set(msg) != {"op", "observation_id", "target", "mode"} or not nf._label(msg["observation_id"])
                or not valid_selection(msg["target"], msg["mode"])):
            raise ValueError("需要明确的只读端口和工况")
        key, service, pin, owner = self.key, self.service, self.pin, self._port_review_authorize
        if not key or msg["observation_id"] != key:
            return {"status": "STALE"}
        if not callable(owner):
            return {"status": "HOLD"}
        target, mode = msg["target"], msg["mode"]

        def current():
            return (not self.closed and self.key == key and self.service is service
                    and self.pin == pin and self._port_review_authorize is owner)

        def authorize(workspace, cut, requested, selected_mode):
            if not current() or (requested, selected_mode) != (target, mode):
                return None
            grant = owner(self, key, workspace, cut, requested, selected_mode)
            return grant if current() else None

        result = read_port_review(service, target, mode, expected_pin=pin, authorize=authorize)
        if not current():
            return {"status": "STALE"}
        if result is None:
            return {"status": "HOLD"}
        return dict(observation_id=key, target=target, mode=mode, **result)

    def _fragment_live(self, key, service, pin, owner):
        return (not self.closed and self.key == key and self.service is service
                and self.pin == pin and self._fragment_authorize is owner)

    def _fragment_sources(self, target):
        from .logical_object_facts import read_facts

        self._fragment_page = self._fragment_selection = None
        key, service, pin, owner = self.key, self.service, self.pin, self._fragment_authorize
        if not callable(owner):
            return {"status": "HOLD"}
        page = read_facts(service, target, expected_pin=pin)
        if not self._fragment_live(key, service, pin, owner):
            return {"status": "STALE"}
        if (page.status not in ("OK", "PARTIAL") or page.cut is None or page.target != target
                or page.cut.pin != pin or page.next_page is not None):
            return {"status": "HOLD"}
        ids = tuple(row.id for row in page.items if row.kind == "source" and row.subject == target
                    and dict(row.fields).get("basis") == "registered_task_source")
        if not ids:
            return {"status": "HOLD"}
        # Only the presented choice is retained, never an OriginalGrant or bytes.
        self._fragment_selection = key, service, pin, owner, page.cut, target, ids
        return dict(status="SELECTED", observation_id=key, source_ids=ids)

    def _fragment_page_request(self, msg):
        from .logical_object_facts import _sha, _target, read_facts

        # Any explicit page attempt retires the previous choice and cursor.
        pending = self._fragment_page
        marker = self._fragment_page = object()
        self._fragment_selection = None
        fields = {"op", "observation_id", "target"}
        if (set(msg) not in (fields, fields | {"cursor"})
                or not nf._label(msg["observation_id"]) or not _target(msg["target"])
                or ("cursor" in msg and not _sha(msg["cursor"]))):
            raise ValueError("无效的片段来源分页请求")
        key, service, pin, owner = self.key, self.service, self.pin, self._fragment_authorize
        if not key or msg["observation_id"] != key:
            return {"status": "STALE"}
        if not callable(owner):
            return {"status": "HOLD"}
        target, cursor, expected_cut = msg["target"], None, None
        if "cursor" in msg:
            if type(pending) is not tuple:
                return {"status": "HOLD"}
            token, old_key, old_service, old_pin, old_owner, expected_cut, old_target, cursor = pending
            if (token != msg["cursor"] or old_key != key or old_service is not service
                    or old_pin != pin or old_owner is not owner or old_target != target):
                return {"status": "HOLD"}

        # The token only refers to this session's native FactCursor. read_facts
        # validates its selection and prefix against one current page, never ahead.
        page = read_facts(service, target, expected_pin=pin, page=cursor)
        if self._fragment_page is not marker or not self._fragment_live(key, service, pin, owner):
            return {"status": "STALE"}
        if (page.status not in ("OK", "PARTIAL") or page.target != target or page.cut is None
                or page.cut.pin != pin or page.start != (cursor.offset if cursor else 0)
                or (cursor is not None and page.cut != expected_cut)):
            return {"status": "HOLD"}
        ids = tuple(row.id for row in page.items if row.kind == "source" and row.subject == target
                    and dict(row.fields).get("basis") == "registered_task_source"
                    and dict(row.fields).get("association") == "exact_extraction_locator")
        token = secrets.token_hex(32) if page.next_page is not None else None
        if self._fragment_page is not marker or not self._fragment_live(key, service, pin, owner):
            return {"status": "STALE"}
        if ids:
            self._fragment_selection = key, service, pin, owner, page.cut, target, ids
        self._fragment_page = None
        if token is not None:
            self._fragment_page = token, key, service, pin, owner, page.cut, target, page.next_page
        return dict(status="PAGE", observation_id=key, source_ids=ids, start=page.start,
                    count=len(page.items), complete=page.start == 0 and token is None, next_cursor=token)

    def _read_fragment(self, target, source_id, first_line, last_line, *, delivery=None):
        from .logical_object_facts import FragmentAccess, read_fragment
        from base64 import b64encode

        selection = self._fragment_selection
        if selection is None:
            return {"status": "HOLD"}
        key, service, pin, owner, selected_cut, selected_target, ids = selection

        def current():
            return self._fragment_selection is selection and self._fragment_live(key, service, pin, owner)

        if not current():
            self._fragment_selection = None
            return {"status": "HOLD"}
        if target != selected_target or source_id not in ids:
            return {"status": "HOLD"}

        def authorize(workspace, cut, requested, selected):
            if not current() or (cut, requested, selected) != (selected_cut, target, source_id):
                return None
            grant = owner(self, key, workspace, cut, requested, selected)
            if (not current() or type(grant) is not FragmentAccess
                    or grant.workspace is not workspace or grant.cut is not cut):
                return None
            return grant

        if delivery is not None:
            def retire():
                with self._candidate_review_position.hold():
                    if self._fragment_selection is selection:
                        self._fragment_selection = None

            delivery.bind(current, retire)

        result = read_fragment(service, target, expected_pin=pin, source_id=source_id,
                               first_line=first_line, last_line=last_line, authorize=authorize, _delivery=delivery)
        if not current():
            if self._fragment_selection is selection:
                self._fragment_selection = None
            return {"status": "STALE"}
        if result.status != "AVAILABLE" or type(result.content) is not bytes:
            self._fragment_selection = None
            return {"status": "HOLD"}
        return dict(status="AVAILABLE", observation_id=key, content_base64=b64encode(result.content).decode("ascii"))

    def _fragment_request(self, msg, *, delivery=None):
        from .logical_object_facts import _MAX_FRAGMENT_LINES, _sha, _target

        fields = {"op", "observation_id", "target"}
        op = msg["op"]
        if op == "read-fragment":
            fields.update(("source_id", "first_line", "last_line"))
        if set(msg) != fields or not nf._label(msg["observation_id"]) or not _target(msg["target"]):
            raise ValueError("无效的受限片段请求")
        if op == "read-fragment" and not (
                _sha(msg["source_id"]) and type(msg["first_line"]) is int and type(msg["last_line"]) is int
                and 0 < msg["first_line"] <= msg["last_line"]
                and msg["last_line"] - msg["first_line"] + 1 <= _MAX_FRAGMENT_LINES):
            raise ValueError("无效的受限片段行范围")
        if not self.key or msg["observation_id"] != self.key:
            return {"status": "STALE"}
        if op == "fragment-sources":
            return self._fragment_sources(msg["target"])
        return self._read_fragment(msg["target"], msg["source_id"], msg["first_line"], msg["last_line"],
                                   delivery=delivery)

    def read_si3(self, observation_id, target):
        """Local typed read only. An observation cannot grant, select files or issue jobs."""
        from .logical_si3_results import CheckScope, ResultsView
        from .workbench_si3 import read_exact

        with self._candidate_review_position.hold(disclose=True):
            key, service, pin = self.key, self.service, self.pin
            owner = self._si3_authorize

            def current():
                return (not self.closed and self.key == key and self.service is service
                        and self.pin == pin and self._si3_authorize is owner)

            if (type(observation_id) is not str or not key or key != observation_id
                    or not current()):
                return ResultsView("STALE", "logical_observation_changed")
            if type(target) is not CheckScope:
                return ResultsView("HOLD", "exact_check_scope_and_mode_required")
            if not callable(owner):
                return ResultsView("UNVERIFIED", "si3_authority_unavailable")

            def authorized(workspace):
                access = owner(workspace) if current() else None
                return access if current() else None

            try:
                snapshot = service.show(expected_pin=pin)
                answer = read_exact(service, snapshot, authorize=authorized, target=target)
            except (ValueError, KeyError, TypeError, OSError, sqlite3.Error):
                return ResultsView("UNVERIFIED", "si3_evidence_unverified")
            if not current():
                return ResultsView("STALE", "logical_observation_changed")
            return answer

    def request(self, msg):
        with self._candidate_review_position.hold():
            return self._request(msg)

    def _request(self, msg):
        if self.closed or msg == {"op": "close"}:
            self.closed, self.key = True, None
            self._fragment_page = self._fragment_selection = None
            return dict(status="CLOSED")
        if type(msg) is not dict:
            raise ValueError("请求须为对象")
        if msg == {"op": "observe"}:
            self.key = None
            self._fragment_page = self._fragment_selection = None
            data = self.service.show(expected_pin=self.pin)
            self.key = secrets.token_hex(16)
            fields = ("project_id", "revision", "generation", "configuration_status", "workspace_blockers")
            if "first_check_binding" in data:
                fields += ("first_check_binding",)
            return dict(status="OBSERVED", scope="logical_only", observation_id=self.key,
                        logical={k: data[k] for k in fields}, engineering_approval=False)
        if msg.get("op") == "operation-receipt":
            with ExitStack() as stack:
                return self._receipt(msg, stack)
        if msg.get("op") == "confirmation-readback":
            return self._confirmation_readback(msg)
        if msg.get("op") in ("port-candidate-initial", "port-candidate-resume"):
            return self._port_candidate(msg)
        if msg.get("op") == "port-location":
            return self._port_location(msg)
        if msg.get("op") == "port-review":
            return self._port_review(msg)
        if msg.get("op") == "fragment-source-page":
            return self._fragment_page_request(msg)
        if msg.get("op") in ("fragment-sources", "read-fragment"):
            return self._fragment_request(msg)
        if not self.key or msg.get("observation_id") != self.key:
            return dict(status="STALE")
        if msg.get("op") == "renewal" and set(msg) == {"op", "observation_id", "changes"}:
            return self._renewal(msg["changes"])
        if (msg.get("op") == "feedback" and set(msg) == {"op", "observation_id", "target"}
                and nf._label(msg["target"])):
            return self._feedback(msg["target"])
        if (msg.get("op") != "query" or set(msg) != {"op", "observation_id", "target"}
                or not nf._label(msg["target"])):
            raise ValueError("仅支持显式的只读对象查询")
        try:
            data = self.service.query(msg["target"], expected_pin=self.pin)
        except (ValueError, KeyError, OSError, sqlite3.Error):
            self.key = None
            raise
        return dict(status=data["status"], observation_id=self.key, result=data)


class _PanelReferenceHost:
    """Explicit PANEL inventory. It never retains a cut as a session grant."""

    def __init__(self, root, panel):
        self.root, self.panel = root.absolute(), panel
        self.closed = False

    def request(self, message):
        if self.closed or message == {"op": "close"}:
            self.closed = True
            return {"status": "CLOSED"}
        if message != {"op": "observe"}:
            return {"status": "UNVERIFIED", "reason": "panel_ordinary_observation_only"}
        cut = _Cut.capture(self.root, panel=self.panel)
        report = nf.inspect(cut.files)
        if not cut.current():
            return {"status": "STALE"}
        return {"status": report.state, "scope": "panel_reference_only",
                "fingerprint": cut.fingerprint, "native": report.record(),
                "engineering_approval": False}


def add_parser(commands):
    parser = commands.add_parser("host", help="打开本地单板会话，观察原件、核对或导出副本")
    kind = parser.add_mutually_exclusive_group(required=True)
    kind.add_argument("--root", type=Path, help="原生单板目录")
    kind.add_argument("--db", type=Path, help="已初始化的逻辑工作区，另需 --origin 和 --pin")
    parser.add_argument("--origin", type=Path)
    parser.add_argument("--pin")
    parser.add_argument("--sources", type=Path, help="可选的独立来源角色目录 JSON")
    parser.add_argument("--parent-root", type=Path)
    parser.add_argument("--panel", action="append", type=Path,
                        help="相对工程根的空 PANEL 文件；仅普通只读观察，不发观察号")
    parser.add_argument("--stdio", action="store_true", help="使用逐行 JSON 的本机会话")
    parser.add_argument("--export-to", type=Path)
    parser.add_argument("--expect", help="导出前核对全套原件指纹")
    return parser


def serve(host, source, sink):
    """No filesystem or write parameters are accepted on the request channel."""
    from .board_host import BoardHost

    if type(host) is BoardHost:
        try:
            return _serve(host, source, sink, board=True)
        finally:
            host.close()
    return _serve(host, source, sink, board=False)


def _serve(host, source, sink, *, board):
    for line in source:
        with ExitStack() as delivery:
            pose = fragment = None
            try:
                message = json.loads(line, object_pairs_hook=unique_object)
                if (isinstance(host, ProjectHost) and type(message) is dict
                        and message.get("op") == "endpoint-pose-recheck"):
                    pose = host._endpoint_pose_recheck
                if board:
                    result = host.deliver(message, delivery)
                elif (type(host) is LogicalHost and not host.closed and type(message) is dict
                        and message.get("op") == "operation-receipt"):
                    result = host._receipt(message, delivery)
                elif (type(host) is LogicalHost and not host.closed and type(message) is dict
                      and message.get("op") == "candidate-review-pair"):
                    result = host._deliver_candidate_review(message, delivery)
                elif (type(host) is LogicalHost and not host.closed and type(message) is dict
                      and message.get("op") == "read-fragment"):
                    from .logical_object_facts import _FragmentDelivery

                    fragment = _FragmentDelivery(delivery, host._candidate_review_position)
                    with host._candidate_review_position.hold():
                        result = host._fragment_request(message, delivery=fragment)
                else:
                    result = host.request(message)
            except (ValueError, KeyError, TypeError, OSError, RecursionError, sqlite3.Error):
                result = dict(status="ERROR", reason="invalid_request_or_unavailable_input")
            wire = json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n"
            if (pose is not None and result.get("status") == "REFERENCE_ONLY"
                    and not pose.admit(delivery)):
                wire = '{"status":"STALE"}\n'
            if fragment is not None and result.get("status") == "AVAILABLE":
                refused = fragment.finish()
                if refused is not None:
                    wire = '{"status":"' + refused + '"}\n'
            sink.write(wire)
            sink.flush()
        if host.closed:
            break


def command(args):
    if args.panel is not None:
        if (args.root is None or len(args.panel) != 1 or args.origin is not None or args.pin is not None
                or args.sources is not None or args.parent_root is not None or args.export_to is not None
                or args.expect is not None or getattr(args, "skill_pin", None) is not None):
            raise ValueError("--panel 仅接受 --root 和可选 --stdio，不接受绑定、检查或导出")
        panel_host = _PanelReferenceHost(args.root, args.panel[0])
        if args.stdio:
            serve(panel_host, sys.stdin.buffer, sys.stdout)
            return None
        return panel_host.request({"op": "observe"})
    if args.db is not None:
        if (not args.origin or not args.pin or args.sources or args.parent_root or
                args.export_to or args.expect is not None):
            raise ValueError("逻辑会话只接受 --db、--origin、--pin 与可选 --stdio")
        logic = LogicalHost(args.db, args.origin, args.pin)
        if args.stdio:
            serve(logic, sys.stdin.buffer, sys.stdout)
            return None
        return logic.request({"op":"observe"})
    if args.origin is not None or args.pin is not None:
        raise ValueError("原生观察不能借用逻辑工作区的凭据")
    if args.export_to is not None or args.expect is not None:
        if (not args.export_to or not args.expect or args.stdio or args.sources or
                args.parent_root):
            raise ValueError("导出需单独使用 --root、--export-to 和 --expect")
        return export_copy(args.root, args.export_to, args.expect)
    host = ProjectHost(args.root, sources=args.sources, parent_root=args.parent_root)
    if args.stdio:
        serve(host, sys.stdin.buffer, sys.stdout)
        return None
    return host.request({"op": "observe"})
