"""Q48-C01: one scoped open finding to an independently bound native record.

Current access to the finding and current access to the original are separate.
The caller binds the live run, independently pins the admitted receipt and
the mapping, and serializes queue/permit access.
No search by name, path, finding text, or receipt hints is performed. All
unavailable cases have the same outward result and never include page counts.
"""
from dataclasses import asdict, dataclass, field, replace
import re

from . import adapters, finding_digest, original_index, source_locator
from .event_delta import Anchor
from .events import Snapshot
from .project import canonical, digest
from .receipts import CheckResult
from .verification_queue import Request, VerificationQueue


def _label(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _positive(value):
    return type(value) is int and value > 0


def _labels(values):
    return type(values) is tuple and bool(values) and all(_label(v) for v in values)


def request_fingerprint(request: Request):
    """Bind the check input/compiler and runtime, not a grant or a receipt."""
    if type(request) is not Request or not _label(request.input_hash):
        raise ValueError("需要明确的检查请求及输入摘要")
    binding = request.binding
    return digest(["forgepcb.finding-source-request/2", request.key, binding.checker_version,
                   binding.roots, request.input_hash, request.runtime_epoch, request.owner])


def receipt_fingerprint(result: CheckResult):
    """Digest the actual admitted receipt, not a job ID or an output hint.

    A trusted producer holds its verified receipt separately. Never obtain
    the expected digest by hashing a queue presented for source lookup.
    """
    if type(result) is not CheckResult:
        raise ValueError("需要原始签收回执")
    return digest(["forgepcb.finding-source-receipt/1", asdict(result)])


@dataclass(frozen=True)
class RunBinding:
    """Independent, in-process run selection held by the current access issuer.

    A default job-ID namespace, display scene, or request owner is not a run
    authority. The issuer chooses a run ID and binds its actual live queue,
    rather than constructing this witness from a submitted lookup target.
    """
    run_id: str
    queue: VerificationQueue = field(repr=False)

    def __post_init__(self):
        if not _label(self.run_id) or type(self.queue) is not VerificationQueue:
            raise ValueError("需要独立审定的实际队列运行域")

    @property
    def fingerprint(self):
        """Pin the issuer's run and its actual queue scene, not a job namespace alone."""
        return digest(["forgepcb.finding-source-run/1", self.run_id, self.queue._namespace, self.queue._scene_ref])


@dataclass(frozen=True)
class FindingScope:
    """Exact active origin, not just a displayed finding ID or check name."""

    snapshot: Anchor
    generation: int
    finding_id: str
    origin: finding_digest.Origin
    request_sha256: str
    run_sha256: str | None = None
    receipt_sha256: str | None = None

    def __post_init__(self):
        origin = self.origin
        if (type(self.snapshot) is not Anchor or not _positive(self.generation)
                or not _sha(self.finding_id) or not _sha(self.request_sha256)
                or type(origin) is not finding_digest.Origin
                or (origin.revision, origin.generation) != (self.snapshot.revision, self.generation)
                or not _positive(origin.generation) or not _positive(origin.sequence)
                or not _sha(origin.job_id) or not _labels(origin.check) or len(origin.check) != 2
                or not _labels(origin.roots) or origin.state not in ("DONE", "REFERENCED")
                or ((self.run_sha256 is not None or self.receipt_sha256 is not None)
                    and (not _sha(self.run_sha256) or not _sha(self.receipt_sha256)))):
            raise ValueError("需要精确快照、代次及范围级原签收归属")


@dataclass(frozen=True)
class Mapping:
    """Independent exact source association. No OriginalGrant is stored here."""

    finding: FindingScope
    adapter_scope: adapters.Scope
    source: adapters.RecordSource | adapters.Gap | adapters.Opaque
    artifact: original_index.OriginalBinding
    manifest: source_locator.Manifest

    def __post_init__(self):
        if (type(self.finding) is not FindingScope or type(self.adapter_scope) is not adapters.Scope
                or type(self.source) not in (adapters.RecordSource, adapters.Gap, adapters.Opaque)
                or type(self.artifact) is not original_index.OriginalBinding
                or type(self.manifest) is not source_locator.Manifest):
            raise ValueError("需要独立的原生源记录映射")
        scope = (self.finding.snapshot.project_id, self.finding.snapshot.revision)
        if ((self.manifest.project_id, self.manifest.revision) != scope
                or (self.artifact.project_id, self.artifact.revision) != scope
                or not any(e.binding == self.artifact for e in self.manifest.entries)):
            raise ValueError("源记录映射不能混用工程、快照或工件")

    @property
    def fingerprint(self):
        """Descriptor pin; verified raw-byte indexing is delegated after access."""
        entries = tuple(sorted((asdict(e) for e in self.manifest.entries), key=canonical))
        return digest(["forgepcb.finding-source-map/2", asdict(self.finding), asdict(self.adapter_scope),
                       type(self.source).__name__, asdict(self.source), asdict(self.artifact), entries])


@dataclass(frozen=True)
class Access:
    """Trusted current permission for this finding/mapping only, not byte access."""

    finding: FindingScope
    mapping_sha256: str
    run: RunBinding | None = None

    def __post_init__(self):
        if (type(self.finding) is not FindingScope or not _sha(self.mapping_sha256)
                or (self.run is not None and type(self.run) is not RunBinding)):
            raise ValueError("需要现行范围授权和独立来源映射摘要")


@dataclass(frozen=True)
class Line:
    artifact_id: str
    line: int
    fragment_sha256: str


@dataclass(frozen=True)
class Jump:
    status: str
    reason: str
    location: Line | None = None
    content: bytes | None = field(default=None, repr=False)


def _scope_history(queue, scope):
    """Project exact authorised request receipts before lifecycle or ranking.

    Preserve snapshot transitions and genuine receipt sequence numbers for
    finding_digest. A look-alike check/root with different input, epoch or
    owner cannot close or represent this request's finding. Only request
    selectors, never receipt contents, are needed for excluded jobs.
    """
    origin = scope.origin
    timeline, admitted, positions = [], [], []
    accepted = iter(enumerate(queue._receipts, 1))
    for entry in queue._timeline:
        if type(entry) is Snapshot:
            timeline.append(entry)
            continue
        if type(entry) is not CheckResult:
            raise ValueError("无效签收顺序")
        ordinal, job_id = next(accepted, (None, None))
        job = queue.get(job_id)
        req = job.request
        if (req.key != origin.check or req.binding.roots != origin.roots
                or request_fingerprint(req) != scope.request_sha256):
            continue
        actual = queue._receipts[job_id]
        if entry is not actual:
            raise ValueError("范围签收顺序与原回执不符")
        timeline.append(entry)
        admitted.append((job, actual))
        positions.append(ordinal)
    if next(accepted, None) is not None:
        raise ValueError("签收历史不齐套")
    return tuple(timeline), tuple(admitted), tuple(positions)


def _open_origin(queue, snapshot, scope):
    if queue._gap:
        return False
    latest = (queue.latest(scope.origin.check),)
    timeline, admitted, positions = _scope_history(queue, scope)
    feeds, sources, _, notices = finding_digest._existing_feedback(snapshot, scope.generation, timeline, admitted, latest)
    for item in finding_digest._issues(feeds, sources, latest, notices, snapshot, scope.generation):
        if item.finding_id == scope.finding_id and item.state == "open":
            origin = item.origin
            return replace(origin, sequence=positions[origin.sequence - 1]) == scope.origin
    return False


def _current_origin(queue, snapshot, scope):
    origin = scope.origin
    job = queue.get(origin.job_id)
    latest = queue.latest(origin.check)
    req = job.request
    if (latest is None or job.state != origin.state or req.key != origin.check
            or req.binding.roots != origin.roots or req.binding.snapshot != snapshot
            or req.binding.generation != scope.generation or request_fingerprint(req) != scope.request_sha256):
        return False
    # An unsettled retry at exactly the same verified input need not close the
    # finding. A rebinding at the same display scope is not interchangeable.
    candidate = latest.request
    return (candidate.binding == req.binding and request_fingerprint(candidate) == scope.request_sha256
            and candidate.applicability == "APPLICABLE")


def locate(queue: VerificationQueue, snapshot: Snapshot, *, query: FindingScope,
           current_access: Access | None, mapping: Mapping | None, observation: adapters.Observation,
           original_access: original_index.OriginalGrant | None, include_bytes: bool = False,
           limits: original_index.IndexLimits = original_index.IndexLimits()):
    """Return one exact original line, or a uniform non-disclosing gap.

    Neither the query nor the mapping conveys authorization. Only the
    locator decides whether the observed descriptor proves a line; e.g. a
    missing pin diagnostic is never substituted with a proposed host row.
    """
    unavailable = Jump("UNKNOWN", "source_unavailable")
    if (type(query) is not FindingScope or type(current_access) is not Access or current_access.finding != query
            or type(original_access) is not original_index.OriginalGrant or type(include_bytes) is not bool
            or (include_bytes and not original_access.allow_bytes)):
        return unavailable
    run = current_access.run
    if (type(queue) is not VerificationQueue or type(snapshot) is not Snapshot or type(mapping) is not Mapping
            or type(observation) is not adapters.Observation or mapping.finding != query
            or original_access.binding != mapping.artifact or type(run) is not RunBinding
            or run.queue is not queue or not _sha(query.run_sha256) or not _sha(query.receipt_sha256)):
        return unavailable
    try:
        if (run.fingerprint != query.run_sha256 or Anchor.of(snapshot) != query.snapshot or queue.snapshot != snapshot
                or queue.generation != query.generation or mapping.fingerprint != current_access.mapping_sha256
                or (observation.project_id, observation.revision) != (snapshot.project_id, snapshot.revision)
                or observation.action != "read" or observation.scope != mapping.adapter_scope):
            return unavailable
        if not _current_origin(queue, snapshot, query):
            return unavailable
        actual = queue._receipts.get(query.origin.job_id)
        if receipt_fingerprint(actual) != query.receipt_sha256 or not _open_origin(queue, snapshot, query):
            return unavailable
        located = source_locator.locate(observation, mapping.source, manifest=mapping.manifest,
                                        grants={mapping.artifact.artifact_id: original_access},
                                        include_bytes=include_bytes, limits=limits)
        line = located.location
        if (line is None or located.gap is not None or line.binding != mapping.artifact
                or line.first_line != line.last_line or (include_bytes and type(located.content) is not bytes)):
            return unavailable
        return Jump("LOCATED", "verified_original_line", Line(line.binding.artifact_id, line.first_line,
                                                            line.fragment_sha256),
                    located.content if include_bytes else None)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return unavailable
