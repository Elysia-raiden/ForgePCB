"""Read model originals from a caller-owned local running environment.

The controller supplies the model bindings and observes its runner independently
of the Workspace. Neither a configured model nor a readable file establishes that
a runner can execute a particular check. This adapter produces runtime evidence;
it does not grant execution, load a model into a simulator, or submit a job.

Use one adapter with one service lifetime. Serialize file publication, model and
capability changes, readback and claim as required by ``RuntimeReadback``. To
record a removal and restoration between observations, the controller must call
``withdraw`` and ``register`` (or advance the runner capability serial). File
changes that are neither observed nor published are not a continuity guarantee.
"""

from dataclasses import dataclass
from hashlib import file_digest
from os import fstat
from pathlib import Path
from stat import S_ISREG

from .source_checks import Source
from .verification_service import ModelReadback, RuntimeReadback, RuntimeScope


_STATES = ("available", "missing", "unknown", "revoked")


def _text(value):
    return type(value) is str and bool(value) and value == value.strip()


@dataclass(frozen=True)
class LocalModelArtifact:
    """Trusted controller's binding to one original, relative to its runtime root."""

    model_id: str
    reference: str
    revision: str
    path: Path

    def __post_init__(self):
        if (not all(_text(s) for s in (self.model_id, self.reference, self.revision))
                or not isinstance(self.path, Path) or self.path.anchor
                or not self.path.parts or ".." in self.path.parts):
            raise ValueError("runtime model requires identity, source, version and a relative file")


@dataclass(frozen=True)
class RuntimeCapability:
    """Current observation from the actual runner owner for the exact check scope."""

    scope: RuntimeScope
    serial: int
    state: str

    def __post_init__(self):
        if (type(self.scope) is not RuntimeScope or type(self.serial) is not int
                or self.serial < 1 or self.state not in _STATES):
            raise ValueError("invalid runner capability")


@dataclass
class _Entry:
    artifact: LocalModelArtifact
    serial: int
    revoked: bool = False
    observed: ModelReadback | None = None


def _file_stamp(info):
    # On Windows stat(path) and fstat(fd) do not always agree on st_ctime_ns.
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


class LocalCircuitRuntime:
    """Callable ``observe_runtime(scope, ids)`` for one project's logical checks.

    ``observe_capability`` supplies live, independently established capability or
    ``None``. Its serial advances on state changes even when the final state is
    unchanged. Unlisted models and unobserved capability are never inferred from
    Workspace sources; the runtime root is explicit and is not a search path.
    """

    def __init__(self, project, root, observe_capability, *, models=()):
        if not _text(project) or not isinstance(root, Path) or not root.is_absolute():
            raise ValueError("runtime requires a project and an absolute local originals directory")
        if not callable(observe_capability):
            raise ValueError("runtime requires an independent capability observer")
        self._project = project
        self._root = root.resolve(strict=True)
        if not self._root.is_dir():
            raise ValueError("runtime originals root is not a directory")
        self._probe = observe_capability
        self._models = {}
        self._capabilities = {}
        self._scopes = {}
        for artifact in models:
            if type(artifact) is not LocalModelArtifact or artifact.model_id in self._models:
                raise ValueError("invalid or duplicate initial runtime model")
            self.register(artifact)

    def register(self, artifact):
        """Publish or restore an explicit binding. Reasserting it is idempotent."""
        if type(artifact) is not LocalModelArtifact:
            raise ValueError("expected LocalModelArtifact")
        old = self._models.get(artifact.model_id)
        if old is None or old.revoked or old.artifact != artifact:
            self._models[artifact.model_id] = _Entry(artifact, 1 if old is None else old.serial + 1)

    def withdraw(self, model_id):
        """Unpublish a registered original without reading or deleting it."""
        entry = self._models[model_id]
        if not entry.revoked:
            entry.revoked = True
            entry.serial += 1

    def _capability(self, scope):
        try:
            seen = self._probe(scope)
        except Exception:
            return None
        if type(seen) is not RuntimeCapability or seen.scope != scope:
            return None
        old, conflict = self._capabilities.get(scope, (None, False))
        if old is None or seen.serial > old.serial:
            self._capabilities[scope] = seen, False
            return seen
        if conflict or seen.serial < old.serial:
            return None
        if seen != old:
            self._capabilities[scope] = old, True
            return None
        return seen

    def _read_original(self, artifact):
        try:
            path = (self._root / artifact.path).resolve(strict=True)
            if not path.is_relative_to(self._root) or not S_ISREG(path.stat().st_mode):
                return ModelReadback(artifact.model_id, None, "unknown")
            with path.open("rb") as original:
                before = fstat(original.fileno())
                actual = file_digest(original, "sha256").hexdigest()
                after = fstat(original.fileno())
            if (not before.st_size or _file_stamp(before) != _file_stamp(after)
                    or before.st_ctime_ns != after.st_ctime_ns
                    or _file_stamp(after) != _file_stamp(path.stat())):
                return ModelReadback(artifact.model_id, None, "unknown")
        except FileNotFoundError:
            return ModelReadback(artifact.model_id, None, "missing")
        except (OSError, RuntimeError, ValueError):
            return ModelReadback(artifact.model_id, None, "unknown")
        return ModelReadback(artifact.model_id, Source(artifact.reference, artifact.revision, actual),
                             "available")

    def _model(self, model_id):
        entry = self._models.get(model_id)
        if entry is None:
            return 0, ModelReadback(model_id, None, "missing")
        if entry.revoked:
            return entry.serial, ModelReadback(model_id, None, "revoked")
        observed = self._read_original(entry.artifact)
        if entry.observed is not None and entry.observed != observed:
            entry.serial += 1
        entry.observed = observed
        return entry.serial, observed

    def __call__(self, scope, ids):
        if (type(scope) is not RuntimeScope or scope.project != self._project or scope.domain != "logical"
                or type(ids) is not tuple or ids != scope.model_ids or not ids
                or not all(_text(model_id) for model_id in ids) or len(set(ids)) != len(ids)):
            return None
        capability = self._capability(scope)
        state = capability.state if capability else "unknown"
        models = tuple(self._model(model_id) for model_id in ids) if state == "available" else ()
        signature = capability, models
        old, serial = self._scopes.get(scope, (None, 0))
        if signature != old:
            serial += 1
            self._scopes[scope] = signature, serial
        return RuntimeReadback(scope, serial, state, tuple(row for _, row in models))
