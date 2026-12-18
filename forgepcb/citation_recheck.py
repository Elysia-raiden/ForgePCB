"""Q48-C02: cold recheck of one saved original citation, without its bytes.

The caller independently supplies a current observation, manifest and grant.
A saved location is only the assertion to recheck; it cannot supply a grant,
or vouch for when or by whom the old citation was recorded. The caller must
obtain the current grant afresh: this read-only adapter does not authenticate
a caller replaying old grant data.
"""
from dataclasses import dataclass, replace
import re

from . import adapters, original_index, source_locator


_Source = adapters.RecordSource | adapters.Gap | adapters.Opaque
_SOURCE_TYPES = (adapters.RecordSource, adapters.Gap, adapters.Opaque)


@dataclass(frozen=True)
class Recheck:
    status: str  # VERIFIED / UNKNOWN
    reason: str


def _saved_location(value):
    # OriginalLocation is data and can be reconstructed by a caller. In
    # particular, bool/float equality must not impersonate integer offsets.
    return (type(value) is original_index.OriginalLocation
            and type(value.binding) is original_index.OriginalBinding
            and type(value.first_line) is int and type(value.last_line) is int
            and 1 <= value.first_line <= value.last_line
            and type(value.offset) is int and value.offset >= 0
            and type(value.length) is int and value.length > 0
            and type(value.fragment_sha256) is str
            and re.fullmatch(r"[0-9a-f]{64}", value.fragment_sha256) is not None)


def recheck(saved: original_index.OriginalLocation, observation: adapters.Observation,
            first: _Source, *, manifest: source_locator.Manifest,
            current_grant: original_index.OriginalGrant | None, last: _Source | None = None,
            limits: original_index.IndexLimits = original_index.IndexLimits()):
    """Re-locate the specified original record/span and compare every field.

    Both ends have to be actual current locator evidence. No fallback by name,
    line-like diagnostic, contents, or moved fragment is attempted. All
    unavailable cases return the same metadata-free result.
    """
    unavailable = Recheck("UNKNOWN", "citation_unavailable")
    if type(current_grant) is not original_index.OriginalGrant or not _saved_location(saved):
        return unavailable
    binding = saved.binding
    if (current_grant.binding != binding or saved.first_line < current_grant.first_line
            or saved.last_line > current_grant.last_line
            or saved.last_line - saved.first_line + 1 > current_grant.max_lines
            or saved.length > current_grant.max_bytes):
        return unavailable

    if (type(observation) is not adapters.Observation or type(manifest) is not source_locator.Manifest
            or type(first) not in _SOURCE_TYPES or (last is not None and type(last) not in _SOURCE_TYPES)
            or type(limits) is not original_index.IndexLimits):
        return unavailable
    scope = binding.project_id, binding.revision
    if ((manifest.project_id, manifest.revision) != scope
            or (observation.project_id, observation.revision) != scope
            or not any(entry.binding == binding for entry in manifest.entries)):
        return unavailable

    # This reduces, never extends, the supplied current grant. An observed
    # candidate outside the saved span cannot redirect the recheck to new lines.
    restricted = replace(current_grant, first_line=saved.first_line,
                         last_line=saved.last_line, allow_bytes=False)
    try:
        found = source_locator.locate(observation, first, last=last, manifest=manifest,
                                      grants={binding.artifact_id: restricted},
                                      include_bytes=False, limits=limits)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return unavailable
    if (type(found.location) is original_index.OriginalLocation and found.gap is None
            and found.content is None and found.location == saved):
        return Recheck("VERIFIED", "same_original_location")
    return unavailable
