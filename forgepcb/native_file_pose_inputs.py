"""Adapt two explicit, captured pose originals to the existing geometry reader.

Source metadata is supplied by the caller's retained record, not minted from
the bytes being checked. Each failure is reported for its own input and does
not withhold unrelated geometry or endpoint observations.
"""

from .native_file_geometry import (GeometryEvidence, PoseEvidenceError, PoseEvidenceSource,
                                   decode_pose_observation, decode_pose_reference)


def geometry_evidence(binding, *, native_fingerprint, metadata, pose_observation=None,
                      pose_reference=None, parse_source):
    """Build geometry inputs, preserving per-source gaps without opening files."""
    accepted, issues = {}, {}
    for role, asset, decoder, target in (
        ("pose_observation", pose_observation, decode_pose_observation, "retained_observation"),
        ("pose_reference", pose_reference, decode_pose_reference, "retained_reference"),
    ):
        expected = metadata.get(role)
        if asset is None and expected is None:
            continue
        location = asset[0] if asset is not None else None
        if asset is None:
            issues[role] = {"reason": "missing_explicit_pose_input", "locator": None}
            continue
        try:
            source_id, checksum = parse_source(expected)
            source = PoseEvidenceSource(source_id, location, checksum, binding.project_id,
                                        binding.revision, native_fingerprint, binding.editor)
            accepted[target] = decoder(asset[1], source=source)
        except PoseEvidenceError as error:
            issues[role] = {"reason": error.code, "locator": error.locator}
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            issues[role] = {"reason": "invalid_retained_pose_source", "locator": location}
    return GeometryEvidence(binding, **accepted), issues
