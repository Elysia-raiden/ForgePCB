"""Bind an independently retained direct-parent claim to two observed cuts."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from .nets import unique_object


RELATION_FORMAT = "forgepcb.native-files-residual-relation/1"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_STAMP = {"project_id", "revision", "native_fingerprint", "mode", "variant"}
_FIELDS = {"format", "source_id", "relation", "parent", "current"}


class ScopeGap(ValueError):
    """A controlled diagnosis, never the untrusted original's contents."""


def _label(value):
    return (type(value) is str and 0 < len(value) <= 160 and value.isprintable()
            and value.strip() == value)


@dataclass(frozen=True)
class CutStamp:
    project_id: str
    revision: str
    native_fingerprint: str
    mode: str
    variant: str

    def matches(self, snapshot):
        held = snapshot.matched_identity
        return (held is not None and (self.project_id, self.revision, self.native_fingerprint)
                == (held.project_id, held.revision, snapshot.observed_fingerprint))

    @classmethod
    def decode(cls, member):
        if (type(member) is not dict or member.keys() != _STAMP
                or not all(_label(member[key]) for key in _STAMP)
                or not _SHA256.fullmatch(member["native_fingerprint"])):
            raise ScopeGap("residual_relation_format_unverified")
        return cls(**member)


@dataclass(frozen=True)
class RetainedRelation:
    source_id: str
    locator: str
    sha256: str
    parent: CutStamp
    current: CutStamp

    def custody(self):
        return dict(state="BOUND", relationship="DIRECT_PARENT", parent=asdict(self.parent),
                    current=asdict(self.current), source=dict(source_id=self.source_id, locator=self.locator,
                                                              sha256=self.sha256))


def read_relation(current, *, raw, locator, source_id, expected_sha256):
    """The expected digest is supplied by the separately selected held record."""
    if (type(raw) is not bytes or not 0 < len(raw) <= 8192 or not _label(source_id)
            or type(expected_sha256) is not str or not _SHA256.fullmatch(expected_sha256)):
        raise ScopeGap("residual_relation_source_unverified")
    if sha256(raw).hexdigest() != expected_sha256:
        raise ScopeGap("residual_relation_digest_unverified")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise ScopeGap("residual_relation_format_unverified") from None
    if (type(value) is not dict or value.keys() != _FIELDS or value["format"] != RELATION_FORMAT
            or value["relation"] != "DIRECT_PARENT"):
        raise ScopeGap("residual_direct_parent_relation_unverified")
    if value["source_id"] != source_id:
        raise ScopeGap("residual_relation_source_unverified")
    parent, child = (CutStamp.decode(value[key]) for key in ("parent", "current"))
    if not child.matches(current):
        raise ScopeGap("residual_current_cut_unverified")
    if parent.project_id != child.project_id:
        raise ScopeGap("residual_cross_project_unverified")
    if parent.mode != child.mode or parent.variant != child.variant:
        raise ScopeGap("residual_mode_or_variant_changed")
    if parent.revision == child.revision or parent.native_fingerprint == child.native_fingerprint:
        raise ScopeGap("residual_distinct_native_cuts_required")
    return RetainedRelation(source_id, locator, expected_sha256, parent, child)
