"""Read-only client DRC evidence for one trusted observation, never a file verdict.

The holder pins the original three replies and expected group catalog outside
the request channel. This reader neither runs a check nor issues an authority.
"""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
import re

from .nets import unique_object


@dataclass(frozen=True)
class Scope:
    observation_id: str
    fingerprint: str
    document: str
    required: tuple[str, ...]
    hashes: tuple[str, str, str]  # prior state, operation, independent readback

    def __post_init__(self):
        if (type(self.required) is not tuple or not 1 <= len(self.required) <= 128
                or type(self.hashes) is not tuple or len(self.hashes) != 3
                or any(type(x) is not str or not re.fullmatch("[0-9a-f]{64}", x)
                       for x in (self.fingerprint, *self.hashes))
                or any(type(x) is not str or not x or x != x.strip() or len(x) > 256
                       for x in (self.observation_id, self.document, *self.required))
                or len(set(self.required)) != len(self.required)):
            raise ValueError("需要独立检查范围与三份原件摘要")


def _natural(number):
    return type(number) is int and 0 <= number < 2**53


def _invalid(value):
    raise ValueError("non-finite client value")


def _value(raw, expected):
    if type(raw) is not bytes or not 0 < len(raw) <= 4 * 1024 * 1024 or sha256(raw).hexdigest() != expected:
        raise ValueError("wrong or missing original")
    row = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object, parse_constant=_invalid)
    if row["ok"] is not True or type(row["value"]) is not dict:
        raise ValueError("incomplete client operation")
    return row["value"]


def _canonical(row):
    # Plain Python equality conflates False and 0, and 1.0 and 1.
    return json.dumps(row, sort_keys=True, allow_nan=False)


def summarize(scope, originals):
    """Only the observed, complete initial-check protocol is supported."""
    if type(scope) is not Scope or type(originals) is not tuple or len(originals) != 3:
        return None
    try:
        prior, run, final = (_value(raw, h) for raw, h in zip(originals, scope.hashes))
        if (_canonical(prior) != _canonical(dict(state="notChecked", totalCount=0, failedItems=0, violations=[]))
                or run["state"] != "RETURNED" or type(run["result"]) is not dict
                or set(final) != {"checkedAt", "totalCount", "state", "failedItems", "violations"}):
            return None
        detail = run["result"]
        groups = detail.pop("groups")
        count, rows = final["totalCount"], final["violations"]
        if (_canonical(detail) != _canonical(final)
                or not all(map(_natural, (run["start"], final["checkedAt"], run["end"],
                                          count, final["failedItems"])))
                or not 0 < run["start"] <= final["checkedAt"] <= run["end"]
                or final["failedItems"] != 0
                or final["state"] != ("failed" if count else "passed")
                or type(rows) is not list or len(rows) != count
                or type(groups) is not list or len(groups) != len(scope.required)):
            return None
        counts = {}
        for row in groups:
            name = row["name"]
            if (name not in scope.required or name in counts or not _natural(row["count"])
                    or set(row) != {"name", "count"}):
                return None
            counts[name] = row["count"]
        labels = Counter(row["errorType"] for row in rows)
        if labels != Counter(counts):
            # Some clients report group names and violation types on distinct
            # axes. Expose only the total, never infer a group assignment.
            if (sum(counts.values()) != count or not (labels.keys() - counts.keys())
                    or any(labels[name] > n for name, n in counts.items())
                    or any(type(label) is not str or not 0 < len(label) <= 256
                           or label != label.strip() or not label.isprintable() for label in labels)):
                return None
            return dict(status="UNVERIFIED", reason="drc_group_membership_unverified",
                        reported_total_count=count, engineering_approval=False)
        return dict(status="REFERENCE_ONLY", client_state=final["state"], checked_at=final["checkedAt"],
                    total_count=count, groups=counts, document=scope.document, engineering_approval=False)
    except (ValueError, TypeError, KeyError, RecursionError, ArithmeticError):
        return None
