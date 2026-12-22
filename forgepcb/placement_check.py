"""Local X/Y limit checks on an explicitly selected, canonical native placement."""

from dataclasses import replace
import json

from .project import digest
from .receipts import CheckResult, Finding, Usage

CHECK_ID = "native.placement.axis"
VERSION = "1"


def _finding(row):
    return Finding(row["rule_id"], (row["object_id"],), row["mode"],
                   "placement_axis:" + row["metric"], "blocking")


def validate(row, recheck):
    """Reject unsupported work before reserving a call. No ref, face or layer conversions."""
    if (row["domain"] != "native" or row["check_id"] != CHECK_ID
            or row["validator_version"] != VERSION or row["fragment_id"] != "pose"
            or row["selector"]["roles"] != ("placement",) or not row["hard"]
            or row["unit"] != "nm" or row["metric"] not in ("x", "y")
            or row["execution"] != "READY" or row["applicability"] != "APPLICABLE"):
        raise ValueError("仅支持明确的原生位姿轴向硬约束")
    if recheck is not None and (type(recheck) is not str or recheck != _finding(row).finding_id):
        raise ValueError("复核对象与规则、工况或轴不符")


def _measure(payload, row, recheck):
    """Only called on the service's own reserved wire, never a caller-supplied receipt."""
    body = json.loads(payload)
    target = body["placement"]
    axis = target["metric"]
    value = target["pose"][axis + "_nm"]
    bounds = target["interval"]
    lower, upper = bounds["lower"], bounds["upper"]
    margins = []
    if lower is not None:
        margins.append(value - lower)
    if upper is not None:
        margins.append(upper - value)
    margin = min(margins)
    evidence = (f"{axis}_nm={value}", f"margin_nm={margin}", "wire:" + digest(payload))
    failures = ()
    if margin < 0:
        failures = (replace(_finding(row), margin=margin, unit="nm", expected_ref=digest(bounds),
                            observed=str(value)),)
    return CheckResult(body["revision"], CHECK_ID, body["scope"], "COMPLETED",
                       "FAIL" if failures else "PASS", evidence, failures,
                       rechecked=(recheck,) if recheck and not failures else (),
                       input_hash=body["input_hash"], output_hash=digest(evidence),
                       usage=Usage(cost_micros=0))
