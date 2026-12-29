"""Byte-only adapter for the RC reference measurement's ngspice wrdata dialect.

The caller must independently verify the source identity, role digest, vectors,
and analysis/units contract (including unity input for AC). The header cannot
prove these facts; this adapter never infers them from incoming bytes.
"""
from hashlib import sha256
from io import BytesIO
import math
import re

from forgepcb._rc_reference.rc_measure import (
    ACCapture, Source, StepCapture, _MAX_SAMPLES, _source_ok,
)


_MAX_BYTES = 16 * 1024 * 1024
_PRINTABLE_ROW = re.compile(rb"[\x20-\x7e\t]+")
_DECIMAL = re.compile(rb"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_VOLTAGE_VECTOR = re.compile(r"v\([A-Za-z0-9_.$:#/+!-]+\)")


class Refused(ValueError):
    """No capture was produced. The reason contains no raw input."""


def _vector(label):
    if type(label) is not str or not _VOLTAGE_VECTOR.fullmatch(label):
        raise Refused("vector_unverified")
    return label.encode("ascii")


def _line(raw):
    # wrdata uses horizontal whitespace, not CSV-style empty columns.
    # Accept LF/CRLF; bare CR or nonprintable bytes are not whitespace here.
    line = raw.removesuffix(b"\n")
    if line != raw:
        line = line.removesuffix(b"\r")
    if not _PRINTABLE_ROW.fullmatch(line):
        raise Refused("invalid_table_line")
    return line.split()


def _points(payload, source, header):
    if type(payload) is not bytes or len(payload) > _MAX_BYTES:
        raise Refused("invalid_payload")
    if not _source_ok(source):
        raise Refused("source_unverified")
    if sha256(payload).hexdigest() != source.sha256:
        raise Refused("digest_mismatch")
    lines = BytesIO(payload)
    head = lines.readline()
    if not head or tuple(_line(head)) != header:
        raise Refused("header_mismatch")
    rows = []
    for raw in lines:
        if len(rows) >= _MAX_SAMPLES:
            raise Refused("sample_count_out_of_range")
        fields = _line(raw)
        if len(fields) != 3:
            raise Refused("column_count_mismatch")
        if not all(_DECIMAL.fullmatch(field) for field in fields):
            raise Refused("invalid_sample_number")
        a, b, c = map(float, fields)
        row = (a, b, c)
        if not all(map(math.isfinite, row)):
            raise Refused("invalid_sample_number")
        # Nonzero decimals must not silently become a valid time origin.
        for token, number in zip(fields, row):
            if number == 0 and re.search(rb"[1-9]", re.split(rb"[eE]", token, 1)[0]):
                raise Refused("invalid_sample_number")
        rows.append(row)
    if len(rows) < 2:
        raise Refused("sample_count_out_of_range")
    return tuple(rows)


def ac_capture(payload: bytes, *, source: Source, output_vector: str,
               axis_unit: str, transfer_unit: str) -> ACCapture:
    """Parse (frequency, real transfer, imaginary transfer), no conversion."""
    if (type(axis_unit) is not str or axis_unit != "Hz"
            or type(transfer_unit) is not str or transfer_unit != "V/V"):
        raise Refused("units_mismatch")
    out = _vector(output_vector)
    return ACCapture(source, _points(payload, source, (b"frequency", out, out)),
                     axis_unit=axis_unit, transfer_unit=transfer_unit)


def step_capture(payload: bytes, *, source: Source, source_vector: str,
                 output_vector: str, axis_unit: str, voltage_unit: str) -> StepCapture:
    """Parse (time, source voltage, output voltage), no conversion."""
    if (type(axis_unit) is not str or axis_unit != "s"
            or type(voltage_unit) is not str or voltage_unit != "V"):
        raise Refused("units_mismatch")
    stimulus, out = _vector(source_vector), _vector(output_vector)
    if stimulus.lower() == out.lower():
        raise Refused("vector_unverified")
    return StepCapture(source, _points(payload, source, (b"time", stimulus, out)),
                       axis_unit=axis_unit, voltage_unit=voltage_unit)
