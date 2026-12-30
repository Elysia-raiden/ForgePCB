"""Read-only targeted PCB persistence evidence (standard library only).

Call evaluate with the accepted launch ticket, original registered
events, independently pinned plan, checked export/cut indexes, original
byte readers and an independent pre-open checker. The checker receives a
bounded PRE request and returns a PrecheckReceipt tied to that
launch, session, input snapshot and exact native pair.

File opening, EDA/collector operation, raw transport decoding, independent
pre-open acquisition and authorization belong to the caller. This consumer
issues no commands. A runtime or persisted change is not a strict single
Value verdict or an engineering release.
"""
from .core import PrecheckBinding, PrecheckReceipt, PrecheckRequest, evaluate

__all__ = ["PrecheckBinding", "PrecheckReceipt", "PrecheckRequest", "evaluate"]
