"""Receipt comparison contract. Runs offline and does not issue live authority."""
from dataclasses import asdict,dataclass
from hmac import compare_digest


from .board_archive_wire import Capture, HEX, ROLES, need, sha, wire

RECEIPT_FORMAT="forgepcb.owner-held-two-window-wire-receipt/1"
MAX_RECEIPT=96_000

@dataclass(frozen=True,slots=True)
class Launch:
    """Externally fixed prior to starting the approved ordinary slot."""
    run_id: str
    probe_sha256: str
    copy_entry_path: str
    role_order_sha256: str

@dataclass(frozen=True,slots=True)
class Exit:
    """Read by the outside supervisor from its own process/runtime handles."""
    run_id: str
    engine_instance: str
    exit_code: int
    container_absent: bool
    network_none: bool

@dataclass(frozen=True,slots=True)
class OwnerAnchor:
    """Obtained on the supervisor's channel, never from editor/child stdout."""
    receipt_sha256: str
    launch_sha256: str
    expected_engine_instance: str

def _launch_bytes(launch):
    need(type(launch) is Launch and type(launch.run_id) is str and 0<len(launch.run_id)<=160
         and launch.run_id.isprintable() and type(launch.probe_sha256) is str and
         HEX.fullmatch(launch.probe_sha256) and type(launch.copy_entry_path) is str and
         launch.role_order_sha256==sha(wire(ROLES)), "missing independently planned ordered role contract")
    return wire(asdict(launch))

def _expected_receipt(launch, runtime, capture):
    """Canonical equality target, not an issuer or trust root."""
    planned=_launch_bytes(launch)
    need(type(runtime) is Exit and runtime.run_id==launch.run_id and type(runtime.engine_instance) is str and
         HEX.fullmatch(runtime.engine_instance) and type(runtime.exit_code) is int and runtime.exit_code==0 and
         runtime.container_absent is True and runtime.network_none is True,
         "outside supervisor must confirm successful bound offline process and removed container")
    need(type(capture) is Capture and launch.copy_entry_path==capture.path and
         tuple(x.role for x in capture.deliveries)==ROLES and capture.sessions[0]!=capture.sessions[1],
         "receive transcript does not satisfy the outside launch plan")
    return dict(format=RECEIPT_FORMAT,launch=asdict(launch),launch_sha256=sha(planned),runtime=asdict(runtime),
                wire=asdict(capture))

def verify_held_receipt(capture, launch, runtime, raw, *, owner_anchor):
    """Compare with a separately obtained anchor. Never write a receipt."""
    need(type(runtime) is Exit and type(owner_anchor) is OwnerAnchor and type(owner_anchor.receipt_sha256) is str and
         HEX.fullmatch(owner_anchor.receipt_sha256) and
         owner_anchor.launch_sha256==sha(_launch_bytes(launch)) and
         owner_anchor.expected_engine_instance==runtime.engine_instance,
         "outside owner anchor missing or mismatched")
    need(type(raw) is bytes and 0<len(raw)<=MAX_RECEIPT and
         compare_digest(sha(raw),owner_anchor.receipt_sha256),
         "receipt bytes do not match the independent owner anchor")
    # Canonical equality also rejects duplicate fields and bool/int substitution;
    # no field from this received document supplies its own expected digest.
    target=wire(_expected_receipt(launch,runtime,capture))
    need(target==raw,"owner receipt does not match the captured ordered roles and process")
    return dict(status="OWNER_RECEIPT_MATCH", receipt_sha256=owner_anchor.receipt_sha256,
                launch_sha256=owner_anchor.launch_sha256, roles=len(capture.deliveries),
                review_scope="wire_delivery_only",authorizes_eda_write=False,authorizes_release=False)
