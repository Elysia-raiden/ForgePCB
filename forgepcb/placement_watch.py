"""Opt-in binding of one saved placement to its independently held Workspace cut."""
from dataclasses import dataclass
from secrets import token_hex

from . import placement_binding, placement_check
from .project_host import ProjectHost
from .rules import Rule, Selector


class PlacementUnavailable(ValueError):
    """No current joint observation; do not hand out a job or reuse a receipt."""


@dataclass(frozen=True)
class _Grant:
    origin: str
    pin: str
    scope: placement_binding.PlacementScope
    epoch: str


class PlacementWatch:
    """In-process, single-owner publication. No caller-supplied paths or serialized grants.

    The trusted owner must withdraw on loss of authority and publish anew after
    a change, even if the saved bytes match. This does not issue an identity.
    """

    def __init__(self, host):
        if type(host) is not ProjectHost:
            raise ValueError("需要既有原生工程会话")
        self._host = host
        self._grant = None

    def withdraw(self):
        self._grant = None

    def bind(self, origin, pin, scope):
        self.withdraw()
        if (type(origin) is not str or not origin or type(pin) is not str or not pin
                or placement_binding._current(lambda: scope) is None):
            raise PlacementUnavailable("缺少独立位姿依据")
        self._grant = _Grant(origin, pin, scope, token_hex(16))

    def observe(self, workspace, state, rules):
        grant = self._grant
        if (grant is None or grant.origin != state["origin"] or grant.pin != state["pin"]
                or state["blockers"] or set(state["inputs"]) != {"native"}):
            raise PlacementUnavailable("保存观察与工作区未绑定或尚未对账")
        obj = "placement/" + grant.scope.target.object_id
        selector = Selector(roles=("placement",), objects=(obj,))
        if not rules or any(type(rule) is not Rule or rule.selector != selector
                            or rule.domain != "native" or not rule.hard or not rule.require_match
                            or rule.metric not in ("x", "y") or rule.unit != "nm"
                            or rule.validator != placement_check.CHECK_ID
                            or rule.validator_version != placement_check.VERSION
                            or state["task"].mode not in rule.modes for rule in rules):
            raise PlacementUnavailable("仅限本工况同一器件的显式轴向硬限")

        result = placement_binding.compare(
            self._host, state["inputs"]["native"],
            current=lambda: grant.scope if self._grant is grant else None)
        if (result["status"] != "MATCH" or result["object_id"] != obj
                or not result["complete_snapshot"]):
            raise PlacementUnavailable("保存位置与独立读回未核同")
        # Serialize the last local file inventory with writers of this Workspace.
        # No external observer runs under this lock.
        with workspace._claim_guard(grant.pin, state["task"].generation):
            self.confirm(grant.epoch)
        return grant.epoch

    def confirm(self, epoch):
        """Only local bytes and the owner's in-memory publication, checked after disk I/O."""
        host, grant = self._host, self._grant
        cut = host.cut
        if (grant is None or grant.epoch != epoch or cut is None
                or cut.fingerprint != grant.scope.fingerprint or not cut.current()
                or host.closed or host.cut is not cut or host.key != grant.scope.observation_id
                or self._grant is not grant):
            raise PlacementUnavailable("保存观察或其授权已过期")
