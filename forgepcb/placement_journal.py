"""Single trusted local owner of a dedicated, serial placement verification ledger.

The control database is trusted state, separate from the Workspace and budget.
Only the controller may write it. Its seal detects damage, not rollback. Never
reconstruct an admission from a budget row, or replay an incomplete operation.
"""
from contextlib import closing, contextmanager
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import sqlite3
import stat

from . import placement_check, placement_history
from .project import canonical, digest
from .transaction_inputs import parse
from .verification_service import ContinuousVerification, Policy

_ERRORS = (ValueError, OSError, sqlite3.Error, KeyError, TypeError, AttributeError,
           ArithmeticError, RecursionError)
_SCHEMA = """
CREATE TABLE owner (binding TEXT NOT NULL, checkpoint TEXT NOT NULL, seal TEXT NOT NULL);
CREATE TABLE attempts (operation TEXT PRIMARY KEY, job TEXT NOT NULL, pin TEXT NOT NULL,
                       recheck TEXT, phase TEXT NOT NULL, original TEXT);
CREATE UNIQUE INDEX single_claim ON attempts(job) WHERE phase != 'DECLINED';
"""


def _binding(service):
    if type(service) is not ContinuousVerification or service._placement_watch is None:
        raise ValueError("expected a watched placement service")
    policy = service._policies.get(placement_check.CHECK_ID)
    if type(policy) is not Policy:
        raise ValueError("missing placement policy")
    return digest([service._workspace.origin, service._ledger._uri, asdict(service._ledger.budget),
                   [asdict(rule) for rule in service._rules], asdict(policy)])


def _rows(db):
    return [tuple(row) for row in db.execute("SELECT * FROM attempts ORDER BY rowid")]


def _seal(binding, checkpoint, rows):
    return digest(["forgepcb.placement-owner/1", binding, checkpoint, rows])


def _snapshot(db, binding):
    (owner, checkpoint, seal), = db.execute("SELECT binding, checkpoint, seal FROM owner")
    rows = _rows(db)
    if owner != binding or seal != _seal(binding, checkpoint, rows):
        raise ValueError("wrong controller binding or damaged journal")
    return checkpoint, rows


def _save(db, binding, checkpoint):
    seal = _seal(binding, checkpoint, _rows(db))
    db.execute("UPDATE owner SET checkpoint=?, seal=?", (checkpoint, seal))


@contextmanager
def _open(path, *, write=False):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("expected a dedicated regular control file")
    with closing(sqlite3.connect(path.as_uri() + ("?mode=rw" if write else "?mode=ro"),
                                 uri=True)) as db, db:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db


class PlacementJournal:
    """No automatic recovery. HOLD requires reconciliation outside this writer."""

    @classmethod
    def create(cls, path, service):
        binding = _binding(service)
        audit = service._ledger.audit()
        if audit["rows"]:
            raise ValueError("cannot adopt an existing budget history")
        path = Path(path).absolute()
        path.touch(exist_ok=False)
        with _open(path, write=True) as db:
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    db.execute(statement)
            checkpoint = audit["checkpoint"]
            db.execute("INSERT INTO owner VALUES (?,?,?)",
                       (binding, checkpoint, _seal(binding, checkpoint, [])))
        return cls(path, service)

    def __init__(self, path, service):
        self._path = Path(path).absolute()
        self._service = service
        self._binding = _binding(service)
        with _open(self._path) as db:
            _snapshot(db, self._binding)

    def _check(self, db):
        if self._binding != _binding(self._service):
            raise ValueError("service binding changed")
        return _snapshot(db, self._binding)

    def run_once(self, *, operation, expected_pin, job_id, recheck=None):
        """Reserve the operation identity before dispatch. Never hold SQLite across a callback."""
        if (type(operation) is not str or not operation or operation.strip() != operation
                or not placement_history._sha(expected_pin) or not placement_history._sha(job_id)
                or (recheck is not None and not placement_history._sha(recheck))):
            raise ValueError("explicit operation, Workspace cut and job required")
        service = self._service
        key = (operation, job_id, expected_pin, recheck)
        before = service._ledger.audit()
        with _open(self._path, write=True) as db:
            checkpoint, rows = self._check(db)
            prior = next((row for row in rows if row[0] == operation), None)
            if prior is not None and prior[:4] != key:
                raise ValueError("operation already bound to another request")
            # A previous delivery cannot vouch for a later, unresolved attempt.
            if checkpoint != before["checkpoint"] or any(row[4] == "STARTED" for row in rows):
                return dict(state="HOLD", job_id=job_id)
            if prior is not None:
                return dict(state="REPLAY", job_id=job_id)
            if any(row[1] == job_id and row[4] == "RECORDED" for row in rows):
                return dict(state="HOLD", job_id=job_id)
            job = next((item for item in service.jobs if item.job_id == job_id), None)
            if (service._pin != expected_pin or job is None or job.state != "QUEUED"
                    or (recheck is not None and not service._queues["native"].has_open_finding(
                        job.request.key, recheck))):
                db.execute("INSERT INTO attempts VALUES (?,?,?,?,'DECLINED',NULL)", key)
                _save(db, self._binding, checkpoint)
                return dict(state="DECLINED", job_id=job_id)
            db.execute("INSERT INTO attempts VALUES (?,?,?,?,'STARTED',NULL)", key)
            _save(db, self._binding, checkpoint)

        try:
            try:
                outcome = service.run_placement(job_id, recheck=recheck)
            except ValueError:
                # E.g. the other connection advanced at the last Workspace guard.
                # Only a proven non-claim with an unchanged ledger can be declined.
                if job_id in service._claim_boundaries or job_id in service._uncertain_claims:
                    raise
                outcome = None
            after = service._ledger.audit()
            if outcome is None:
                if after != before:
                    return dict(state="HOLD", job_id=job_id)
                phase, original, disposition = "DECLINED", None, None
            else:
                disposition, result = outcome
                claimed, generation = service.claim_boundary(job_id)
                delivered, arrival, reason, actual = service._placement_delivery
                added, = after["rows"][len(before["rows"]):]
                if (claimed != expected_pin or delivered != job_id or reason != disposition
                        or actual is not result or before["rows"] != after["rows"][:-1]
                        or added["operation"] != digest(job_id) or added["state"] != "RETURNED"
                        or added["response_hash"] != digest(asdict(result))):
                    return dict(state="HOLD", job_id=job_id)
                phase = "RECORDED"
                original = canonical(dict(job_id=job_id, workspace_pin=claimed, task_generation=generation,
                                          queue_generation=service.get(job_id).request.binding.generation,
                                          disposition=reason, observed_pin=arrival, recheck=recheck,
                                          result=asdict(actual)))
            with _open(self._path, write=True) as db:
                previous, live = self._check(db)
                if previous != checkpoint or live != rows + [(*key, "STARTED", None)]:
                    return dict(state="HOLD", job_id=job_id)
                db.execute("UPDATE attempts SET phase=?, original=? WHERE operation=?",
                           (phase, original, operation))
                _save(db, self._binding, after["checkpoint"])
            return dict(state=phase, job_id=job_id, disposition=disposition)
        except _ERRORS:
            return dict(state="HOLD", job_id=job_id)

    def read(self, *, expected_pin):
        """Reconstruct only the trusted controller cut. Never a live review gate."""
        service = self._service
        hold = dict(state="HOLD", reason="controller_history_unavailable", open_findings=None,
                    closed_findings=None, archive=None, authorizes_dispatch=False,
                    authorizes_engineering_release=False)
        try:
            with _open(self._path) as db:
                checkpoint, rows = self._check(db)
            if any(row[4] not in ("DECLINED", "RECORDED") for row in rows):
                return hold
            records = [parse(row[5]) for row in rows if row[4] == "RECORDED"]
            data = canonical(dict(format=placement_history.FORMAT, records=records)).encode()
            anchor = placement_history.Authority(service._workspace.origin, expected_pin,
                                                 checkpoint, sha256(data).hexdigest())
            result = placement_history.read_history(service._workspace, service._ledger, data,
                                                      authority=anchor, rules=service._rules,
                                                      policy=service._policies[placement_check.CHECK_ID])
            with _open(self._path) as db:
                if self._check(db) != (checkpoint, rows):
                    return hold
            return result
        except _ERRORS:
            return hold

    def barrier(self, *, expected_pin, unresolved=()):
        """Intersect the full current check with this owner's retained history.

        A fresh queue cannot silently forget an earlier failure. No projection
        here is an approval or a substitute for a current service receipt.
        """
        def blocked(reason):
            return dict(state="BLOCKED", blockers=(reason,), authorizes_engineering_release=False)

        service = self._service
        try:
            with _open(self._path) as db:
                cut = self._check(db)
            history = self.read(expected_pin=expected_pin)
            if history["state"] != "VERIFIED_HISTORY":
                return blocked("placement_history_unverified")
            if history["open_findings"]:
                return blocked("placement_history_open")

            scene, epoch = service._scene, service._placement_epoch
            version = service._version

            def same_scene():
                try:
                    observed = service._observe()
                    if (type(observed) is str and observed.strip()
                            and digest([observed, epoch]) == scene == service._scene
                            and epoch == service._placement_epoch and not service._dirty
                            and service._pin == expected_pin and service._version is version):
                        return True
                except Exception:
                    # An unavailable read is just as stale as a changed one.
                    pass
                service._dirty = True
                return False

            report = service.barrier(unresolved=unresolved)
            if report["state"] != "READY_FOR_REVIEW" or report["pin"] != expected_pin:
                return blocked("current_verification_incomplete")

            def same_local_cut():
                with service._workspace._claim_guard(expected_pin, version["task"].generation):
                    with _open(self._path) as db:
                        if self._check(db) != cut or service._ledger.audit()["checkpoint"] != cut[0]:
                            return False
                        service._placement_watch.confirm(epoch)
                        return True

            # Detect drift during the disk check, then validate the local cut
            # around the last independent sample. Its callback stays unlocked;
            # a cached epoch alone cannot show that the owner is still present.
            # This witnesses a serial cut, not a lease on future state.
            if not same_scene():
                return blocked("placement_scene_unverified")
            if not same_local_cut():
                return blocked("placement_cut_changed")
            if not same_scene():
                return blocked("placement_scene_unverified")
            if not same_local_cut():
                return blocked("placement_cut_changed")
            return dict(state="READY_FOR_REVIEW", blockers=(), pin=expected_pin,
                        authorizes_engineering_release=False)
        except _ERRORS:
            return blocked("placement_cut_unverified")
