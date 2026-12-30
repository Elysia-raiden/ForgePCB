import inspect
from dataclasses import replace
from threading import Event, Thread
import sys
import unittest

from forgepcb import session_core as c


BASE=c.Cut('reader','session-x','project-x','sheet-x','slot-x','lease-x','rev-x')
CHANGE=c.Intent('slot-x','synthetic-change')
OP='independent-test-user'

class Seam:
    def __init__(self):
        self.ledger=c.OwnerLedger();self.authority=c.Authority();self.auth=self.authority._lock
        self.cut=BASE;self.authority.advance(self.cut);self.value=b'original'
        self.read_tokens={};self.write_tokens={};self.trace=[]
        self.during_observe=self.during_authorize_read=self.during_read=self.during_authorize_write=self.during_write=lambda *args:None
        self.port=c.OwnerPort(self.observe,self.authorize_read,self.read,self.authorize_write,self.write,self.authority)
        self.core=self.rotate()

    def rotate(self): return c.SessionCore.start(self.ledger,self.port)

    def advance(self,cut=None):
        cut=self.cut if cut is None else cut
        self.authority.advance(cut);self.cut=cut

    def observe(self,link):
        self.trace.append('observe');self.during_observe(link)
        with self.auth: return self.cut

    def authorize_read(self,grant,link,cut,operator):
        final=self.auth._is_owned()
        self.trace.append('read_final' if final else 'read_permit')
        if not final: self.during_authorize_read(grant,link)
        with self.auth: return self.read_tokens.get(grant)==(link,cut,operator)

    def read(self,link,request):
        self.trace.append('read');self.during_read(link,request)
        return c.Reply(request,self.cut,self.value)

    def authorize_write(self,grant,intent):
        final=self.auth._is_owned()
        self.trace.append('write_final' if final else 'write_permit')
        if not final:self.during_authorize_write(grant,intent)
        with self.auth: return self.write_tokens.get(grant)==intent

    def write(self,intent):
        self.trace.append('write');out=self.during_write(intent)
        if out is not None: return out
        self.value=b'edited';return True

    def read_license(self,link=None):
        link=object() if link is None else link; grant=self.authority.issue_read(link,self.cut,OP)
        if grant is None:raise AssertionError('owner did not recapture before licensing')
        with self.auth:self.read_tokens[grant]=(link,self.cut,OP)
        return link,grant

    def attach(self,core=None):
        link,grant=self.read_license()
        return link,grant,(self.core if core is None else core).attach(link,grant,OP)

    def write_license(self):
        grant=self.authority.issue_write(CHANGE)
        if grant is None:raise AssertionError('owner did not recapture before licensing')
        with self.auth:self.write_tokens[grant]=CHANGE
        return grant


class Tests(unittest.TestCase):
    def setUp(self): self.s=Seam();self.core=self.s.core

    def pending(self):
        link,grant,t=self.s.attach();self.assertIs(type(t),c.Ticket)
        notice=self.core.offer(t);self.assertIs(type(notice),c.Notice)
        return link,grant,t,notice

    def background(self,fn):
        entered,release=Event(),Event();answers=[];errors=[]
        def pause():
            entered.set()
            if not release.wait(3): raise RuntimeError('frozen callback timed out')
        def task():
            try: answers.append(fn())
            except BaseException as e: errors.append(e)
        def run():
            t=Thread(target=task,daemon=True);t.start()
            self.addCleanup(t.join,4);self.addCleanup(release.set)
            self.assertTrue(entered.wait(3),'failed to reach designated pause')
            def finish():
                release.set();t.join(4);self.assertFalse(t.is_alive());self.assertEqual(errors,[])
                self.assertEqual(len(answers),1);return answers[0]
            return finish
        return pause,run

    def test_write_permit_revoked_before_final_approval(self):
        _,_,t,n=self.pending();w=self.s.write_license();before=[]
        pause,run=self.background(lambda:self.core.controlled_write(CHANGE,w))
        def choose(g,i):
            before.append(g)
            if len(before)==2: pause()
        self.s.during_authorize_write=choose
        done=run()
        self.assertIsNone(self.core.take(t,n))
        self.assertTrue(self.s.authority.revoke(w))
        self.assertIs(done(),c.WriteResult.UNAPPROVED)
        self.assertNotIn('write',self.s.trace)
        self.assertIsNone(self.core.take(t,n))

    def test_reenter_offer_on_identical_core_and_ticket_inside_value_read(self):
        _,_,t=self.s.attach();nested=[]
        self.s.during_read=lambda *_:nested.append(self.core.offer(t))
        n=self.core.offer(t)
        self.assertEqual(nested,[None]);self.assertEqual(self.s.trace.count('read'),1)
        self.assertEqual(self.core.take(t,n),b'original')

    def test_reenter_write_on_same_core_and_already_dispatching_permit(self):
        w=self.s.write_license();inner=[]
        def execute(_):
            inner.append(self.core.controlled_write(CHANGE,w))
            return True
        self.s.during_write=execute
        self.assertIs(self.core.controlled_write(CHANGE,w),c.WriteResult.COMPLETED)
        self.assertEqual(inner,[c.WriteResult.BUSY]);self.assertEqual(self.s.trace.count('write'),1)

    def test_reenter_on_first_approval_same_object_uses_permit_once_but_nested_call_can_win(self):
        w=self.s.write_license();inner=[];first=[True]
        def check(grant,intent):
            if first and first.pop():
                inner.append(self.core.controlled_write(intent,grant))
        self.s.during_authorize_write=check
        self.assertIs(self.core.controlled_write(CHANGE,w),c.WriteResult.UNAPPROVED)
        self.assertEqual(inner,[c.WriteResult.COMPLETED]);self.assertEqual(self.s.trace.count('write'),1)

    def test_close_during_final_consume_authority_does_not_release_old_value(self):
        link,grant,t,n=self.pending();pause,run=self.background(lambda:self.core.take(t,n))
        self.s.during_authorize_read=lambda *_:pause();done=run()
        self.assertFalse(self.core.close());self.assertIsNone(self.s.rotate())
        self.assertIsNone(done())
        new=self.s.rotate();self.assertIsNotNone(new)
        self.s.during_authorize_read=lambda *_:None
        self.assertIsNone(new.attach(*self.s.read_license(link),OP))
        fresh=self.s.read_license()[0]
        with self.s.auth:self.s.read_tokens[grant]=(fresh,self.s.cut,OP)
        self.assertIsNone(new.attach(fresh,grant,OP))
        _,_,t2=self.s.attach(new)
        self.assertEqual(new.take(t2,new.offer(t2)),b'original')

    def test_write_effect_then_exception_never_resurrects_ticket_but_fresh_read_can_recover(self):
        link,grant,t,n=self.pending();w=self.s.write_license()
        def effect(_):
            self.s.value=b'partially-applied';raise OSError('synthetic failure after effect')
        self.s.during_write=effect
        self.assertIs(self.core.controlled_write(CHANGE,w),c.WriteResult.FAILED)
        self.assertIsNone(self.core.take(t,n))
        self.assertIs(self.core.controlled_write(CHANGE,w),c.WriteResult.UNAPPROVED)
        self.assertIsNone(self.s.authority.issue_read(object(),self.s.cut,OP))
        self.s.advance(replace(BASE,revision='recaptured-after-uncertain-effect'))
        self.assertIsNone(self.core.attach(*self.s.read_license(link),OP))
        _,_,fresh=self.s.attach()
        self.assertEqual(self.core.take(fresh,self.core.offer(fresh)),b'partially-applied')

    def test_close_during_first_unclaimed_write_approval_rotates_but_old_write_cannot_execute(self):
        w=self.s.write_license();pause,run=self.background(lambda:self.core.controlled_write(CHANGE,w))
        self.s.during_authorize_write=lambda *_:pause();done=run()
        self.assertTrue(self.core.close())
        new=self.s.rotate();self.assertIsNotNone(new)
        self.assertIs(done(),c.WriteResult.BUSY);self.assertNotIn('write',self.s.trace)

    def authority_withdrawal_at_last_observe(self,operation):
        if operation=='take':
            _,grant,t,n=self.pending();call=lambda:self.core.take(t,n);target=2
        else:
            _,grant,t=self.s.attach();call=lambda:self.core.offer(t);target=4
        pause,run=self.background(call);seen=[]
        def observe(_):
            seen.append(self.s.trace[-2])
            if len(seen)==target: pause()
        self.s.during_observe=observe;done=run()
        # Permit authority changes now; the opaque grant, link, and returned Cut are identical.
        self.assertEqual(seen[-1],'read_permit')
        self.assertTrue(self.s.authority.revoke(grant))
        result=done()
        return result

    def test_old_take_red_now_retires_before_commit(self):
        result=self.authority_withdrawal_at_last_observe('take')
        self.assertIsNone(result,'permit was withdrawn before local consume; first read proof cannot authorize this value')

    def test_old_offer_red_now_retires_before_commit(self):
        result=self.authority_withdrawal_at_last_observe('offer')
        self.assertIsNone(result,'data-free readiness may not represent a withdrawn read binding')

    def test_same_timing_explicit_retire_does_close_local_gap(self):
        _,_,t,n=self.pending();pause,run=self.background(lambda:self.core.take(t,n));counter=[]
        def observe(_):
            counter.append(1)
            if len(counter)==2: pause()
        self.s.during_observe=observe;done=run()
        self.assertTrue(self.core.retire(t));self.assertIsNone(done())

    def test_old_write_red_now_retires_before_commit(self):
        lines,start=inspect.getsourcelines(c.SessionCore.controlled_write)
        candidates=[start+i for i,line in enumerate(lines) if line.strip()=='with self._port.authority._lock, self._mutex:']
        self.assertEqual(len(candidates),2)
        line=candidates[-1]; code=c.SessionCore.controlled_write.__code__
        w=self.s.write_license()
        def step(frame,event,arg):
            if event=='line' and frame.f_code is code and frame.f_lineno==line: pause()
            return step
        def traced():
            sys.settrace(step)
            try:return self.core.controlled_write(CHANGE,w)
            finally:sys.settrace(None)
        pause,run=self.background(traced);done=run()
        self.assertEqual(self.s.trace,['write_permit','write_permit'])
        self.assertTrue(self.s.authority.revoke(w))
        result=done()
        self.assertNotIn('write',self.s.trace,f'owner grant withdrawn before local dispatch: {result}')
        self.assertEqual(self.s.value,b'original')

    def trace_before_commit(self,method,fn):
        lines,start=inspect.getsourcelines(method)
        line=[start+i for i,l in enumerate(lines) if l.strip()=='with self._port.authority._lock, self._mutex:'][-1]
        code=method.__code__
        def trace(frame,event,arg):
            if event=='line' and frame.f_code is code and frame.f_lineno==line: pause()
            return trace
        def wrapped():
            sys.settrace(trace)
            try: return fn()
            finally:sys.settrace(None)
        pause,run=self.background(wrapped)
        return run()

    def test_r2_cut_advance_after_last_observe_no_old_value(self):
        _,grant,t,n=self.pending()
        done=self.trace_before_commit(c.SessionCore.take,lambda:self.core.take(t,n))
        self.s.advance(replace(BASE,revision='new-revision'))
        self.assertFalse(self.s.authority.revoke(grant))
        self.assertIsNone(done(),'old Cut returned after owner had already moved the revision')

    def test_r2_attach_owner_withdrawal_cannot_mint_ticket_or_burn_link(self):
        link,grant=self.s.read_license();count=[]
        pause,run=self.background(lambda:self.core.attach(link,grant,OP))
        def observe(_):
            count.append(1)
            if len(count)==3:pause()
        self.s.during_observe=observe;done=run()
        self.assertTrue(self.s.authority.revoke(grant))
        ticket=done()
        if ticket is not None:
            self.assertIsNone(self.core.offer(ticket))
            self.assertIsNone(self.core.attach(*self.s.read_license(link),OP))
        self.assertIsNone(ticket,'attach minted an unauthorized ticket and burned the link (did not deliver a value)')
        self.s.during_observe=lambda *_:None
        self.assertIs(type(self.core.attach(*self.s.read_license(link),OP)),c.Ticket)

    def test_cut_advance_and_permit_removal_in_same_owner_lock_blocks_value(self):
        _,grant,t,n=self.pending()
        done=self.trace_before_commit(c.SessionCore.take,lambda:self.core.take(t,n))
        self.s.advance(replace(BASE,revision='new-revision'))
        self.assertFalse(self.s.authority.revoke(grant), 'advance should already have retired the old permit')
        self.assertIsNone(done())

    def test_owner_lock_contention_does_not_keep_core_locked(self):
        _,_,t,n=self.pending()
        done=self.trace_before_commit(c.SessionCore.take,lambda:self.core.take(t,n))
        with self.s.auth:
            # A different thread can close while owner authority is already held.
            results=[]
            close=Thread(target=lambda:results.append(self.core.close()),daemon=True)
            close.start();close.join(2)
            self.assertFalse(close.is_alive());self.assertEqual(results,[False])
            self.assertIsNone(self.s.rotate())
        self.assertIsNone(done());self.assertIsNotNone(self.s.rotate())

    def test_dispatched_writer_does_not_hold_core_or_owner_locks_and_close_drains(self):
        w=self.s.write_license();pause,run=self.background(lambda:self.core.controlled_write(CHANGE,w))
        self.s.during_write=lambda _:(pause(),True)[1];done=run()
        for lock in (self.s.auth,self.core._mutex):
            self.assertTrue(lock.acquire(blocking=False),'writer callback held a lock');lock.release()
        self.assertFalse(self.s.authority.revoke(w),'write commitment already invalidated the permit')
        self.assertFalse(self.core.close());self.assertIsNone(self.s.rotate())
        self.assertIs(done(),c.WriteResult.COMPLETED);self.assertIsNotNone(self.s.rotate())

    def test_r2_outer_same_thread_owner_rlock_write_rejected_before_callbacks(self):
        w=self.s.write_license();availability=[]
        def executor(_):
            found=[];worker_entered=Event()
            def probe():
                worker_entered.set()
                got=self.s.auth.acquire(timeout=.2);found.append(got)
                if got:self.s.auth.release()
            worker=Thread(target=probe,daemon=True);worker.start()
            self.assertTrue(worker_entered.wait(2))
            worker.join(2)
            self.assertFalse(worker.is_alive());availability.extend(found)
            return True
        self.s.during_write=executor
        with self.s.auth: result=self.core.controlled_write(CHANGE,w)
        self.assertIs(result,c.WriteResult.BUSY)
        self.assertEqual(availability,[]);self.assertNotIn('write',self.s.trace)

    def test_preflight_true_but_authority_already_revoked_must_not_destroy_ready_read_red(self):
        link,_,t,n=self.pending()
        w=self.s.write_license()
        self.assertTrue(self.s.authority.revoke(w))
        # Preflight cache is deliberately lagging; Authority is current and independent.
        self.assertEqual(self.s.write_tokens[w],CHANGE)
        self.assertIs(self.core.controlled_write(CHANGE,w),c.WriteResult.UNAPPROVED)
        self.assertNotIn('write',self.s.trace)
        self.assertEqual(self.core.take(t,n),b'original', 'authority denied before write entry; unrelated ready read was retired')

    def test_preflight_true_without_authority_must_not_poison_read_drain_red(self):
        link,_,t=self.s.attach()
        pause,run=self.background(lambda:self.core.offer(t))
        self.s.during_read=lambda *_:pause()
        done=run()
        fake=object();self.s.write_tokens[fake]=CHANGE
        # No Authority.issue_write ever produced fake. A preliminary allow cannot drain a legitimate reader.
        response=self.core.controlled_write(CHANGE,fake)
        notice=done()
        value=self.core.take(t,notice) if notice is not None else None
        _,_,read_after=self.s.attach()
        self.assertNotIn('write',self.s.trace)
        self.assertEqual((response,value,type(read_after)),(c.WriteResult.UNAPPROVED,b'original',type(None)),
                         'advisory-only grant started draining and suppressed the read')

    def test_advance_after_owner_preflight_but_before_write_commit_denies_dispatch(self):
        w=self.s.write_license()
        done=self.trace_before_commit(c.SessionCore.controlled_write,lambda:self.core.controlled_write(CHANGE,w))
        self.s.advance(replace(BASE,revision='cut-advanced'))
        self.assertIs(done(),c.WriteResult.UNAPPROVED)
        self.assertNotIn('write',self.s.trace)

    def test_notice_then_advance_to_equal_cut_has_no_aba_delivery(self):
        _,r,t,n=self.pending();w=self.s.write_license()
        # Even a retreat to byte-for-byte equal Cut must not reissue past authorization.
        self.s.advance(replace(BASE,revision='middle'))
        self.s.advance(BASE)
        self.assertFalse(self.s.authority.revoke(r));self.assertFalse(self.s.authority.revoke(w))
        self.assertIsNone(self.core.take(t,n))
        _,_,current=self.s.attach()
        self.assertEqual(self.core.take(current,self.core.offer(current)),b'original')

    def test_external_observe_and_read_callbacks_do_not_hold_owner_or_core_lock(self):
        _,_,t=self.s.attach();counts=[]
        for kind in ('observe','read'):
            with self.subTest(callback=kind):
                pause,run=self.background(lambda:self.core.offer(t))
                def hook(*_): pause()
                setattr(self.s,'during_'+kind,hook)
                done=run()
                for lock in (self.s.auth,self.core._mutex):
                    self.assertTrue(lock.acquire(blocking=False), kind); lock.release()
                n=done()
                setattr(self.s,'during_'+kind,lambda *_:None)
                self.assertEqual(self.core.take(t,n),b'original')

if __name__=='__main__': unittest.main(verbosity=2)


class LedgerLifetime(unittest.TestCase):
    def test_rotation_keeps_domain(self):
        x = Seam()
        other = c.OwnerLedger()
        self.assertIsNone(c.SessionCore.start(other, x.port))
        x.core.close()
        self.assertIsNone(c.SessionCore.start(other, x.port))
        self.assertIsNotNone(x.rotate())

    def test_busy_first_choice_does_not_pin(self):
        x = Seam()
        y = replace(x.port, authority=c.Authority())
        self.assertIsNone(c.SessionCore.start(x.ledger, y))
        self.assertIsNotNone(c.SessionCore.start(c.OwnerLedger(), y))

    def test_simultaneous_start_one_domain(self):
        from threading import Barrier
        x = Seam()
        port = replace(x.port, authority=c.Authority())
        barrier = Barrier(2)
        result = []
        def start():
            ledger = c.OwnerLedger()
            barrier.wait(timeout=3)
            result.append(c.SessionCore.start(ledger, port))
        workers = [Thread(target=start) for _ in range(2)]
        for worker in workers: worker.start()
        for worker in workers: worker.join(4)
        self.assertEqual(len(result), 2)
        self.assertEqual(sum(v is not None for v in result), 1)


class LeaseDeadlines(unittest.TestCase):
    def test_expiry_without_controller_rotation(self):
        import time
        x = Seam()
        link, other = object(), object()
        for v in (None, 0, -1, 301, True, 1.0):
            self.assertIsNone(x.authority.issue_read(link, x.cut, OP, ttl=v))
            self.assertIsNone(x.authority.issue_write(CHANGE, ttl=v))
        grant, late = [x.authority.issue_read(k,x.cut,OP,ttl=1) for k in (link,other)]
        x.read_tokens.update({grant:(link,x.cut,OP),late:(other,x.cut,OP)})
        write = x.authority.issue_write(CHANGE,ttl=1)
        x.write_tokens[write]=CHANGE
        ticket=x.core.attach(link,grant,OP,ttl=120)
        notice=x.core.offer(ticket)
        self.assertIsNotNone(notice)
        time.sleep(1.05)
        self.assertIsNone(x.core.take(ticket,notice))
        self.assertIsNone(x.core.attach(other,late,OP))
        self.assertEqual(x.core.controlled_write(CHANGE,write),c.WriteResult.UNAPPROVED)
        self.assertEqual(x.value,b'original')
        self.assertIsNotNone(x.attach()[2])
