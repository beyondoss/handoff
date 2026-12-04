//! Stateright model of the handoff protocol. It drives the production kernels
//! (`handoff::kernel::{incumbent, supervisor, successor}`): the model owns the
//! world (processes, flock, channels, journal, faults) and every protocol
//! decision comes from calling the kernels' `step`. Nothing here restates a
//! decision.
//!
//! # Bound
//!
//! Main: one handoff, at most two crashes (any process, between any two
//! actions) and at most two faults (hook Err, journal I/O failure, spawn
//! failure). Stale ids: no crash, one stale-id frame. Retry: at most one
//! crash, one fault, an S restart and a second handoff. Timeouts are not
//! faults: they are nondeterministic events enabled whenever a process is
//! waiting. Unique states: main 8287, stale ids 11833, retry 19941 (the
//! variants are smaller; the deep run, below, is 1.3 million). The model is
//! exhaustive within these bounds.
//!
//! # What is abstracted
//!
//! Hello/HelloAck is one joint transition (its result is the kernel's
//! `Done`/`StepFailed`, `Connected`/`ConnectFailed`). Without `Ext`, heartbeat
//! frames are not modelled (a heartbeat only resets a clock; liveness timeouts
//! are nondeterministic). The consumer's work between `Begin` and `Ready` is
//! `NAcquire` (non-blocking flock acquire; failure exits N) then `NAnnounce`.
//! A write to a closed peer either vanishes or fails with EPIPE, both
//! allowed. Writing is `Cons::Serving`. A process whose kernel returns an
//! error or `Exit` exits (the embedder propagates). The environment's answers
//! to result-yielding actions are the model's: whether a flock is free, whether
//! the control socket is a process's own and who listens on it, whether a
//! child has exited, whether an incumbent answers a probe. The recovery wait
//! and the settle wait are modelled by what enables their transitions (a
//! waiting O or S has none until something changes). Heartbeat frames,
//! `bind_after_ready` failing, `JournalClear` failing, hook panics and a probe
//! that connects and drops are the [`Ext`] transitions, taken only when
//! `Proto::ext` selects them (the main bounds leave them out). Not modelled:
//! `Rebind` failing, `prepare_session_stream` rejects, partial frames, pid
//! reuse.
//!
//! # Transition table
//!
//! Each model action is a transition the production shell takes (function in
//! `crates/handoff/src`), and each shell action maps to one. The decision made
//! at each is the kernel's, in `kernel/{incumbent,supervisor,successor}.rs`.
//!
//! | model action          | shell code it stands for                                        |
//! |-----------------------|-----------------------------------------------------------------|
//! | `SStart`              | `Supervisor::perform_handoff` -> `sk::start`                    |
//! | `SConnectOk/Fail`     | `Run::connect_o` (connect, with `connect_incumbent`'s retry, + Hello exchange) |
//! | `SSpawnOk/Fail`       | `Run::spawn_n` (socketpair + spawn)                             |
//! | `SHelloOk/Fail`       | `Run::hello_n`; N: `Successor::handshake`, `HandshookSuccessor::wait_for_begin` |
//! | `SExec{fail}`         | `Run::drive`: Journal, JournalBestEffort, JournalClear, SendPrepare, Send, SendBestEffort, KillChild, ForgetChild, ReleaseChild, DisarmChild, Crash, Return |
//! | `SCheckChild`         | `Run::drive` CheckChild: `ChildGuard::has_exited` (`waitpid(WNOHANG)`) |
//! | `SCheckPeer`          | `Run::drive` CheckPeer: `peer_gone` (non-blocking peek of O's stream) |
//! | `SRecv/SEof/STimeout` | `Run::read_one`: `Recv` / `ReadFailed` / `Timeout`              |
//! | `SRestart`, `SResume` | `Supervisor::resume_from_journal`, `settle_incumbent`, `reap_successor` |
//! | `SSettle`             | `Supervisor::perform_handoff` finding a journal: the same `resume_from_journal`, before the handoff starts |
//! | `SProbe`              | `Supervisor::probe_owner`: reports who answered and whether O had exited by then; the kernel decides what that means |
//! | `SResumeGaveUp`       | `settle_incumbent` reaching `SETTLE_TIMEOUT`                    |
//! | `OAcceptGhost`        | `Incumbent::serve` accept + `open_session` failing (abandoned connect, journal probe) |
//! | `ORecv/OEof`          | `read_event`: `Frame` / `Eof`                                   |
//! | `OExec{fail}`         | `Incumbent::drive`: Send, SendBestEffort, SendHeartbeat, ReleaseLock, CloseStream, Exit, Crash, SessionError, EndSession, NextSession |
//! | `OHook{ok}`           | `Incumbent::drive` CallDrain / CallSeal / CallResume            |
//! | `OAcqOk/OAcqErr`      | AcquireLock: `DataDirLock::acquire`, and `recover_acquire` for the wait |
//! | `OTakenOver`          | `recover_acquire` ending: a live process owns the control socket |
//! | `ORebind`             | `Incumbent::drive` Rebind: `sock::bind_socket` over the path    |
//! | `NHello`              | `Successor::handshake` against a connection S already closed    |
//! | `NRecv/NEof`          | `role.rs` `drive`: `read_message` -> `Frame` / `ReadFailed`     |
//! | `NExec{fail}`         | `role.rs` `drive`: `write_frame` Send; Handshook, Begun, Announced; Fail |
//! | `NAcquire`            | consumer's `DataDirLock::acquire` after `wait_for_begin` (`crates/handoff-tests/src/bin/primitive.rs`) |
//! | `NAnnounce`           | `BegunSuccessor::announce_ready` (via `announce_and_bind`)       |
//! | `NBind`               | `Incumbent::bind_after_ready`                                   |
//! | `Crash`               | `_exit` at any instant (`crash_here!`, `crash.rs`, is a subset) |
//! | `Inject`              | a frame with a foreign handoff id on a control socket           |
//! | `Ext(OHeartbeat/NHeartbeat)` | `run_with_heartbeats`' thread; `HeartbeatGuard`'s thread |
//! | `Ext(ClientGhost)`    | a client other than S connects to the control socket and drops  |
//! | `Ext(NBindFail)`      | `Incumbent::bind_after_ready` failing after `Ready`             |
//! | `Ext(SClearFail)`     | `Supervisor::journal_clear` failing (logged, ignored)           |
//! | `Ext(HookPanic)`      | a `Drainable` hook panicking: the process unwinds away          |

// Processes are identified by their slot in `W::ps` (P0 the original
// incumbent, P1/P2 the successors); loops over the slots index it on purpose,
// and a newer clippy's `needless_range_loop` flags some of them.
#![allow(clippy::needless_range_loop)]

use handoff::drainable::{DrainReport, ReadinessSnapshot, SealReport};
use handoff::kernel::{incumbent as ik, successor as nk, supervisor as sk};
use handoff::protocol::{HandoffId, Message};
use handoff::state::Phase;
use stateright::{Checker, Model, Property};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// World
// ---------------------------------------------------------------------------

/// P0 is the original incumbent, P`k` the successor of handoff `k`. The
/// exhaustive configurations run at most two handoffs, so slot 3 stays dead
/// there; the trace checker runs up to three (`MAX_HANDOFFS` in its module).
const MAX_PROCS: usize = 4;

/// The newest protocol version. Links speak `Proto::proto`, which is this
/// except in the version-1 configuration (a 0.1.x peer on every link).
const PV: u16 = handoff::protocol::PROTO_MAX;

fn hid(n: u8) -> HandoffId {
    HandoffId(Uuid::from_u128(n as u128))
}
const FOREIGN: HandoffId = HandoffId(Uuid::from_u128(0xFFFF));

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Chan {
    s2p: Vec<Message>,
    p2s: Vec<Message>,
    s_open: bool,
    p_open: bool,
}

impl Chan {
    fn new() -> Self {
        Chan {
            s2p: vec![],
            p2s: vec![],
            s_open: true,
            p_open: true,
        }
    }
}

/// What the consumer's writer is doing.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Cons {
    Idle,
    Serving,
    Drained,
    Sealed,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Proc {
    alive: bool,
    cons: Cons,
    inc: Option<ik::State>,
    iq: Vec<ik::Action>,
    succ: Option<nk::State>,
    nq: Vec<nk::Action>,
    announced: bool,
    /// `Ready` was written to the control socket.
    ready_sent: bool,
    bound: bool,
    /// Abandoned connections queued on this incumbent's socket.
    ghosts: u8,
    /// Ghost for P6: a Commit was decided.
    committed_recv: bool,
    /// Ghost for P6: the successor (slot) of the handoff whose `Commit` this
    /// incumbent received. A later handoff has its own successor; P6 is about
    /// the one O committed to.
    committed_n: usize,
    /// The successor (slot) named in the last `PrepareHandoff` this incumbent
    /// read: the process its `KillSuccessor` signals.
    named_n: usize,
    /// Ghost for P9: `resume_after_abort` calls since the last drain.
    resumes: u8,
    /// Ghost for P9b: a resume returned Ok since the last drain.
    resumed_ok: bool,
    /// A successor that is alive but makes no progress: it never reads,
    /// acquires, announces or binds again (a hung init). It holds whatever it
    /// held when it hung.
    hung: bool,
    /// A cold start's identification of the flock holder: the journal names it
    /// as the successor of an in-progress handoff (pid and start id). The only
    /// process its kill may signal.
    holder_named: bool,
}

impl Proc {
    fn dead() -> Self {
        Proc {
            alive: false,
            cons: Cons::Idle,
            inc: None,
            iq: vec![],
            succ: None,
            nq: vec![],
            announced: false,
            ready_sent: false,
            bound: false,
            ghosts: 0,
            committed_recv: false,
            committed_n: usize::MAX,
            named_n: usize::MAX,
            resumes: 0,
            resumed_ok: false,
            hung: false,
            holder_named: false,
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Sup {
    alive: bool,
    k: Option<sk::State>,
    q: Vec<sk::Action>,
    rk: Option<(sk::resume::Wait, Vec<sk::resume::Action>)>,
    reading: Option<sk::Peer>,
    /// How many times S has restarted (died and come back).
    restarts: u8,
    /// `resume_from_journal` gave up waiting for an incumbent: S does not go
    /// on to a new handoff.
    gave_up: bool,
    /// Facts S has observed or done in the current handoff (for P8).
    facts: u8,
    /// S received `Ready` carrying the current id (for P4/P5).
    got_ready: bool,
    outcome: Option<sk::Done>,
    /// What S's last decisive observation was (`B_*`): the evidence behind
    /// an `Aborted` report.
    basis: u8,
    /// S is between a decisive observation and its `Return` with only a crash
    /// point (and S-local actions) in between: no other process's step that
    /// the report is judged against falls there, S's own death does (see
    /// `s_fuse`).
    pinned: bool,
}

/// S read O's `Resumed` answer to `ResumeAfterAbort`.
const B_RESUMED: u8 = 1;
/// S's probe was answered by O.
const B_PROBED_O: u8 = 2;

const F_HELLO_N: u8 = 1;
const F_DRAINED: u8 = 2;
const F_SEAL_COMPLETE: u8 = 4;
const F_BEGIN_SENT: u8 = 8;
const F_COMMIT_SENT: u8 = 16;
const F_RESUME_SENT: u8 = 32;

const V_P2: u16 = 1;
const V_P4: u16 = 2;
const V_P5: u16 = 4;
const V_P6: u16 = 8;
const V_P7: u16 = 16;
const V_P8: u16 = 32;
const V_P9: u16 = 64;
const V_P9B: u16 = 128;
/// P10 at the instant S reported: the world did not match the report.
const V_P10: u16 = 256;

/// What L1 owes after a crash, by who crashed and how far the handoff had
/// got. Decided at the instant of the crash.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Victim {
    /// S crashed: exactly one process serves at quiescence.
    S,
    /// A process that was not the sole owner crashed: exactly one still
    /// serves. N before S received its `Ready` (including a `Ready` written
    /// but unread: O resumes), and O after S received `SealComplete` (N must
    /// take over).
    Exact,
    /// The victim was the sole owner: at most one serves. N after S received
    /// `Ready`; O before S received `SealComplete`; any process after S
    /// reported.
    AtMostOne,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct W {
    s: Sup,
    ps: [Proc; MAX_PROCS],
    flock: Option<usize>,
    ochan: Option<Chan>,
    o_idx: usize,
    nchan: Option<Chan>,
    n_idx: usize,
    sock_owner: usize,
    disk: Option<Phase>,
    /// The successor and incumbent slots the journal on disk names.
    disk_n: usize,
    disk_o: usize,
    started: u8,
    crashes: u8,
    faults: u8,
    victim: Option<Victim>,
    viol: u16,
    resume_failed: bool,
    /// S's report, made when its `Return` executes.
    report: Option<bool>,
    /// A process crashed after S decided (the report may no longer hold).
    crash_after_report: bool,
    /// Successors that hung (a fault each).
    hangs: u8,
    /// `crashes` when O last sent `Resumed`: a crash since then happened while
    /// the answer was in flight, and S may read an answer from a process that
    /// has died since (no protocol can see that).
    answered_at: u8,
    /// `resume_from_journal` found a live successor it could not identify and
    /// kept the journal.
    reap_failed: bool,
    /// Removing the journal file fails from now on (a permanent condition: a
    /// read-only or failing filesystem). One fault.
    clear_broken: bool,
    /// A timer fired (a read timeout, a failed Hello exchange, S's probe or
    /// settle bound, O's takeover bound): a handoff that a timer aborted owes
    /// no commit (L3).
    timer_fired: bool,
    /// The service manager restarted the unit after the incumbent died: slot
    /// `COLD` is a cold start (`acquire_cold_start`).
    cold_starts: u8,
}

/// The slot of a cold start that follows the original incumbent's death. The
/// configurations that have it run at most two handoffs, so it is free.
const COLD: usize = MAX_PROCS - 1;

/// The service manager restarts a process that exits: a cold start that
/// refuses (a live incumbent holds the flock) is tried again, up to this many
/// starts.
const MAX_COLD_STARTS: u8 = 3;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Who {
    S,
    /// The supervisor thread panics inside an embedding process: its
    /// `ChildGuard` kills N if still armed, and the incumbent lives on.
    SPanic,
    P(usize),
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Stale {
    ToO(&'static str),
    ToN(&'static str),
    ToS(&'static str),
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum Act {
    SStart,
    SConnectOk,
    SConnectFail {
        ghost: bool,
    },
    SSpawnOk,
    SSpawnFail,
    SHelloOk,
    SHelloFail,
    SCheckChild,
    SCheckPeer,
    /// `ProbeOwner`: an incumbent answers `Hello`.
    SProbe,
    /// `ProbeOwner` gives up.
    SOwnerTimeout,
    SExec {
        fail: bool,
        what: String,
    },
    SRecv,
    SEof,
    STimeout {
        wall: bool,
    },
    SRestart,
    /// `perform_handoff` finds a journal and runs `resume_from_journal` before
    /// it starts.
    SSettle,
    SResume {
        fail: bool,
    },
    /// `resume_from_journal` stops waiting for an incumbent.
    SResumeGaveUp,
    OAcceptGhost(usize),
    ORecv(usize),
    OEof(usize),
    OExec {
        p: usize,
        fail: bool,
        what: String,
    },
    OHook {
        p: usize,
        ok: bool,
    },
    /// The service manager restarts the unit after O died.
    CStart,
    /// A cold start's first try at the flock (`ColdTry`).
    OColdTry(usize),
    OAcqOk(usize),
    OAcqErr(usize),
    /// The recovery wait ends: a successor owns the control socket.
    OTakenOver(usize),
    /// The takeover wait outlasts its bound with a successor still holding the
    /// flock.
    OTimeout(usize),
    /// `KillSuccessor`.
    OKill(usize),
    ORebind(usize),
    NRecv(usize),
    NEof(usize),
    NExec {
        p: usize,
        fail: bool,
        what: String,
    },
    /// N's handshake against a connection S has closed (S died after the
    /// spawn): the `Hello` write fails or the `HelloAck` read ends.
    NHello(usize),
    NAcquire(usize),
    NAnnounce(usize),
    NBind(usize),
    Crash(Who),
    /// N stops making progress (alive, holding what it holds).
    NHang(usize),
    Inject(Stale),
    /// An effect the main model leaves out; see [`Ext`].
    Ext(Ext),
}

#[derive(Clone)]
struct Proto {
    max_crashes: u8,
    max_faults: u8,
    max_handoffs: u8,
    restart: bool,
    /// How many restarts S may take (one in every exhaustive configuration;
    /// the trace checker allows one per handoff after the first).
    max_restarts: u8,
    retry: bool,
    /// Timeouts fire only when nothing else can progress.
    fair_timeouts: bool,
    inject: bool,
    /// Allow `resume_after_abort` to return Err.
    resume_err: bool,
    /// A successor that can run does so before anything else happens.
    prompt_n: bool,
    /// S restarts only once every other process has settled (a restart
    /// slower than O's 2s recovery window).
    slow_restart: bool,
    /// Only inject this stale frame kind (all when `None`).
    only_stale: Option<&'static str>,
    /// The protocol version every link negotiated.
    proto: u16,
    /// Also take the [`Ext`] transitions whose `EXT_*` bit is set.
    ext: u8,
    /// S is a thread of the incumbent's process (`handoff-support`'s
    /// `runtime.rs`): a crash takes O and S together, and S can also panic
    /// alone.
    embedded: bool,
    /// A successor can hang (alive, never makes progress again).
    hang_n: bool,
    /// The platform cannot read a process start id (not Linux, macOS or
    /// FreeBSD): a restart cannot verify the orphaned successor's identity.
    no_start_id: bool,
    /// After the original incumbent dies the service manager cold-starts it
    /// (`acquire_cold_start`): the cold start's decisions are the incumbent
    /// kernel's, started by `State::cold_start`.
    cold_start: bool,
}

// ---------------------------------------------------------------------------
// World mutation helpers
// ---------------------------------------------------------------------------

fn lbl<T: std::fmt::Debug>(x: &T) -> String {
    let mut s = format!("{x:?}");
    s.truncate(70);
    s
}

fn gc(c: &mut Option<Chan>) {
    if matches!(c, Some(ch) if !ch.s_open && !ch.p_open) {
        *c = None;
    }
}

fn kill(w: &mut W, p: usize) {
    if w.flock == Some(p) {
        w.flock = None;
    }
    if w.o_idx == p
        && let Some(c) = w.ochan.as_mut()
    {
        c.p_open = false;
    }
    if w.n_idx == p
        && let Some(c) = w.nchan.as_mut()
    {
        c.p_open = false;
    }
    gc(&mut w.ochan);
    gc(&mut w.nchan);
    w.ps[p] = Proc::dead();
}

/// S is gone (its process exited or its thread ended): no kernel, no queue, no
/// connections.
fn s_die(w: &mut W) {
    w.s.alive = false;
    w.s.pinned = false;
    w.s.k = None;
    w.s.q.clear();
    w.s.rk = None;
    s_drop_conns(w);
}

fn s_drop_conns(w: &mut W) {
    if let Some(c) = w.ochan.as_mut() {
        c.s_open = false;
    }
    if let Some(c) = w.nchan.as_mut() {
        c.s_open = false;
    }
    gc(&mut w.ochan);
    gc(&mut w.nchan);
}

fn chan_of(w: &mut W, peer: sk::Peer) -> &mut Option<Chan> {
    match peer {
        sk::Peer::O => &mut w.ochan,
        sk::Peer::N => &mut w.nchan,
    }
}

fn s_feed(w: &mut W, ev: sk::Event) {
    let k = w.s.k.take().expect("S has a kernel");
    let (k, acts) = sk::step(k, ev);
    w.s.k = Some(k);
    w.s.q = acts;
    s_fuse(w);
}

/// An action only S itself can observe: no other process can tell whether it
/// ran before or after any other step.
fn local(a: &sk::Action) -> bool {
    matches!(
        a,
        sk::Action::JournalClear
            | sk::Action::JournalClearBestEffort
            | sk::Action::Crash(_)
            | sk::Action::ForgetChild
            | sk::Action::ReleaseChild
    )
}

/// S reports when its `Return` executes. Where `Return` follows the event that
/// decided it through local actions only, the shell runs them back to back
/// with the read that produced the event, so no other process's step can fall
/// between the observation and the report: they are one transition. (A
/// process that dies after the observation died after the report.) Where
/// anything else sits between (a send, a kill), they are separate transitions
/// and the world may change in between.
fn s_fuse(w: &mut W) {
    let Some(ret) =
        w.s.q
            .iter()
            .position(|a| matches!(a, sk::Action::Return(_)))
    else {
        return;
    };
    if !w.s.q[..ret].iter().all(local) {
        return;
    }
    // A crash point is where S can die between the observation and the
    // report (a test build's `_exit`; no step of another process that the
    // report is judged against falls there): the part before it runs with the
    // observation, and S stays pinned until its `Return`, taking only its own
    // steps (or dying).
    let cut = w.s.q[..ret]
        .iter()
        .position(|a| matches!(a, sk::Action::Crash(_)))
        .unwrap_or(ret);
    let batch: Vec<sk::Action> = w.s.q.drain(..cut).collect();
    for a in &batch {
        match a {
            sk::Action::JournalClear if w.clear_broken => {
                // The strict clear failed: the rest of the batch is dropped.
                w.s.q.clear();
                s_feed(w, sk::Event::JournalFailed);
                return;
            }
            sk::Action::JournalClear | sk::Action::JournalClearBestEffort if !w.clear_broken => {
                w.disk = None
            }
            _ => {}
        }
    }
    if cut < ret {
        w.s.pinned = true;
        return;
    }
    if let Some(sk::Action::Return(d)) = w.s.q.pop() {
        s_return(w, d);
    }
}

/// Execute `Return`: record the report and judge P10 at this instant.
fn s_return(w: &mut W, done: sk::Done) {
    let committed = match &done {
        sk::Done::Committed => Some(true),
        sk::Done::Aborted(_) => Some(false),
        sk::Done::ResumeFailed(_) | sk::Done::Err(_) => None,
    };
    if let Some(c) = committed {
        w.report = Some(c);
        w.crash_after_report = false;
        if !Proto::true_at_report(w, c) {
            w.viol |= V_P10;
        }
    }
    w.s.outcome = Some(done);
    w.s.k = None;
    w.s.q.clear();
    w.s.pinned = false;
    s_drop_conns(w);
}

fn o_feed(w: &mut W, p: usize, ev: ik::Event) {
    let k = w.ps[p].inc.take().expect("O has a kernel");
    let (k, acts) = ik::step(k, ev);
    w.ps[p].inc = Some(k);
    w.ps[p].iq = acts;
}

fn n_feed(w: &mut W, p: usize, ev: nk::Event) {
    let k = w.ps[p].succ.take().expect("N has a kernel");
    let (k, acts) = nk::step(k, ev);
    w.ps[p].succ = Some(k);
    w.ps[p].nq = acts;
}

fn msg_id(m: &Message) -> Option<HandoffId> {
    match m {
        Message::SealRequest { handoff_id }
        | Message::Commit { handoff_id }
        | Message::ResumeAfterAbort { handoff_id }
        | Message::Abort { handoff_id, .. }
        | Message::Begin { handoff_id }
        | Message::SealComplete { handoff_id, .. }
        | Message::SealFailed { handoff_id, .. }
        | Message::Ready { handoff_id, .. }
        | Message::Resumed { handoff_id }
        | Message::ResumeFailed { handoff_id, .. } => Some(*handoff_id),
        _ => None,
    }
}

/// P7: a frame with a foreign id must not have its own effect.
fn p7_o(k: &ik::State, m: &Message) -> bool {
    let Some(id) = msg_id(m) else { return true };
    if k.session.active == Some(id) {
        return true;
    }
    let (_, acts) = ik::step(k.clone(), ik::Event::Frame(m.clone()));
    // The frame's own effect is what the kernel does before the session
    // ends; the cleanup and recovery after `EndSession` are the teardown.
    let effect = acts
        .iter()
        .take_while(|a| !matches!(a, ik::Action::EndSession(_)));
    let committed = acts
        .iter()
        .any(|a| matches!(a, ik::Action::EndSession(ik::Outcome::Committed)));
    !match m {
        Message::SealRequest { .. } => effect.into_iter().any(|a| *a == ik::Action::CallSeal),
        Message::Commit { .. } => committed,
        Message::Abort { .. } | Message::ResumeAfterAbort { .. } => effect
            .into_iter()
            .any(|a| matches!(a, ik::Action::AcquireLock { .. } | ik::Action::CallResume)),
        _ => false,
    }
}

fn p7_n(k: &nk::State, m: &Message) -> bool {
    let nk::Wait::Begin { id: expect, .. } = k.wait else {
        return true;
    };
    let Some(id) = msg_id(m) else { return true };
    if id == expect {
        return true;
    }
    let (_, acts) = nk::step(k.clone(), nk::Event::Frame(m.clone()));
    !acts.iter().any(|a| {
        matches!(
            (m, a),
            (Message::Begin { .. }, nk::Action::Begun)
                | (
                    Message::Abort { .. },
                    nk::Action::Fail(nk::Failure::Aborted(_))
                )
        )
    })
}

fn p7_s(k: &sk::State, m: &Message) -> bool {
    let Some(id) = msg_id(m) else { return true };
    if id == k.id {
        return true;
    }
    let (_, acts) = sk::step(k.clone(), sk::Event::Recv(m.clone()));
    !acts.iter().any(|a| {
        matches!(
            (m, a),
            (
                Message::SealComplete { .. },
                sk::Action::Send(sk::Peer::N, Message::Begin { .. })
            ) | (
                Message::SealFailed { .. },
                sk::Action::Return(sk::Done::Aborted(_))
            ) | (Message::Ready { .. }, sk::Action::DisarmChild)
                | (
                    Message::Resumed { .. },
                    sk::Action::Return(sk::Done::Aborted(_))
                )
                | (
                    Message::ResumeFailed { .. },
                    sk::Action::Return(sk::Done::ResumeFailed(_))
                )
        )
    })
}

fn journal_fact(p: Phase) -> u8 {
    match p {
        Phase::Negotiating => F_HELLO_N,
        Phase::Draining => F_DRAINED,
        Phase::Sealing => F_SEAL_COMPLETE,
        Phase::AwaitingReady => F_BEGIN_SENT,
        Phase::Committed => F_COMMIT_SENT,
        Phase::ResumingAfterAbort => F_RESUME_SENT,
    }
}

impl Proto {
    /// An incumbent is accepting on the control socket (so it answers a
    /// probe with its `Hello`): whoever owns the path, alive, between
    /// sessions.
    fn accepting(w: &W) -> bool {
        let o = w.sock_owner;
        w.ps[o].alive
            && w.ps[o]
                .inc
                .as_ref()
                .is_some_and(|k| k.wait == ik::Wait::Idle)
            && w.ps[o].iq.is_empty()
    }

    /// O (the incumbent S is handing off from) has exited: the answer that
    /// `Supervisor::probe_owner` reads first.
    fn o_gone(w: &W) -> bool {
        w.o_idx >= MAX_PROCS || !w.ps[w.o_idx].alive
    }

    /// The incumbent the journal on disk names has exited
    /// (`Supervisor::settle_incumbent`; by pid alone where there is no start id).
    fn journaled_o_gone(w: &W) -> bool {
        w.disk_o >= MAX_PROCS || !w.ps[w.disk_o].alive
    }

    /// `resume_from_journal`'s probe would settle: an incumbent accepts, and
    /// it is the journaled one or that one is gone. (A probe the kernel is not
    /// satisfied by is issued again; the settle bound may elapse over those.)
    fn settle_satisfied(w: &W) -> bool {
        Proto::accepting(w) && (w.sock_owner == w.disk_o || Proto::journaled_o_gone(w))
    }

    /// A live successor that has not bound the control socket yet: it may
    /// still become the incumbent.
    fn can_bind(w: &W) -> bool {
        (0..MAX_PROCS).any(|p| w.ps[p].alive && w.ps[p].succ.is_some() && !w.ps[p].bound)
    }

    fn serving(w: &W, p: usize) -> bool {
        w.ps[p].alive && w.ps[p].cons == Cons::Serving && w.flock == Some(p)
    }

    /// O has decided to exit: its `Exit` is queued or done. (Where one crash
    /// is all that has happened, a dead O exited.)
    fn o_exiting(w: &W) -> bool {
        let o = w.o_idx;
        o < MAX_PROCS
            && (!w.ps[o].alive
                || w.ps[o].iq.iter().any(|a| matches!(a, ik::Action::Exit(_)))
                || w.ps[o]
                    .inc
                    .as_ref()
                    .is_some_and(|k| k.wait == ik::Wait::Exited))
    }

    /// P10 at the instant S reports. `Committed`: N serves and owns the
    /// control socket. `Aborted`: O serves and owns it again, judged where
    /// S's evidence is O's own answer; the other aborts (S read `SealFailed`
    /// while O's resume is still running, or a version-1 peer that never
    /// answers) are judged at quiescence only.
    fn true_at_report(w: &W, committed: bool) -> bool {
        let n = w.n_idx;
        if committed {
            return Proto::serving(w, n) && w.sock_owner == n;
        }
        let strict = match w.s.basis {
            B_PROBED_O => true,
            // An answer already on the wire when its sender died is stale
            // evidence, not a wrong decision.
            B_RESUMED => w.crashes == w.answered_at,
            _ => false,
        };
        if !strict {
            return true;
        }
        let o = w.o_idx;
        Proto::serving(w, o) && w.sock_owner == o && !Proto::serving(w, n)
    }

    /// Nothing can happen any more except faults: no process step, no
    /// timeout, no S start or restart.
    fn terminal(&self, w: &W) -> bool {
        let mut v = vec![];
        self.progress_acts(w, &mut v);
        self.timeout_acts(w, &mut v);
        v.is_empty()
    }

    fn progress_acts(&self, w: &W, out: &mut Vec<Act>) {
        let s = &w.s;
        // ---- S
        if s.alive {
            if s.k.is_none() && s.rk.is_none() {
                let can_start = w.started < self.max_handoffs
                    && !s.gave_up
                    && (w.started == 0
                        || (self.retry
                            && (s.restarts > 0
                                || !matches!(s.outcome, Some(sk::Done::Committed)))));
                if can_start {
                    // `perform_handoff` settles a journal it finds before it
                    // starts (`Supervisor::perform_handoff`).
                    out.push(if w.disk.is_some() {
                        Act::SSettle
                    } else {
                        Act::SStart
                    });
                }
            }
            if let Some(head) = s.q.first() {
                match head {
                    sk::Action::ConnectO => {
                        let o = &w.ps[w.sock_owner];
                        if o.alive
                            && o.ghosts == 0
                            && w.ochan.is_none()
                            && o.inc.as_ref().is_some_and(|k| k.wait == ik::Wait::Idle)
                            && o.iq.is_empty()
                        {
                            out.push(Act::SConnectOk);
                        }
                        // Nobody listens and nobody can: fail. (If a successor
                        // could still bind, the connect retries; its window
                        // running out is a timeout, below.)
                        if !o.alive && !Proto::can_bind(w) {
                            out.push(Act::SConnectFail { ghost: false });
                        }
                    }
                    sk::Action::SpawnN => {
                        out.push(Act::SSpawnOk);
                    }
                    sk::Action::CheckChild => out.push(Act::SCheckChild),
                    sk::Action::ProbeOwner => {
                        if Proto::accepting(w) {
                            out.push(Act::SProbe);
                        }
                    }
                    sk::Action::CheckPeer(_) => out.push(Act::SCheckPeer),
                    sk::Action::HelloN => {
                        if w.ps[w.n_idx].alive && !w.ps[w.n_idx].hung {
                            out.push(Act::SHelloOk);
                        } else {
                            out.push(Act::SHelloFail);
                        }
                    }
                    sk::Action::Read { .. } | sk::Action::ReadMore => {
                        let peer = match head {
                            sk::Action::Read { peer, .. } => *peer,
                            _ => s.reading.expect("ReadMore follows a Read"),
                        };
                        let c = match peer {
                            sk::Peer::O => &w.ochan,
                            sk::Peer::N => &w.nchan,
                        };
                        if let Some(c) = c {
                            if !c.p2s.is_empty() {
                                out.push(Act::SRecv);
                            } else if !c.p_open {
                                out.push(Act::SEof);
                            }
                        }
                    }
                    _ => {
                        out.push(Act::SExec {
                            fail: false,
                            what: lbl(head),
                        });
                        if let Some(peer) = failable_send_peer(head) {
                            let c = match peer {
                                sk::Peer::O => &w.ochan,
                                sk::Peer::N => &w.nchan,
                            };
                            if matches!(c, Some(c) if !c.p_open) {
                                out.push(Act::SExec {
                                    fail: true,
                                    what: lbl(head),
                                });
                            }
                        }
                    }
                }
            }
            if let Some((_, q)) = &s.rk
                && let Some(head) = q.first()
                && (*head != sk::resume::Action::ProbeIncumbent || Proto::accepting(w))
            {
                out.push(Act::SResume { fail: false });
            }
        } else if self.restart && s.restarts < self.max_restarts {
            out.push(Act::SRestart);
        }
        if self.cold_start
            && w.cold_starts < MAX_COLD_STARTS
            && !w.ps[COLD].alive
            && !w.ps[0].alive
            && w.crashes > 0
        {
            out.push(Act::CStart);
        }
        // ---- processes
        for p in 0..MAX_PROCS {
            let pr = &w.ps[p];
            if !pr.alive {
                continue;
            }
            if let Some(k) = &pr.inc {
                if k.wait == ik::Wait::Idle && pr.iq.is_empty() && pr.ghosts > 0 {
                    out.push(Act::OAcceptGhost(p));
                }
                if let Some(head) = pr.iq.first() {
                    match head {
                        ik::Action::ReadFrame => {
                            if let Some(c) = &w.ochan
                                && w.o_idx == p
                            {
                                if !c.s2p.is_empty() {
                                    out.push(Act::ORecv(p));
                                } else if !c.s_open {
                                    out.push(Act::OEof(p));
                                }
                            }
                        }
                        ik::Action::CallDrain { .. }
                        | ik::Action::CallSeal
                        | ik::Action::CallResume => out.push(Act::OHook { p, ok: true }),
                        ik::Action::AcquireLock { retry: false } => {
                            if w.flock.is_none() {
                                out.push(Act::OAcqOk(p));
                            } else {
                                out.push(Act::OAcqErr(p));
                            }
                        }
                        ik::Action::KillSuccessor => out.push(Act::OKill(p)),
                        ik::Action::ColdTry => out.push(Act::OColdTry(p)),
                        ik::Action::AcquireLock { retry: true } | ik::Action::AwaitTakeover => {
                            // The recovery wait: a control socket that is not
                            // O's and belongs to a live process is the
                            // incumbent's; otherwise the flock is acquired
                            // when it is free, and O keeps waiting when not.
                            if w.sock_owner != p && w.ps[w.sock_owner].alive {
                                out.push(Act::OTakenOver(p));
                            } else if w.flock.is_none() {
                                out.push(Act::OAcqOk(p));
                            }
                        }
                        ik::Action::Rebind => out.push(Act::ORebind(p)),
                        other => {
                            out.push(Act::OExec {
                                p,
                                fail: false,
                                what: lbl(head),
                            });
                            if matches!(other, ik::Action::Send(_) | ik::Action::SendHeartbeat)
                                && w.o_idx == p
                                && matches!(&w.ochan, Some(c) if !c.s_open)
                            {
                                out.push(Act::OExec {
                                    p,
                                    fail: true,
                                    what: lbl(head),
                                });
                            }
                        }
                    }
                }
            }
            if let Some(k) = &pr.succ
                && !pr.hung
            {
                if let Some(head) = pr.nq.first() {
                    match head {
                        nk::Action::ReadFrame => {
                            if w.n_idx != p {
                                // S's end of this N's connection went with the
                                // handoff it belonged to (a later one spawned
                                // its own): the read ends.
                                out.push(Act::NEof(p));
                            } else if let Some(c) = &w.nchan {
                                if !c.s2p.is_empty() {
                                    out.push(Act::NRecv(p));
                                } else if !c.s_open {
                                    out.push(Act::NEof(p));
                                }
                            }
                        }
                        other => {
                            out.push(Act::NExec {
                                p,
                                fail: false,
                                what: lbl(head),
                            });
                            if matches!(other, nk::Action::Send { .. })
                                && (w.n_idx != p || matches!(&w.nchan, Some(c) if !c.s_open))
                            {
                                out.push(Act::NExec {
                                    p,
                                    fail: true,
                                    what: lbl(head),
                                });
                            }
                        }
                    }
                } else if k.wait == nk::Wait::Init
                    && (w.n_idx != p || matches!(&w.nchan, Some(c) if !c.s_open))
                {
                    // S is gone before it ever said `HelloAck`.
                    out.push(Act::NHello(p));
                } else if matches!(k.wait, nk::Wait::Begun { .. }) {
                    if pr.cons == Cons::Idle {
                        out.push(Act::NAcquire(p));
                    } else if pr.cons == Cons::Serving {
                        out.push(Act::NAnnounce(p));
                    }
                } else if pr.announced && !pr.bound {
                    out.push(Act::NBind(p));
                }
            }
        }
    }

    fn timeout_acts(&self, w: &W, out: &mut Vec<Act>) {
        let s = &w.s;
        if s.alive
            && matches!(&s.rk, Some((_, q)) if q.first() == Some(&sk::resume::Action::ProbeIncumbent))
            && !Proto::settle_satisfied(w)
        {
            out.push(Act::SResumeGaveUp);
        }
        // O's takeover wait times out only once S has stopped reporting that N
        // owns the socket: S's probe is bounded from the instant it began to
        // send the `Commit`, and that bound is the shorter (see
        // `OWNER_PROBE_TIMEOUT` and the const assertion beside it). The model's
        // commit window is S's `AwaitOwner` state, which `commit` enters in the
        // same step that queues the `Commit` send.
        let s_probing = s.alive && s.k.as_ref().is_some_and(|k| k.wait == sk::Wait::AwaitOwner);
        for p in 0..MAX_PROCS {
            if w.ps[p].alive
                && matches!(
                    w.ps[p].iq.first(),
                    Some(ik::Action::AcquireLock { retry: true } | ik::Action::AwaitTakeover)
                )
                && !s_probing
                // A cold start's bound is the handoff's deadline: a successor
                // that is making progress binds within it, so the bound
                // elapses only over a hung holder.
                && (!w.ps[p].inc.as_ref().is_some_and(|k| k.cold)
                    || w.flock.is_some_and(|h| w.ps[h].hung))
                // The wait keeps going while a takeover or the flock is
                // available to it.
                && !(w.sock_owner != p && w.ps[w.sock_owner].alive)
                && w.flock.is_some()
            {
                out.push(Act::OTimeout(p));
            }
        }
        if s.alive && s.q.first() == Some(&sk::Action::ProbeOwner) {
            out.push(Act::SOwnerTimeout);
        }
        if s.alive
            && let Some(head) = s.q.first()
        {
            match head {
                sk::Action::ConnectO => {
                    if w.ps[w.sock_owner].alive {
                        out.push(Act::SConnectFail { ghost: true });
                    } else if Proto::can_bind(w) {
                        out.push(Act::SConnectFail { ghost: false });
                    }
                }
                sk::Action::HelloN => {
                    if w.ps[w.n_idx].alive {
                        out.push(Act::SHelloFail);
                    }
                }
                sk::Action::Read { .. } | sk::Action::ReadMore => {
                    // The wall clock, or the liveness bound: `read_one` also
                    // ends in `Timeout { wall_clock: false }` when the
                    // per-read timeout, clamped to what is left of the wall
                    // deadline, is the one that elapses (and the liveness
                    // bound applies to every read, not only the seal wait).
                    out.push(Act::STimeout { wall: true });
                    out.push(Act::STimeout { wall: false });
                }
                _ => {}
            }
        }
    }
}

/// The peer a failable (non-best-effort) send of S's head action addresses.
fn failable_send_peer(a: &sk::Action) -> Option<sk::Peer> {
    match a {
        sk::Action::Send(p, _) => Some(*p),
        sk::Action::SendPrepare => Some(sk::Peer::O),
        _ => None,
    }
}

impl Model for Proto {
    type State = W;
    type Action = Act;

    fn init_states(&self) -> Vec<W> {
        let mut ps: [Proc; MAX_PROCS] = std::array::from_fn(|_| Proc::dead());
        ps[0].alive = true;
        ps[0].cons = Cons::Serving;
        ps[0].inc = Some(ik::State::new());
        vec![W {
            s: Sup {
                alive: true,
                k: None,
                q: vec![],
                rk: None,
                reading: None,
                restarts: 0,
                gave_up: false,
                facts: 0,
                got_ready: false,
                outcome: None,
                basis: 0,
                pinned: false,
            },
            ps,
            flock: Some(0),
            ochan: None,
            o_idx: usize::MAX,
            nchan: None,
            n_idx: usize::MAX,
            sock_owner: 0,
            disk: None,
            disk_n: usize::MAX,
            disk_o: usize::MAX,
            started: 0,
            crashes: 0,
            faults: 0,
            victim: None,
            viol: 0,
            resume_failed: false,
            report: None,
            crash_after_report: false,
            hangs: 0,
            answered_at: 0,
            reap_failed: false,
            clear_broken: false,
            timer_fired: false,
            cold_starts: 0,
        }]
    }

    fn actions(&self, w: &W, out: &mut Vec<Act>) {
        if w.s.alive && w.s.pinned {
            // Only S's own steps, or its death, between the observation and
            // the report, and the steps that cannot change what the report is
            // judged against: an idle incumbent's end of an abandoned
            // connection (a probe, `Ext::ClientGhost`).
            let mut all = vec![];
            self.progress_acts(w, &mut all);
            if self.ext != 0 {
                self.ext_actions(w, &mut all);
            }
            let idle = |p: usize| {
                w.ps[p]
                    .inc
                    .as_ref()
                    .is_some_and(|k| k.wait == ik::Wait::Idle)
            };
            out.extend(all.into_iter().filter(|a| match a {
                Act::SExec { .. } | Act::OAcceptGhost(_) | Act::Ext(Ext::ClientGhost(_)) => true,
                Act::OExec { p, .. } => idle(*p),
                _ => false,
            }));
            if w.crashes < self.max_crashes {
                out.push(Act::Crash(if self.embedded { Who::SPanic } else { Who::S }));
            }
            return;
        }
        self.progress_acts(w, out);
        if self.prompt_n {
            let is_n = |a: &Act| {
                matches!(
                    a,
                    Act::NRecv(_)
                        | Act::NEof(_)
                        | Act::NExec { .. }
                        | Act::NHello(_)
                        | Act::NAcquire(_)
                        | Act::NAnnounce(_)
                        | Act::NBind(_)
                )
            };
            if out.iter().any(is_n) {
                out.retain(is_n);
            }
        }
        if self.slow_restart {
            let proc_act = |a: &Act| !matches!(a, Act::SRestart);
            let mut tmo = vec![];
            self.timeout_acts(w, &mut tmo);
            if out.iter().chain(tmo.iter()).any(|a| {
                matches!(
                    a,
                    Act::OAcceptGhost(_)
                        | Act::ORecv(_)
                        | Act::OEof(_)
                        | Act::OExec { .. }
                        | Act::OHook { .. }
                        | Act::OAcqOk(_)
                        | Act::OAcqErr(_)
                        | Act::OTakenOver(_)
                        | Act::ORebind(_)
                        | Act::NRecv(_)
                        | Act::NEof(_)
                        | Act::NExec { .. }
                        | Act::NHello(_)
                        | Act::NAcquire(_)
                        | Act::NAnnounce(_)
                        | Act::NBind(_)
                ) && proc_act(a)
            }) {
                out.retain(|a| !matches!(a, Act::SRestart));
            }
        }
        let progress = !out.is_empty();
        if !self.fair_timeouts || !progress {
            self.timeout_acts(w, out);
        }
        // Faults and crashes.
        let faults_left = w.faults < self.max_faults;
        if faults_left {
            if let Some(head) = w.s.q.first() {
                match head {
                    sk::Action::Journal(_) => out.push(Act::SExec {
                        fail: true,
                        what: lbl(head),
                    }),
                    sk::Action::SpawnN => out.push(Act::SSpawnFail),
                    _ => {}
                }
            }
            if let Some((_, q)) = &w.s.rk
                && matches!(
                    q.first(),
                    Some(sk::resume::Action::ReadJournal | sk::resume::Action::DeleteJournal)
                )
            {
                out.push(Act::SResume { fail: true });
            }
            for p in 0..MAX_PROCS {
                if w.ps[p].alive
                    && match w.ps[p].iq.first() {
                        Some(ik::Action::CallDrain { .. } | ik::Action::CallSeal) => true,
                        Some(ik::Action::CallResume) => self.resume_err,
                        _ => false,
                    }
                {
                    out.push(Act::OHook { p, ok: false });
                }
            }
            if self.hang_n {
                for p in 0..MAX_PROCS {
                    let pr = &w.ps[p];
                    if pr.alive && pr.succ.is_some() && !pr.bound && !pr.hung {
                        out.push(Act::NHang(p));
                    }
                }
            }
            if self.inject {
                let o_open = matches!(&w.ochan, Some(c) if c.s_open && c.p_open);
                let n_open = matches!(&w.nchan, Some(c) if c.s_open && c.p_open);
                let mut cand = vec![];
                if o_open {
                    for k in ["SealRequest", "Commit", "Abort", "ResumeAfterAbort"] {
                        cand.push(Stale::ToO(k));
                    }
                    for k in ["SealComplete", "SealFailed", "Resumed", "ResumeFailed"] {
                        cand.push(Stale::ToS(k));
                    }
                }
                if n_open {
                    for k in ["Begin", "Abort"] {
                        cand.push(Stale::ToN(k));
                    }
                    cand.push(Stale::ToS("Ready"));
                }
                for c in cand {
                    let (Stale::ToO(k) | Stale::ToN(k) | Stale::ToS(k)) = c;
                    if self.only_stale.is_none_or(|o| o == k) {
                        out.push(Act::Inject(c));
                    }
                }
            }
        }
        if w.crashes < self.max_crashes {
            if w.s.alive {
                out.push(Act::Crash(if self.embedded { Who::SPanic } else { Who::S }));
            }
            for p in 0..MAX_PROCS {
                if w.ps[p].alive {
                    out.push(Act::Crash(Who::P(p)));
                }
            }
        }
        if self.ext != 0 {
            self.ext_actions(w, out);
        }
    }

    fn next_state(&self, w: &W, act: Act) -> Option<W> {
        let mut w = w.clone();
        if let Act::Ext(e) = &act {
            return self.ext_next(&w, e);
        }
        match act {
            Act::SStart => {
                w.started += 1;
                let id = hid(w.started);
                // This handoff's successor is the next slot, not yet spawned
                // (so not alive): the previous handoff's N is not it.
                w.n_idx = w.started as usize;
                w.s.facts = 0;
                w.s.got_ready = false;
                w.s.reading = None;
                w.s.outcome = None;
                w.s.basis = 0;
                w.report = None;
                w.crash_after_report = false;
                let (k, q) = sk::start(id);
                w.s.k = Some(k);
                w.s.q = q;
            }
            Act::SConnectOk => {
                w.s.q.remove(0);
                let o = w.sock_owner;
                w.ochan = Some(Chan::new());
                w.o_idx = o;
                o_feed(&mut w, o, ik::Event::Connected { proto: self.proto });
                s_feed(&mut w, sk::Event::Done { proto: self.proto });
            }
            Act::SConnectFail { ghost } => {
                w.timer_fired |= ghost;
                w.s.q.remove(0);
                if ghost {
                    let o = w.sock_owner;
                    w.ps[o].ghosts = (w.ps[o].ghosts + 1).min(2);
                }
                s_feed(&mut w, sk::Event::StepFailed);
            }
            Act::SSpawnOk => {
                w.s.q.remove(0);
                let n = w.started as usize;
                w.n_idx = n;
                w.nchan = Some(Chan::new());
                w.ps[n] = Proc::dead();
                w.ps[n].alive = true;
                w.ps[n].succ = Some(nk::State::new());
                s_feed(&mut w, sk::Event::Spawned);
            }
            Act::SSpawnFail => {
                w.faults += 1;
                w.s.q.remove(0);
                s_feed(&mut w, sk::Event::StepFailed);
            }
            Act::SHelloOk => {
                w.s.q.remove(0);
                let n = w.n_idx;
                let id = hid(w.started);
                // N: handshake (Hello out, HelloAck in), then wait_for_begin.
                n_feed(
                    &mut w,
                    n,
                    nk::Event::Handshake {
                        pid: n as u32,
                        build_id: vec![],
                    },
                );
                n_feed(
                    &mut w,
                    n,
                    nk::Event::Frame(Message::HelloAck {
                        proto_version_chosen: self.proto,
                        handoff_id: id,
                    }),
                );
                n_feed(&mut w, n, nk::Event::WaitForBegin);
                w.s.facts |= F_HELLO_N;
                s_feed(&mut w, sk::Event::Done { proto: self.proto });
            }
            Act::SHelloFail => {
                w.timer_fired = true;
                w.s.q.remove(0);
                s_feed(&mut w, sk::Event::StepFailed);
            }
            Act::SCheckPeer => {
                let head = w.s.q.remove(0);
                let sk::Action::CheckPeer(peer) = head else {
                    unreachable!()
                };
                let alive = matches!(chan_of(&mut w, peer), Some(c) if c.p_open);
                s_feed(
                    &mut w,
                    if alive {
                        sk::Event::PeerAlive
                    } else {
                        sk::Event::PeerGone
                    },
                );
            }
            Act::SProbe => {
                w.s.q.remove(0);
                // The connection reaches whoever owns the control socket and
                // is dropped after the `Hello`.
                let owner = w.sock_owner;
                w.ps[owner].ghosts = (w.ps[owner].ghosts + 1).min(2);
                let o_gone = Proto::o_gone(&w);
                let ev = if owner == w.n_idx {
                    sk::Event::Owner {
                        peer: sk::Peer::N,
                        o_gone,
                    }
                } else if owner == w.o_idx {
                    w.s.basis = B_PROBED_O;
                    sk::Event::Owner {
                        peer: sk::Peer::O,
                        o_gone,
                    }
                } else {
                    sk::Event::OwnerForeign { o_gone }
                };
                s_feed(&mut w, ev);
            }
            Act::SOwnerTimeout => {
                w.timer_fired = true;
                w.s.q.remove(0);
                s_feed(&mut w, sk::Event::OwnerTimeout);
            }
            Act::SCheckChild => {
                w.s.q.remove(0);
                let alive = w.ps[w.n_idx].alive;
                s_feed(
                    &mut w,
                    if alive {
                        sk::Event::ChildAlive
                    } else {
                        sk::Event::ChildDead
                    },
                );
            }
            Act::SExec { fail, .. } => {
                let head = w.s.q.remove(0);
                self.s_exec(&mut w, head, fail);
            }
            Act::SRecv => {
                let head = w.s.q.remove(0);
                let peer = match head {
                    sk::Action::Read { peer, .. } => peer,
                    _ => w.s.reading.expect("reading"),
                };
                w.s.reading = Some(peer);
                let m = chan_of(&mut w, peer).as_mut().expect("chan").p2s.remove(0);
                if !p7_s(w.s.k.as_ref().expect("k"), &m) {
                    w.viol |= V_P7;
                }
                match &m {
                    Message::Drained { .. } => w.s.facts |= F_DRAINED,
                    Message::SealComplete { handoff_id, .. } if *handoff_id == hid(w.started) => {
                        w.s.facts |= F_SEAL_COMPLETE
                    }
                    Message::Ready { handoff_id, .. } if *handoff_id == hid(w.started) => {
                        w.s.got_ready = true
                    }
                    Message::Resumed { handoff_id } if *handoff_id == hid(w.started) => {
                        w.s.basis = B_RESUMED
                    }
                    _ => {}
                }
                s_feed(&mut w, sk::Event::Recv(m));
            }
            Act::SEof => {
                let head = w.s.q.remove(0);
                if let sk::Action::Read { peer, .. } = head {
                    w.s.reading = Some(peer);
                }
                s_feed(&mut w, sk::Event::ReadFailed("eof".into()));
            }
            Act::STimeout { wall } => {
                w.timer_fired = true;
                let head = w.s.q.remove(0);
                if let sk::Action::Read { peer, .. } = head {
                    w.s.reading = Some(peer);
                }
                s_feed(&mut w, sk::Event::Timeout { wall_clock: wall });
            }
            Act::SRestart => {
                w.s.alive = true;
                w.s.restarts += 1;
                w.s.gave_up = false;
                w.s.k = None;
                w.s.q.clear();
                let (rw, rq) = sk::resume::start();
                w.s.rk = Some((rw, rq));
            }
            Act::SSettle => {
                let (rw, rq) = sk::resume::start();
                w.s.rk = Some((rw, rq));
            }
            Act::SResume { fail } => {
                let (rw, mut rq) = w.s.rk.take().expect("rk");
                let head = rq.remove(0);
                use sk::resume as r;
                if fail {
                    w.faults += 1;
                }
                let ev = match head {
                    r::Action::ReadJournal => {
                        if fail {
                            Some(r::Event::JournalReadFailed)
                        } else {
                            Some(r::Event::Journal(
                                w.disk.map(|p| (hid(w.started), p, Some(w.disk_n as u32))),
                            ))
                        }
                    }
                    r::Action::ProbeIncumbent => {
                        // Enabled only while an incumbent is accepting: the
                        // connection reaches whoever owns the control socket.
                        let o = w.sock_owner;
                        debug_assert!(Proto::accepting(&w));
                        w.ps[o].ghosts = (w.ps[o].ghosts + 1).min(2);
                        Some(r::Event::Probed {
                            pid: o as u32,
                            from_incumbent: o == w.disk_o,
                            incumbent_gone: Proto::journaled_o_gone(&w),
                        })
                    }
                    r::Action::ReapSuccessor => {
                        // Called only once an incumbent other than N
                        // answered: N holds nothing and cannot take over.
                        let n = w.disk_n;
                        debug_assert!(w.sock_owner != n);
                        if w.ps[n].alive && self.no_start_id {
                            // Alive, identity unknowable: nothing is killed.
                            w.reap_failed = true;
                            w.s.gave_up = true;
                            Some(r::Event::ReapFailed)
                        } else {
                            if w.ps[n].alive {
                                kill(&mut w, n);
                            }
                            Some(r::Event::Reaped)
                        }
                    }
                    r::Action::DeleteJournal => {
                        if fail || w.clear_broken {
                            Some(r::Event::DeleteFailed)
                        } else {
                            w.disk = None;
                            Some(r::Event::DeleteOk)
                        }
                    }
                    r::Action::ReturnJournal
                    | r::Action::ReturnNone
                    | r::Action::ReturnErr
                    | r::Action::ReturnTimedOut => None,
                };
                match ev {
                    Some(ev) => {
                        let (nw, nq) = r::step(rw, ev);
                        w.s.rk = Some((nw, nq));
                    }
                    None => {
                        // Return: resume_from_journal is over.
                        w.s.rk = if rq.is_empty() { None } else { Some((rw, rq)) };
                    }
                }
            }
            Act::SResumeGaveUp => {
                w.timer_fired = true;
                let (rw, _) = w.s.rk.take().expect("rk");
                let (_, _) = sk::resume::step(rw, sk::resume::Event::ProbeTimedOut);
                w.s.gave_up = true;
            }
            Act::OAcceptGhost(p) => {
                w.ps[p].ghosts -= 1;
                // A fresh session's state; the failure is the kernel's.
                o_feed(&mut w, p, ik::Event::ConnectFailed);
            }
            Act::ORecv(p) => {
                w.ps[p].iq.remove(0);
                let m = w.ochan.as_mut().expect("chan").s2p.remove(0);
                let k = w.ps[p].inc.as_ref().expect("k");
                if !p7_o(k, &m) {
                    w.viol |= V_P7;
                }
                if matches!(&m, Message::Commit { handoff_id } if k.session.active == Some(*handoff_id))
                {
                    w.ps[p].committed_recv = true;
                    w.ps[p].committed_n = w.n_idx;
                }
                if let Message::PrepareHandoff { successor_pid, .. } = &m {
                    w.ps[p].named_n = *successor_pid as usize;
                }
                o_feed(&mut w, p, ik::Event::Frame(m));
            }
            Act::OEof(p) => {
                w.ps[p].iq.remove(0);
                o_feed(&mut w, p, ik::Event::Eof);
            }
            Act::OExec { p, fail, .. } => {
                let head = w.ps[p].iq.remove(0);
                self.o_exec(&mut w, p, head, fail);
            }
            Act::OHook { p, ok } => {
                let head = w.ps[p].iq.remove(0);
                if !ok {
                    w.faults += 1;
                }
                let ev = match head {
                    ik::Action::CallDrain { .. } => {
                        w.ps[p].committed_recv = false;
                        w.ps[p].resumes = 0;
                        w.ps[p].resumed_ok = false;
                        if ok {
                            w.ps[p].cons = Cons::Drained;
                            ik::Event::DrainOk(DrainReport::default())
                        } else {
                            ik::Event::DrainErr
                        }
                    }
                    ik::Action::CallSeal => {
                        if ok {
                            w.ps[p].cons = Cons::Sealed;
                            ik::Event::SealOk(SealReport::default())
                        } else {
                            ik::Event::SealErr("seal".into())
                        }
                    }
                    ik::Action::CallResume => {
                        w.ps[p].resumes += 1;
                        if w.ps[p].resumes > 1 {
                            w.viol |= V_P9;
                        }
                        if w.ps[p].resumed_ok {
                            w.viol |= V_P9B;
                        }
                        if w.ps[p].committed_recv && w.ps[w.ps[p].committed_n].alive {
                            w.viol |= V_P6;
                        }
                        if ok {
                            w.ps[p].cons = Cons::Serving;
                            w.ps[p].resumed_ok = true;
                            ik::Event::ResumeOk
                        } else {
                            w.resume_failed = true;
                            ik::Event::ResumeErr("resume".into())
                        }
                    }
                    _ => unreachable!(),
                };
                o_feed(&mut w, p, ev);
            }
            Act::CStart => {
                w.cold_starts += 1;
                let (k, q) = ik::State::cold_start();
                w.ps[COLD].alive = true;
                w.ps[COLD].inc = Some(k);
                w.ps[COLD].iq = q;
            }
            Act::OColdTry(p) => {
                w.ps[p].iq.remove(0);
                let ev = if w.flock.is_none() {
                    w.flock = Some(p);
                    ik::Event::AcquireOk
                } else {
                    // The journal names the holder as the successor of an
                    // in-progress handoff, and (where the platform has start
                    // ids) its start id is the journaled one.
                    let named = !self.no_start_id
                        && matches!(
                            w.disk,
                            Some(Phase::Sealing | Phase::AwaitingReady | Phase::Committed)
                        )
                        && w.flock == Some(w.disk_n);
                    w.ps[p].holder_named = named;
                    if named {
                        w.ps[p].named_n = w.disk_n;
                    }
                    ik::Event::ColdHeld {
                        named,
                        listener: w.ps[w.sock_owner].alive,
                    }
                };
                o_feed(&mut w, p, ev);
            }
            Act::OAcqOk(p) => {
                w.ps[p].iq.remove(0);
                if w.ps[p].committed_recv && w.ps[w.ps[p].committed_n].alive {
                    w.viol |= V_P6;
                }
                w.flock = Some(p);
                o_feed(&mut w, p, ik::Event::AcquireOk);
            }
            Act::OAcqErr(p) => {
                w.ps[p].iq.remove(0);
                o_feed(&mut w, p, ik::Event::AcquireErr);
            }
            Act::OTakenOver(p) => {
                w.ps[p].iq.remove(0);
                o_feed(&mut w, p, ik::Event::TakenOver);
            }
            Act::OTimeout(p) => {
                w.timer_fired = true;
                w.ps[p].iq.remove(0);
                o_feed(&mut w, p, ik::Event::TakeoverTimedOut);
            }
            Act::OKill(p) => {
                w.ps[p].iq.remove(0);
                let ev = if w.sock_owner != p && w.ps[w.sock_owner].alive {
                    // It bound in the meantime: it is the incumbent, not hung.
                    ik::Event::TakenOver
                } else {
                    let n = w.ps[p].named_n;
                    // P5 for a cold start: it signals only the process it
                    // identified from the journal (no process at all when it
                    // identified none), and only one that is hung (the bound
                    // is the handoff's deadline).
                    if w.ps[p].inc.as_ref().is_some_and(|k| k.cold)
                        && (!w.ps[p].holder_named
                            || (w.ps[n].alive && (!w.ps[n].hung || w.ps[n].bound)))
                    {
                        w.viol |= V_P5;
                    }
                    if n < MAX_PROCS && w.ps[n].alive {
                        kill(&mut w, n);
                    }
                    ik::Event::SuccessorKilled
                };
                o_feed(&mut w, p, ev);
            }
            Act::ORebind(p) => {
                w.ps[p].iq.remove(0);
                w.sock_owner = p;
                o_feed(&mut w, p, ik::Event::RebindOk);
            }
            Act::NRecv(p) => {
                w.ps[p].nq.remove(0);
                let m = w.nchan.as_mut().expect("chan").s2p.remove(0);
                if !p7_n(w.ps[p].succ.as_ref().expect("k"), &m) {
                    w.viol |= V_P7;
                }
                n_feed(&mut w, p, nk::Event::Frame(m));
            }
            Act::NEof(p) => {
                w.ps[p].nq.remove(0);
                n_feed(&mut w, p, nk::Event::ReadFailed);
            }
            Act::NExec { p, fail, .. } => {
                let head = w.ps[p].nq.remove(0);
                match head {
                    nk::Action::Send { msg, .. } => {
                        if fail {
                            w.ps[p].nq.clear();
                            n_feed(&mut w, p, nk::Event::SendFailed);
                        } else {
                            if matches!(msg, Message::Ready { .. }) {
                                w.ps[p].ready_sent = true;
                            }
                            if w.n_idx == p
                                && let Some(c) = w.nchan.as_mut()
                                && c.s_open
                            {
                                c.p2s.push(msg);
                            }
                        }
                    }
                    nk::Action::Announced { .. } => w.ps[p].announced = true,
                    nk::Action::Handshook | nk::Action::Begun | nk::Action::Crash(_) => {}
                    nk::Action::Fail(_) => kill(&mut w, p),
                    nk::Action::ReadFrame => unreachable!(),
                }
            }
            Act::NHello(p) => {
                n_feed(
                    &mut w,
                    p,
                    nk::Event::Handshake {
                        pid: p as u32,
                        build_id: vec![],
                    },
                );
            }
            Act::NAcquire(p) => {
                if w.flock.is_none() {
                    w.flock = Some(p);
                    w.ps[p].cons = Cons::Serving;
                } else {
                    // `DataDirLock::acquire` is non-blocking; the consumer's
                    // error ends N.
                    kill(&mut w, p);
                }
            }
            Act::NAnnounce(p) => {
                n_feed(&mut w, p, nk::Event::Announce(ReadinessSnapshot::default()));
            }
            Act::NBind(p) => {
                w.ps[p].bound = true;
                w.ps[p].inc = Some(ik::State::new());
                w.sock_owner = p;
            }
            Act::NHang(p) => {
                w.faults += 1;
                w.hangs += 1;
                w.ps[p].hung = true;
            }
            Act::Crash(who) => {
                w.crashes += 1;
                if w.report.is_some() {
                    w.crash_after_report = true;
                }
                // In an embedding process S shares P0's fate.
                let with_s = self.embedded && who == Who::P(0);
                let v = match who {
                    Who::S | Who::SPanic => Victim::S,
                    Who::P(p) => {
                        if w.report.is_some() {
                            Victim::AtMostOne
                        } else if with_s {
                            // O and S are one process. Once `Begin` is sent N
                            // is bound to take over (it reads `Begin` from
                            // the socket even if S is gone, and the flock is
                            // free); before it, at most O's flock is free and
                            // the service manager cold-starts.
                            if w.s.facts & F_BEGIN_SENT != 0 && w.ps[w.n_idx].alive {
                                Victim::Exact
                            } else {
                                Victim::AtMostOne
                            }
                        } else if p == w.n_idx {
                            // N dying after `Ready` leaves exactly one server
                            // while O has not yet decided to exit (it decides
                            // on seeing N own the control socket): O then
                            // recovers. Once O is exiting, N was the sole owner.
                            if w.s.got_ready && Proto::o_exiting(&w) {
                                Victim::AtMostOne
                            } else {
                                Victim::Exact
                            }
                        } else if p == w.o_idx
                            && w.s.facts & F_SEAL_COMPLETE != 0
                            && w.ps[w.n_idx].alive
                            && !w.s.k.as_ref().is_some_and(|k| {
                                matches!(k.wait, sk::Wait::AbortTail | sk::Wait::ReadResumed(_))
                            })
                        {
                            // S has the seal, N is alive and S has not
                            // decided to roll back: N is to take over. Once
                            // N is gone or S decided to abort (it kills N),
                            // O is the owner again.
                            Victim::Exact
                        } else {
                            Victim::AtMostOne
                        }
                    }
                };
                w.victim.get_or_insert(v);
                match who {
                    Who::S | Who::SPanic => {
                        // A panic unwinds `perform_handoff`: the guard kills N
                        // if the kernel had not disarmed it.
                        let armed =
                            who == Who::SPanic && w.s.k.as_ref().is_some_and(|k| k.child_armed);
                        s_die(&mut w);
                        if armed {
                            let n = w.n_idx;
                            kill(&mut w, n);
                        }
                    }
                    Who::P(p) => {
                        kill(&mut w, p);
                        if with_s {
                            s_die(&mut w);
                        }
                    }
                }
            }
            Act::Ext(_) => unreachable!("taken above"),
            Act::Inject(st) => {
                w.faults += 1;
                match st {
                    Stale::ToO(kind) => {
                        let m = stale_msg(kind);
                        w.ochan.as_mut().expect("chan").s2p.push(m);
                    }
                    Stale::ToN(kind) => {
                        let m = stale_msg(kind);
                        w.nchan.as_mut().expect("chan").s2p.push(m);
                    }
                    Stale::ToS(kind) => {
                        let m = stale_msg(kind);
                        if kind == "Ready" {
                            w.nchan.as_mut().expect("chan").p2s.push(m);
                        } else {
                            w.ochan.as_mut().expect("chan").p2s.push(m);
                        }
                    }
                }
            }
        }
        Some(w)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("P1 single-writer", |_, w: &W| {
                let writers: Vec<usize> = (0..MAX_PROCS)
                    .filter(|&p| w.ps[p].alive && w.ps[p].cons == Cons::Serving)
                    .collect();
                writers.len() <= 1 && writers.iter().all(|&p| w.flock == Some(p))
            }),
            Property::always("P2 seal-before-release", |_, w: &W| w.viol & V_P2 == 0),
            Property::always("P3 successor-writes-under-lock", |_, w: &W| {
                (1..MAX_PROCS).all(|p| {
                    !(w.ps[p].alive && w.ps[p].cons == Cons::Serving) || w.flock == Some(p)
                })
            }),
            Property::always("P4 commit-implies-ready", |_, w: &W| w.viol & V_P4 == 0),
            Property::always("P5 no-orphan-kill", |_, w: &W| w.viol & V_P5 == 0),
            Property::always("P6 committed-resumes-only-over-dead-N", |_, w: &W| {
                w.viol & V_P6 == 0
            }),
            Property::always("P7 id-fencing", |_, w: &W| w.viol & V_P7 == 0),
            Property::always("P8 journal-truthful", |_, w: &W| w.viol & V_P8 == 0),
            Property::always("P9 no-double-resume", |_, w: &W| w.viol & V_P9 == 0),
            Property::always("P9b no-resume-after-successful-resume", |_, w: &W| {
                w.viol & V_P9B == 0
            }),
            Property::always("P10 reported-state-true", |m, w: &W| {
                if w.viol & V_P10 != 0 {
                    return false;
                }
                // A cold start after the report is a new process: what the
                // report said was true when it was made.
                if !m.terminal(w) || w.crash_after_report || w.cold_starts > 0 {
                    return true;
                }
                match w.report {
                    Some(true) => Proto::serving(w, w.n_idx),
                    Some(false) => {
                        let o = w.o_idx;
                        if w.ps[o].alive {
                            Proto::serving(w, o) && !Proto::serving(w, w.n_idx)
                        } else {
                            (0..MAX_PROCS).all(|p| !Proto::serving(w, p))
                        }
                    }
                    None => true,
                }
            }),
            Property::always("L1 single-crash-converges", |m, w: &W| {
                if !m.terminal(w) || w.crashes != 1 || w.faults != 0 {
                    return true;
                }
                let serving = (0..MAX_PROCS).filter(|&p| Proto::serving(w, p)).count();
                match w.victim {
                    Some(Victim::AtMostOne) => serving <= 1,
                    _ => serving == 1,
                }
            }),
            Property::always("L2 abort-restores", |m, w: &W| {
                if !m.terminal(w)
                    || w.crashes != 0
                    || w.resume_failed
                    || !matches!(w.s.outcome, Some(sk::Done::Aborted(_)))
                {
                    return true;
                }
                let o = w.o_idx;
                Proto::serving(w, o)
                    && w.disk.is_none()
                    && (0..MAX_PROCS).all(|p| p == o || !w.ps[p].alive || w.ps[p].bound)
            }),
            Property::always("L2b abort-restores-control-socket", |m, w: &W| {
                !m.terminal(w)
                    || w.crashes != 0
                    || w.resume_failed
                    || !matches!(w.s.outcome, Some(sk::Done::Aborted(_)))
                    || w.sock_owner == w.o_idx
            }),
            // A hung successor that holds the flock is reaped unless O crashed
            // (a dead O leaves nobody to do it: the service manager restarts
            // it, and its cold start refuses a flock a live process holds), and
            // with no crash and no fault but the hang, O ends up serving.
            // An orphan that cannot be identified is neither killed nor
            // forgotten: the journal that names it stays.
            Property::always("P11 journal-kept-over-unidentified-orphan", |_, w: &W| {
                !w.reap_failed || w.disk.is_some()
            }),
            Property::always("L4 hung-successor-reaped", |m, w: &W| {
                let o_crashed = w.crashes > 0 && !(w.o_idx < MAX_PROCS && w.ps[w.o_idx].alive);
                if !m.terminal(w) || w.hangs == 0 || o_crashed {
                    return true;
                }
                let holds =
                    (0..MAX_PROCS).any(|p| w.ps[p].alive && w.ps[p].hung && w.flock == Some(p));
                if holds {
                    return false;
                }
                if w.crashes != 0 || w.faults != w.hangs {
                    return true;
                }
                (0..MAX_PROCS).filter(|&p| Proto::serving(w, p)).count() == 1
            }),
            // O died after `SealComplete` and its successor hangs holding the
            // flock: the cold start the service manager runs reaps it and
            // serves (no process holds the flock while hung; exactly one
            // serves). Where the platform has no start id the cold start
            // cannot identify the holder and refuses, so the property is owed
            // only with start ids.
            Property::always("L6 cold-start-reaps-hung-successor", |m, w: &W| {
                // Owed while the service manager still has a start to spend.
                if !m.cold_start
                    || m.no_start_id
                    || w.cold_starts == 0
                    || w.cold_starts >= MAX_COLD_STARTS
                    || !m.terminal(w)
                {
                    return true;
                }
                let holds =
                    (0..MAX_PROCS).any(|p| w.ps[p].alive && w.ps[p].hung && w.flock == Some(p));
                if holds {
                    return false;
                }
                if w.crashes != 1 || w.faults != w.hangs {
                    return true;
                }
                (0..MAX_PROCS).filter(|&p| Proto::serving(w, p)).count() == 1
            }),
            // After a restart a new handoff commits. A timer that fires in it
            // (and none need, but any may when timers are free) ends it in an
            // abort or an error, so with free timers the runs where one fired
            // owe only what L1 and P10 already say: exactly one process serves
            // and S's report is true. With fair timers a timer fires only where
            // nothing else can progress, so the commit is owed in every run.
            Property::always("L3 retry-completes", |m, w: &W| {
                if !m.terminal(w)
                    || (w.timer_fired && !m.fair_timeouts)
                    || w.s.restarts == 0
                    || w.reap_failed
                    || w.crashes != 1
                    || w.victim != Some(Victim::S)
                    || w.faults != 0
                {
                    return true;
                }
                matches!(w.s.outcome, Some(sk::Done::Committed)) && Proto::serving(w, w.n_idx)
            }),
            // A `Committed` report is made over a clear journal (the clear runs
            // before the `Return`), unless removing the file fails: then the
            // journal stays at `Committed` and the next handoff or restart
            // settles it.
            Property::always("L5 committed-clears-journal", |_, w: &W| {
                !matches!(w.s.outcome, Some(sk::Done::Committed))
                    || w.clear_broken
                    || w.disk.is_none()
            }),
            // Reachability: the checks above are not vacuous.
            Property::sometimes("reach: committed, N serving", |m, w: &W| {
                m.terminal(w) && w.report == Some(true) && Proto::serving(w, w.n_idx)
            }),
            Property::sometimes("reach: aborted after SealFailed", |m, w: &W| {
                m.terminal(w)
                    && w.crashes == 0
                    && matches!(&w.s.outcome, Some(sk::Done::Aborted(r)) if r.starts_with("seal failed"))
                    && Proto::serving(w, w.o_idx)
            }),
            Property::sometimes("reach: aborted after Begin, O resumed", |m, w: &W| {
                m.terminal(w)
                    && w.crashes == 0
                    && matches!(&w.s.outcome, Some(sk::Done::Aborted(r)) if r.starts_with("ready"))
                    && Proto::serving(w, w.o_idx)
            }),
            Property::sometimes("reach: aborted, O's resume hook failed", |m, w: &W| {
                m.terminal(w)
                    && w.resume_failed
                    && matches!(w.s.outcome, Some(sk::Done::Aborted(_)))
            }),
            Property::sometimes("reach: aborted, S reports O's failed resume", |m, w: &W| {
                m.terminal(w) && matches!(w.s.outcome, Some(sk::Done::ResumeFailed(_)))
            }),
            Property::sometimes("reach: S crashed, O serving again", |m, w: &W| {
                m.terminal(w)
                    && w.victim == Some(Victim::S)
                    && Proto::serving(w, 0)
                    && w.report.is_none()
            }),
            Property::sometimes("reach: S crashed, N took over", |m, w: &W| {
                m.terminal(w) && w.victim == Some(Victim::S) && Proto::serving(w, 1)
            }),
            Property::sometimes(
                "reach-hang: hung successor reaped, O serving",
                |m, w: &W| {
                    m.terminal(w)
                        && w.hangs > 0
                        && w.crashes == 0
                        && !w.ps[w.n_idx].alive
                        && Proto::serving(w, w.o_idx)
                },
            ),
            Property::sometimes("reach-embedded: process crash, N took over", |m, w: &W| {
                m.terminal(w)
                    && !w.ps[0].alive
                    && !w.s.alive
                    && w.crashes == 1
                    && w.victim == Some(Victim::Exact)
                    && Proto::serving(w, 1)
            }),
            Property::sometimes(
                "reach-embedded: committed, O exited, N serving",
                |m, w: &W| {
                    m.terminal(w)
                        && w.crashes == 0
                        && !w.ps[0].alive
                        && !w.s.alive
                        && Proto::serving(w, 1)
                },
            ),
            Property::sometimes("reach-embedded: S panicked, O serving again", |m, w: &W| {
                m.terminal(w)
                    && w.victim == Some(Victim::S)
                    && w.ps[0].alive
                    && Proto::serving(w, 0)
                    && w.report.is_none()
            }),
            Property::sometimes(
                "reach-nostartid: restart kept the journal over an orphan",
                // Not at quiescence: the orphan the journal names exits on its own
                // once it reads the end of S's connection; the state reached is
                // the restart that found it still there.
                |_, w: &W| w.reap_failed && w.disk.is_some() && w.ps[w.disk_n].alive,
            ),
            Property::sometimes(
                "reach-cold: hung successor reaped by the cold start, which serves",
                |m, w: &W| {
                    m.terminal(w)
                        && w.cold_starts > 0
                        && w.hangs > 0
                        && !w.ps[w.n_idx].alive
                        && Proto::serving(w, COLD)
                },
            ),
            Property::sometimes("reach: O gave up its flock re-acquire", |m, w: &W| {
                m.terminal(w) && !w.ps[0].alive && w.crashes == 1 && w.victim == Some(Victim::S)
            }),
        ]
    }
}

fn stale_msg(kind: &str) -> Message {
    let handoff_id = FOREIGN;
    match kind {
        "SealRequest" => Message::SealRequest { handoff_id },
        "Commit" => Message::Commit { handoff_id },
        "Abort" => Message::Abort {
            handoff_id,
            reason: "stale".into(),
        },
        "ResumeAfterAbort" => Message::ResumeAfterAbort { handoff_id },
        "Begin" => Message::Begin { handoff_id },
        "SealComplete" => Message::SealComplete {
            handoff_id,
            last_revision_per_shard: vec![],
            data_dir_fingerprint: [0; 32],
        },
        "SealFailed" => Message::SealFailed {
            handoff_id,
            error: "stale".into(),
            partial_state: String::new(),
        },
        "Ready" => Message::Ready {
            handoff_id,
            listening_on: vec![],
            healthz_ok: true,
            advertised_revision_per_shard: vec![],
        },
        "Resumed" => Message::Resumed { handoff_id },
        "ResumeFailed" => Message::ResumeFailed {
            handoff_id,
            error: "stale".into(),
        },
        _ => unreachable!(),
    }
}

impl Proto {
    fn s_exec(&self, w: &mut W, head: sk::Action, fail: bool) {
        match head {
            sk::Action::Crash(_) => {}
            sk::Action::Journal(p) | sk::Action::JournalBestEffort(p) => {
                if w.s.facts & journal_fact(p) == 0 {
                    w.viol |= V_P8;
                }
                if fail {
                    w.faults += 1;
                    w.s.q.clear();
                    s_feed(w, sk::Event::JournalFailed);
                } else {
                    w.disk = Some(p);
                    w.disk_n = w.n_idx;
                    w.disk_o = w.o_idx;
                }
            }
            sk::Action::JournalClear => {
                if w.clear_broken {
                    w.s.q.clear();
                    s_feed(w, sk::Event::JournalFailed);
                } else {
                    w.disk = None;
                }
            }
            sk::Action::JournalClearBestEffort => {
                if !w.clear_broken {
                    w.disk = None;
                }
            }
            sk::Action::SendPrepare => {
                let m = Message::PrepareHandoff {
                    handoff_id: hid(w.started),
                    successor_pid: w.n_idx as u32,
                    deadline_ms: 1,
                    drain_grace_ms: 1,
                };
                s_send(w, sk::Peer::O, m, fail, true);
            }
            sk::Action::Send(peer, m) => s_send(w, peer, m, fail, true),
            sk::Action::SendBestEffort(peer, m) => s_send(w, peer, m, false, false),
            sk::Action::KillChild => {
                if w.s.got_ready {
                    w.viol |= V_P5;
                }
                let n = w.n_idx;
                kill(w, n);
            }
            sk::Action::DisarmChild => {
                if !w.s.got_ready {
                    w.viol |= V_P4;
                }
            }
            // N exited on its own and was reaped: nothing is killed.
            sk::Action::ForgetChild => {}
            // O is gone; N runs on alone.
            sk::Action::ReleaseChild => {}
            sk::Action::Return(done) => s_return(w, done),
            sk::Action::ConnectO
            | sk::Action::SpawnN
            | sk::Action::HelloN
            | sk::Action::CheckChild
            | sk::Action::CheckPeer(_)
            | sk::Action::ProbeOwner
            | sk::Action::Read { .. }
            | sk::Action::ReadMore => unreachable!("result-yielding action executed as SExec"),
        }
    }

    fn o_exec(&self, w: &mut W, p: usize, head: ik::Action, fail: bool) {
        match head {
            ik::Action::Send(m) => {
                if matches!(m, Message::Resumed { .. }) {
                    w.answered_at = w.crashes;
                }
                if fail {
                    w.ps[p].iq.clear();
                    o_feed(w, p, ik::Event::SendFailed);
                } else if w.o_idx == p
                    && let Some(c) = w.ochan.as_mut()
                    && c.s_open
                {
                    c.p2s.push(m);
                }
            }
            ik::Action::SendBestEffort(m) => {
                if w.o_idx == p
                    && let Some(c) = w.ochan.as_mut()
                    && c.s_open
                {
                    c.p2s.push(m);
                }
            }
            ik::Action::SendHeartbeat => {
                if fail {
                    w.ps[p].iq.clear();
                    o_feed(w, p, ik::Event::SendFailed);
                } else if w.o_idx == p
                    && let Some(c) = w.ochan.as_mut()
                    && c.s_open
                {
                    c.p2s.push(Message::Heartbeat { ts_ms: 0 });
                }
            }
            ik::Action::ReleaseLock => {
                // P2: only after seal returned Ok.
                if w.ps[p].cons != Cons::Sealed {
                    w.viol |= V_P2;
                }
                if w.flock == Some(p) {
                    w.flock = None;
                }
            }
            ik::Action::Crash(_) | ik::Action::SessionError(_) | ik::Action::EndSession(_) => {}
            ik::Action::CloseStream => {
                if w.o_idx == p
                    && let Some(c) = w.ochan.as_mut()
                {
                    c.p_open = false;
                }
                gc(&mut w.ochan);
            }
            ik::Action::NextSession => {}
            // A cold start owns the flock: its caller binds the control socket
            // and serves.
            ik::Action::Exit(ik::ExitKind::ColdStarted) => {
                w.ps[p].inc = Some(ik::State::new());
                w.ps[p].cons = Cons::Serving;
                w.sock_owner = p;
            }
            ik::Action::Exit(_) => {
                kill(w, p);
                // An embedded supervisor is a thread of this process.
                if self.embedded && p == 0 {
                    s_die(w);
                }
            }
            ik::Action::ReadFrame
            | ik::Action::CallDrain { .. }
            | ik::Action::CallSeal
            | ik::Action::CallResume
            | ik::Action::Rebind
            | ik::Action::KillSuccessor
            | ik::Action::ColdTry
            | ik::Action::AwaitTakeover
            | ik::Action::AcquireLock { .. } => {
                unreachable!("result-yielding action executed as OExec")
            }
        }
    }
}

fn s_send(w: &mut W, peer: sk::Peer, m: Message, fail: bool, can_fail: bool) {
    // P4: a Commit goes out only after Ready (same id) was received.
    if matches!(m, Message::Commit { .. }) && !w.s.got_ready {
        w.viol |= V_P4;
    }
    if fail && can_fail {
        w.s.q.clear();
        s_feed(w, sk::Event::SendFailed("epipe".into()));
        return;
    }
    match &m {
        Message::Begin { .. } => w.s.facts |= F_BEGIN_SENT,
        Message::Commit { .. } => w.s.facts |= F_COMMIT_SENT,
        Message::ResumeAfterAbort { .. } => w.s.facts |= F_RESUME_SENT,
        _ => {}
    }
    if let Some(c) = chan_of(w, peer).as_mut()
        && c.p_open
    {
        c.s2p.push(m);
    }
}

// ---------------------------------------------------------------------------
// Ext: effects the main model leaves out
// ---------------------------------------------------------------------------

/// Transitions the shells take that the bound above abstracts away. They are
/// enabled only with `Proto::ext`, so every main configuration is unchanged.
/// Each is an environment or shell effect: the decisions stay the kernels'.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum Ext {
    /// O's heartbeat thread writes a `Heartbeat` while a consumer hook runs
    /// (`run_with_heartbeats`): a send on the session's link, interleaved
    /// with whatever else happens until the hook returns.
    OHeartbeat(usize),
    /// N's `HeartbeatGuard` writes one between `Begin` and `Ready`.
    NHeartbeat(usize),
    /// A client other than S (a probe, the test harness) connects to the
    /// control socket and drops: O sees a failed Hello exchange.
    ClientGhost(usize),
    /// `Incumbent::bind_after_ready` failed after `Ready`: the embedder
    /// propagates and N exits.
    NBindFail(usize),
    /// Removing the journal file fails from now on.
    ClearBroken,
    /// A consumer hook panicked: the unwinding process is gone like any
    /// other (its flock and sockets close).
    HookPanic(usize),
}

const EXT_HEARTBEAT: u8 = 1;
const EXT_PROBE: u8 = 2;
const EXT_BIND_FAIL: u8 = 4;
const EXT_CLEAR_FAIL: u8 = 8;
const EXT_PANIC: u8 = 16;
const EXT_ALL: u8 = 31;

/// Unread heartbeats a link may hold: the checker's bound, not the code's.
const MAX_PENDING_HEARTBEATS: usize = 2;

fn pending_heartbeats(c: &Chan) -> usize {
    c.p2s
        .iter()
        .filter(|m| matches!(m, Message::Heartbeat { .. }))
        .count()
}

impl Proto {
    fn ext_actions(&self, w: &W, out: &mut Vec<Act>) {
        let faults_left = w.faults < self.max_faults;
        for p in 0..MAX_PROCS {
            let pr = &w.ps[p];
            if !pr.alive {
                continue;
            }
            if pr.inc.is_some() {
                let hook = matches!(
                    pr.iq.first(),
                    Some(
                        ik::Action::CallDrain { .. }
                            | ik::Action::CallSeal
                            | ik::Action::CallResume
                    )
                );
                if self.ext & EXT_HEARTBEAT != 0
                    && hook
                    && w.o_idx == p
                    && matches!(&w.ochan, Some(c) if c.p_open && pending_heartbeats(c) < MAX_PENDING_HEARTBEATS)
                {
                    out.push(Act::Ext(Ext::OHeartbeat(p)));
                }
                if self.ext & EXT_PANIC != 0 && hook && w.crashes < self.max_crashes {
                    out.push(Act::Ext(Ext::HookPanic(p)));
                }
                if self.ext & EXT_PROBE != 0 && p == w.sock_owner && pr.ghosts < 2 {
                    out.push(Act::Ext(Ext::ClientGhost(p)));
                }
            }
            if let Some(k) = &pr.succ {
                if self.ext & EXT_HEARTBEAT != 0
                    && matches!(k.wait, nk::Wait::Begun { .. })
                    && pr.nq.is_empty()
                    && w.n_idx == p
                    && matches!(&w.nchan, Some(c) if c.p_open && pending_heartbeats(c) < MAX_PENDING_HEARTBEATS)
                {
                    out.push(Act::Ext(Ext::NHeartbeat(p)));
                }
                if self.ext & EXT_BIND_FAIL != 0
                    && faults_left
                    && pr.nq.is_empty()
                    && pr.announced
                    && !pr.bound
                {
                    out.push(Act::Ext(Ext::NBindFail(p)));
                }
            }
        }
        if self.ext & EXT_CLEAR_FAIL != 0 && faults_left && !w.clear_broken {
            out.push(Act::Ext(Ext::ClearBroken));
        }
    }

    fn ext_next(&self, w: &W, e: &Ext) -> Option<W> {
        let mut w = w.clone();
        match *e {
            Ext::OHeartbeat(p) => {
                if w.o_idx == p
                    && let Some(c) = w.ochan.as_mut()
                    && c.s_open
                {
                    c.p2s.push(Message::Heartbeat { ts_ms: 0 });
                }
            }
            Ext::NHeartbeat(p) => {
                if w.n_idx == p
                    && let Some(c) = w.nchan.as_mut()
                    && c.s_open
                {
                    c.p2s.push(Message::Heartbeat { ts_ms: 0 });
                }
            }
            Ext::ClientGhost(p) => w.ps[p].ghosts = (w.ps[p].ghosts + 1).min(2),
            Ext::NBindFail(p) => {
                w.faults += 1;
                kill(&mut w, p);
            }
            Ext::ClearBroken => {
                w.faults += 1;
                w.clear_broken = true;
            }
            Ext::HookPanic(p) => return self.next_state(&w, Act::Crash(Who::P(p))),
        }
        Some(w)
    }
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

/// Run the model and compare each property's verdict with `expect_red`.
/// `always`/`eventually` properties named in `expect_red` must have a
/// counterexample (it is printed); every other one must hold. `sometimes`
/// properties must be reached unless named in `unreached`.
fn check(name: &str, proto: Proto, expect_red: &[&'static str], unreached: &[&'static str]) {
    let (hang_n, embedded, no_start_id, cold_start) = (
        proto.hang_n,
        proto.embedded,
        proto.no_start_id,
        proto.cold_start,
    );
    let checker = proto.checker().threads(4).spawn_bfs().join();
    let states = checker.unique_state_count();
    eprintln!("[{name}] unique states: {states}");
    let mut bad = vec![];
    for p in checker.model().properties() {
        let d = checker.discovery(p.name);
        if matches!(p.expectation, stateright::Expectation::Sometimes) {
            // Reachability of a configuration's own scenarios is required only
            // in the configurations that have them.
            if (p.name.starts_with("reach-hang") && !hang_n)
                || (p.name.starts_with("reach-embedded") && !embedded)
                || (p.name.starts_with("reach-nostartid") && !no_start_id)
                || (p.name.starts_with("reach-cold") && !cold_start)
            {
                continue;
            }
            let reached = d.is_some();
            eprintln!(
                "[{name}] {:<46} {}",
                p.name,
                if reached { "reached" } else { "NOT REACHED" }
            );
            // `REACH_SHOW=<name prefix>` prints how a reachability property
            // is reached.
            if let (Some(path), Ok(want)) = (d, std::env::var("REACH_SHOW"))
                && p.name.starts_with(&want)
            {
                for (i, a) in path.into_actions().iter().enumerate() {
                    eprintln!("    {i:>2}. {a:?}");
                }
            }
            if reached == unreached.contains(&p.name) {
                bad.push(p.name);
            }
            continue;
        }
        let red = d.is_some();
        eprintln!(
            "[{name}] {:<46} {}",
            p.name,
            if red { "RED" } else { "green" }
        );
        if let Some(path) = d {
            eprintln!("[{name}] counterexample for {}:", p.name);
            if std::env::var_os("MODEL_STATE").is_some() {
                eprintln!("    final state: {:?}", path.last_state());
            }
            for (i, a) in path.into_actions().iter().enumerate() {
                eprintln!("    {i:>2}. {a:?}");
            }
        }
        if red != expect_red.contains(&p.name) {
            bad.push(p.name);
        }
    }
    assert!(
        bad.is_empty(),
        "[{name}] verdicts differ from the recorded ones: {bad:?}"
    );
}

fn main_cfg() -> Proto {
    Proto {
        max_crashes: 2,
        max_faults: 2,
        max_handoffs: 1,
        restart: false,
        max_restarts: 1,
        retry: false,
        fair_timeouts: false,
        inject: false,
        resume_err: true,
        prompt_n: false,
        slow_restart: false,
        only_stale: None,
        proto: PV,
        ext: 0,
        embedded: false,
        hang_n: false,
        no_start_id: false,
        cold_start: false,
    }
}

// Known counterexamples, recorded in the `expect_red` lists so that a fix flips
// a test (see ARCHITECTURE.md, "Correctness Invariants"). A property named
// there is red on purpose and stays as written. None are recorded today.

/// The effects the main bound abstracts away, as interleavable transitions
/// (see [`Ext`]), at the main bound (two crashes, two faults), every property
/// as written. All hold. A journal that cannot be removed (`ClearBroken`)
/// used to turn L2 red: the abort was reported over a journal that stayed.
/// Now the strict `JournalClear` before an `Aborted` report fails the handoff
/// with an error instead (the journal is then settled by the next handoff or
/// restart), so an `Aborted` outcome always leaves it clear.
/// `bind_after_ready` failing is green: O leaves on `Commit` only once it sees
/// N own the control socket, and takes the flock back when N died first.
#[test]
fn model_one_handoff_ext_effects() {
    check(
        "ext",
        Proto {
            ext: EXT_ALL,
            ..main_cfg()
        },
        &[],
        &[],
    );
}

/// Heartbeat frames, a probe that connects and drops, and a hook panic, with
/// neither failure above: every property holds.
#[test]
fn model_one_handoff_ext_liveness_effects() {
    check(
        "ext-live",
        Proto {
            ext: EXT_HEARTBEAT | EXT_PROBE | EXT_PANIC,
            ..main_cfg()
        },
        &[],
        &[],
    );
}

/// The ext effects on the version-1 links of a 0.1.x fleet.
#[test]
fn model_one_handoff_ext_effects_version_one_links() {
    check(
        "ext-v1",
        Proto {
            ext: EXT_ALL,
            proto: 1,
            ..main_cfg()
        },
        &[],
        &["reach: aborted, S reports O's failed resume"],
    );
}

/// The ext effects with a restart and a second handoff (the retry bound).
#[test]
fn model_retry_after_restart_ext_effects() {
    check(
        "retry-ext",
        Proto {
            max_crashes: 1,
            max_faults: 1,
            max_handoffs: 2,
            restart: true,
            retry: true,
            fair_timeouts: true,
            ext: EXT_ALL,
            ..main_cfg()
        },
        &[],
        &[
            "reach: aborted after SealFailed",
            "reach: aborted after Begin, O resumed",
            "reach: aborted, O's resume hook failed",
            "reach: aborted, S reports O's failed resume",
        ],
    );
}

/// The same bound with a version-1 peer on every link (what a 0.1.x fleet
/// speaks): no acks, no `Commit` to N, N takes over right after `Ready`. The
/// kernels run unchanged, so this is the new code's old-peer path.
#[test]
fn model_one_handoff_version_one_links() {
    check(
        "v1-links",
        Proto {
            proto: 1,
            ..main_cfg()
        },
        &[],
        &["reach: aborted, S reports O's failed resume"],
    );
}

#[test]
fn model_one_handoff_two_crashes() {
    check("main", main_cfg(), &[], &[]);
}

/// The same bound with the consumer's `resume_after_abort` unable to fail:
/// what remains of P9/P10/L2.
#[test]
fn model_one_handoff_resume_hook_infallible() {
    check(
        "resume-infallible",
        Proto {
            resume_err: false,
            ..main_cfg()
        },
        &[],
        &[
            "reach: aborted, O's resume hook failed",
            "reach: aborted, S reports O's failed resume",
        ],
    );
}

/// Timeouts fire only when nothing else can progress (a 2s flock wait never
/// races a live N): L1 holds, which pins the L1 counterexample on that race.
#[test]
fn model_one_handoff_fair_timeouts() {
    check(
        "fair-timeouts",
        Proto {
            fair_timeouts: true,
            resume_err: false,
            ..main_cfg()
        },
        &[],
        &[
            "reach: aborted after Begin, O resumed",
            "reach: aborted, O's resume hook failed",
            "reach: aborted, S reports O's failed resume",
            "reach: aborted, S reports O's failed resume",
        ],
    );
}

/// S is a thread of the incumbent's process, as in `handoff-support`'s
/// `runtime.rs` (SIGHUP spawns the supervisor thread in the incumbent; N is
/// its child and outlives it: `KillMode=process`). A crash takes O and S
/// together; the supervisor thread can also panic alone (its guard kills N
/// while it is armed). L1 judges the combined crash as one fault.
#[test]
fn model_embedded() {
    check(
        "embedded",
        Proto {
            embedded: true,
            ..main_cfg()
        },
        &[],
        // S is a thread of O's process: it dies when O exits, so it cannot
        // observe O gone and never reports `Committed` (the process exiting is
        // the report; see `reach-embedded: committed`).
        &["reach: committed, N serving"],
    );
}

/// A platform without a start id: a restart that finds the orphaned successor
/// alive fails and keeps the journal (P11) instead of clearing it over a
/// process that can take the next handoff's flock.
#[test]
fn model_retry_without_start_id() {
    check(
        "retry-no-start-id",
        Proto {
            max_crashes: 1,
            max_faults: 1,
            max_handoffs: 2,
            restart: true,
            retry: true,
            fair_timeouts: true,
            no_start_id: true,
            ..main_cfg()
        },
        &[],
        &[
            "reach: aborted after SealFailed",
            "reach: aborted after Begin, O resumed",
            "reach: aborted, O's resume hook failed",
            "reach: aborted, S reports O's failed resume",
        ],
    );
}

/// A successor that hangs (alive, holds the flock, never binds).
#[test]
fn model_hung_successor() {
    check(
        "hung-successor",
        Proto {
            hang_n: true,
            max_crashes: 1,
            ..main_cfg()
        },
        &[],
        &[],
    );
}

/// The embedded topology with a hung successor.
#[test]
fn model_embedded_hung_successor() {
    check(
        "embedded-hung-successor",
        Proto {
            embedded: true,
            hang_n: true,
            max_crashes: 1,
            ..main_cfg()
        },
        &[],
        &["reach: committed, N serving"],
    );
}

/// O dies (and with it the supervisor embedded in it) while a successor that
/// holds the flock hangs: the service manager's cold start waits out the
/// bound, kills it (identified by the journal) and serves.
#[test]
fn model_cold_start_reaps_hung_successor_embedded() {
    check(
        "cold-embedded",
        Proto {
            embedded: true,
            hang_n: true,
            cold_start: true,
            max_crashes: 1,
            ..main_cfg()
        },
        &[],
        &["reach: committed, N serving"],
    );
}

/// The same with the supervisor a separate process: O and S both crash, or S
/// outlives O and reaps the successor itself.
#[test]
fn model_cold_start_reaps_hung_successor() {
    check(
        "cold",
        Proto {
            hang_n: true,
            cold_start: true,
            max_crashes: 2,
            ..main_cfg()
        },
        &[],
        &[],
    );
}

/// Without a start id the cold start cannot identify the holder: it refuses
/// (as `acquire` does) and kills nothing. L6 is not owed here; P5 is.
#[test]
fn model_cold_start_without_start_id_kills_nothing() {
    check(
        "cold-no-start-id",
        Proto {
            hang_n: true,
            cold_start: true,
            no_start_id: true,
            max_crashes: 2,
            ..main_cfg()
        },
        &[],
        &["reach-nostartid: restart kept the journal over an orphan"],
    );
}

/// One stale-id frame per run, no crashes.
#[test]
fn model_stale_ids() {
    let base = Proto {
        max_crashes: 0,
        max_faults: 1,
        inject: true,
        resume_err: false,
        ..main_cfg()
    };
    let unreached = &[
        "reach: aborted, O's resume hook failed",
        "reach: aborted, S reports O's failed resume",
        "reach: S crashed, O serving again",
        "reach: S crashed, N took over",
        "reach: O gave up its flock re-acquire",
    ];
    check("stale-ids", base.clone(), &[], unreached);
    // Which frame kinds break P7 (none: every id-carrying frame is fenced).
    for kind in [
        "SealRequest",
        "Commit",
        "Abort",
        "ResumeAfterAbort",
        "Begin",
        "SealComplete",
        "SealFailed",
        "Ready",
        "Resumed",
        "ResumeFailed",
    ] {
        let checker = Proto {
            only_stale: Some(kind),
            ..base.clone()
        }
        .checker()
        .threads(4)
        .spawn_bfs()
        .join();
        let red = checker.discovery("P7 id-fencing").is_some();
        eprintln!(
            "[stale-ids/{kind}] P7 {}",
            if red { "RED" } else { "green" }
        );
    }
}

/// The assumptions under which L3 holds: S restarts only after O's 2s
/// recovery window has passed and every process has settled, a successor that
/// can run does, and timers fire only when nothing else can progress.
#[test]
fn model_retry_slow_restart() {
    check(
        "retry-slow-restart",
        Proto {
            max_crashes: 1,
            max_faults: 0,
            max_handoffs: 2,
            restart: true,
            retry: true,
            slow_restart: true,
            fair_timeouts: true,
            prompt_n: true,
            resume_err: false,
            ..main_cfg()
        },
        &[],
        &[
            "reach: aborted after SealFailed",
            "reach: aborted after Begin, O resumed",
            "reach: aborted, O's resume hook failed",
            "reach: aborted, S reports O's failed resume",
            "reach: aborted, S reports O's failed resume",
            "reach: S crashed, O serving again",
            "reach: S crashed, N took over",
        ],
    );
}

#[test]
fn model_retry_after_restart() {
    check(
        "retry",
        Proto {
            max_crashes: 1,
            max_faults: 1,
            max_handoffs: 2,
            restart: true,
            retry: true,
            fair_timeouts: true,
            ..main_cfg()
        },
        &[],
        &[
            "reach: aborted after SealFailed",
            "reach: aborted after Begin, O resumed",
            "reach: aborted, O's resume hook failed",
            "reach: aborted, S reports O's failed resume",
        ],
    );
}

/// The deep run: three crashes, two faults, two handoffs (a supervisor
/// restart between them). `DEEP_CRASHES` / `DEEP_FAULTS` lower the bound and
/// `DEEP_SHOW=1` prints the counterexamples of a red property, for finding the
/// largest bound that fits in memory or reading a failure; the bound asserted
/// in CI is the default.
fn deep_proto(fair: bool) -> Proto {
    let env = |k: &str, d: u8| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    Proto {
        max_crashes: env("DEEP_CRASHES", 3),
        max_faults: env("DEEP_FAULTS", 2),
        max_handoffs: 2,
        restart: true,
        retry: true,
        fair_timeouts: fair,
        ..main_cfg()
    }
}

/// Timers free: any timer may fire at any moment. Every property holds. Release
/// build, a few seconds and 1.3 million unique states (`ci.yml` runs it).
#[test]
#[ignore = "deep run: release build (ci.yml `deep-model`), `-- --ignored`"]
fn deep_three_crashes_two_faults_two_handoffs() {
    check("deep", deep_proto(false), &[], &[]);
}

/// Timers fair: a timer fires only when nothing else can progress. Every
/// property holds. About 300 thousand unique states.
#[test]
#[ignore = "deep run: release build (ci.yml `deep-model`), `-- --ignored`"]
fn deep_three_crashes_two_faults_two_handoffs_fair_timers() {
    check(
        "deep-fair",
        deep_proto(true),
        &[],
        // Reaching it takes a timer that fires while something can still progress.
        &["reach: aborted after Begin, O resumed"],
    );
}

/// Mutation probe (see ARCHITECTURE.md): prints the red properties per
/// configuration without asserting. Run with `--ignored --nocapture`.
#[test]
#[ignore = "probe for the mutant sweep"]
fn probe_configs() {
    let probe = |name: &str, proto: Proto| {
        let checker = proto.checker().threads(4).spawn_bfs().join();
        let red: Vec<&str> = checker
            .model()
            .properties()
            .iter()
            .filter(|p| !matches!(p.expectation, stateright::Expectation::Sometimes))
            .filter(|p| checker.discovery(p.name).is_some())
            .map(|p| p.name.split(' ').next().unwrap())
            .collect();
        eprintln!("PROBE {name}: RED={red:?}");
    };
    let infallible_cfg = || Proto {
        resume_err: false,
        ..main_cfg()
    };
    let infallible = infallible_cfg();
    let fair = Proto {
        fair_timeouts: true,
        prompt_n: true,
        ..infallible.clone()
    };
    probe("main", main_cfg());
    probe(
        "ext",
        Proto {
            ext: EXT_ALL,
            ..main_cfg()
        },
    );
    probe("deep", deep_proto(false));
    probe("deep-fair", deep_proto(true));
    probe(
        "retry-no-start-id",
        Proto {
            max_crashes: 1,
            max_faults: 1,
            max_handoffs: 2,
            restart: true,
            retry: true,
            fair_timeouts: true,
            no_start_id: true,
            ..main_cfg()
        },
    );
    let embedded = Proto {
        embedded: true,
        ..main_cfg()
    };
    probe("embedded", embedded.clone());
    let hung = Proto {
        hang_n: true,
        max_crashes: 1,
        ..main_cfg()
    };
    probe("hung", hung.clone());
    probe(
        "embedded-hung",
        Proto {
            embedded: true,
            ..hung.clone()
        },
    );
    probe(
        "cold-embedded",
        Proto {
            embedded: true,
            cold_start: true,
            ..hung.clone()
        },
    );
    probe(
        "cold",
        Proto {
            cold_start: true,
            max_crashes: 2,
            ..hung.clone()
        },
    );
    probe(
        "cold-no-start-id",
        Proto {
            cold_start: true,
            no_start_id: true,
            max_crashes: 2,
            ..hung.clone()
        },
    );
    probe(
        "v1-links",
        Proto {
            proto: 1,
            ..main_cfg()
        },
    );
    probe("infallible", infallible.clone());
    probe("fair", fair.clone());
    for kind in [
        "SealRequest",
        "Commit",
        "ResumeAfterAbort",
        "Begin",
        "Abort",
    ] {
        probe(
            &format!("stale-{kind}"),
            Proto {
                max_crashes: 0,
                max_faults: 1,
                inject: true,
                only_stale: Some(kind),
                ..infallible.clone()
            },
        );
    }
    probe(
        "retry",
        Proto {
            max_crashes: 1,
            max_faults: 1,
            max_handoffs: 2,
            restart: true,
            retry: true,
            fair_timeouts: true,
            ..main_cfg()
        },
    );
    probe(
        "retry-slow-restart-fair",
        Proto {
            max_crashes: 1,
            max_faults: 0,
            max_handoffs: 2,
            restart: true,
            retry: true,
            slow_restart: true,
            fair_timeouts: true,
            prompt_n: true,
            ..infallible.clone()
        },
    );
}

/// The trace checker's view of the model (see `handoff-tests`'
/// `src/conformance`): when this file is compiled there, it also compiles the
/// refinement of recorded traces into this world.
#[cfg(feature = "conformance")]
#[path = "../../handoff-tests/src/conformance/refine.rs"]
pub mod refine;
