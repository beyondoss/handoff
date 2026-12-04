//! O-side decisions: one supervisor session plus the `serve` loop's recovery.
//!
//! The shell (`crate::incumbent`) accepts a connection, runs the Hello
//! exchange, then drives this kernel with frames and hook results. After a
//! session ends the kernel also decides the cleanup `resume_after_abort`, the
//! flock re-acquire, and whether `serve` keeps accepting or returns.

use crate::crash::points;
use crate::drainable::{DrainReport, SealReport};
use crate::kernel::Name;
use crate::protocol::{HandoffId, Message, PROTO_ACKS, ProtoVersion, short_name};

/// Why a session ended in error. Logged by the shell; `Io` and `Hook` mean
/// the shell holds the underlying error.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// A read, write, or the Hello exchange failed.
    Io,
    /// A consumer hook or a flock acquire failed.
    Hook,
    HandoffInProgress,
    Unexpected(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
    Protocol(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reason::Io => f.write_str("io failure on the control socket"),
            Reason::Hook => f.write_str("consumer hook or flock acquire failed"),
            Reason::HandoffInProgress => f.write_str("handoff already in progress"),
            Reason::Unexpected(m) => write!(f, "unexpected message for current state: {m}"),
            Reason::Protocol(m) => write!(f, "protocol violation: {m}"),
        }
    }
}

/// How one session ended.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Commit received after seal: N is the writer, `serve` returns.
    Committed,
    /// Clean close without commit: keep accepting.
    Closed,
    /// Error: cleanup, then recovery if the flock was released.
    Failed(Reason),
}

/// Per-supervisor-session handoff state.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Session {
    pub active: Option<HandoffId>,
    pub sealed: bool,
    /// `drain` returned Ok for the current handoff and no resume ran since.
    pub drained: bool,
    /// The protocol version negotiated on this connection. Frames new in a
    /// version are sent only at or above it.
    pub proto: ProtoVersion,
}

/// What the kernel is waiting for.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Wait {
    /// Between sessions: waiting for `Connected` / `ConnectFailed`.
    Idle,
    /// Waiting for a frame (`Frame`, `Eof`, `ReadFailed`).
    Frame,
    Drain,
    Seal,
    /// After `SealFailed` was sent: waiting for the resume that follows it.
    SealFailedResume,
    AbortAcquire,
    /// The flock is back; the control socket is being republished.
    AbortRebind,
    AbortResume {
        was_sealed: bool,
    },
    CleanupResume(Outcome),
    /// `Commit` was received: waiting for the successor to own the control
    /// socket (or, if it died first, for the flock to come back).
    CommitAcquire,
    RecoverAcquire,
    /// The successor did not take over in time and is being killed.
    RecoverKill,
    RecoverRebind,
    RecoverResume,
    /// A cold start tried the flock: waiting for `AcquireOk`, `ColdHeld` or
    /// `AcquireErr`.
    ColdTry,
    /// `serve` has returned.
    Exited,
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct State {
    /// The shell holds the data-dir flock.
    pub lock: bool,
    pub session: Session,
    pub wait: Wait,
    /// The successor that did not take over in time has been killed in this
    /// recovery; a second timeout is terminal.
    pub killed: bool,
    /// This is a cold start waiting for the flock, not an incumbent that lost
    /// it: when the flock is taken the shell returns it to its caller (which
    /// binds and serves) instead of republishing a socket and resuming.
    pub cold: bool,
}

impl State {
    /// An incumbent that holds the flock and is accepting connections.
    pub fn new() -> Self {
        Self {
            lock: true,
            session: Session::default(),
            wait: Wait::Idle,
            killed: false,
            cold: false,
        }
    }

    /// A process that has just started and has not tried the flock yet. Its
    /// first action is [`Action::ColdTry`].
    pub fn cold_start() -> (Self, Vec<Action>) {
        (
            Self {
                lock: false,
                session: Session::default(),
                wait: Wait::ColdTry,
                killed: false,
                cold: true,
            },
            vec![Action::ColdTry],
        )
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Event {
    /// Accepted a connection and the Hello/HelloAck exchange succeeded, at
    /// protocol version `proto`.
    Connected {
        proto: ProtoVersion,
    },
    /// Accepted a connection but the Hello/HelloAck exchange failed.
    ConnectFailed,
    Frame(Message),
    /// The supervisor closed the connection (EOF or reset).
    Eof,
    /// Any other read failure.
    ReadFailed,
    DrainOk(DrainReport),
    DrainErr,
    SealOk(SealReport),
    /// `seal` failed; carries the error's display text.
    SealErr(String),
    ResumeOk,
    /// `resume_after_abort` failed; carries the error's display text.
    ResumeErr(String),
    AcquireOk,
    AcquireErr,
    /// The recovery wait ended because the control socket path is no longer
    /// this process's: a successor holds the flock and has bound it.
    TakenOver,
    /// The wait for a successor that holds the flock outlasted its bound with
    /// the control socket still not the successor's.
    TakeoverTimedOut,
    /// `KillSuccessor`: the successor is gone (killed, or it had already
    /// exited).
    SuccessorKilled,
    /// `KillSuccessor`: the successor could not be killed (its identity could
    /// not be established, or the kill failed).
    KillFailed,
    /// `ColdTry`: the flock is held by another process. `named`: the journal
    /// names that process as the successor of an in-progress handoff, and its
    /// pid and start id are the holder's (so it is that process, not a later
    /// one that reused the pid). `listener`: a live process listens on the
    /// control socket.
    ColdHeld {
        named: bool,
        listener: bool,
    },
    /// The control socket was republished.
    RebindOk,
    /// Republishing it failed; carries the error's display text.
    RebindErr(String),
    /// A `Send` or `SendHeartbeat` action failed.
    SendFailed,
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitKind {
    /// `serve` returns `Ok(())`: the handoff committed.
    Committed,
    /// `serve` returns the flock re-acquire error: O cannot resume.
    LockLost,
    /// `serve` returns the resume failure. A `resume_after_abort` that failed
    /// is terminal: O's writer state is unknown, so it must not keep serving.
    ResumeFailed,
    /// `serve` returns `Ok(())`: a successor holds the flock and owns the
    /// control socket, so this process has nothing left to do.
    TakenOver,
    /// `serve` returns an error: a successor holds the flock, never took over,
    /// and could not be killed. Nothing serves and O cannot fix that, so it
    /// ends rather than wait for ever.
    SuccessorStuck,
    /// A cold start took the flock (at once, or after it killed a hung
    /// successor): the caller binds the control socket and serves.
    ColdStarted,
    /// A cold start found the flock held by a process that is not a hung
    /// successor (a live incumbent, or one it cannot identify): refused, as
    /// before.
    HolderLive,
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    /// Read one frame. Result-yielding: `Frame`, `Eof` or `ReadFailed`.
    ReadFrame,
    /// Call `drainable.drain` with a budget of `budget_ms` from now, under
    /// heartbeats. Result-yielding: `DrainOk` or `DrainErr`.
    CallDrain { budget_ms: u64 },
    /// Call `drainable.seal` under heartbeats. Result-yielding: `SealOk` or
    /// `SealErr`.
    CallSeal,
    /// Call `drainable.resume_after_abort`. Result-yielding: `ResumeOk` or
    /// `ResumeErr`.
    CallResume,
    /// Acquire the data-dir flock. Result-yielding: `AcquireOk` or
    /// `AcquireErr` (the flock is held, or the acquire failed).
    ///
    /// With `retry`, a held flock is waited for, as long as it takes: the
    /// holder is a successor that took it after `SealComplete` and is either
    /// still initializing (it will own the control socket, or die and free
    /// the flock) or already the incumbent. The wait ends with `TakenOver` as
    /// soon as the control socket path is no longer this process's and a live
    /// process listens on it: that process is the incumbent (and, between
    /// handoffs, has released the flock to seal, so a free flock is not this
    /// process's to take); with `AcquireOk` when the flock is free and there
    /// is no such owner (the successor that bound the path died); or with
    /// `AcquireErr` if the acquire itself fails.
    AcquireLock { retry: bool },
    /// The wait after a `Commit`: like `AcquireLock { retry: true }`, but for a
    /// successor that has already sent `Ready` (its init is done), so its
    /// bound is short. Same results.
    AwaitTakeover,
    /// Kill the successor named in `PrepareHandoff`, unless it has taken over
    /// in the meantime. Result-yielding: `TakenOver` (it has: leave it),
    /// `SuccessorKilled` or `KillFailed`.
    KillSuccessor,
    /// A cold start's first try at the flock. Result-yielding: `AcquireOk`,
    /// `ColdHeld` (held; the shell reports what it can establish about the
    /// holder) or `AcquireErr`.
    ColdTry,
    /// Bind a fresh control socket at the configured path, replacing whatever
    /// is there, and serve on it from now on. Result-yielding: `RebindOk` or
    /// `RebindErr`. O does this after a post-seal resume: a successor that
    /// bound the path and died leaves it pointing at a dead socket.
    Rebind,
    /// Drop the flock.
    ReleaseLock,
    /// Write a frame. Failure yields `SendFailed`.
    Send(Message),
    /// Write a frame; a failure is ignored (O is exiting).
    SendBestEffort(Message),
    /// Echo a heartbeat. Failure yields `SendFailed`.
    SendHeartbeat,
    /// Crash-injection point (test builds only).
    Crash(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
    /// Log that the session ended in error.
    SessionError(Reason),
    /// The session loop is over; the cleanup and recovery decisions follow.
    EndSession(Outcome),
    /// Drop the control stream.
    CloseStream,
    /// `serve` goes back to accepting.
    NextSession,
    /// `serve` returns.
    Exit(ExitKind),
}

fn fail(s: &mut State, a: &mut Vec<Action>, r: Reason) {
    end(s, a, Outcome::Failed(r));
}

/// `handle_session`'s tail: a drained-but-unsealed session that did not commit
/// restarts the consumer's accept loop before the stream is dropped.
fn end(s: &mut State, a: &mut Vec<Action>, o: Outcome) {
    a.push(Action::EndSession(o));
    if o != Outcome::Committed && s.session.drained && !s.session.sealed {
        a.push(Action::CallResume);
        s.wait = Wait::CleanupResume(o);
        return;
    }
    close(s, a, o);
}

/// `serve`'s decision after a session returns.
fn close(s: &mut State, a: &mut Vec<Action>, o: Outcome) {
    a.push(Action::CloseStream);
    match o {
        // A `Commit` is a promise that N will own the control socket, not
        // proof: N may die before it binds. O leaves only when it sees N own
        // it, and takes the flock back if N died first.
        Outcome::Committed => {
            a.push(Action::AwaitTakeover);
            s.wait = Wait::CommitAcquire;
        }
        Outcome::Closed => {
            a.push(Action::NextSession);
            s.wait = Wait::Idle;
        }
        Outcome::Failed(r) => {
            a.push(Action::SessionError(r));
            if s.lock {
                a.push(Action::NextSession);
                s.wait = Wait::Idle;
            } else {
                a.push(Action::AcquireLock { retry: true });
                s.wait = Wait::RecoverAcquire;
            }
        }
    }
}

/// A `resume_after_abort` that failed ends O: its writer state is unknown, so
/// it neither retries (P9: at most one resume per abort) nor keeps serving.
/// `ack` is the handoff to tell S about, on a connection that has one.
fn resume_failed(s: &mut State, a: &mut Vec<Action>, error: String, ack: Option<HandoffId>) {
    if let Some(handoff_id) = ack
        && s.session.proto >= PROTO_ACKS
    {
        a.push(Action::SendBestEffort(Message::ResumeFailed {
            handoff_id,
            error,
        }));
    }
    a.push(Action::SessionError(Reason::Hook));
    a.push(Action::CloseStream);
    a.push(Action::Exit(ExitKind::ResumeFailed));
    s.wait = Wait::Exited;
}

/// O has resumed: tell S (on a connection that answers) and read on.
fn resumed(s: &mut State, a: &mut Vec<Action>, handoff_id: HandoffId) {
    if s.session.proto >= PROTO_ACKS {
        a.push(Action::Send(Message::Resumed { handoff_id }));
    }
    read(s, a);
}

fn read(s: &mut State, a: &mut Vec<Action>) {
    a.push(Action::ReadFrame);
    s.wait = Wait::Frame;
}

fn frame(s: &mut State, a: &mut Vec<Action>, m: Message) {
    match m {
        Message::PrepareHandoff {
            handoff_id,
            deadline_ms,
            drain_grace_ms,
            ..
        } => {
            if let Some(existing) = s.session.active
                && existing != handoff_id
            {
                return fail(s, a, Reason::HandoffInProgress);
            }
            s.session.active = Some(handoff_id);
            a.push(Action::CallDrain {
                budget_ms: drain_grace_ms.min(deadline_ms),
            });
            s.wait = Wait::Drain;
        }
        Message::SealRequest { handoff_id } => {
            if s.session.active != Some(handoff_id) {
                return fail(s, a, Reason::Unexpected("SealRequest for unknown id"));
            }
            a.push(Action::CallSeal);
            s.wait = Wait::Seal;
        }
        Message::Commit { handoff_id } => {
            if s.session.active != Some(handoff_id) {
                return fail(s, a, Reason::Unexpected("Commit for unknown id"));
            }
            if !s.session.sealed {
                return fail(s, a, Reason::Protocol("Commit before SealComplete"));
            }
            a.push(Action::Crash(points::O_AFTER_COMMIT_RECV));
            end(s, a, Outcome::Committed);
        }
        Message::ResumeAfterAbort { handoff_id } => {
            if s.session.active != Some(handoff_id) {
                return fail(s, a, Reason::Unexpected("Resume for unknown id"));
            }
            abort(s, a, handoff_id);
        }
        Message::Abort { handoff_id, .. } => {
            if s.session.active != Some(handoff_id) {
                return fail(s, a, Reason::Unexpected("Abort for unknown id"));
            }
            abort(s, a, handoff_id);
        }
        Message::Heartbeat { .. } => {
            a.push(Action::SendHeartbeat);
            read(s, a);
        }
        other => fail(s, a, Reason::Unexpected(short_name(&other))),
    }
}

/// `Abort` and `ResumeAfterAbort` for the active id. Sealed: re-acquire the
/// flock first, then resume, so a failed acquire leaves the single resume to
/// the recovery path. Drained only: resume. Neither: nothing to resume, O is
/// already serving. All three answer `Resumed` where the connection does.
fn abort(s: &mut State, a: &mut Vec<Action>, id: HandoffId) {
    if s.session.sealed {
        a.push(Action::AcquireLock { retry: false });
        s.wait = Wait::AbortAcquire;
    } else if s.session.drained {
        a.push(Action::CallResume);
        s.wait = Wait::AbortResume { was_sealed: false };
    } else {
        s.session.active = None;
        resumed(s, a, id);
    }
}

/// The one function O's decisions go through.
pub fn step(mut s: State, ev: Event) -> (State, Vec<Action>) {
    let mut a = Vec::new();
    match (s.wait, ev) {
        (Wait::Idle, Event::Connected { proto }) => {
            s.session = Session {
                proto,
                ..Session::default()
            };
            read(&mut s, &mut a);
        }
        (Wait::Idle, Event::ConnectFailed) => {
            s.session = Session::default();
            fail(&mut s, &mut a, Reason::Io);
        }

        (Wait::Frame, Event::Frame(m)) => frame(&mut s, &mut a, m),
        (Wait::Frame, Event::Eof) => {
            // Supervisor gone. Sealed: surface as an error so recovery
            // re-acquires the flock. Otherwise the cleanup resumes a drain.
            if s.session.sealed {
                fail(
                    &mut s,
                    &mut a,
                    Reason::Protocol("supervisor disconnected after seal; resuming"),
                );
            } else {
                end(&mut s, &mut a, Outcome::Closed);
            }
        }
        (Wait::Frame, Event::ReadFailed) => fail(&mut s, &mut a, Reason::Io),

        (Wait::Drain, Event::DrainOk(r)) => {
            s.session.drained = true;
            a.push(Action::Send(Message::Drained {
                open_conns_remaining: r.open_conns_remaining,
                accept_closed: r.accept_closed,
            }));
            a.push(Action::Crash(points::O_AFTER_DRAINED_SENT));
            read(&mut s, &mut a);
        }
        (Wait::Drain, Event::DrainErr) => fail(&mut s, &mut a, Reason::Hook),

        (Wait::Seal, Event::SealOk(r)) => {
            let id = s.session.active.expect("seal runs only for an active id");
            // Release the flock the moment seal succeeds: N acquires it next.
            a.push(Action::ReleaseLock);
            s.lock = false;
            s.session.sealed = true;
            a.push(Action::Crash(points::O_AFTER_SEAL_FLOCK_RELEASED));
            a.push(Action::Send(Message::SealComplete {
                handoff_id: id,
                last_revision_per_shard: r.last_revision_per_shard,
                data_dir_fingerprint: r.data_dir_fingerprint,
            }));
            a.push(Action::Crash(points::O_AFTER_SEAL_COMPLETE_SENT));
            read(&mut s, &mut a);
        }
        (Wait::Seal, Event::SealErr(error)) => {
            let id = s.session.active.expect("seal runs only for an active id");
            // The flock is still held. Tell S, then restart the accept loop.
            a.push(Action::Send(Message::SealFailed {
                handoff_id: id,
                error,
                partial_state: String::new(),
            }));
            a.push(Action::CallResume);
            s.wait = Wait::SealFailedResume;
        }
        (Wait::SealFailedResume, Event::ResumeOk) => {
            s.session.drained = false;
            s.session.active = None;
            read(&mut s, &mut a);
        }
        (Wait::SealFailedResume, Event::ResumeErr(e)) => resume_failed(&mut s, &mut a, e, None),

        (Wait::AbortAcquire, Event::AcquireOk) => {
            s.lock = true;
            a.push(Action::Rebind);
            s.wait = Wait::AbortRebind;
        }
        (Wait::AbortAcquire, Event::AcquireErr) => fail(&mut s, &mut a, Reason::Hook),
        (Wait::AbortRebind, Event::RebindOk) => {
            a.push(Action::CallResume);
            s.wait = Wait::AbortResume { was_sealed: true };
        }
        (Wait::AbortRebind, Event::RebindErr(e)) => {
            let id = s.session.active;
            resume_failed(&mut s, &mut a, e, id)
        }
        (Wait::AbortResume { was_sealed }, Event::ResumeOk) => {
            if was_sealed {
                s.session.sealed = false;
            }
            let id = s.session.active.expect("an abort resumes an active id");
            s.session.drained = false;
            s.session.active = None;
            resumed(&mut s, &mut a, id);
        }
        (Wait::AbortResume { .. }, Event::ResumeErr(e)) => {
            let id = s.session.active;
            resume_failed(&mut s, &mut a, e, id)
        }

        (Wait::CleanupResume(o), Event::ResumeOk) => close(&mut s, &mut a, o),
        (Wait::CleanupResume(_), Event::ResumeErr(e)) => resume_failed(&mut s, &mut a, e, None),

        (Wait::ColdTry, Event::AcquireOk) => {
            s.lock = true;
            a.push(Action::Exit(ExitKind::ColdStarted));
            s.wait = Wait::Exited;
        }
        (Wait::ColdTry, Event::AcquireErr) => {
            a.push(Action::Exit(ExitKind::LockLost));
            s.wait = Wait::Exited;
        }
        // The holder is the successor of a handoff that was in progress and
        // nobody listens on the control socket: it is hung, or still
        // initializing. Wait as the incumbent's recovery does (it takes the
        // flock if it frees, stands down if the successor binds, kills at the
        // bound).
        (
            Wait::ColdTry,
            Event::ColdHeld {
                named: true,
                listener: false,
            },
        ) => {
            a.push(Action::AcquireLock { retry: true });
            s.wait = Wait::RecoverAcquire;
        }
        // Anything else holds the flock for its own reasons: refuse.
        (Wait::ColdTry, Event::ColdHeld { .. }) => {
            a.push(Action::Exit(ExitKind::HolderLive));
            s.wait = Wait::Exited;
        }

        // The flock is free but a live process owns the control socket: it is
        // the incumbent, between handoffs (it released the flock to seal). It
        // is not O's to take.
        // A cold start has nothing to republish or resume: it owns the flock
        // and its caller binds.
        (Wait::RecoverAcquire, Event::AcquireOk) if s.cold => {
            s.lock = true;
            a.push(Action::Exit(ExitKind::ColdStarted));
            s.wait = Wait::Exited;
        }
        (Wait::RecoverAcquire, Event::AcquireOk) => {
            s.lock = true;
            a.push(Action::Rebind);
            s.wait = Wait::RecoverRebind;
        }
        (Wait::RecoverAcquire, Event::AcquireErr) => {
            a.push(Action::Exit(ExitKind::LockLost));
            s.wait = Wait::Exited;
        }
        (Wait::RecoverAcquire, Event::TakenOver) => {
            a.push(Action::Exit(ExitKind::TakenOver));
            s.wait = Wait::Exited;
        }
        (Wait::RecoverAcquire | Wait::CommitAcquire, Event::TakeoverTimedOut) => {
            if s.killed {
                a.push(Action::Exit(ExitKind::SuccessorStuck));
                s.wait = Wait::Exited;
            } else {
                s.killed = true;
                a.push(Action::KillSuccessor);
                s.wait = Wait::RecoverKill;
            }
        }
        (Wait::RecoverKill, Event::SuccessorKilled) => {
            a.push(Action::AcquireLock { retry: true });
            s.wait = Wait::RecoverAcquire;
        }
        (Wait::RecoverKill, Event::TakenOver) => {
            a.push(Action::Exit(ExitKind::TakenOver));
            s.wait = Wait::Exited;
        }
        (Wait::RecoverKill, Event::KillFailed) => {
            a.push(Action::Exit(ExitKind::SuccessorStuck));
            s.wait = Wait::Exited;
        }
        (Wait::CommitAcquire, Event::TakenOver) => {
            a.push(Action::Exit(ExitKind::Committed));
            s.wait = Wait::Exited;
        }
        (Wait::CommitAcquire, Event::AcquireOk) => {
            s.lock = true;
            a.push(Action::Rebind);
            s.wait = Wait::RecoverRebind;
        }
        (Wait::CommitAcquire, Event::AcquireErr) => {
            a.push(Action::Exit(ExitKind::LockLost));
            s.wait = Wait::Exited;
        }
        (Wait::RecoverRebind, Event::RebindOk) => {
            a.push(Action::CallResume);
            s.wait = Wait::RecoverResume;
        }
        (Wait::RecoverRebind, Event::RebindErr(e)) => resume_failed(&mut s, &mut a, e, None),
        (Wait::RecoverResume, Event::ResumeOk) => {
            s.killed = false;
            a.push(Action::NextSession);
            s.wait = Wait::Idle;
        }
        (Wait::RecoverResume, Event::ResumeErr(e)) => resume_failed(&mut s, &mut a, e, None),

        // A write failed. The state already reflects everything the batch
        // did before the failing action, exactly as at a `?`.
        (Wait::Frame | Wait::Seal | Wait::SealFailedResume | Wait::Drain, Event::SendFailed) => {
            fail(&mut s, &mut a, Reason::Io)
        }
        (w, e) => unreachable!("incumbent kernel: event {e:?} while waiting for {w:?}"),
    }
    (s, a)
}
