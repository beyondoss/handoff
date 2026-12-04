//! S-side decisions: the phases of `perform_handoff` and `resume_from_journal`.
//!
//! The shell (`crate::supervisor`) owns the sockets, the child process, the
//! journal file and every timeout. It reports what happened as an [`Event`]
//! and executes each [`Action`] the kernel returns.

use crate::crash::points;
use crate::error::Error;
use crate::kernel::Name;
use crate::protocol::{HandoffId, Message, PROTO_ACKS, ProtoVersion, short_name};
use crate::state::Phase;

/// Which peer an action addresses.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Peer {
    /// The incumbent.
    O,
    /// The successor.
    N,
}

/// The frame a read is waiting for. The shell derives the phase deadline
/// from it.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Awaiting {
    Drained,
    SealComplete,
    Ready,
    /// O's `Resumed` / `ResumeFailed` after `ResumeAfterAbort`.
    Resumed,
}

/// Why `perform_handoff` returns `Err`. The shell maps each to an `Error`.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Failure {
    /// A connect, read, write, spawn or journal step failed; the shell holds
    /// the error.
    Io,
    Unexpected(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
    Timeout(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
}

/// How `perform_handoff` ends.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Done {
    Committed,
    Aborted(String),
    /// The abort was sent and O answered that its resume failed.
    ResumeFailed(String),
    Err(Failure),
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    /// Connect to O and exchange Hello. Result-yielding: `Done` or `StepFailed`.
    ConnectO,
    /// Create the socketpair and spawn N. Result-yielding: `Spawned` or `StepFailed`.
    SpawnN,
    /// Hello/HelloAck with N, checking its pid. Result-yielding: `Done` or `StepFailed`.
    HelloN,
    /// Persist `phase`. Failure yields `JournalFailed`.
    Journal(Phase),
    /// Persist `phase`; a failure is logged and ignored.
    JournalBestEffort(Phase),
    /// Delete the journal; a failure is logged and ignored.
    JournalClear,
    /// Send `PrepareHandoff` to O with the remaining budget. Failure yields `SendFailed`.
    SendPrepare,
    /// Send to a peer. Failure yields `SendFailed`.
    Send(Peer, Message),
    /// Send to a peer; a failure is logged and ignored.
    SendBestEffort(Peer, Message),
    /// Start reading frames from `peer` with the phase deadline for
    /// `awaiting`. Result-yielding: `Recv`, `ReadFailed` or `Timeout`.
    Read { peer: Peer, awaiting: Awaiting },
    /// Read the next frame under the same deadline. Same events as `Read`.
    ReadMore,
    /// Kill and reap N.
    KillChild,
    /// Has N already exited? Result-yielding: `ChildAlive` or `ChildDead`.
    CheckChild,
    /// N has exited and been reaped: drop it. Nothing to kill.
    ForgetChild,
    /// Is `peer`'s connection still open? Result-yielding: `PeerAlive` or
    /// `PeerGone`.
    CheckPeer(Peer),
    /// Let N run on unsupervised: it is left to become the incumbent by
    /// itself. Used only when O is gone, so killing N would leave nothing.
    ReleaseChild,
    /// Hand N to the caller; the handoff is committed to it.
    DisarmChild,
    /// Wait until some process answers `Hello` as the incumbent on the control
    /// socket, for at most a bound shorter than O's own takeover bound (see
    /// `OWNER_PROBE_TIMEOUT` and `incumbent::COMMIT_TAKEOVER` in the shell).
    /// Yields `Owner(peer)` for the process that answered (N or O, told apart
    /// by the pid in its `Hello`), `OwnerForeign` for any other pid, or
    /// `OwnerTimeout`.
    ProbeOwner,
    Crash(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
    /// `perform_handoff` returns.
    Return(Done),
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Event {
    /// ConnectO or HelloN succeeded; the link speaks `proto`.
    Done {
        proto: ProtoVersion,
    },
    Spawned,
    /// ConnectO, SpawnN or HelloN failed.
    StepFailed,
    JournalFailed,
    SendFailed(String),
    Recv(Message),
    /// `CheckChild`: N is still running.
    ChildAlive,
    /// `CheckChild`: N has exited.
    ChildDead,
    /// `CheckPeer`: the peer's connection is open / closed.
    PeerAlive,
    PeerGone,
    /// `ProbeOwner`: this peer answered as the incumbent.
    Owner(Peer),
    /// `ProbeOwner`: a process that is neither O nor N answered.
    OwnerForeign,
    /// `ProbeOwner`: nobody answered within the bound.
    OwnerTimeout,
    ReadFailed(String),
    /// A read gave up: the wall-clock budget elapsed, or the peer was silent
    /// past the liveness bound (`wall_clock == false`).
    Timeout {
        wall_clock: bool,
    },
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Wait {
    Start,
    Connect,
    Spawn,
    HelloN,
    ReadDrained,
    ReadSeal,
    /// `Begin` was sent (or its send failed) and `Ready` is being awaited.
    ReadReady,
    /// `Ready` arrived; N is checked before it is committed.
    CheckReady,
    /// The `Ready` wait timed out; O is checked before N is aborted.
    CheckOAfterTimeout,
    /// `Commit` is sent and N is disarmed: waiting for the process that owns
    /// the control socket to identify itself.
    AwaitOwner,
    /// The abort tail on a link without acks: `ResumeAfterAbort` to O,
    /// journal, clear.
    AbortTail,
    /// The abort tail where O answers: `ResumeAfterAbort` sent, `Resumed` or
    /// `ResumeFailed` awaited. Carries the abort reason.
    ReadResumed(String),
    Finished,
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct State {
    pub wait: Wait,
    pub id: HandoffId,
    /// N is spawned and the guard has not yet been killed or disarmed.
    pub child_armed: bool,
    /// The protocol version negotiated with O.
    pub o_proto: ProtoVersion,
}

pub fn start(id: HandoffId) -> (State, Vec<Action>) {
    (
        State {
            wait: Wait::Connect,
            id,
            child_armed: false,
            o_proto: 0,
        },
        vec![Action::ConnectO],
    )
}

/// An error return. N dies with it if it exists.
fn die(s: &mut State, a: &mut Vec<Action>, f: Failure) {
    if s.child_armed {
        a.push(Action::KillChild);
        s.child_armed = false;
    }
    a.push(Action::Return(Done::Err(f)));
    s.wait = Wait::Finished;
}

fn abort_n(a: &mut Vec<Action>, id: HandoffId, reason: &str) {
    a.push(Action::SendBestEffort(
        Peer::N,
        Message::Abort {
            handoff_id: id,
            reason: reason.to_string(),
        },
    ));
}

/// Abort N, clear the journal, finish. O has already told us it keeps its
/// writer (`SealFailed`) or is being given up on (timeout).
fn abort_and_clear(s: &mut State, a: &mut Vec<Action>, reason: &str, done: Done) {
    abort_n(a, s.id, reason);
    a.push(Action::KillChild);
    s.child_armed = false;
    a.push(Action::JournalClear);
    a.push(Action::Return(done));
    s.wait = Wait::Finished;
}

/// Roll back after `Begin`: abort and kill N, tell O to resume. Where O
/// answers (`PROTO_ACKS`), the handoff is over only when it has: `Resumed`
/// ends it `Aborted`, `ResumeFailed` ends it in that error, so `committed:
/// false` is never reported over an O that cannot serve.
fn abort_after_begin(s: &mut State, a: &mut Vec<Action>, reason: String) {
    abort_n(a, s.id, &reason);
    a.push(Action::KillChild);
    abort_tail(s, a, reason);
}

/// `abort_after_begin` for an N that has already exited: there is nothing to
/// abort or kill, and O still has to be told to resume.
fn abort_after_dead_child(s: &mut State, a: &mut Vec<Action>) {
    a.push(Action::ForgetChild);
    abort_tail(s, a, "successor exited after Ready".to_string());
}

fn abort_tail(s: &mut State, a: &mut Vec<Action>, reason: String) {
    s.child_armed = false;
    a.push(Action::Send(
        Peer::O,
        Message::ResumeAfterAbort { handoff_id: s.id },
    ));
    a.push(Action::Journal(Phase::ResumingAfterAbort));
    if s.o_proto >= PROTO_ACKS {
        a.push(Action::Read {
            peer: Peer::O,
            awaiting: Awaiting::Resumed,
        });
        s.wait = Wait::ReadResumed(reason);
    } else {
        a.push(Action::JournalClear);
        a.push(Action::Return(Done::Aborted(reason)));
        s.wait = Wait::AbortTail;
    }
}

/// Commit O to N. Neither `Commit` nor N being alive is the report: O does not
/// exit on `Commit` until it sees N own the control socket (and takes the
/// flock back if N died first), so what S reports is what it then observes:
/// the process that owns the control socket, by the pid in its `Hello`.
/// Nothing is read after that observation, so a process that dies after it
/// died after the report.
fn commit(s: &mut State, a: &mut Vec<Action>) {
    // Disarm before the Commit write: a dead O must not get N killed.
    a.push(Action::DisarmChild);
    s.child_armed = false;
    a.push(Action::SendBestEffort(
        Peer::O,
        Message::Commit { handoff_id: s.id },
    ));
    a.push(Action::Crash(points::S_AFTER_COMMIT_SENT));
    a.push(Action::JournalBestEffort(Phase::Committed));
    a.push(Action::JournalClear);
    a.push(Action::Crash(points::S_AFTER_JOURNAL_CLEAR));
    a.push(Action::ProbeOwner);
    s.wait = Wait::AwaitOwner;
}

fn is_progress(m: &Message) -> bool {
    matches!(m, Message::Heartbeat { .. } | Message::SealProgress { .. })
}

pub fn step(mut s: State, ev: Event) -> (State, Vec<Action>) {
    let mut a = Vec::new();
    let id = s.id;
    match (s.wait.clone(), ev) {
        (Wait::Connect, Event::Done { proto }) => {
            s.o_proto = proto;
            a.push(Action::Crash(points::S_AFTER_O_HELLO));
            a.push(Action::SpawnN);
            s.wait = Wait::Spawn;
        }
        (Wait::Spawn, Event::Spawned) => {
            s.child_armed = true;
            a.push(Action::Crash(points::S_AFTER_SPAWN_SUCCESSOR));
            a.push(Action::HelloN);
            s.wait = Wait::HelloN;
        }
        (Wait::Connect | Wait::Spawn | Wait::HelloN, Event::StepFailed) => {
            die(&mut s, &mut a, Failure::Io)
        }
        (Wait::HelloN, Event::Done { .. }) => {
            a.push(Action::Crash(points::S_AFTER_N_HELLO));
            a.push(Action::Journal(Phase::Negotiating));
            a.push(Action::SendPrepare);
            a.push(Action::Crash(points::S_AFTER_PREPARE_SENT));
            a.push(Action::Read {
                peer: Peer::O,
                awaiting: Awaiting::Drained,
            });
            s.wait = Wait::ReadDrained;
        }

        // Phase 1: Drained.
        (Wait::ReadDrained, Event::Recv(m)) if is_progress(&m) => a.push(Action::ReadMore),
        (Wait::ReadDrained, Event::Recv(Message::Drained { .. })) => {
            a.push(Action::Crash(points::S_AFTER_DRAINED_RECV));
            a.push(Action::Journal(Phase::Draining));
            a.push(Action::Send(
                Peer::O,
                Message::SealRequest { handoff_id: id },
            ));
            a.push(Action::Crash(points::S_AFTER_SEAL_REQUEST_SENT));
            a.push(Action::Read {
                peer: Peer::O,
                awaiting: Awaiting::SealComplete,
            });
            s.wait = Wait::ReadSeal;
        }
        (Wait::ReadDrained, Event::Recv(other)) => {
            die(&mut s, &mut a, Failure::Unexpected(short_name(&other)))
        }
        (Wait::ReadDrained, Event::Timeout { .. }) => {
            die(&mut s, &mut a, Failure::Timeout("Drained"))
        }

        // Phase 2: SealComplete or SealFailed.
        (Wait::ReadSeal, Event::Recv(m)) if is_progress(&m) => a.push(Action::ReadMore),
        (
            Wait::ReadSeal,
            Event::Recv(Message::SealComplete {
                handoff_id: got, ..
            }),
        ) if got == id => {
            a.push(Action::Crash(points::S_AFTER_SEAL_COMPLETE_RECV));
            a.push(Action::Journal(Phase::Sealing));
            a.push(Action::Send(Peer::N, Message::Begin { handoff_id: id }));
            a.push(Action::Crash(points::S_AFTER_BEGIN_SENT));
            a.push(Action::Journal(Phase::AwaitingReady));
            a.push(Action::Read {
                peer: Peer::N,
                awaiting: Awaiting::Ready,
            });
            s.wait = Wait::ReadReady;
        }
        (
            Wait::ReadSeal,
            Event::Recv(Message::SealFailed {
                handoff_id: got,
                error,
                ..
            }),
        ) if got == id => {
            // O kept its writer state and resumed itself. Only N is ours to undo.
            let reason = format!("seal failed: {error}");
            abort_and_clear(&mut s, &mut a, &reason, Done::Aborted(reason.clone()));
        }
        (Wait::ReadSeal, Event::Recv(other)) => {
            die(&mut s, &mut a, Failure::Unexpected(short_name(&other)))
        }
        (Wait::ReadSeal, Event::Timeout { wall_clock }) => {
            let reason = if wall_clock {
                "seal phase timed out"
            } else {
                "incumbent unresponsive during seal"
            };
            abort_and_clear(
                &mut s,
                &mut a,
                reason,
                Done::Err(Failure::Timeout("SealComplete")),
            );
        }

        // Phase 3: Ready. A failed `Begin` send lands in the same abort as a
        // failed read: N is unreachable and O sealed, so O must be told to resume.
        (Wait::ReadReady, Event::Recv(m)) if is_progress(&m) => a.push(Action::ReadMore),
        (
            Wait::ReadReady,
            Event::Recv(Message::Ready {
                handoff_id: got, ..
            }),
        ) if got == id => {
            a.push(Action::Crash(points::S_AFTER_READY_RECV));
            // N may have died after writing `Ready`: a commit over a dead N
            // leaves nothing serving once O exits.
            a.push(Action::CheckChild);
            s.wait = Wait::CheckReady;
        }
        (Wait::CheckReady, Event::ChildAlive) => commit(&mut s, &mut a),
        (Wait::CheckReady, Event::ChildDead) => abort_after_dead_child(&mut s, &mut a),
        (
            Wait::ReadReady,
            Event::Recv(Message::Ready {
                handoff_id: got, ..
            }),
        ) => {
            let e = Error::Protocol(format!(
                "Ready carries wrong handoff_id: got {got}, expected {id}"
            ));
            abort_after_begin(&mut s, &mut a, format!("ready read failed: {e}"));
        }
        (Wait::ReadReady, Event::Recv(other)) => {
            let e = Error::UnexpectedMessage(short_name(&other));
            abort_after_begin(&mut s, &mut a, format!("ready read failed: {e}"));
        }
        (Wait::ReadReady, Event::ReadFailed(e) | Event::SendFailed(e)) => {
            abort_after_begin(&mut s, &mut a, format!("ready read failed: {e}"));
        }
        // Aborting rolls back to O. If O is gone there is nothing to roll
        // back to, and killing N would leave nothing serving: N is the only
        // process that can still become the incumbent, so it is left alone.
        (Wait::ReadReady, Event::Timeout { .. }) => {
            a.push(Action::CheckPeer(Peer::O));
            s.wait = Wait::CheckOAfterTimeout;
        }
        (Wait::CheckOAfterTimeout, Event::PeerAlive) => abort_after_begin(
            &mut s,
            &mut a,
            "ready phase timed out waiting for Ready".to_string(),
        ),
        (Wait::CheckOAfterTimeout, Event::PeerGone) => {
            a.push(Action::ReleaseChild);
            s.child_armed = false;
            a.push(Action::Return(Done::Err(Failure::Timeout("Ready"))));
            s.wait = Wait::Finished;
        }

        // N owns the control socket: the handoff is committed. O saw the same
        // and exits (or sees N die first and takes the flock back).
        (Wait::AwaitOwner, Event::Owner(Peer::N)) => {
            a.push(Action::Return(Done::Committed));
            s.wait = Wait::Finished;
        }
        // N died after `Ready` and O took its flock back: O is the incumbent.
        (Wait::AwaitOwner, Event::Owner(Peer::O)) => {
            a.push(Action::Return(Done::Aborted(
                "successor exited after Ready".to_string(),
            )));
            s.wait = Wait::Finished;
        }
        (Wait::AwaitOwner, Event::OwnerForeign) => {
            a.push(Action::Return(Done::Err(Failure::Unexpected(
                "incumbent that is neither O nor N",
            ))));
            s.wait = Wait::Finished;
        }
        // Unknown outcome: nobody answered. O's own takeover wait settles it.
        (Wait::AwaitOwner, Event::OwnerTimeout) => {
            a.push(Action::Return(Done::Err(Failure::Timeout(
                "successor to take over the control socket",
            ))));
            s.wait = Wait::Finished;
        }

        (Wait::AbortTail, Event::SendFailed(_) | Event::JournalFailed) => {
            a.push(Action::Return(Done::Err(Failure::Io)));
            s.wait = Wait::Finished;
        }

        // The abort tail where O answers.
        (Wait::ReadResumed(_), Event::Recv(m)) if is_progress(&m) => a.push(Action::ReadMore),
        (
            Wait::ReadResumed(reason),
            Event::Recv(Message::Resumed {
                handoff_id: got, ..
            }),
        ) if got == id => {
            a.push(Action::JournalClear);
            a.push(Action::Return(Done::Aborted(reason)));
            s.wait = Wait::Finished;
        }
        (
            Wait::ReadResumed(_),
            Event::Recv(Message::ResumeFailed {
                handoff_id: got,
                error,
            }),
        ) if got == id => {
            a.push(Action::JournalClear);
            a.push(Action::Return(Done::ResumeFailed(error)));
            s.wait = Wait::Finished;
        }
        (Wait::ReadResumed(_), Event::Recv(other)) => {
            a.push(Action::Return(Done::Err(Failure::Unexpected(short_name(
                &other,
            )))));
            s.wait = Wait::Finished;
        }
        (Wait::ReadResumed(_), Event::Timeout { .. }) => {
            a.push(Action::Return(Done::Err(Failure::Timeout("Resumed"))));
            s.wait = Wait::Finished;
        }
        (
            Wait::ReadResumed(_),
            Event::ReadFailed(_) | Event::SendFailed(_) | Event::JournalFailed,
        ) => {
            a.push(Action::Return(Done::Err(Failure::Io)));
            s.wait = Wait::Finished;
        }

        // Any read, write or journal failure before `Begin` ends the handoff.
        (
            Wait::ReadDrained | Wait::ReadSeal | Wait::ReadReady,
            Event::ReadFailed(_) | Event::SendFailed(_) | Event::JournalFailed,
        ) => die(&mut s, &mut a, Failure::Io),

        (w, e) => unreachable!("supervisor kernel: event {e:?} while waiting for {w:?}"),
    }
    (s, a)
}

/// Decisions of `resume_from_journal`.
///
/// A supervisor that died mid-handoff may have left N running: it can still
/// become the incumbent, or take the flock when the next handoff's O releases
/// it. So the restart settles the old handoff before the journal is cleared:
/// it waits until an incumbent answers on the control socket (O finished its
/// own recovery, or N took over), and if that is not N, N is an orphan that
/// can no longer become the incumbent (whoever answered holds the flock, and N
/// takes it only by being handed it), so it is reaped.
pub mod resume {
    use super::*;

    #[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Wait {
        Read,
        /// Probing the incumbent; carries the journaled successor pid.
        Probe(Option<u32>),
        Reap,
        Delete,
        Finished,
    }

    #[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub enum Event {
        /// The journal read: `None` when there is no journal (or none configured).
        Journal(Option<(HandoffId, Phase, Option<u32>)>),
        JournalReadFailed,
        /// An incumbent answered on the control socket: the pid in its `Hello`.
        Probed(u32),
        /// Nobody answered within the settle bound.
        ProbeTimedOut,
        /// The successor is gone (or was never ours to signal).
        Reaped,
        /// The successor is running and its identity could not be established:
        /// nothing was signalled.
        ReapFailed,
        DeleteOk,
        DeleteFailed,
    }

    #[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Action {
        /// Result-yielding: `Journal` or `JournalReadFailed`.
        ReadJournal,
        /// Wait until an incumbent answers on the control socket: connect, read
        /// the `Hello`, drop the connection (so whoever answered runs its
        /// session-close recovery), retrying until the settle bound. Yields
        /// `Probed` or `ProbeTimedOut`.
        ProbeIncumbent,
        /// Kill and wait out the journaled successor, unless the journaled pid
        /// is not the process that was spawned (a reused pid). Yields `Reaped`,
        /// or `ReapFailed` when the pid is alive and its identity cannot be
        /// verified (the journal is then kept).
        ReapSuccessor,
        /// The incumbent did not settle: return the timeout, journal kept.
        ReturnTimedOut,
        /// Result-yielding: `DeleteOk` or `DeleteFailed`.
        DeleteJournal,
        /// Return the journal that was read (`Ok(Some(..))`).
        ReturnJournal,
        ReturnNone,
        ReturnErr,
    }

    pub fn start() -> (Wait, Vec<Action>) {
        (Wait::Read, vec![Action::ReadJournal])
    }

    pub fn step(w: Wait, ev: Event) -> (Wait, Vec<Action>) {
        match (w, ev) {
            (Wait::Read, Event::Journal(None)) => (Wait::Finished, vec![Action::ReturnNone]),
            (Wait::Read, Event::Journal(Some((_, _, successor)))) => {
                (Wait::Probe(successor), vec![Action::ProbeIncumbent])
            }
            (Wait::Read, Event::JournalReadFailed) => (Wait::Finished, vec![Action::ReturnErr]),
            // N is the incumbent: leave it. Anything else, N is an orphan.
            (Wait::Probe(Some(n)), Event::Probed(owner)) if owner != n => {
                (Wait::Reap, vec![Action::ReapSuccessor])
            }
            (Wait::Probe(_), Event::Probed(_)) => (Wait::Delete, vec![Action::DeleteJournal]),
            (Wait::Probe(_), Event::ProbeTimedOut) => {
                (Wait::Finished, vec![Action::ReturnTimedOut])
            }
            (Wait::Reap, Event::Reaped) => (Wait::Delete, vec![Action::DeleteJournal]),
            (Wait::Reap, Event::ReapFailed) => (Wait::Finished, vec![Action::ReturnErr]),
            (Wait::Delete, Event::DeleteOk) => (Wait::Finished, vec![Action::ReturnJournal]),
            (Wait::Delete, Event::DeleteFailed) => (Wait::Finished, vec![Action::ReturnErr]),
            (w, e) => unreachable!("resume kernel: event {e:?} while in {w:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn awaiting_ready(o_proto: ProtoVersion) -> State {
        State {
            wait: Wait::ReadReady,
            id: HandoffId::new(),
            child_armed: true,
            o_proto,
        }
    }

    /// A `Ready` timeout with O still connected: abort.
    fn timed_out(o_proto: ProtoVersion) -> (State, Vec<Action>) {
        let (s, a) = step(awaiting_ready(o_proto), Event::Timeout { wall_clock: true });
        assert_eq!(a, vec![Action::CheckPeer(Peer::O)]);
        step(s, Event::PeerAlive)
    }

    /// 0.1.x never answers `ResumeAfterAbort`: on a version-1 link the abort
    /// ends at once, exactly as it did before the answer existed.
    #[test]
    fn abort_on_a_version_one_link_does_not_wait_for_an_ack() {
        let (s, a) = timed_out(1);
        assert_eq!(s.wait, Wait::AbortTail);
        assert!(
            a.iter()
                .any(|x| matches!(x, Action::Return(Done::Aborted(_))))
        );
        assert!(!a.iter().any(|x| matches!(x, Action::Read { .. })));
    }

    #[test]
    fn abort_on_a_version_two_link_waits_for_the_answer() {
        let (s, a) = timed_out(2);
        assert!(matches!(s.wait, Wait::ReadResumed(_)));
        assert!(!a.iter().any(|x| matches!(x, Action::Return(_))));
        assert!(matches!(
            a.last(),
            Some(Action::Read {
                peer: Peer::O,
                awaiting: Awaiting::Resumed
            })
        ));
        let id = s.id;
        let (_, a) = step(
            s.clone(),
            Event::Recv(Message::ResumeFailed {
                handoff_id: id,
                error: "boom".into(),
            }),
        );
        assert!(a.contains(&Action::Return(Done::ResumeFailed("boom".into()))));
        let (_, a) = step(s, Event::Recv(Message::Resumed { handoff_id: id }));
        assert!(
            a.iter()
                .any(|x| matches!(x, Action::Return(Done::Aborted(_))))
        );
    }

    /// With O gone an abort restores nothing, and killing N would leave
    /// nothing serving: N is released to take over by itself.
    #[test]
    fn a_ready_timeout_with_o_gone_leaves_n_running() {
        let (s, _) = step(awaiting_ready(2), Event::Timeout { wall_clock: false });
        let (s, a) = step(s, Event::PeerGone);
        assert_eq!(s.wait, Wait::Finished);
        assert!(a.contains(&Action::ReleaseChild));
        assert!(!a.contains(&Action::KillChild));
        assert!(!s.child_armed);
    }
}
