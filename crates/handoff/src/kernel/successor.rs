//! N-side decisions: the handshake, `wait_for_begin`, and `announce_ready`.
//!
//! What the consumer does between `Begin` and `announce_*` (take the flock,
//! open state) is the consumer's, not the kernel's.

use crate::crash::points;
use crate::drainable::ReadinessSnapshot;
use crate::kernel::Name;
use crate::protocol::{
    Capabilities, HandoffId, Message, PROTO_MAX, PROTO_MIN, ProtoVersion, Side, short_name,
};

/// Why N's protocol steps failed. The shell maps each to an `Error`.
#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Failure {
    /// A read or write failed; the shell holds the error.
    Io,
    Unexpected(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
    Protocol(String),
    /// The supervisor aborted before `Begin`.
    Aborted(String),
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Wait {
    Init,
    /// `Hello` sent; waiting for `HelloAck`.
    Ack,
    /// Handshake done; waiting for `Begin`.
    Begin {
        id: HandoffId,
        proto: ProtoVersion,
    },
    /// `Begin` received: the consumer may take the flock and open state.
    Begun {
        id: HandoffId,
        proto: ProtoVersion,
    },
    /// N owns the handoff: `announce_ready` has returned.
    Announced,
    Failed,
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct State {
    pub wait: Wait,
}

impl State {
    pub fn new() -> Self {
        Self { wait: Wait::Init }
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
    /// `handshake` was called.
    Handshake {
        pid: u32,
        build_id: Vec<u8>,
    },
    /// `wait_for_begin` was called.
    WaitForBegin,
    Frame(Message),
    ReadFailed,
    /// The consumer called `announce_ready` / `announce_and_bind`.
    Announce(ReadinessSnapshot),
    /// A `Send` failed.
    SendFailed,
}

#[cfg_attr(feature = "trace", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    /// Write a frame at protocol version `proto`. Failure yields `SendFailed`.
    Send { proto: ProtoVersion, msg: Message },
    /// Read one frame. Result-yielding: `Frame` or `ReadFailed`.
    ReadFrame,
    /// The handshake completed: hand the shell's `HandshookSuccessor` back.
    Handshook,
    /// `Begin` matched: hand back the `BegunSuccessor`.
    Begun,
    /// `Ready` is on the wire: `announce_ready` returns `Ok`. `supervisor_gone`
    /// is set when the write failed because S vanished: a supervisor that is
    /// gone cannot abort, so N, which holds the flock, is the incumbent.
    Announced { supervisor_gone: bool },
    /// Crash-injection point (test builds only).
    Crash(
        #[cfg_attr(
            feature = "trace",
            serde(deserialize_with = "crate::trace::static_str")
        )]
        Name,
    ),
    /// The step failed: the call returns this error.
    Fail(Failure),
}

fn fail(s: &mut State, a: &mut Vec<Action>, f: Failure) {
    s.wait = Wait::Failed;
    a.push(Action::Fail(f));
}

pub fn step(mut s: State, ev: Event) -> (State, Vec<Action>) {
    let mut a = Vec::new();
    match (s.wait, ev) {
        (Wait::Init, Event::Handshake { pid, build_id }) => {
            a.push(Action::Send {
                proto: PROTO_MAX,
                msg: Message::Hello {
                    role: Side::Successor,
                    pid,
                    build_id,
                    proto_min: PROTO_MIN,
                    proto_max: PROTO_MAX,
                    capabilities: Capabilities::default(),
                },
            });
            a.push(Action::ReadFrame);
            s.wait = Wait::Ack;
        }
        (
            Wait::Ack,
            Event::Frame(Message::HelloAck {
                proto_version_chosen,
                handoff_id,
            }),
        ) => {
            s.wait = Wait::Begin {
                id: handoff_id,
                proto: proto_version_chosen,
            };
            a.push(Action::Handshook);
        }
        (Wait::Ack, Event::Frame(other)) => {
            fail(&mut s, &mut a, Failure::Unexpected(short_name(&other)))
        }

        (Wait::Begin { .. }, Event::WaitForBegin) => a.push(Action::ReadFrame),
        (Wait::Begin { id, proto }, Event::Frame(msg)) => match msg {
            Message::Begin { handoff_id } if handoff_id == id => {
                s.wait = Wait::Begun { id, proto };
                a.push(Action::Begun);
            }
            Message::Begin { handoff_id } => fail(
                &mut s,
                &mut a,
                Failure::Protocol(format!(
                    "Begin handoff_id {handoff_id} does not match handshake id {id}"
                )),
            ),
            Message::Abort { handoff_id, reason } if handoff_id == id => {
                fail(&mut s, &mut a, Failure::Aborted(reason))
            }
            Message::Abort { handoff_id, .. } => fail(
                &mut s,
                &mut a,
                Failure::Protocol(format!(
                    "Abort handoff_id {handoff_id} does not match handshake id {id}"
                )),
            ),
            Message::Heartbeat { .. } => a.push(Action::ReadFrame),
            other => fail(&mut s, &mut a, Failure::Unexpected(short_name(&other))),
        },

        (Wait::Begun { id, proto }, Event::Announce(snap)) => {
            a.push(Action::Send {
                proto,
                msg: Message::Ready {
                    handoff_id: id,
                    listening_on: snap.listening_on,
                    healthz_ok: snap.healthz_ok,
                    advertised_revision_per_shard: snap.advertised_revision_per_shard,
                },
            });
            a.push(Action::Crash(points::N_AFTER_READY_SENT));
            a.push(Action::Announced {
                supervisor_gone: false,
            });
            s.wait = Wait::Announced;
        }
        // The `Ready` write failed: S is gone. It can no longer abort, and N
        // holds the flock, so N is the incumbent.
        (Wait::Begun { .. } | Wait::Announced, Event::SendFailed) => {
            a.push(Action::Announced {
                supervisor_gone: true,
            });
            s.wait = Wait::Announced;
        }

        (_, Event::ReadFailed | Event::SendFailed) => fail(&mut s, &mut a, Failure::Io),
        (w, e) => unreachable!("successor kernel: event {e:?} while waiting for {w:?}"),
    }
    (s, a)
}
