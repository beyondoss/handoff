//! Execution traces for conformance checking (feature `trace`).
//!
//! Each shell appends one record per kernel step, per executed action, and per
//! effect the kernels do not see (flock attempts, socket binds, heartbeat
//! frames, the successor's pid) to `$HANDOFF_TRACE_DIR/<pid>.trace`. The
//! `handoff-tests` conformance checker replays the records against the kernels
//! and the Stateright model's environment. Without the feature none of this is
//! compiled; with it but without the variable every call is one atomic load.
//!
//! Timestamps are `CLOCK_MONOTONIC` nanoseconds, comparable across processes.
//! An effect others can observe (a frame written, a flock released) is stamped
//! before the syscall and an observation (a frame read) after it, so a
//! cause never has a later stamp than its effect.

#![allow(unsafe_code)]

use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Deserializer, Serialize};

use crate::kernel::{incumbent as ik, successor as nk, supervisor as sk};
use crate::protocol::HandoffId;

/// One kernel step: `after` and `actions` are `step(before, event)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step<S, E, A> {
    pub t: u64,
    pub before: S,
    pub event: E,
    pub actions: Vec<A>,
    pub after: S,
}

/// An action about to run, of any of the four kernels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Act {
    I(ik::Action),
    S(sk::Action),
    N(nk::Action),
    R(sk::resume::Action),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Rec {
    I(Step<ik::State, ik::Event, ik::Action>),
    S(Step<sk::State, sk::Event, sk::Action>),
    N(Step<nk::State, nk::Event, nk::Action>),
    R(Step<sk::resume::Wait, sk::resume::Event, sk::resume::Action>),
    /// `sk::start`: S begins a handoff.
    SStart {
        t: u64,
        id: HandoffId,
        state: sk::State,
        actions: Vec<sk::Action>,
    },
    /// `ik::State::cold_start`: a process begins an incumbent's chain at the
    /// cold start's first state (`acquire_cold_start`).
    IStart {
        t: u64,
        state: ik::State,
        actions: Vec<ik::Action>,
    },
    /// `sk::resume::start`.
    RStart {
        t: u64,
        wait: sk::resume::Wait,
        actions: Vec<sk::resume::Action>,
    },
    /// An action is about to run. A process that dies inside it leaves no
    /// `End`; a terminal action (`Exit`, `Return`, ...) never has one.
    Begin {
        t: u64,
        act: Act,
    },
    /// The action returned. `yielded`: it produced the next step's event
    /// (a result, or a failure).
    End {
        t: u64,
        yielded: bool,
    },
    /// S spawned a successor.
    Spawned {
        t: u64,
        pid: u32,
    },
    /// A `DataDirLock::acquire` attempt.
    Lock {
        pre: u64,
        post: u64,
        ok: bool,
    },
    /// A control-socket bind that publishes a new incumbent
    /// (`bind_cold_start` / `bind_after_ready`).
    Bind {
        pre: u64,
        post: u64,
        ok: bool,
    },
    /// A heartbeat frame written by a heartbeat thread. `incumbent`: from O's
    /// drain/seal/resume thread, else from N's `HeartbeatGuard`.
    Heartbeat {
        pre: u64,
        post: u64,
        ok: bool,
        incumbent: bool,
    },
}

/// `deserialize_with` for the kernels' `&'static str` fields: the checker is a
/// test process, so leaking the few distinct names is fine.
pub fn static_str<'de, D: Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    let s = String::deserialize(d)?;
    Ok(Box::leak(s.into_boxed_str()))
}

pub fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

static SINK: OnceLock<Option<Mutex<File>>> = OnceLock::new();

fn sink() -> Option<&'static Mutex<File>> {
    SINK.get_or_init(|| {
        let dir = std::env::var_os("HANDOFF_TRACE_DIR")?;
        let path = std::path::Path::new(&dir).join(format!("{}.trace", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()?;
        Some(Mutex::new(f))
    })
    .as_ref()
}

/// Is tracing on in this process? Call sites skip building a record when not.
pub fn on() -> bool {
    sink().is_some()
}

/// Append one record: a length prefix and the postcard body in a single
/// `write`, so records from different threads never interleave.
pub fn emit(rec: Rec) {
    let Some(sink) = sink() else { return };
    let Ok(body) = postcard::to_stdvec(&rec) else {
        return;
    };
    let mut buf = Vec::with_capacity(body.len() + 4);
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(&body);
    if let Ok(mut f) = sink.lock() {
        let _ = f.write_all(&buf);
    }
}

pub fn begin(act: Act) {
    if on() {
        emit(Rec::Begin { t: now_ns(), act });
    }
}

pub fn end(yielded: bool) {
    if on() {
        emit(Rec::End {
            t: now_ns(),
            yielded,
        });
    }
}

/// Run `step`, record it, return its result.
pub fn stepped<S: Clone, E: Clone, A: Clone>(
    before: S,
    event: E,
    step: impl FnOnce(S, E) -> (S, Vec<A>),
    wrap: impl FnOnce(Step<S, E, A>) -> Rec,
) -> (S, Vec<A>) {
    if !on() {
        return step(before, event);
    }
    let (b, e) = (before.clone(), event.clone());
    let (after, actions) = step(before, event);
    emit(wrap(Step {
        t: now_ns(),
        before: b,
        event: e,
        actions: actions.clone(),
        after: after.clone(),
    }));
    (after, actions)
}
