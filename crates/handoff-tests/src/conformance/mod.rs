//! Trace conformance: do the shells execute what the kernels decide, and does
//! the real OS behave like the model's environment?
//!
//! Every fixture process runs with the library's `trace` feature and
//! `HANDOFF_TRACE_DIR` set, so each shell appends one record per kernel step
//! and per executed action (see `handoff::trace`). When a [`crate::Fixture`]
//! drops, [`check`] reads those files and asserts, for every process:
//!
//! 1. **Batch rules** ([`parse`]): the actions of each step ran in order, none
//!    skipped or invented; a failing action ended its batch; a result-yielding
//!    action is followed by exactly one event of a kind it can yield; each
//!    step starts from the state the last one left; and replaying
//!    `step(before, event)` gives the recorded actions and next state.
//! 2. **Refinement** ([`model::refine`]): the processes' records, taken as one
//!    interleaved run consistent with their timestamps, are a path of the
//!    Stateright model: every step is enabled in the model's environment at
//!    that point (a frame received was sent earlier on that link and in order,
//!    a flock acquired was free, an EOF follows a close, ...).
//!
//! A trace the model forbids is a finding, not something to loosen the model
//! for.

use std::collections::VecDeque;
use std::path::Path;

use handoff::kernel::{incumbent as ik, successor as nk, supervisor as sk};
use handoff::trace::{Act, Rec, Step};

// The model, exactly as `crates/handoff/tests/protocol_model.rs` checks it. Its
// `#[test]`s compile only under `cfg(test)`; `refine` is a child module so that
// it sees the model's private world.
#[allow(clippy::all, dead_code, unused)]
#[path = "../../../handoff/tests/protocol_model.rs"]
mod model;

/// Everything one process wrote.
pub struct Process {
    pub pid: u32,
    pub recs: Vec<Rec>,
}

/// A completed or partial execution of one kernel action.
#[derive(Debug, Clone)]
pub struct Ex<S, E, A> {
    pub act: A,
    pub pre: u64,
    /// `None`: the process never saw it return (terminal actions, or it died).
    pub post: Option<u64>,
    /// The step the action's result started, when it yielded one.
    pub step: Option<Step<S, E, A>>,
}

pub type IEx = Ex<ik::State, ik::Event, ik::Action>;
pub type SEx = Ex<sk::State, sk::Event, sk::Action>;
pub type NEx = Ex<nk::State, nk::Event, nk::Action>;
pub type REx = Ex<sk::resume::Wait, sk::resume::Event, sk::resume::Action>;

/// One thing a process did, in program order.
#[derive(Debug, Clone)]
pub enum Item {
    IStep(Step<ik::State, ik::Event, ik::Action>),
    IExec(IEx),
    NStep(Step<nk::State, nk::Event, nk::Action>),
    NExec(NEx),
    /// The cold start's first state (`ik::State::cold_start`).
    IStart {
        t: u64,
        state: ik::State,
        actions: Vec<ik::Action>,
    },
    SStart {
        t: u64,
        id: handoff::HandoffId,
        state: sk::State,
        actions: Vec<sk::Action>,
    },
    /// A step with no action before it: never legal for S or the resume.
    SStep(Step<sk::State, sk::Event, sk::Action>),
    SExec(SEx),
    RStart {
        t: u64,
        wait: sk::resume::Wait,
        actions: Vec<sk::resume::Action>,
    },
    RStep(Step<sk::resume::Wait, sk::resume::Event, sk::resume::Action>),
    RExec(REx),
    Lock {
        pre: u64,
        post: u64,
        ok: bool,
    },
    Bind {
        pre: u64,
        post: u64,
        ok: bool,
    },
}

/// A process's items, plus what the kernels do not see.
#[derive(Default)]
pub struct Parsed {
    pub pid: u32,
    pub items: Vec<Item>,
    /// `(t, pid)` of each successor S spawned.
    pub spawns: Vec<(u64, u32)>,
    /// `(pre, post, ok, incumbent)` of each heartbeat frame a thread wrote.
    pub heartbeats: Vec<(u64, u64, bool, bool)>,
}

pub fn read_dir(dir: &Path) -> Result<Vec<Process>, String> {
    let mut out = vec![];
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(out),
    };
    for e in entries.flatten() {
        let path = e.path();
        let Some(pid) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let bytes = std::fs::read(&path).map_err(|e| format!("read {path:?}: {e}"))?;
        let mut recs = vec![];
        let mut at = 0;
        // A process killed mid-write leaves a torn tail: ignore it.
        while at + 4 <= bytes.len() {
            let n = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            if at + 4 + n > bytes.len() {
                break;
            }
            match postcard::from_bytes::<Rec>(&bytes[at + 4..at + 4 + n]) {
                Ok(r) => recs.push(r),
                Err(e) => return Err(format!("pid {pid}: undecodable record at {at}: {e}")),
            }
            at += 4 + n;
        }
        out.push(Process { pid, recs });
    }
    out.sort_by_key(|p| p.recs.first().map_or(0, rec_time));
    Ok(out)
}

fn rec_time(r: &Rec) -> u64 {
    match r {
        Rec::I(s) => s.t,
        Rec::IStart { t, .. } => *t,
        Rec::S(s) => s.t,
        Rec::N(s) => s.t,
        Rec::R(s) => s.t,
        Rec::SStart { t, .. }
        | Rec::RStart { t, .. }
        | Rec::Begin { t, .. }
        | Rec::End { t, .. }
        | Rec::Spawned { t, .. } => *t,
        Rec::Lock { pre, .. } | Rec::Bind { pre, .. } | Rec::Heartbeat { pre, .. } => *pre,
    }
}

/// The variant name of a `Debug` rendering: `Frame(..)` -> `Frame`.
fn kind(dbg: &str) -> &str {
    let end = dbg
        .find(|c: char| !c.is_alphanumeric() && c != '_')
        .unwrap_or(dbg.len());
    &dbg[..end]
}

/// What running an action can do. This is the contract each kernel's `Action`
/// docs state: which actions end their batch, and with which events they
/// answer.
enum Io {
    /// Runs, produces no event, the batch goes on.
    Plain,
    /// Runs; on failure yields the named event and the rest of the batch is
    /// discarded.
    Fallible(&'static str),
    /// Always yields exactly one of these events (and is last in its batch).
    Yields(&'static [&'static str]),
    /// Ends the drive; nothing follows in the batch.
    Terminal,
}

fn io(a: &Act) -> Io {
    use Io::*;
    match a {
        Act::I(a) => match a {
            ik::Action::ReadFrame => Yields(&["Frame", "Eof", "ReadFailed"]),
            ik::Action::CallDrain { .. } => Yields(&["DrainOk", "DrainErr"]),
            ik::Action::CallSeal => Yields(&["SealOk", "SealErr"]),
            ik::Action::CallResume => Yields(&["ResumeOk", "ResumeErr"]),
            ik::Action::AcquireLock { .. } | ik::Action::AwaitTakeover => {
                Yields(&["AcquireOk", "AcquireErr", "TakenOver", "TakeoverTimedOut"])
            }
            ik::Action::KillSuccessor => Yields(&["TakenOver", "SuccessorKilled", "KillFailed"]),
            ik::Action::ColdTry => Yields(&["AcquireOk", "ColdHeld", "AcquireErr"]),
            ik::Action::Rebind => Yields(&["RebindOk", "RebindErr"]),
            ik::Action::Send(_) | ik::Action::SendHeartbeat => Fallible("SendFailed"),
            ik::Action::ReleaseLock
            | ik::Action::SendBestEffort(_)
            | ik::Action::Crash(_)
            | ik::Action::SessionError(_)
            | ik::Action::EndSession(_)
            | ik::Action::CloseStream => Plain,
            ik::Action::NextSession | ik::Action::Exit(_) => Terminal,
        },
        Act::S(a) => match a {
            sk::Action::ConnectO | sk::Action::HelloN => Yields(&["Done", "StepFailed"]),
            sk::Action::SpawnN => Yields(&["Spawned", "StepFailed"]),
            sk::Action::Journal(_) | sk::Action::JournalClear => Fallible("JournalFailed"),
            sk::Action::SendPrepare | sk::Action::Send(..) => Fallible("SendFailed"),
            sk::Action::Read { .. } | sk::Action::ReadMore => {
                Yields(&["Recv", "ReadFailed", "Timeout"])
            }
            sk::Action::CheckChild => Yields(&["ChildAlive", "ChildDead"]),
            sk::Action::ProbeOwner => Yields(&["Owner", "OwnerForeign", "OwnerTimeout"]),
            sk::Action::CheckPeer(_) => Yields(&["PeerAlive", "PeerGone"]),
            sk::Action::JournalBestEffort(_)
            | sk::Action::JournalClearBestEffort
            | sk::Action::SendBestEffort(..)
            | sk::Action::KillChild
            | sk::Action::ForgetChild
            | sk::Action::ReleaseChild
            | sk::Action::DisarmChild
            | sk::Action::Crash(_) => Plain,
            sk::Action::Return(_) => Terminal,
        },
        Act::N(a) => match a {
            nk::Action::Send { .. } => Fallible("SendFailed"),
            nk::Action::ReadFrame => Yields(&["Frame", "ReadFailed"]),
            nk::Action::Crash(_) => Plain,
            nk::Action::Handshook
            | nk::Action::Begun
            | nk::Action::Announced { .. }
            | nk::Action::Fail(_) => Terminal,
        },
        Act::R(a) => match a {
            sk::resume::Action::ReadJournal => Yields(&["Journal", "JournalReadFailed"]),
            sk::resume::Action::ProbeIncumbent => Yields(&["Probed", "ProbeTimedOut"]),
            sk::resume::Action::ReapSuccessor => Yields(&["Reaped", "ReapFailed"]),
            sk::resume::Action::DeleteJournal => Yields(&["DeleteOk", "DeleteFailed"]),
            sk::resume::Action::ReturnTimedOut
            | sk::resume::Action::ReturnJournal
            | sk::resume::Action::ReturnNone
            | sk::resume::Action::ReturnErr => Terminal,
        },
    }
}

/// An action that ends the drive and so is never `End`ed. `Exit` is a process
/// death in waiting: its end is unbounded.
pub fn terminal(a: &Act) -> bool {
    matches!(io(a), Io::Terminal)
}

/// What an in-flight action was waiting on.
struct Open {
    act: Act,
    pre: u64,
}

/// A returned action waiting for the step its event starts.
struct Yielded {
    act: Act,
    pre: u64,
    post: u64,
}

/// Replay-check one step and chain it: `before` is where the last step ended,
/// `after`/`actions` are what the kernel says.
fn replay<S, E, A>(
    who: &str,
    last: &mut Option<S>,
    first: impl Fn() -> S,
    s: &Step<S, E, A>,
    step: impl Fn(S, E) -> (S, Vec<A>),
) -> Result<(), String>
where
    S: Clone + PartialEq + std::fmt::Debug,
    E: Clone + std::fmt::Debug,
    A: Clone + PartialEq + std::fmt::Debug,
{
    let want = last.take().unwrap_or_else(&first);
    if s.before != want {
        return Err(format!(
            "{who}: step starts from a state the last one did not leave\n  last left: {want:?}\n  starts at: {:?}\n  event: {:?}",
            s.before, s.event
        ));
    }
    let (after, actions) = step(s.before.clone(), s.event.clone());
    if after != s.after || actions != s.actions {
        return Err(format!(
            "{who}: recorded step is not `step(before, event)`\n  before: {:?}\n  event: {:?}\n  recorded: {:?} / {:?}\n  replayed: {after:?} / {actions:?}",
            s.before, s.event, s.after, s.actions
        ));
    }
    *last = Some(s.after.clone());
    Ok(())
}

/// Rule (a): the batch rules and determinism, for one process.
pub fn parse(p: &Process) -> Result<Parsed, String> {
    let who = format!("pid {}", p.pid);
    let mut out = Parsed {
        pid: p.pid,
        ..Parsed::default()
    };
    let mut expected: VecDeque<Act> = VecDeque::new();
    let mut open: Option<Open> = None;
    let mut yielded: Option<Yielded> = None;
    let (mut li, mut ln, mut ls, mut lr) = (None, None, None, None);

    // Close the in-flight action as completed-without-End when it is terminal.
    macro_rules! flush_terminal {
        () => {
            if let Some(o) = open.take() {
                if !terminal(&o.act) {
                    return Err(format!(
                        "{who}: {:?} began and the process went on without it returning",
                        o.act
                    ));
                }
                // A cold start that took the flock goes on as an incumbent,
                // whose chain starts at `State::new`.
                if matches!(&o.act, Act::I(ik::Action::Exit(ik::ExitKind::ColdStarted))) {
                    li = None;
                }
                push_exec(&mut out.items, o.act, o.pre, None, None);
            }
        };
    }
    // A step: what it must follow, then record.
    macro_rules! on_step {
        ($s:expr, $wrap_step:ident, $wrap_exec:ident, $last:ident, $first:expr, $stepfn:expr, $act:ident) => {{
            let s = $s;
            flush_terminal!();
            replay(&who, &mut $last, $first, s, $stepfn)?;
            match yielded.take() {
                Some(y) => {
                    let a = &y.act;
                    let ev = format!("{:?}", s.event);
                    match io(a) {
                        Io::Yields(kinds) => {
                            if !kinds.contains(&kind(&ev)) {
                                return Err(format!(
                                    "{who}: {a:?} cannot be followed by event {ev}"
                                ));
                            }
                            if !expected.is_empty() {
                                return Err(format!(
                                    "{who}: result-yielding {a:?} was not last in its batch; skipped {expected:?}"
                                ));
                            }
                        }
                        Io::Fallible(k) => {
                            if kind(&ev) != k {
                                return Err(format!(
                                    "{who}: {a:?} yielded an event, but {ev} is not its failure ({k})"
                                ));
                            }
                            expected.clear();
                        }
                        Io::Plain | Io::Terminal => {
                            return Err(format!("{who}: {a:?} cannot yield an event, got {ev}"));
                        }
                    }
                    out.items.push(Item::$wrap_exec(Ex {
                        act: match y.act {
                            Act::$act(a) => a,
                            other => return Err(format!("{who}: {other:?} in the wrong kernel")),
                        },
                        pre: y.pre,
                        post: Some(y.post),
                        step: Some(s.clone()),
                    }));
                }
                None => {
                    if !expected.is_empty() {
                        return Err(format!(
                            "{who}: a step began with {:?} still to run (skipped: {:?})",
                            s.event, expected
                        ));
                    }
                    out.items.push(Item::$wrap_step(s.clone()));
                }
            }
            expected = s.actions.iter().cloned().map(Act::$act).collect();
        }};
    }

    for rec in &p.recs {
        match rec {
            Rec::Begin { t, act } => {
                flush_terminal!();
                if yielded.is_some() {
                    return Err(format!(
                        "{who}: {act:?} began before the step its predecessor's result started"
                    ));
                }
                match expected.pop_front() {
                    Some(want) if want == *act => {}
                    Some(want) => {
                        return Err(format!(
                            "{who}: ran {act:?} where the kernel's batch has {want:?} next"
                        ));
                    }
                    None => return Err(format!("{who}: ran {act:?}, which no batch asked for")),
                }
                open = Some(Open {
                    act: act.clone(),
                    pre: *t,
                });
            }
            Rec::End { t, yielded: y } => {
                let Some(o) = open.take() else {
                    return Err(format!("{who}: an action returned that never began"));
                };
                if *y {
                    yielded = Some(Yielded {
                        act: o.act,
                        pre: o.pre,
                        post: *t,
                    });
                } else {
                    if matches!(io(&o.act), Io::Yields(_)) {
                        return Err(format!("{who}: {:?} returned without a result", o.act));
                    }
                    push_exec(&mut out.items, o.act, o.pre, Some(*t), None);
                }
            }
            Rec::I(s) => on_step!(s, IStep, IExec, li, ik::State::new, ik::step, I),
            Rec::N(s) => on_step!(s, NStep, NExec, ln, nk::State::new, nk::step, N),
            Rec::S(s) => {
                if ls.is_none() {
                    return Err(format!("{who}: an S step before any start"));
                }
                on_step!(
                    s,
                    SStep,
                    SExec,
                    ls,
                    || unreachable!("S chains start at SStart"),
                    sk::step,
                    S
                )
            }
            Rec::R(s) => {
                if lr.is_none() {
                    return Err(format!("{who}: an R step before any start"));
                }
                on_step!(
                    s,
                    RStep,
                    RExec,
                    lr,
                    || unreachable!("R chains start at RStart"),
                    sk::resume::step,
                    R
                )
            }
            Rec::SStart {
                t,
                id,
                state,
                actions,
            } => {
                flush_terminal!();
                if !expected.is_empty() || yielded.is_some() {
                    return Err(format!("{who}: a handoff started with work outstanding"));
                }
                let (st, acts) = sk::start(*id);
                if st != *state || acts != *actions {
                    return Err(format!("{who}: recorded start is not `sk::start`"));
                }
                ls = Some(state.clone());
                expected = actions.iter().cloned().map(Act::S).collect();
                out.items.push(Item::SStart {
                    t: *t,
                    id: *id,
                    state: state.clone(),
                    actions: actions.clone(),
                });
            }
            Rec::IStart { t, state, actions } => {
                flush_terminal!();
                if !expected.is_empty() || yielded.is_some() || li.is_some() {
                    return Err(format!("{who}: a cold start began with work outstanding"));
                }
                let (st, acts) = ik::State::cold_start();
                if st != *state || acts != *actions {
                    return Err(format!("{who}: recorded start is not `State::cold_start`"));
                }
                li = Some(state.clone());
                expected = actions.iter().cloned().map(Act::I).collect();
                out.items.push(Item::IStart {
                    t: *t,
                    state: state.clone(),
                    actions: actions.clone(),
                });
            }
            Rec::RStart { t, wait, actions } => {
                flush_terminal!();
                if !expected.is_empty() || yielded.is_some() {
                    return Err(format!("{who}: a resume started with work outstanding"));
                }
                let (w, acts) = sk::resume::start();
                if w != *wait || acts != *actions {
                    return Err(format!("{who}: recorded start is not `resume::start`"));
                }
                lr = Some(*wait);
                expected = actions.iter().cloned().map(Act::R).collect();
                out.items.push(Item::RStart {
                    t: *t,
                    wait: *wait,
                    actions: actions.clone(),
                });
            }
            Rec::Spawned { t, pid } => out.spawns.push((*t, *pid)),
            Rec::Lock { pre, post, ok } => {
                // After a terminal action (`Begun`) it is the consumer's.
                if open.as_ref().is_some_and(|o| terminal(&o.act)) {
                    flush_terminal!();
                }
                // Inside an `AcquireLock` action it is that action's own work.
                if open.is_none() {
                    out.items.push(Item::Lock {
                        pre: *pre,
                        post: *post,
                        ok: *ok,
                    });
                }
            }
            Rec::Bind { pre, post, ok } => {
                if open.as_ref().is_some_and(|o| terminal(&o.act)) {
                    flush_terminal!();
                }
                out.items.push(Item::Bind {
                    pre: *pre,
                    post: *post,
                    ok: *ok,
                })
            }
            Rec::Heartbeat {
                pre,
                post,
                ok,
                incumbent,
            } => out.heartbeats.push((*pre, *post, *ok, *incumbent)),
        }
    }
    // A process that stopped mid-action or mid-batch was killed or crashed:
    // a trailing partial action is dropped (the model still has it queued).
    if let Some(o) = open.take()
        && terminal(&o.act)
    {
        push_exec(&mut out.items, o.act, o.pre, None, None);
    }
    Ok(out)
}

fn push_exec(items: &mut Vec<Item>, act: Act, pre: u64, post: Option<u64>, _: Option<()>) {
    items.push(match act {
        Act::I(act) => Item::IExec(Ex {
            act,
            pre,
            post,
            step: None,
        }),
        Act::S(act) => Item::SExec(Ex {
            act,
            pre,
            post,
            step: None,
        }),
        Act::N(act) => Item::NExec(Ex {
            act,
            pre,
            post,
            step: None,
        }),
        Act::R(act) => Item::RExec(Ex {
            act,
            pre,
            post,
            step: None,
        }),
    });
}

/// Check every trace file in `dir`: the batch rules, then refinement. There is
/// no way to skip the refinement for a scenario: a trace the model forbids is a
/// finding to fix in the code or the model.
pub fn check(dir: &Path) -> Result<(), String> {
    check_processes(&read_dir(dir)?)
}

/// [`check`] over records already read.
pub fn check_processes(procs: &[Process]) -> Result<(), String> {
    if procs.is_empty() {
        return Ok(());
    }
    let parsed = procs
        .iter()
        .map(parse)
        .collect::<Result<Vec<_>, String>>()?;
    model::refine::run(parsed)
}
