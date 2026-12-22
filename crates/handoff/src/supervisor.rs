//! Supervisor-side orchestration: spawn the successor, drive the protocol,
//! handle abort/resume.
//!
//! This module is sync. The `handoff-supervisor` reference binary wraps it in
//! tokio for the rest of its orchestration; primitive embedders (guest-agent,
//! beyond-pg) can run `perform_handoff` from a worker thread.

// `FromRawFd` on the socketpair endpoints in `make_socketpair` is `unsafe`
// because the safe wrapper assumes exclusive ownership of the FD; the
// `socketpair(2)` syscall has just produced both FDs and handed us
// ownership, so the invariant holds.
#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};

use crate::crash_here;
use crate::error::{Error, Result};
use crate::fd::pass_listener_fds_on_spawn;
use crate::frame::{FrameAccumulator, read_message, write_frame};
use crate::kernel::supervisor as sk;
use crate::metrics::events;
use crate::process;
use crate::protocol::{
    HandoffId, Message, PROTO_MAX, PROTO_MIN, ProtoVersion, Side, negotiate_version, short_name,
};
use crate::sock;
use crate::state::{Phase, StateJournal};
use crate::util::now_unix_ms;

/// How long the journal-resume probe waits for the incumbent's `Hello`.
const PROBE_HELLO_TIMEOUT: Duration = Duration::from_secs(2);
/// How long `resume_from_journal` waits for an incumbent to answer after a
/// crashed handoff: O waits out a successor's init before it resumes, and a
/// successor that outlives S takes over once it is ready.
const SETTLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long after `Commit` S waits to be able to say how the commit ended: the
/// process that owns the control socket answers `Hello` and, if it is N, O has
/// exited. Measured from the instant S began to send the `Commit`, so it is
/// always the shorter of the two clocks: shorter than O's
/// [`crate::incumbent::COMMIT_TAKEOVER`], which starts when O has read the
/// `Commit`. S has stopped reporting that N owns the socket before O may kill N.
/// When it elapses the outcome is unknown, the journal stays at `Committed`,
/// and the next handoff or restart settles it.
const OWNER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// One attempt of that wait. A connection made before N has bound lands on O's
/// old socket, which O is not accepting on; a short attempt retries onto N's.
const OWNER_PROBE_ATTEMPT: Duration = Duration::from_millis(250);
// S stops before O may act on the same evidence.
const _: () = assert!(
    OWNER_PROBE_TIMEOUT.as_millis() + 2 * OWNER_PROBE_ATTEMPT.as_millis()
        < crate::incumbent::COMMIT_TAKEOVER.as_millis()
);
/// How long a handoff keeps retrying a refused connection to the incumbent.
const CONNECT_RETRY: Duration = Duration::from_secs(2);
const CONNECT_POLL: Duration = Duration::from_millis(20);
/// Pause between attempts while settling.
const SETTLE_POLL: Duration = Duration::from_millis(50);
/// Floor for any phase read timeout. Reads shorter than this are likely a
/// programming error (no time left to even receive one frame).
const MIN_READ_TIMEOUT: Duration = Duration::from_millis(100);
/// Maximum time the supervisor will wait on any one socket read for a
/// frame from a peer before declaring that peer dead. Each successful
/// read — including a `Heartbeat` — resets this clock. The incumbent
/// emits a heartbeat every 2s while blocked in `drain`/`seal`, so this
/// gives a 5× margin against scheduler hiccups before falsely concluding
/// the peer has died.
const LIVENESS_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on the initial `Hello` read after connecting to a peer. The peer
/// writes `Hello` as its first action, so this should be near-instant —
/// generous slack still bounds a stuck-peer scenario.
const HELLO_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Slack the supervisor adds on top of any peer-side deadline before
/// declaring a read timed out.
///
/// The peer's clock for a phase starts when it deserializes our request —
/// `T_s + δ_net`, where `T_s` is the supervisor's send time — and the
/// response it produces still has to traverse `δ_net + δ_serialize` on the
/// way back. Without slack, the supervisor's read deadline (which starts
/// at `T_s`) expires `2·δ_net + δ_serialize` before a peer that ran to its
/// budget can land its reply on the wire. The reply is in flight; the
/// supervisor has already given up.
///
/// 1s is two orders of magnitude above realistic worst-case Unix-socket
/// round-trip plus frame serialization, so this is a conservative bound
/// on the in-flight window — not a knob to tune.
const WIRE_SLACK: Duration = Duration::from_secs(1);

/// The caller's way to build the successor: see [`Supervisor::with_command`].
type CommandBuilder = Box<dyn Fn(&SpawnSpec) -> std::io::Result<Command> + Send + Sync>;

/// One supervised primitive instance.
pub struct Supervisor {
    socket_path: PathBuf,
    /// Listener FDs the successor inherits, keyed by logical name. Stored in
    /// insertion order so FD assignment is stable across spawns.
    listener_fds: Vec<(String, RawFd)>,
    journal_path: Option<PathBuf>,
    build_id: Vec<u8>,
    command: Option<CommandBuilder>,
    /// Serializes `perform_handoff` calls so two threads can't drive
    /// overlapping handoffs against the same incumbent (correctness invariant:
    /// at most one in-flight swap per primitive).
    in_flight: Mutex<()>,
}

#[derive(Debug, Clone)]
pub struct SpawnSpec {
    pub binary: PathBuf,
    pub args: Vec<String>,
    /// Extra env vars to pass to the child (in addition to the handoff envelope).
    pub env: Vec<(String, String)>,
    /// Absolute wall-clock cap on the entire handoff, from
    /// `perform_handoff` start through `Commit` send. Sized to comfortably
    /// exceed the consumer's `Drainable::drain` + `Drainable::seal` p99
    /// under load — the library does not interrupt long-but-progressing
    /// hooks (heartbeats from the incumbent keep the supervisor's
    /// liveness clock fresh), but it will abort once this wall-clock cap
    /// is exceeded regardless of progress.
    ///
    /// The supervisor's reads for `SealComplete` and `Ready` extend up to
    /// `WIRE_SLACK` (1 s) past this cap to pick up replies that were
    /// already on the wire when the deadline elapsed; total wall time can
    /// therefore exceed `deadline` by up to that slack.
    ///
    /// Tuning guidance: set this to `p99(drain) + p99(seal) + 30s`.
    /// Default: 5 minutes.
    pub deadline: Duration,
    /// Wall-clock cap on the `drain` phase specifically. Useful when the
    /// consumer's `drain` has a known upper bound (e.g. drain timeout
    /// configured per-connection) and a tighter cap is wanted than the
    /// overall `deadline`. The supervisor's read for `Drained` extends up
    /// to `WIRE_SLACK` (1 s) past this cap to pick up an in-flight reply.
    /// Default: 60 seconds.
    pub drain_grace: Duration,
}

impl SpawnSpec {
    /// Build a spec for `binary` with the recommended defaults: 5 minute
    /// overall `deadline`, 60 second `drain_grace`, empty `args` and `env`.
    /// Mutate the returned value or build the struct directly when you need
    /// non-default fields. `binary` is required because the library has no
    /// useful fallback — accepting a default of `PathBuf::new()` would just
    /// fail at `Command::spawn` later with a confusing OS error.
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            args: Vec::new(),
            env: Vec::new(),
            deadline: Duration::from_secs(300),
            drain_grace: Duration::from_secs(60),
        }
    }
}

#[derive(Debug)]
pub struct HandoffOutcome {
    pub handoff_id: HandoffId,
    pub committed: bool,
    pub abort_reason: Option<String>,
    /// On a committed handoff, the `Child` for the new primitive (N). The
    /// caller owns it from here — the supervisor relinquishes lifecycle
    /// tracking. `None` on every non-committed outcome (the child was
    /// killed and reaped before this struct was constructed).
    pub child: Option<Child>,
}

/// Kills + reaps the wrapped child on drop unless `disarm()` was called.
/// Ensures we don't leak a spawned successor if `perform_handoff` returns
/// via an early `?` after the spawn. The pid is cached at construction so
/// [`ChildGuard::id`] never panics — it remains readable after the inner
/// `Child` has been taken by `disarm` or the drop path.
struct ChildGuard {
    child: Option<Child>,
    pid: u32,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
        }
    }

    fn id(&self) -> u32 {
        self.pid
    }

    /// Take the child without killing it. Used on the commit path: the new
    /// primitive is now legitimately running and we hand it to the caller.
    fn disarm(mut self) -> Child {
        // `new` always populates `child` and `disarm` consumes `self` by
        // value, so this take cannot observe `None`. Treat as an invariant.
        self.child
            .take()
            .expect("BUG: ChildGuard inner Child missing — constructor invariant violated")
    }

    /// Has the child exited? A non-blocking `waitpid`; an error is read as
    /// "still there", so the commit path never aborts on a failed probe.
    fn has_exited(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }

    /// Kill + reap explicitly so the caller can log the result.
    fn kill_and_reap(mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            tracing::warn!(
                pid = self.pid,
                "killing leaked successor child on guard drop"
            );
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Supervisor {
    /// Fails with [`Error::SocketPathTooLong`] if `socket_path` cannot fit in
    /// `sockaddr_un` — better here, at construction, than as an opaque
    /// `EINVAL` from `connect(2)` in the middle of a handoff.
    pub fn new(socket_path: &Path) -> Result<Self> {
        sock::validate_socket_path(socket_path)?;
        Ok(Self {
            socket_path: socket_path.to_path_buf(),
            listener_fds: Vec::new(),
            journal_path: None,
            build_id: Vec::new(),
            command: None,
            in_flight: Mutex::new(()),
        })
    }

    /// Register an inherited listener. The supervisor must keep the underlying
    /// `TcpListener` alive elsewhere; this just records the raw FD and the
    /// name to advertise via `LISTEN_FDNAMES`. Consuming-builder shape so it
    /// composes with `with_journal` / `with_build_id`:
    ///
    /// ```ignore
    /// let sup = Supervisor::new(path)?
    ///     .with_listener("http", fd)
    ///     .with_journal(journal_path);
    /// ```
    pub fn with_listener(mut self, name: impl Into<String>, fd: RawFd) -> Self {
        self.listener_fds.push((name.into(), fd));
        self
    }

    pub fn with_journal(mut self, path: PathBuf) -> Self {
        self.journal_path = Some(path);
        self
    }

    pub fn with_build_id(mut self, build_id: Vec<u8>) -> Self {
        self.build_id = build_id;
        self
    }

    /// Build the successor's [`Command`] yourself: for a child that needs a
    /// cleared environment, its own `pre_exec` (a cgroup, an inherited
    /// descriptor) or piped output. Called once per [`Self::perform_handoff`].
    ///
    /// The builder owns the program, arguments, environment and stdio; the
    /// spec's `binary`, `args` and `env` are only what it is shown. The handoff
    /// then adds its own variables (`HANDOFF_*`, `LISTEN_*`) and, in a
    /// `pre_exec` that runs after any the builder registered, places the
    /// listeners and the control socket at descriptors `3..=3 + listeners`,
    /// replacing what is there. The builder's own inherited descriptors must be
    /// above that range.
    ///
    /// The [`HandoffOutcome::child`] of a committed handoff is this command's,
    /// pipes included.
    pub fn with_command(
        mut self,
        build: impl Fn(&SpawnSpec) -> std::io::Result<Command> + Send + Sync + 'static,
    ) -> Self {
        self.command = Some(Box::new(build));
        self
    }

    /// Drive one handoff: the kernel ([`sk`]) decides every step and this
    /// function executes the actions it returns (sockets, the child process,
    /// the journal file and the clocks are the shell's).
    pub fn perform_handoff(&self, spec: SpawnSpec) -> Result<HandoffOutcome> {
        let _in_flight = self
            .in_flight
            .try_lock()
            .map_err(|_| Error::HandoffInProgress)?;

        // A handoff that did not end clean (a restart, an earlier handoff that
        // returned with its commit unresolved or an error) leaves its journal.
        // Nothing starts over it: a parked incumbent could still act on the
        // handoff that has ended, and a successor that was never reaped could
        // take the flock this one releases. Settle it first.
        if let Some(path) = &self.journal_path
            && matches!(StateJournal::read(path), Ok(Some(_)))
        {
            self.resume_from_journal()?;
        }

        let handoff_id = HandoffId::new();
        let started_instant = Instant::now();
        let total_deadline_at = started_instant + spec.deadline;
        let mut run = Run {
            sup: self,
            spec,
            handoff_id,
            started_instant,
            started_unix_ms: now_unix_ms(),
            total_deadline_at,
            o: None,
            o_pid: 0,
            o_start: None,
            commit_at: None,
            owner_probes: 0,
            n: None,
            guard: None,
            child: None,
            successor_pid: 0,
            successor_start: None,
            reading: sk::Peer::O,
            read_deadline: started_instant,
            seal_wait: false,
            last_err: None,
        };
        run.drive()
    }

    /// Read any persisted in-flight handoff state and clear it. Call once
    /// before the first `perform_handoff` after a supervisor restart.
    ///
    /// The current incumbent auto-recovers from disconnect (sealed → re-acquire
    /// flock + resume; drained → resume), so the supervisor's restart-time
    /// responsibility is bounded: confirm the incumbent is reachable and
    /// clear the journal. Returns the persisted state (for logging) or `None`
    /// if no journal exists.
    pub fn resume_from_journal(&self) -> Result<Option<StateJournal>> {
        let (mut wait, actions) = sk::resume::start();
        #[cfg(feature = "trace")]
        crate::trace::emit(crate::trace::Rec::RStart {
            t: crate::trace::now_ns(),
            wait,
            actions: actions.clone(),
        });
        let mut pending: VecDeque<sk::resume::Action> = actions.into();
        let mut journal: Option<StateJournal> = None;
        let mut last_err: Option<Error> = None;
        let mut probes = 0u32;
        let mut settle_deadline: Option<Instant> = None;
        loop {
            let action = pending
                .pop_front()
                .expect("BUG: resume kernel batch ended without a result-yielding action");
            #[cfg(feature = "trace")]
            crate::trace::begin(crate::trace::Act::R(action));
            let event = match action {
                sk::resume::Action::ReadJournal => match self.journal_path.as_deref() {
                    None => sk::resume::Event::Journal(None),
                    Some(path) => match StateJournal::read(path) {
                        Ok(Some(j)) => {
                            let key = (j.handoff_id, j.phase, j.successor_pid);
                            journal = Some(j);
                            sk::resume::Event::Journal(Some(key))
                        }
                        Ok(None) => sk::resume::Event::Journal(None),
                        Err(e) => {
                            last_err = Some(e);
                            sk::resume::Event::JournalReadFailed
                        }
                    },
                },
                sk::resume::Action::ProbeIncumbent => {
                    if let Some(j) = journal.as_ref()
                        && probes == 0
                    {
                        tracing::warn!(
                            handoff_id = %j.handoff_id,
                            phase = ?j.phase,
                            "found prior handoff state on disk; settling it before clearing"
                        );
                    }
                    // `ProbeIncumbent` follows a journal that was read. The
                    // bound is the resume's, not each probe's: the kernel
                    // probes again over an answer it is not satisfied by.
                    if probes > 0 {
                        std::thread::sleep(SETTLE_POLL);
                    }
                    probes += 1;
                    let o = journal
                        .as_ref()
                        .map_or((0, None), |j| (j.incumbent_pid, j.incumbent_start));
                    let deadline = *settle_deadline.get_or_insert(Instant::now() + SETTLE_TIMEOUT);
                    self.settle_incumbent(o, deadline)
                        .unwrap_or(sk::resume::Event::ProbeTimedOut)
                }
                sk::resume::Action::ReapSuccessor => {
                    match journal.as_ref().map_or(Ok(()), |j| self.reap_successor(j)) {
                        Ok(()) => sk::resume::Event::Reaped,
                        Err(e) => {
                            last_err = Some(e);
                            sk::resume::Event::ReapFailed
                        }
                    }
                }
                sk::resume::Action::DeleteJournal => {
                    let path = self
                        .journal_path
                        .as_deref()
                        .expect("BUG: a journal was read without a journal path");
                    match StateJournal::delete(path) {
                        Ok(()) => sk::resume::Event::DeleteOk,
                        Err(e) => {
                            last_err = Some(e);
                            sk::resume::Event::DeleteFailed
                        }
                    }
                }
                sk::resume::Action::ReturnTimedOut => {
                    return Err(Error::Timeout(
                        "incumbent to settle after the prior handoff",
                    ));
                }
                sk::resume::Action::ReturnJournal => return Ok(journal),
                sk::resume::Action::ReturnNone => return Ok(None),
                sk::resume::Action::ReturnErr => {
                    return Err(last_err
                        .take()
                        .expect("BUG: resume kernel returned Err without an error"));
                }
            };
            #[cfg(feature = "trace")]
            crate::trace::end(true);
            #[cfg(feature = "trace")]
            let (next, actions) =
                crate::trace::stepped(wait, event, sk::resume::step, crate::trace::Rec::R);
            #[cfg(not(feature = "trace"))]
            let (next, actions) = sk::resume::step(wait, event);
            wait = next;
            pending = actions.into();
        }
    }

    /// Connect to the control socket. A refusal (or a missing path) is retried
    /// for [`CONNECT_RETRY`]: a successor that committed binds the socket just
    /// after the prior incumbent exits, so a handoff that starts right after
    /// one (or after a supervisor restart) can find nobody listening for a
    /// moment. Any other error, and a refusal that outlasts the window, fail.
    fn connect_incumbent(&self) -> Result<UnixStream> {
        let deadline = Instant::now() + CONNECT_RETRY;
        loop {
            match UnixStream::connect(&self.socket_path) {
                Ok(stream) => return Ok(stream),
                Err(e)
                    if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound)
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(CONNECT_POLL);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Wait until an incumbent answers on the control socket, until `deadline`
    /// (`None` if none does).
    ///
    /// Each attempt connects, reads the `Hello` and drops the connection, so
    /// whoever answered observes EOF and an incumbent that lost its supervisor
    /// runs its own recovery. An incumbent that is recovering is not accepting
    /// (it is waiting for the flock or still initializing), so a refusal or a
    /// silent connection is retried: the incumbent that answers is the one that
    /// holds the flock.
    ///
    /// `o` is the incumbent the journaled handoff left (pid and, where the
    /// platform can read one, start id): the answer says whether it is that one
    /// and whether it had exited when it answered. What that means is the
    /// kernel's: an answer from another process while it still runs is not a
    /// settled handoff (it may be parked in its takeover or recovery wait, and
    /// the next handoff would run over it), and the kernel asks again. Without a
    /// start id the pid alone decides: a reused pid makes the wait run to the
    /// deadline and fail, which is the safe side.
    fn settle_incumbent(
        &self,
        o: (u32, Option<u64>),
        deadline: Instant,
    ) -> Option<sk::resume::Event> {
        loop {
            // The bound first: answers the kernel is not satisfied by keep
            // coming while the journaled incumbent still runs.
            if Instant::now() >= deadline {
                tracing::warn!("the prior handoff did not settle in time");
                return None;
            }
            let incumbent_gone = !process::is_running(o.0, o.1);
            if let Some(pid) = self.incumbent_hello(PROBE_HELLO_TIMEOUT) {
                return Some(sk::resume::Event::Probed {
                    pid,
                    from_incumbent: pid == o.0,
                    incumbent_gone,
                });
            }
            std::thread::sleep(SETTLE_POLL);
        }
    }

    /// One attempt to read the incumbent's `Hello` off the control socket:
    /// connect, read for at most `attempt`, drop the connection. The pid it
    /// announces, or `None` (nobody listening, or nobody accepting yet).
    fn incumbent_hello(&self, attempt: Duration) -> Option<u32> {
        match UnixStream::connect(&self.socket_path) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(attempt.max(Duration::from_millis(1))));
                match read_message(&mut stream) {
                    Ok((
                        _,
                        Message::Hello {
                            role: Side::Incumbent,
                            pid,
                            ..
                        },
                    )) => return Some(pid),
                    Ok(_) => {}
                    Err(e) => tracing::debug!(error = %e, "no Hello from the incumbent yet"),
                }
            }
            Err(e) => tracing::debug!(error = %e, "incumbent not reachable yet"),
        }
        None
    }

    /// After a `Commit`: wait for a process to answer as the incumbent and
    /// report which one it is, by the pid in its `Hello`, and whether O had
    /// exited when it answered (`o` is O's pid and start id, `n_pid` N's). The
    /// bound is measured from `commit_at`, the instant S began to send the
    /// `Commit`. What the answer means is the kernel's: an answer from N while
    /// O still runs is not a resolved commit, and the kernel asks again.
    fn probe_owner(&self, o: (u32, Option<u64>), n_pid: u32, commit_at: Instant) -> sk::Event {
        let deadline = commit_at + OWNER_PROBE_TIMEOUT;
        loop {
            // The bound first: answers the kernel is not satisfied by keep
            // coming (N beside a running O), and no answer may be reported
            // after it (see `OWNER_PROBE_TIMEOUT`).
            if Instant::now() >= deadline {
                tracing::warn!("the commit did not resolve in time");
                return sk::Event::OwnerTimeout;
            }
            // O's state is read before the answer: "O was gone, then N
            // answered" is the order that makes N the sole incumbent.
            let o_gone = !process::is_running(o.0, o.1);
            let left = deadline.saturating_duration_since(Instant::now());
            if let Some(pid) = self.incumbent_hello(OWNER_PROBE_ATTEMPT.min(left)) {
                return if pid == o.0 {
                    sk::Event::Owner {
                        peer: sk::Peer::O,
                        o_gone,
                    }
                } else if pid == n_pid {
                    sk::Event::Owner {
                        peer: sk::Peer::N,
                        o_gone,
                    }
                } else {
                    sk::Event::OwnerForeign { o_gone }
                };
            }
            std::thread::sleep(CONNECT_POLL);
        }
    }

    /// Kill the successor a crashed supervisor left behind, so it cannot take
    /// the flock the next handoff's incumbent releases, and wait until it is
    /// gone. Called only once an incumbent other than the successor answered,
    /// so the successor holds nothing and cannot become the incumbent.
    ///
    /// The journaled `(pid, start id)` must still name a live process, so a pid
    /// that has since been reused is never signalled. Where the identity cannot
    /// be established (a platform that cannot read a start id, or a 0.1.x
    /// journal) and the pid is alive, nothing is killed and this fails with
    /// [`Error::OrphanedSuccessor`]: the journal is kept and the orphan named,
    /// instead of silently leaving it to take the next handoff's flock.
    fn reap_successor(&self, j: &StateJournal) -> Result<()> {
        let Some(pid) = j.successor_pid else {
            return Ok(());
        };
        if pid == std::process::id() {
            return Ok(());
        }
        let Some(start) = j.successor_start.filter(|_| process::START_ID_SUPPORTED) else {
            return if process::pid_alive(pid) {
                tracing::error!(
                    pid,
                    "successor of a crashed handoff is alive and cannot be identified"
                );
                Err(Error::OrphanedSuccessor { pid })
            } else {
                Ok(())
            };
        };
        if process::start_id(pid) != Some(start) {
            return Ok(()); // gone, or the pid belongs to someone else now
        }
        tracing::warn!(pid, "killing the successor of a crashed handoff");
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while process::start_id(pid) == Some(start) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    /// Run the Hello/HelloAck exchange where we are the supervisor: receive
    /// the peer's Hello, send a HelloAck with our chosen version. If
    /// `expected_pid` is set, the peer's announced pid must match.
    fn exchange_hello_as_supervisor(
        &self,
        stream: &mut UnixStream,
        acc: &mut FrameAccumulator,
        handoff_id: HandoffId,
        expected_role: Side,
        expected_pid: Option<u32>,
    ) -> Result<(ProtoVersion, u32)> {
        // Bound the initial Hello so a peer that accepted the connection but
        // hangs before writing can't block `perform_handoff` indefinitely.
        // Cleared after the read regardless of outcome.
        arm_recv_timeout(stream, HELLO_READ_TIMEOUT)?;
        let read_result = acc.poll_read(stream);
        let _ = stream.set_read_timeout(None);
        let (_v, peer_hello) = match read_result {
            Ok(Some(x)) => x,
            Ok(None) => return Err(Error::Timeout("peer Hello")),
            Err(e) => return Err(e),
        };
        let (their_role, their_pid, their_min, their_max) = match peer_hello {
            Message::Hello {
                role,
                pid,
                proto_min,
                proto_max,
                ..
            } => (role, pid, proto_min, proto_max),
            other => return Err(Error::UnexpectedMessage(short_name(&other))),
        };
        if their_role != expected_role {
            return Err(Error::Protocol(format!(
                "peer announced role {:?}, expected {:?}",
                their_role, expected_role
            )));
        }
        if let Some(expected) = expected_pid
            && their_pid != expected
        {
            return Err(Error::PidMismatch {
                expected,
                announced: their_pid,
            });
        }
        let chosen = negotiate_version(PROTO_MIN, PROTO_MAX, their_min, their_max)?;
        write_frame(
            stream,
            chosen,
            &Message::HelloAck {
                proto_version_chosen: chosen,
                handoff_id,
            },
        )?;
        Ok((chosen, their_pid))
    }

    fn spawn_successor(&self, spec: &SpawnSpec, n_sock_fd: RawFd) -> Result<Child> {
        let sock_target_fd = 3 + self.listener_fds.len() as RawFd;

        let mut cmd = match &self.command {
            Some(build) => build(spec)?,
            None => {
                let mut cmd = Command::new(&spec.binary);
                cmd.args(&spec.args);
                for (k, v) in &spec.env {
                    cmd.env(k, v);
                }
                cmd.stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                cmd
            }
        };
        cmd.env("HANDOFF_ROLE", "successor");
        cmd.env("HANDOFF_SOCK_FD", sock_target_fd.to_string());

        // LISTEN_FDS env + FD-shuffle dance. Control socket lands at FD
        // `3 + listener_count` so the successor reads HANDOFF_SOCK_FD from
        // its env and finds it there.
        pass_listener_fds_on_spawn(&mut cmd, &self.listener_fds, Some(n_sock_fd));

        let child = cmd.spawn()?;
        Ok(child)
    }

    fn journal_set(
        &self,
        handoff_id: HandoffId,
        phase: Phase,
        incumbent: (u32, Option<u64>),
        successor: (u32, Option<u64>),
        started_at_unix_ms: u64,
        deadline: Duration,
    ) -> Result<()> {
        if let Some(path) = &self.journal_path {
            StateJournal {
                handoff_id,
                phase,
                incumbent_pid: incumbent.0,
                successor_pid: Some(successor.0),
                started_at_unix_ms,
                successor_start: successor.1,
                incumbent_start: incumbent.1,
                deadline_ms: Some(deadline.as_millis() as u64),
            }
            .write_atomic(path)?;
        }
        Ok(())
    }

    fn journal_clear(&self) -> Result<()> {
        match &self.journal_path {
            Some(path) => StateJournal::delete(path),
            None => Ok(()),
        }
    }

    fn journal_clear_best_effort(&self) {
        if let Err(e) = self.journal_clear() {
            tracing::warn!(
                error = %e,
                "failed to clear handoff journal; the next handoff or supervisor start settles it"
            );
        }
    }
}

/// One established control connection.
struct Link {
    stream: UnixStream,
    acc: FrameAccumulator,
    chosen: ProtoVersion,
}

/// The shell of one `perform_handoff`: everything the kernel does not decide.
struct Run<'a> {
    sup: &'a Supervisor,
    spec: SpawnSpec,
    handoff_id: HandoffId,
    started_instant: Instant,
    started_unix_ms: u64,
    total_deadline_at: Instant,
    o: Option<Link>,
    /// The pid O announced in its `Hello`.
    o_pid: u32,
    /// O's start id, read when it connected, so that "O is gone" is not
    /// fooled by a reused pid.
    o_start: Option<u64>,
    /// When S began to send the `Commit`: the origin of the probe's bound.
    commit_at: Option<Instant>,
    /// `ProbeOwner` actions run so far.
    owner_probes: u32,
    n: Option<Link>,
    /// N, until the kernel kills or disarms it. Its `Drop` only matters on a
    /// panic: every normal path ends in `KillChild` or `DisarmChild`.
    guard: Option<ChildGuard>,
    /// N after `DisarmChild`.
    child: Option<Child>,
    successor_pid: u32,
    /// `successor_pid`'s start id, recorded in the journal.
    successor_start: Option<u64>,
    /// The peer and absolute deadline of the read in progress.
    reading: sk::Peer,
    read_deadline: Instant,
    /// The read in progress is the seal wait (its timeout reports which bound fired).
    seal_wait: bool,
    /// The error behind the last `StepFailed` / `SendFailed` / `JournalFailed`
    /// / `ReadFailed`, returned by `Failure::Io`.
    last_err: Option<Error>,
}

impl Run<'_> {
    fn link(&mut self, peer: sk::Peer) -> &mut Link {
        match peer {
            sk::Peer::O => self.o.as_mut(),
            sk::Peer::N => self.n.as_mut(),
        }
        .expect("BUG: kernel addressed a peer that has no connection")
    }

    fn step_failed(&mut self, e: Error) -> Option<sk::Event> {
        self.last_err = Some(e);
        Some(sk::Event::StepFailed)
    }

    fn connect_o(&mut self) -> Result<Link> {
        let mut stream = self.sup.connect_incumbent()?;
        sock::configure_control_stream(&stream, sock::CONTROL_WRITE_TIMEOUT)?;
        // One accumulator per stream, held for the whole handoff: it carries
        // partial frames across the per-phase receive timeouts that are armed
        // and disarmed below, so a reply split by a timeout boundary resumes
        // instead of desynchronizing the stream.
        let mut acc = FrameAccumulator::new();
        let (chosen, o_pid) = self.sup.exchange_hello_as_supervisor(
            &mut stream,
            &mut acc,
            self.handoff_id,
            Side::Incumbent,
            None,
        )?;
        self.o_pid = o_pid;
        self.o_start = process::start_id(o_pid);
        Ok(Link {
            stream,
            acc,
            chosen,
        })
    }

    /// Socketpair for N's control channel, then spawn N. We keep `s_end`;
    /// `n_end` becomes the child's `HANDOFF_SOCK_FD`.
    fn spawn_n(&mut self) -> Result<()> {
        let (s_end, n_end) = make_socketpair()?;
        let child = self.sup.spawn_successor(&self.spec, n_end.as_raw_fd())?;
        let guard = ChildGuard::new(child);
        self.successor_pid = guard.id();
        self.successor_start = process::start_id(self.successor_pid);
        #[cfg(feature = "trace")]
        crate::trace::emit(crate::trace::Rec::Spawned {
            t: crate::trace::now_ns(),
            pid: self.successor_pid,
        });
        self.guard = Some(guard);
        // Drop our parent-side copy of n_end now that the child has its own
        // duplicate. The kernel keeps the socket alive via the child's FD.
        drop(n_end);
        self.n = Some(Link {
            stream: s_end,
            acc: FrameAccumulator::new(),
            chosen: PROTO_MAX,
        });
        Ok(())
    }

    /// Hello/HelloAck with N. Verify the child's announced PID matches the
    /// one we spawned.
    fn hello_n(&mut self) -> Result<ProtoVersion> {
        let pid = self.successor_pid;
        let id = self.handoff_id;
        let link = self.n.as_mut().expect("BUG: HelloN before SpawnN");
        sock::configure_control_stream(&link.stream, sock::CONTROL_WRITE_TIMEOUT)?;
        link.chosen = self
            .sup
            .exchange_hello_as_supervisor(
                &mut link.stream,
                &mut link.acc,
                id,
                Side::Successor,
                Some(pid),
            )?
            .0;
        Ok(link.chosen)
    }

    fn journal(&self, phase: Phase) -> Result<()> {
        self.sup.journal_set(
            self.handoff_id,
            phase,
            (self.o_pid, self.o_start),
            (self.successor_pid, self.successor_start),
            self.started_unix_ms,
            self.spec.deadline,
        )
    }

    fn send(&mut self, peer: sk::Peer, msg: &Message) -> Result<()> {
        let link = self.link(peer);
        write_frame(&link.stream, link.chosen, msg)
    }

    /// The `PrepareHandoff` budget is what remains, not the raw configured
    /// duration: the hello exchange and successor spawn have already burned
    /// wall-clock time off the overall deadline, and we want O's view of the
    /// deadline to track ours. Floored at `MIN_READ_TIMEOUT` so O still has a
    /// usable budget if we cut it very close.
    fn prepare_message(&self) -> Message {
        let deadline_ms = remaining_until(self.total_deadline_at).as_millis() as u64;
        let drain_grace_ms = self.spec.drain_grace.as_millis() as u64;
        tracing::info!(
            target: events::PREPARE,
            handoff_id = %self.handoff_id,
            successor_pid = self.successor_pid,
            drain_grace_ms,
            deadline_ms,
            "prepare handoff"
        );
        Message::PrepareHandoff {
            handoff_id: self.handoff_id,
            successor_pid: self.successor_pid,
            deadline_ms,
            drain_grace_ms,
        }
    }

    /// The wall-clock deadline of the phase that waits for `awaiting`.
    ///
    /// `drain_grace` is the budget we hand O for the entire drain phase: O may
    /// consume up to that long inside `Drainable::drain` before producing a
    /// `Drained` frame. Our read deadline must therefore exceed `drain_grace`
    /// by `WIRE_SLACK` — O's clock for the grace starts when it deserializes
    /// `PrepareHandoff` (T_s + δ_net), and the `Drained` it sends after
    /// running to that limit still has to traverse δ_net + δ_serialize on the
    /// way back. `SealComplete` and `Ready` are bounded by the overall
    /// deadline plus the same slack: `seal()` and N's init run without an
    /// internal deadline, so their replies can land arbitrarily close to the
    /// cap. Per-recv liveness handles peer-dead detection; the slack is
    /// specifically about not aborting a reply that's already on the wire.
    fn start_read(&mut self, peer: sk::Peer, awaiting: sk::Awaiting) {
        self.reading = peer;
        self.seal_wait = awaiting == sk::Awaiting::SealComplete;
        self.read_deadline = match awaiting {
            sk::Awaiting::Drained => {
                Instant::now() + (self.spec.drain_grace + WIRE_SLACK).max(MIN_READ_TIMEOUT)
            }
            sk::Awaiting::SealComplete => self.total_deadline_at + WIRE_SLACK,
            sk::Awaiting::Ready => {
                Instant::now()
                    + (remaining_until(self.total_deadline_at) + WIRE_SLACK).max(MIN_READ_TIMEOUT)
            }
            // The abort may be past the overall deadline already, and the
            // resume hook is the consumer's: it gets a full budget (O keeps
            // the liveness clock fresh with heartbeats while it runs).
            sk::Awaiting::Resumed => Instant::now() + self.spec.deadline + WIRE_SLACK,
        };
    }

    /// Read one frame under the phase deadline. Two-tier timeout: per-recv
    /// capped at `LIVENESS_TIMEOUT` (any frame resets it), wall-clock capped
    /// by `read_deadline`.
    fn read_one(&mut self) -> sk::Event {
        let peer = self.reading;
        let deadline = self.read_deadline;
        let link = self.link(peer);
        loop {
            let now = Instant::now();
            if now >= deadline {
                let _ = link.stream.set_read_timeout(None);
                return sk::Event::Timeout { wall_clock: true };
            }
            let recv_timeout = LIVENESS_TIMEOUT.min(deadline - now).max(MIN_READ_TIMEOUT);
            if let Err(e) = arm_recv_timeout(&link.stream, recv_timeout) {
                let _ = link.stream.set_read_timeout(None);
                let text = e.to_string();
                self.last_err = Some(e);
                return sk::Event::ReadFailed(text);
            }
            match link.acc.poll_read(&mut link.stream) {
                Ok(Some((_, msg))) => {
                    let _ = link.stream.set_read_timeout(None);
                    return sk::Event::Recv(msg);
                }
                // Mid-frame at the timeout: the peer is writing, so the
                // liveness clock has no business firing. The wall-clock
                // deadline above still bounds the wait.
                Ok(None) if link.acc.has_partial() => continue,
                Ok(None) => {
                    let _ = link.stream.set_read_timeout(None);
                    return sk::Event::Timeout { wall_clock: false };
                }
                Err(e) => {
                    let _ = link.stream.set_read_timeout(None);
                    let text = e.to_string();
                    self.last_err = Some(e);
                    return sk::Event::ReadFailed(text);
                }
            }
        }
    }

    fn drive(&mut self) -> Result<HandoffOutcome> {
        let (mut state, actions) = sk::start(self.handoff_id);
        #[cfg(feature = "trace")]
        crate::trace::emit(crate::trace::Rec::SStart {
            t: crate::trace::now_ns(),
            id: self.handoff_id,
            state: state.clone(),
            actions: actions.clone(),
        });
        let mut pending: VecDeque<sk::Action> = actions.into();
        loop {
            let action = pending
                .pop_front()
                .expect("BUG: supervisor kernel batch ended without a result-yielding action");
            #[cfg(feature = "trace")]
            crate::trace::begin(crate::trace::Act::S(action.clone()));
            let event: Option<sk::Event> = match action {
                sk::Action::ConnectO => match self.connect_o() {
                    Ok(link) => {
                        let proto = link.chosen;
                        self.o = Some(link);
                        Some(sk::Event::Done { proto })
                    }
                    Err(e) => self.step_failed(e),
                },
                sk::Action::SpawnN => match self.spawn_n() {
                    Ok(()) => Some(sk::Event::Spawned),
                    Err(e) => self.step_failed(e),
                },
                sk::Action::HelloN => match self.hello_n() {
                    Ok(proto) => Some(sk::Event::Done { proto }),
                    Err(e) => self.step_failed(e),
                },
                sk::Action::Journal(phase) => match self.journal(phase) {
                    Ok(()) => None,
                    Err(e) => {
                        self.last_err = Some(e);
                        Some(sk::Event::JournalFailed)
                    }
                },
                sk::Action::JournalBestEffort(phase) => {
                    if let Err(e) = self.journal(phase) {
                        tracing::warn!(
                            handoff_id = %self.handoff_id, error = %e, ?phase,
                            "journal write failed after the decision was made"
                        );
                    }
                    None
                }
                sk::Action::JournalClear => match self.sup.journal_clear() {
                    Ok(()) => None,
                    Err(e) => {
                        tracing::warn!(
                            handoff_id = %self.handoff_id, error = %e,
                            "failed to clear the journal; not reporting an abort over it"
                        );
                        self.last_err = Some(e);
                        Some(sk::Event::JournalFailed)
                    }
                },
                sk::Action::JournalClearBestEffort => {
                    self.sup.journal_clear_best_effort();
                    None
                }
                sk::Action::SendPrepare => {
                    let msg = self.prepare_message();
                    self.send_event(sk::Peer::O, &msg)
                }
                sk::Action::Send(peer, msg) => {
                    match &msg {
                        Message::SealRequest { .. } => {
                            tracing::info!(target: events::SEAL, handoff_id = %self.handoff_id, "seal request");
                        }
                        Message::ResumeAfterAbort { .. } => {
                            tracing::info!(target: events::RESUME, handoff_id = %self.handoff_id, "sending ResumeAfterAbort to O");
                        }
                        _ => {}
                    }
                    self.send_event(peer, &msg)
                }
                sk::Action::SendBestEffort(peer, msg) => {
                    if let Message::Commit { .. } = msg {
                        self.commit_at = Some(Instant::now());
                        tracing::info!(
                            target: events::COMMIT,
                            handoff_id = %self.handoff_id,
                            total_seconds = self.started_instant.elapsed().as_secs_f64(),
                            "commit"
                        );
                    }
                    if let Err(e) = self.send(peer, &msg) {
                        tracing::warn!(
                            handoff_id = %self.handoff_id,
                            message = short_name(&msg),
                            ?peer,
                            error = %e,
                            "best-effort send failed; the decision stands"
                        );
                    }
                    None
                }
                sk::Action::Read { peer, awaiting } => {
                    self.start_read(peer, awaiting);
                    Some(self.read_one())
                }
                sk::Action::ReadMore => Some(self.read_one()),
                sk::Action::KillChild => {
                    if let Some(guard) = self.guard.take() {
                        guard.kill_and_reap();
                    }
                    None
                }
                sk::Action::CheckChild => {
                    let exited = self.guard.as_mut().is_some_and(ChildGuard::has_exited);
                    Some(if exited {
                        sk::Event::ChildDead
                    } else {
                        sk::Event::ChildAlive
                    })
                }
                sk::Action::CheckPeer(peer) => {
                    let gone = peer_gone(&self.link(peer).stream);
                    Some(if gone {
                        sk::Event::PeerGone
                    } else {
                        sk::Event::PeerAlive
                    })
                }
                sk::Action::ProbeOwner => {
                    // The kernel asks again over an answer it is not satisfied
                    // by: not in a tight loop against the incumbent's accept.
                    if self.owner_probes > 0 {
                        std::thread::sleep(CONNECT_POLL);
                    }
                    self.owner_probes += 1;
                    Some(
                        self.sup.probe_owner(
                            (self.o_pid, self.o_start),
                            self.successor_pid,
                            self.commit_at
                                .expect("BUG: ProbeOwner before the Commit was sent"),
                        ),
                    )
                }
                sk::Action::ReleaseChild => {
                    // N is left to become the incumbent on its own. Reap it
                    // whenever it exits so it never lingers as a zombie of
                    // this long-lived supervisor.
                    if let Some(guard) = self.guard.take() {
                        let mut child = guard.disarm();
                        std::thread::spawn(move || {
                            let _ = child.wait();
                        });
                    }
                    None
                }
                sk::Action::ForgetChild => {
                    // Already exited and reaped by `has_exited`.
                    drop(self.guard.take());
                    None
                }
                sk::Action::DisarmChild => {
                    // Disarmed *before* the Commit write so a dead-O write
                    // failure cannot get the legitimate new incumbent killed.
                    let guard = self.guard.take().expect("BUG: DisarmChild without a child");
                    self.child = Some(guard.disarm());
                    None
                }
                sk::Action::Crash(point) => {
                    crash_here!(point);
                    None
                }
                sk::Action::Return(done) => {
                    debug_assert!(self.guard.is_none(), "kernel returned with N still armed");
                    return match done {
                        sk::Done::Committed => Ok(HandoffOutcome {
                            handoff_id: self.handoff_id,
                            committed: true,
                            abort_reason: None,
                            child: self.child.take(),
                        }),
                        sk::Done::Aborted(reason) => {
                            tracing::warn!(
                                target: events::ABORT,
                                handoff_id = %self.handoff_id, reason, "handoff aborted"
                            );
                            Ok(HandoffOutcome {
                                handoff_id: self.handoff_id,
                                committed: false,
                                abort_reason: Some(reason),
                                child: None,
                            })
                        }
                        sk::Done::ResumeFailed(error) => {
                            tracing::error!(
                                target: events::ABORT,
                                handoff_id = %self.handoff_id, error,
                                "handoff aborted but the incumbent could not resume"
                            );
                            Err(Error::ResumeFailed(error))
                        }
                        sk::Done::Err(f) => Err(match f {
                            sk::Failure::Io => self
                                .last_err
                                .take()
                                .expect("BUG: Failure::Io without an error"),
                            sk::Failure::Unexpected(name) => Error::UnexpectedMessage(name),
                            sk::Failure::Timeout(what) => Error::Timeout(what),
                        }),
                    };
                }
            };
            #[cfg(feature = "trace")]
            crate::trace::end(event.is_some());
            if let Some(event) = event {
                #[cfg(feature = "trace")]
                let (next, actions) =
                    crate::trace::stepped(state, event, sk::step, crate::trace::Rec::S);
                #[cfg(not(feature = "trace"))]
                let (next, actions) = sk::step(state, event);
                state = next;
                pending = actions.into();
            }
        }
    }

    fn send_event(&mut self, peer: sk::Peer, msg: &Message) -> Option<sk::Event> {
        match self.send(peer, msg) {
            Ok(()) => None,
            Err(e) => {
                let text = e.to_string();
                self.last_err = Some(e);
                Some(sk::Event::SendFailed(text))
            }
        }
    }
}

fn make_socketpair() -> Result<(UnixStream, UnixStream)> {
    // Linux and the BSDs create the pair close-on-exec atomically via the
    // SOCK_CLOEXEC flag. macOS doesn't define that flag for socketpair (nix
    // won't even compile the symbol there), so set FD_CLOEXEC with a
    // follow-up fcntl on each end. The non-atomic window on macOS is
    // theoretical: this runs on the rare swap path, not under a fork storm.
    #[cfg(not(target_os = "macos"))]
    let (a, b) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    #[cfg(target_os = "macos")]
    let (a, b) = {
        use std::os::fd::AsFd;
        let pair = socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::empty(),
        )?;
        for fd in [pair.0.as_fd(), pair.1.as_fd()] {
            nix::fcntl::fcntl(
                fd,
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
            )?;
        }
        pair
    };
    // SAFETY: both ends are freshly owned by us, valid, non-blocking unset.
    let s_a = unsafe {
        use std::os::fd::FromRawFd;
        UnixStream::from_raw_fd(a.into_raw_fd())
    };
    let s_b = unsafe {
        use std::os::fd::FromRawFd;
        UnixStream::from_raw_fd(b.into_raw_fd())
    };
    Ok((s_a, s_b))
}

/// Arm the per-recv read timeout on `stream`, tolerating the macOS/BSD quirk
/// where the peer has closed mid-handshake.
///
/// We bound each socket read with `SO_RCVTIMEO` (via `set_read_timeout`) so a
/// silent peer can't wedge the handoff. On Linux this always succeeds. On
/// macOS and the BSDs, `setsockopt` returns `EINVAL` for *any* option once the
/// socket is fully shut down (`SS_CANTRCVMORE | SS_CANTSENDMORE`) — which is
/// exactly what a peer that closed its end leaves behind. That `EINVAL` is not
/// a real error: the peer is gone, so the read can no longer block. We must
/// still perform the read, because a peer that sent a complete frame and then
/// exited leaves that frame buffered (observed: a full `Ready` sitting in the
/// receive buffer behind a shut-down socket) — dropping it would abort a
/// handoff the successor actually completed.
///
/// So on `EINVAL` we confirm the read cannot block (a non-blocking peek shows
/// EOF or buffered data) and return `Ok(())` *without* an armed timeout; the
/// caller's `read_message` then drains any buffered frame and otherwise sees
/// EOF, taking the same path it would on Linux. If the peek shows the socket
/// is still open and empty (a genuine `EINVAL` we can't explain away), we
/// surface the error rather than risk an unbounded blocking read.
fn arm_recv_timeout(stream: &UnixStream, recv_timeout: Duration) -> Result<()> {
    match stream.set_read_timeout(Some(recv_timeout)) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) && !read_would_block(stream) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Has the peer closed its end? A non-blocking peek: EOF or a hard error is
/// gone, anything else (buffered data, nothing yet) is alive.
fn peer_gone(stream: &UnixStream) -> bool {
    let mut byte = [0u8; 1];
    // SAFETY: as in `read_would_block`.
    let ret = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            byte.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    ret == 0
        || (ret < 0
            && !matches!(
                std::io::Error::last_os_error().kind(),
                ErrorKind::WouldBlock | ErrorKind::Interrupted
            ))
}

/// Non-blocking peek: `true` only if a read right now would block (socket open,
/// no buffered data, not at EOF). A closed peer (EOF, returns 0) or buffered
/// bytes (returns > 0) both mean a blocking read makes immediate progress, so
/// we report `false`. Any other peek error also means the read won't block (it
/// will surface that error promptly), so likewise `false`.
fn read_would_block(stream: &UnixStream) -> bool {
    let mut byte = [0u8; 1];
    // SAFETY: `recv` into a valid 1-byte buffer on a borrowed-but-live fd.
    // MSG_PEEK leaves any bytes queued; MSG_DONTWAIT keeps this non-blocking.
    let ret = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            byte.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    ret < 0 && std::io::Error::last_os_error().kind() == ErrorKind::WouldBlock
}

fn remaining_until(deadline: Instant) -> Duration {
    deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(MIN_READ_TIMEOUT)
        .max(MIN_READ_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Capabilities;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// An incumbent that answers every connection with a `Hello` carrying the
    /// pid in `answers`, then drops it.
    fn fake_incumbent(path: &Path, answers: Arc<AtomicU32>) {
        let listener = UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = write_frame(
                    &stream,
                    PROTO_MAX,
                    &Message::Hello {
                        role: Side::Incumbent,
                        pid: answers.load(Ordering::SeqCst),
                        build_id: vec![],
                        proto_min: PROTO_MIN,
                        proto_max: PROTO_MAX,
                        capabilities: Capabilities::default(),
                    },
                );
            }
        });
    }

    /// A process that runs until it is killed, as the incumbent O the commit
    /// left parked.
    fn parked_o() -> (Child, (u32, Option<u64>)) {
        let child = Command::new("sleep").arg("60").spawn().unwrap();
        let id = (child.id(), process::start_id(child.id()));
        (child, id)
    }

    fn supervisor(dir: &Path) -> Supervisor {
        Supervisor::new(&dir.join("c.sock")).unwrap()
    }

    /// The commit is a window of `OWNER_PROBE_TIMEOUT` from when `Commit` was
    /// sent; most of it is already spent.
    fn nearly_over() -> Instant {
        Instant::now() - (OWNER_PROBE_TIMEOUT - Duration::from_millis(600))
    }

    /// The probe reports who answered and whether O had exited by then: N
    /// answering beside a running O says so, and the same answer after O exited
    /// says that (what it means is the kernel's).
    #[test]
    fn the_probe_reports_whether_o_had_exited() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path());
        let answers = Arc::new(AtomicU32::new(4242));
        fake_incumbent(&dir.path().join("c.sock"), answers.clone());
        let (mut o, o_id) = parked_o();
        let n = |o_gone| sk::Event::Owner {
            peer: sk::Peer::N,
            o_gone,
        };

        assert_eq!(sup.probe_owner(o_id, 4242, nearly_over()), n(false));
        o.kill().unwrap();
        o.wait().unwrap();
        assert_eq!(sup.probe_owner(o_id, 4242, nearly_over()), n(true));
        answers.store(777, Ordering::SeqCst);
        assert_eq!(
            sup.probe_owner(o_id, 4242, nearly_over()),
            sk::Event::OwnerForeign { o_gone: true }
        );
    }

    /// A zombie is gone: O exited and its parent has not reaped it yet.
    #[test]
    fn a_zombie_o_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path());
        fake_incumbent(&dir.path().join("c.sock"), Arc::new(AtomicU32::new(4242)));
        let (mut o, o_id) = parked_o();
        o.kill().unwrap();
        // Not waited for: a zombie until `o` is dropped.
        let deadline = Instant::now() + Duration::from_secs(5);
        while process::is_running(o_id.0, o_id.1) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!process::is_running(o_id.0, o_id.1));
        assert!(process::pid_alive(o_id.0), "still a zombie, not reaped");
        assert_eq!(
            sup.probe_owner(o_id, 4242, nearly_over()),
            sk::Event::Owner {
                peer: sk::Peer::N,
                o_gone: true
            }
        );
        o.wait().unwrap();
    }

    /// O answering is reported as O's, whether or not it is running.
    #[test]
    fn o_answering_is_reported_as_o() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path());
        let (mut o, o_id) = parked_o();
        fake_incumbent(&dir.path().join("c.sock"), Arc::new(AtomicU32::new(o_id.0)));
        assert_eq!(
            sup.probe_owner(o_id, 4242, nearly_over()),
            sk::Event::Owner {
                peer: sk::Peer::O,
                o_gone: false
            }
        );
        o.kill().unwrap();
        o.wait().unwrap();
    }

    /// Nobody answering by the bound is a timeout, measured from `commit_at`.
    #[test]
    fn nobody_answering_by_the_bound_is_a_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path());
        let (mut o, o_id) = parked_o();
        let started = Instant::now();
        assert_eq!(
            sup.probe_owner(o_id, 4242, nearly_over()),
            sk::Event::OwnerTimeout
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        o.kill().unwrap();
        o.wait().unwrap();
    }

    /// The settle's answer carries whether the journaled incumbent is the one
    /// that answered and whether it has exited; it is returned at once, for the
    /// kernel to judge, and the bound is the caller's.
    #[test]
    fn the_settle_reports_the_journaled_incumbent() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path());
        let answers = Arc::new(AtomicU32::new(4242));
        fake_incumbent(&dir.path().join("c.sock"), answers.clone());
        let (mut o, o_id) = parked_o();
        let soon = || Instant::now() + Duration::from_secs(5);
        let probed = |pid, from_incumbent, incumbent_gone| {
            Some(sk::resume::Event::Probed {
                pid,
                from_incumbent,
                incumbent_gone,
            })
        };
        assert_eq!(
            sup.settle_incumbent(o_id, soon()),
            probed(4242, false, false)
        );
        answers.store(o_id.0, Ordering::SeqCst);
        assert_eq!(
            sup.settle_incumbent(o_id, soon()),
            probed(o_id.0, true, false)
        );
        o.kill().unwrap();
        o.wait().unwrap();
        answers.store(4242, Ordering::SeqCst);
        assert_eq!(
            sup.settle_incumbent(o_id, soon()),
            probed(4242, false, true)
        );
        // No answer by the deadline.
        let quiet = tempfile::tempdir().unwrap();
        let sup = supervisor(quiet.path());
        assert_eq!(
            sup.settle_incumbent(o_id, Instant::now() + Duration::from_millis(200)),
            None
        );
    }

    /// A handoff over a journal settles it first, whatever phase it names (the
    /// journal here names an incumbent that is gone and a successor that never
    /// existed, and the incumbent that answers is neither): it is gone after,
    /// though the handoff itself fails at the spawn (no such binary).
    #[test]
    fn perform_handoff_settles_a_journal_it_finds() {
        for phase in [Phase::Committed, Phase::AwaitingReady, Phase::Negotiating] {
            let dir = tempfile::tempdir().unwrap();
            let journal = dir.path().join("state.bin");
            let sup = supervisor(dir.path()).with_journal(journal.clone());
            fake_incumbent(&dir.path().join("c.sock"), Arc::new(AtomicU32::new(31337)));
            StateJournal {
                handoff_id: HandoffId::new(),
                phase,
                incumbent_pid: u32::MAX - 1,
                successor_pid: Some(u32::MAX - 2),
                started_at_unix_ms: 0,
                successor_start: None,
                incumbent_start: None,
                deadline_ms: None,
            }
            .write_atomic(&journal)
            .unwrap();
            let err = sup
                .perform_handoff(SpawnSpec::new(dir.path().join("no-such-binary")))
                .unwrap_err();
            assert!(!matches!(err, Error::Timeout(_)), "{phase:?}: {err}");
            let after = StateJournal::read(&journal).unwrap();
            assert!(after.is_none(), "{phase:?}: not settled: {after:?}");
        }
    }
}
