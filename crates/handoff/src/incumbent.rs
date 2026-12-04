//! Incumbent-side control socket server.
//!
//! Binds a Unix-domain socket at the configured path and accepts one
//! supervisor connection at a time. For each connection, runs the handoff
//! state machine against the supplied [`Drainable`] implementation.
//!
//! `Incumbent::serve` blocks the calling thread; spawn it via
//! `std::thread::Builder` from the consumer's startup sequence.
//!
//! After a successful handoff commits, `serve` returns `Ok(())` and the
//! consumer should exit the process. Other terminal conditions (errors,
//! aborted handoffs that resumed) cause `serve` to keep accepting.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::crash_here;
use crate::drainable::Drainable;
use crate::error::{Error, Result};
use crate::frame::{FrameAccumulator, write_frame};
use crate::kernel::incumbent as ik;
use crate::lock::DataDirLock;
use crate::metrics::events;
use crate::protocol::{
    Capabilities, Message, PROTO_MAX, PROTO_MIN, ProtoVersion, Side, negotiate_version, short_name,
};
use crate::sock;
use crate::util::now_unix_ms;

/// How often the recovery wait polls for the data-dir flock (and for a
/// successor that has taken over the control socket).
const RECOVER_POLL: Duration = Duration::from_millis(25);

/// Cadence of heartbeats emitted while the incumbent is blocked in a
/// long-running consumer hook (`drain` or `seal`). With the supervisor's
/// `LIVENESS_TIMEOUT` set to 10s, 2s gives us a 5× safety margin against
/// scheduler hiccups before the supervisor would declare the peer dead.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);

/// Bound on the `HelloAck` read after a peer connects to the control
/// socket. A well-behaved supervisor writes `HelloAck` immediately after
/// reading our `Hello`, so this should be near-instant — generous slack
/// still bounds the case where a peer connects, stalls, and would
/// otherwise pin the single-session serve loop indefinitely.
const HELLO_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// First backoff after an accept failure caused by resource exhaustion, and
/// the ceiling it doubles up to. Exhaustion (`EMFILE`, `ENFILE`, `ENOBUFS`,
/// `ENOMEM`) does not clear instantly and the pending connection stays in the
/// backlog, so retrying immediately would spin a core at full tilt while the
/// condition persists. Backing off costs a little latency on the (rare)
/// handoff connection and leaves the CPU available to whatever has to release
/// the descriptors.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

pub struct Incumbent {
    listener: UnixListener,
    lock: Option<DataDirLock>,
    data_dir: PathBuf,
    build_id: Vec<u8>,
    /// Where the control socket is published, and which file is ours. A
    /// successor that takes over replaces the file, so a different identity at
    /// the path means someone else is the incumbent.
    socket_path: PathBuf,
    socket_id: Option<FileId>,
}

/// `(device, inode)` of a file: enough to tell whether a path still names the
/// file we created.
type FileId = (u64, u64);

fn file_id(path: &Path) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

/// Run `work` on the current thread while a background thread emits
/// `Heartbeat` frames on `stream` every [`HEARTBEAT_INTERVAL`]. The
/// heartbeats let a long-running but progressing consumer hook (`drain`,
/// `seal`) complete without tripping the supervisor's per-recv liveness
/// timeout.
///
/// Concurrency contract: while `work` is executing on the main thread,
/// only the heartbeat thread writes to `stream`; the main thread is busy
/// inside the consumer's code and never reads or writes the socket. On
/// return (or panic) the heartbeat thread is signaled to stop and joined
/// before the helper returns control, so the main thread is the sole
/// writer again by the time it sends `Drained`/`SealComplete`.
///
/// A failure to clone the stream for the heartbeat thread is non-fatal:
/// we log a warning and run `work` without heartbeats. The supervisor's
/// liveness timeout would then bound the operation in wall-clock terms.
fn run_with_heartbeats<F, T>(stream: &UnixStream, chosen: ProtoVersion, work: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    let writer = match stream.try_clone() {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "could not clone control stream for heartbeats; running without"
            );
            return work();
        }
    };
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let hb_thread = thread::spawn(move || {
        // `recv_timeout` returns Err on timeout — that's our "no stop
        // signal yet, send another heartbeat" trigger. `Ok(())` means
        // the main thread asked us to stop; any other Err means the
        // sender dropped (also a stop signal).
        while stop_rx.recv_timeout(HEARTBEAT_INTERVAL).is_err() {
            let msg = Message::Heartbeat {
                ts_ms: now_unix_ms(),
            };
            #[cfg(feature = "trace")]
            let pre = crate::trace::now_ns();
            let sent = write_frame(&writer, chosen, &msg);
            #[cfg(feature = "trace")]
            crate::trace::emit(crate::trace::Rec::Heartbeat {
                pre,
                post: crate::trace::now_ns(),
                ok: sent.is_ok(),
                incumbent: true,
            });
            if sent.is_err() {
                // Supervisor gone or socket broken — no point continuing.
                return;
            }
        }
    });

    // RAII guard: signal + join the heartbeat thread on every exit path,
    // including a panic inside `work`. After this drops, the heartbeat
    // thread has fully exited and the main thread is the sole writer.
    struct StopGuard {
        stop_tx: Option<mpsc::Sender<()>>,
        thread: Option<thread::JoinHandle<()>>,
    }
    impl Drop for StopGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.stop_tx.take() {
                let _ = tx.send(());
            }
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
        }
    }
    let _guard = StopGuard {
        stop_tx: Some(stop_tx),
        thread: Some(hb_thread),
    };

    work()
}

/// Bind the control socket, taking over the path from any prior binding.
/// Shared by `Incumbent::bind_cold_start` (no prior incumbent to displace)
/// and `Incumbent::bind_after_ready` (called from a successor immediately
/// after `Ready`). The
/// preconditions are caller-enforced; this routine assumes displacing
/// whatever holds the path is safe at the call site.
fn bind_replacing(socket_path: &Path, lock: DataDirLock) -> Result<Incumbent> {
    #[cfg(feature = "trace")]
    let pre = crate::trace::now_ns();
    let bound = bind_replacing_untraced(socket_path, lock);
    #[cfg(feature = "trace")]
    crate::trace::emit(crate::trace::Rec::Bind {
        pre,
        post: crate::trace::now_ns(),
        ok: bound.is_ok(),
    });
    bound
}

fn bind_replacing_untraced(socket_path: &Path, lock: DataDirLock) -> Result<Incumbent> {
    // Bind onto a staging name and `rename(2)` it into place. This replaces
    // any stale (cold start) or about-to-be-orphaned (after-ready) binding
    // without the window in which the path does not exist, and publishes the
    // socket only once its mode is `0600`. The caller has established that no
    // live peer is serving on this path.
    let listener = sock::bind_socket(socket_path)?;
    let data_dir = lock.data_dir().to_path_buf();
    Ok(Incumbent {
        listener,
        lock: Some(lock),
        data_dir,
        build_id: Vec::new(),
        socket_path: socket_path.to_path_buf(),
        socket_id: file_id(socket_path),
    })
}

/// How the accept loop should react to an `accept(2)` failure.
enum AcceptFailure {
    /// Retry immediately: nothing is wrong with the listener.
    Retry,
    /// Retry after a backoff: the system is out of a resource we need.
    Exhausted,
    /// The listener itself is unusable; end the serve loop.
    Fatal,
}

/// Classify an `accept(2)` error.
///
/// The distinction that matters is between "this *connection* failed" and
/// "this *listener* is broken". Only the latter justifies leaving the loop,
/// and leaving it is expensive: the process keeps serving traffic but no
/// longer answers the control socket, so it can never be handed off again and
/// the only way to deploy a new build is a hard restart — exactly the
/// downtime this crate exists to avoid.
///
/// `ECONNABORTED` is the common benign case (peer went away between the
/// handshake and our `accept`); `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` are
/// transient exhaustion, with the pending connection still queued in the
/// backlog once capacity returns. Everything else — `EBADF`, `EINVAL`,
/// `ENOTSOCK` — means the listener is gone and retrying would spin forever.
fn classify_accept_error(e: &std::io::Error) -> AcceptFailure {
    if e.kind() == ErrorKind::Interrupted {
        return AcceptFailure::Retry;
    }
    match e.raw_os_error() {
        Some(libc::ECONNABORTED) | Some(libc::EPROTO) | Some(libc::EPERM) => AcceptFailure::Retry,
        // `EAGAIN` should not occur on our blocking listener, but if the
        // consumer handed us a non-blocking one it must not become a spin:
        // backing off makes the loop poll instead.
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOBUFS) | Some(libc::ENOMEM)
        | Some(libc::EAGAIN) => AcceptFailure::Exhausted,
        _ => AcceptFailure::Fatal,
    }
}

impl Incumbent {
    /// Bind the control socket for **cold-start** use only.
    ///
    /// "Cold start" means this process has no prior incumbent to displace —
    /// either the very first startup, or a recovery after a crash where the
    /// prior process is already gone. The bind unlinks any stale file at
    /// `socket_path`, which is safe in those scenarios.
    ///
    /// # Do not call from a successor before `Ready`
    ///
    /// A successor process must NOT call this before
    /// [`Successor::announce_ready`] returns — doing so unlinks the prior
    /// incumbent's still-valid path-binding and breaks the supervisor's
    /// abort path. From a successor, prefer
    /// [`Successor::announce_and_bind`], which orders `Ready` and bind in
    /// one call.
    pub fn bind_cold_start(socket_path: &Path, lock: DataDirLock) -> Result<Self> {
        bind_replacing(socket_path, lock)
    }

    /// Successor-side bind, called by [`crate::BegunSuccessor::announce_and_bind`]
    /// immediately after `Ready` has been sent. The supervisor has by then
    /// read `Ready` and is committing `O`. Unlinking the prior incumbent's
    /// path binding is safe: if the supervisor aborts instead, the prior
    /// incumbent republishes its own control socket after it resumes.
    ///
    /// Shares its implementation with [`Self::bind_cold_start`]; the
    /// separate entry point exists so callers see a name that reflects the
    /// preconditions appropriate to their context.
    pub(crate) fn bind_after_ready(socket_path: &Path, lock: DataDirLock) -> Result<Self> {
        bind_replacing(socket_path, lock)
    }

    /// Set the implementation-defined build identifier announced in `Hello`.
    /// Defaults to empty if unset.
    pub fn with_build_id(mut self, build_id: Vec<u8>) -> Self {
        self.build_id = build_id;
        self
    }

    /// Does the control socket path name a file other than the one this
    /// process created? A successor's bind replaces it, so yes means a
    /// successor has taken over. A path that cannot be read counts as ours.
    fn superseded(&self) -> bool {
        match (self.socket_id, file_id(&self.socket_path)) {
            (Some(ours), Some(now)) => ours != now,
            _ => false,
        }
    }

    /// The recovery wait after losing S while sealed (see
    /// [`ik::Action::AcquireLock`]): take the flock when it is free, stop when
    /// a successor owns the control socket.
    ///
    /// A control socket that belongs to a live process is the incumbent's,
    /// whatever the flock says: between handoffs it has released the flock to
    /// seal. Only a control socket nobody listens on (its owner died) leaves O
    /// the incumbent.
    fn recover_acquire(&mut self) -> std::result::Result<ik::Event, Error> {
        loop {
            // Checked before the acquire: grabbing the flock even for a moment
            // would fail the successor of the next handoff, which acquires it
            // without waiting.
            if self.superseded() && UnixStream::connect(&self.socket_path).is_ok() {
                return Ok(ik::Event::TakenOver);
            }
            match DataDirLock::acquire(&self.data_dir) {
                Ok(lock) => {
                    self.lock = Some(lock);
                    return Ok(ik::Event::AcquireOk);
                }
                Err(Error::LockHeld { .. }) => thread::sleep(RECOVER_POLL),
                Err(e) => return Err(e),
            }
        }
    }

    pub fn serve<D: Drainable + 'static>(mut self, drainable: D) -> Result<()> {
        let mut backoff = ACCEPT_BACKOFF_MIN;
        let mut kernel = ik::State::new();
        loop {
            let (stream, _addr) = match self.listener.accept() {
                Ok(x) => {
                    backoff = ACCEPT_BACKOFF_MIN;
                    x
                }
                Err(e) => match classify_accept_error(&e) {
                    AcceptFailure::Retry => continue,
                    AcceptFailure::Exhausted => {
                        // Descriptor/memory exhaustion: the daemon is still
                        // healthy and serving, and the condition is usually
                        // transient. Returning here would end the serve loop
                        // and leave a live process that can never be handed
                        // off again — the failure mode this backoff exists to
                        // avoid.
                        tracing::warn!(
                            error = %e, backoff_ms = backoff.as_millis() as u64,
                            "accept failed due to resource exhaustion; backing off"
                        );
                        thread::sleep(backoff);
                        backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                    AcceptFailure::Fatal => return Err(e.into()),
                },
            };
            if let Err(e) = self.prepare_session_stream(&stream) {
                tracing::warn!(error = %e, "rejecting control connection");
                continue;
            }
            // Hello/HelloAck is the connection's I/O; whether it worked is the
            // kernel's first event.
            let (session, first, err) = match self.open_session(stream) {
                Ok(s) => {
                    let proto = s.chosen;
                    (Some(s), ik::Event::Connected { proto }, None)
                }
                Err(e) => (None, ik::Event::ConnectFailed, Some(e)),
            };
            match self.drive(&mut kernel, first, session, err, &drainable) {
                Driven::Next => continue,
                Driven::Committed => {
                    tracing::info!("handoff committed; incumbent exiting serve loop");
                    return Ok(());
                }
                Driven::TakenOver => {
                    tracing::info!("a successor owns the control socket; incumbent exiting");
                    return Ok(());
                }
                Driven::LockLost(e) => return Err(e),
                Driven::ResumeFailed(e) => return Err(Error::ResumeFailed(e.to_string())),
            }
        }
    }

    /// Authenticate and configure a freshly accepted control connection.
    ///
    /// The socket's `0600` mode already keeps other users out on any sane
    /// filesystem, but mode bits are advisory here in a way peer credentials
    /// are not: an operator can loosen them, and some deployments put the
    /// socket on a filesystem that ignores them. Since a control connection
    /// can drain and seal the daemon, the uid the kernel latched at
    /// `connect(2)` is checked directly.
    fn prepare_session_stream(&self, stream: &UnixStream) -> Result<()> {
        let uid = sock::peer_uid(stream)?;
        if !sock::peer_uid_is_allowed(uid, &[]) {
            return Err(Error::PeerNotPermitted { peer_uid: uid });
        }
        sock::configure_control_stream(stream, sock::CONTROL_WRITE_TIMEOUT)?;
        Ok(())
    }

    /// Exchange Hello/HelloAck with the supervisor.
    fn open_session(&self, stream: UnixStream) -> Result<Session> {
        // Incumbent identifies itself first.
        let our_hello = Message::Hello {
            role: Side::Incumbent,
            pid: std::process::id(),
            build_id: self.build_id.clone(),
            proto_min: PROTO_MIN,
            proto_max: PROTO_MAX,
            capabilities: Capabilities::default(),
        };
        write_frame(&stream, PROTO_MAX, &our_hello)?;

        // Receive HelloAck. Bound the read so a peer that connected and then
        // stalled without responding can't pin the serve loop. `serve()`
        // accepts one session at a time, so a single stuck peer would
        // otherwise block every legitimate handoff.
        //
        // The accumulator carries any partial frame past the timeout: a peer
        // that sent half a `HelloAck` before the deadline expired is answered
        // by the deadline, not by a desynchronized reader that would misread
        // the remaining bytes as the next frame's length.
        let mut acc = FrameAccumulator::new();
        stream.set_read_timeout(Some(HELLO_READ_TIMEOUT))?;
        let read_result = acc.poll_read(&mut &stream);
        let _ = stream.set_read_timeout(None);
        let (_v, ack) = match read_result {
            Ok(Some(x)) => x,
            Ok(None) => return Err(Error::Timeout("HelloAck")),
            Err(e) => return Err(e),
        };
        let chosen = match ack {
            Message::HelloAck {
                proto_version_chosen,
                ..
            } => negotiate_version(
                PROTO_MIN,
                PROTO_MAX,
                proto_version_chosen,
                proto_version_chosen,
            )?,
            other => return Err(Error::UnexpectedMessage(short_name(&other))),
        };
        Ok(Session {
            stream,
            acc,
            chosen,
        })
    }

    /// Run the incumbent kernel from `first` until `serve` should accept again
    /// or return, executing every action it emits. Owns all I/O; every
    /// decision, including the cleanup resume and the flock re-acquire after a
    /// session error, comes from [`ik::step`].
    fn drive<D: Drainable>(
        &mut self,
        kernel: &mut ik::State,
        first: ik::Event,
        mut session: Option<Session>,
        mut last_err: Option<Error>,
        drainable: &D,
    ) -> Driven {
        let mut pending = step(kernel, first);
        loop {
            let action = pending
                .pop_front()
                .expect("BUG: incumbent kernel batch ended without a result-yielding action");
            #[cfg(feature = "trace")]
            crate::trace::begin(crate::trace::Act::I(action.clone()));
            let event = match action {
                ik::Action::ReadFrame => {
                    let s = session.as_mut().expect("BUG: read without a session");
                    Some(read_event(s, &mut last_err))
                }
                ik::Action::CallDrain { budget_ms } => {
                    let s = session.as_ref().expect("BUG: drain without a session");
                    let id = kernel.session.active;
                    tracing::info!(target: events::PREPARE, handoff_id = ?id, "drain start");
                    // Heartbeats during drain: the consumer's `drain` may
                    // block for many seconds (drain in-flight requests,
                    // fsync, …). A background thread emits Heartbeat frames
                    // so the supervisor's liveness timer stays fresh; without
                    // this, slow-but-progressing drains would trip the
                    // supervisor's per-recv timeout.
                    let deadline = Instant::now() + Duration::from_millis(budget_ms);
                    match run_with_heartbeats(&s.stream, s.chosen, || drainable.drain(deadline)) {
                        Ok(report) => {
                            tracing::info!(
                                target: events::DRAINED,
                                open_conns_remaining = report.open_conns_remaining,
                                "drain done"
                            );
                            Some(ik::Event::DrainOk(report))
                        }
                        Err(e) => {
                            last_err = Some(e);
                            Some(ik::Event::DrainErr)
                        }
                    }
                }
                ik::Action::CallSeal => {
                    let s = session.as_ref().expect("BUG: seal without a session");
                    tracing::info!(target: events::SEAL, handoff_id = ?kernel.session.active, "seal start");
                    // Heartbeats during seal: the consumer's `seal` is
                    // commonly the longest hook in a handoff (flush, fsync,
                    // footer-write per shard). A background thread emits
                    // Heartbeat frames so the supervisor's liveness timer
                    // doesn't trip just because seal is slow — only if O
                    // becomes genuinely unresponsive.
                    match run_with_heartbeats(&s.stream, s.chosen, || drainable.seal()) {
                        Ok(report) => Some(ik::Event::SealOk(report)),
                        Err(e) => {
                            tracing::error!(
                                handoff_id = ?kernel.session.active, error = %e,
                                "seal failed; remaining as incumbent"
                            );
                            let text = format!("{e}");
                            last_err = Some(e);
                            Some(ik::Event::SealErr(text))
                        }
                    }
                }
                ik::Action::CallResume => {
                    // Heartbeats keep S's liveness clock fresh while a slow
                    // resume runs under a live session; with no session (the
                    // recovery path) there is nobody to tell.
                    let resumed = match session.as_ref() {
                        Some(s) => run_with_heartbeats(&s.stream, s.chosen, || {
                            drainable.resume_after_abort()
                        }),
                        None => drainable.resume_after_abort(),
                    };
                    match resumed {
                        Ok(()) => Some(ik::Event::ResumeOk),
                        Err(e) => {
                            tracing::error!(error = %e, "resume_after_abort failed; incumbent exiting");
                            let text = e.to_string();
                            last_err = Some(e);
                            Some(ik::Event::ResumeErr(text))
                        }
                    }
                }
                ik::Action::AcquireLock { retry } => {
                    let acquired = if retry {
                        self.recover_acquire()
                    } else {
                        DataDirLock::acquire(&self.data_dir).map(|lock| {
                            self.lock = Some(lock);
                            ik::Event::AcquireOk
                        })
                    };
                    match acquired {
                        Ok(event) => Some(event),
                        Err(e) => {
                            last_err = Some(e);
                            Some(ik::Event::AcquireErr)
                        }
                    }
                }
                ik::Action::Rebind => match sock::bind_socket(&self.socket_path) {
                    Ok(listener) => {
                        self.listener = listener;
                        self.socket_id = file_id(&self.socket_path);
                        Some(ik::Event::RebindOk)
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "could not republish the control socket");
                        let text = e.to_string();
                        last_err = Some(e);
                        Some(ik::Event::RebindErr(text))
                    }
                },
                ik::Action::ReleaseLock => {
                    // N acquires it next; we keep serving reads until Commit.
                    self.lock.take();
                    tracing::info!(target: events::SEAL_COMPLETE, "flock released");
                    None
                }
                ik::Action::Send(msg) => {
                    let s = session.as_ref().expect("BUG: send without a session");
                    match write_frame(&s.stream, s.chosen, &msg) {
                        Ok(()) => None,
                        Err(e) => {
                            last_err = Some(e);
                            Some(ik::Event::SendFailed)
                        }
                    }
                }
                ik::Action::SendBestEffort(msg) => {
                    if let Some(s) = session.as_ref()
                        && let Err(e) = write_frame(&s.stream, s.chosen, &msg)
                    {
                        tracing::warn!(error = %e, message = short_name(&msg), "best-effort send failed");
                    }
                    None
                }
                ik::Action::SendHeartbeat => {
                    let s = session.as_ref().expect("BUG: heartbeat without a session");
                    let hb = Message::Heartbeat {
                        ts_ms: now_unix_ms(),
                    };
                    match write_frame(&s.stream, s.chosen, &hb) {
                        Ok(()) => None,
                        Err(e) => {
                            last_err = Some(e);
                            Some(ik::Event::SendFailed)
                        }
                    }
                }
                ik::Action::Crash(point) => {
                    crash_here!(point);
                    None
                }
                ik::Action::SessionError(reason) => {
                    match last_err.as_ref() {
                        Some(e) => {
                            tracing::error!(error = %e, %reason, "handoff session ended with error")
                        }
                        None => tracing::error!(%reason, "handoff session ended with error"),
                    }
                    None
                }
                ik::Action::EndSession(outcome) => {
                    if outcome == ik::Outcome::Committed {
                        tracing::info!(target: events::COMMIT, "handoff committed");
                    }
                    None
                }
                ik::Action::CloseStream => {
                    session = None;
                    None
                }
                ik::Action::NextSession => return Driven::Next,
                ik::Action::Exit(ik::ExitKind::Committed) => return Driven::Committed,
                ik::Action::Exit(ik::ExitKind::TakenOver) => return Driven::TakenOver,
                ik::Action::Exit(ik::ExitKind::ResumeFailed) => {
                    let e = last_err
                        .take()
                        .expect("BUG: ResumeFailed without a resume error");
                    return Driven::ResumeFailed(e);
                }
                ik::Action::Exit(ik::ExitKind::LockLost) => {
                    // The terminal condition is the flock re-acquire failure:
                    // surface that to the caller rather than the upstream
                    // session error, since this is what actually prevents
                    // recovery. The session error is already in the log.
                    let e = last_err
                        .take()
                        .expect("BUG: LockLost without an acquire error");
                    tracing::error!(
                        error = %e,
                        "failed to re-acquire flock after session error; incumbent cannot resume"
                    );
                    return Driven::LockLost(e);
                }
            };
            #[cfg(feature = "trace")]
            crate::trace::end(event.is_some());
            if let Some(event) = event {
                pending = step(kernel, event);
            }
        }
    }
}

/// `ik::step`, recorded when tracing is on.
fn step(kernel: &mut ik::State, event: ik::Event) -> VecDeque<ik::Action> {
    let before = std::mem::take(kernel);
    #[cfg(feature = "trace")]
    let (next, actions) = crate::trace::stepped(before, event, ik::step, crate::trace::Rec::I);
    #[cfg(not(feature = "trace"))]
    let (next, actions) = ik::step(before, event);
    *kernel = next;
    actions.into()
}

/// One live supervisor connection.
struct Session {
    stream: UnixStream,
    acc: FrameAccumulator,
    chosen: ProtoVersion,
}

/// What `serve` does after `drive` returns.
enum Driven {
    Next,
    Committed,
    /// A successor took over after the supervisor was lost.
    TakenOver,
    LockLost(Error),
    /// `resume_after_abort` failed: `serve` fails closed.
    ResumeFailed(Error),
}

/// Read one frame. No read timeout is armed, so `poll_read` blocks until a
/// whole frame arrives; `Ok(None)` is unreachable but is treated as "keep
/// waiting" rather than asserted away.
fn read_event(s: &mut Session, last_err: &mut Option<Error>) -> ik::Event {
    loop {
        match s.acc.poll_read(&mut &s.stream) {
            Ok(Some((_v, msg))) => return ik::Event::Frame(msg),
            Ok(None) => continue,
            Err(Error::Io(e))
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                return ik::Event::Eof;
            }
            Err(e) => {
                *last_err = Some(e);
                return ik::Event::ReadFailed;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Error as IoError;

    use super::*;

    #[test]
    fn transient_accept_errors_do_not_end_the_serve_loop() {
        // The failure this guards against: a daemon that is alive and serving
        // traffic but has left its accept loop, so no future handoff can ever
        // reach it.
        for errno in [libc::ECONNABORTED, libc::EPROTO, libc::EPERM, libc::EINTR] {
            assert!(
                matches!(
                    classify_accept_error(&IoError::from_raw_os_error(errno)),
                    AcceptFailure::Retry
                ),
                "errno {errno} should be retried immediately"
            );
        }
        for errno in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::EAGAIN,
        ] {
            assert!(
                matches!(
                    classify_accept_error(&IoError::from_raw_os_error(errno)),
                    AcceptFailure::Exhausted
                ),
                "errno {errno} should back off, not exit and not spin"
            );
        }
        for errno in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK, libc::EFAULT] {
            assert!(
                matches!(
                    classify_accept_error(&IoError::from_raw_os_error(errno)),
                    AcceptFailure::Fatal
                ),
                "errno {errno} means the listener is unusable"
            );
        }
    }

    #[test]
    fn cold_start_bind_is_private_and_replaces_a_stale_path() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("nested").join("ctl.sock");
        std::fs::create_dir_all(sock_path.parent().unwrap()).unwrap();
        // A stale socket file left by a crashed predecessor.
        drop(UnixListener::bind(&sock_path).unwrap());

        let lock = DataDirLock::acquire(dir.path()).unwrap();
        let incumbent = Incumbent::bind_cold_start(&sock_path, lock).unwrap();
        assert_eq!(
            std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // The new binding is the one reachable at the path.
        UnixStream::connect(&sock_path).expect("path serves the new listener");
        drop(incumbent);
    }
}
