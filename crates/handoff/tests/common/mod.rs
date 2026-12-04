//! Shared test helpers for handoff integration tests.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use handoff::{DrainReport, Drainable, SealReport, StateSnapshot};

/// Connect to a Unix socket, retrying briefly while the server thread is
/// still binding. Used by every integration test in this crate that opens a
/// freshly-spawned [`handoff::Incumbent`].
#[allow(dead_code)]
pub fn connect_with_retry(path: &Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("connect failed: {e}"),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct MockState {
    pub drained: bool,
    pub sealed: bool,
    /// Successful `resume_after_abort` calls.
    pub resumed: u32,
    /// Every `resume_after_abort` call, failed or not.
    pub resume_calls: u32,
    pub seal_should_fail: bool,
    pub resume_should_fail: bool,
}

/// `Drainable` implementation backed by a shared `Mutex<MockState>` so tests
/// can observe what the protocol asked the consumer to do.
#[derive(Clone, Default)]
pub struct MockDrainable {
    pub state: Arc<Mutex<MockState>>,
}

impl Drainable for MockDrainable {
    fn drain(&self, _deadline: Instant) -> handoff::Result<DrainReport> {
        let mut s = self.state.lock().unwrap();
        s.drained = true;
        Ok(DrainReport {
            open_conns_remaining: 0,
            accept_closed: true,
        })
    }

    fn seal(&self) -> handoff::Result<SealReport> {
        let mut s = self.state.lock().unwrap();
        if s.seal_should_fail {
            return Err(handoff::Error::Protocol("mock seal failure".into()));
        }
        s.sealed = true;
        Ok(SealReport {
            last_revision_per_shard: vec![42],
            data_dir_fingerprint: [0xab; 32],
        })
    }

    fn resume_after_abort(&self) -> handoff::Result<()> {
        let mut s = self.state.lock().unwrap();
        s.resume_calls += 1;
        if s.resume_should_fail {
            return Err(handoff::Error::Protocol("mock resume failure".into()));
        }
        s.resumed += 1;
        s.sealed = false;
        Ok(())
    }

    fn snapshot_state(&self) -> StateSnapshot {
        StateSnapshot::default()
    }
}

/// A real [`handoff::Successor`] on one end of a socketpair; the test plays
/// the supervisor on the other end.
#[allow(dead_code)]
pub struct SuccessorRig {
    pub supervisor: UnixStream,
    pub successor: handoff::Successor,
}

/// Build a [`SuccessorRig`] the way a spawned successor sees it: through
/// `HANDOFF_ROLE` / `HANDOFF_SOCK_FD` and `detect_role`. The environment is
/// process-global, so the detection runs under a lock.
#[allow(dead_code)]
pub fn successor_rig() -> SuccessorRig {
    use std::os::fd::IntoRawFd;
    static ENV: Mutex<()> = Mutex::new(());
    let _env = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (supervisor, n_end) = UnixStream::pair().unwrap();
    let fd = n_end.into_raw_fd();
    // SAFETY: serialized by `ENV`; no other thread of these tests reads the
    // handoff variables concurrently.
    unsafe {
        std::env::set_var("HANDOFF_ROLE", "successor");
        std::env::set_var("HANDOFF_SOCK_FD", fd.to_string());
    }
    match handoff::detect_role().expect("detect_role") {
        handoff::Role::Successor(successor) => SuccessorRig {
            supervisor,
            successor,
        },
        _ => panic!("expected the successor role"),
    }
}
