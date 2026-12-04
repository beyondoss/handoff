//! O's recovery after it loses S while sealed: it waits for the flock as long
//! as a successor holds it, exits only once a successor owns the control
//! socket, and republishes its own socket after any post-seal resume. A
//! scripted supervisor drives a real `Incumbent`; the test plays the
//! successor's side of the flock and the control socket.

mod common;

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use handoff::frame::{read_message, write_message};
use handoff::protocol::{HandoffId, Message, PROTO_MAX};
use handoff::{DataDirLock, Incumbent};

use common::{MockDrainable, connect_with_retry};

struct Rig {
    _temp: tempfile::TempDir,
    sock: PathBuf,
    data: PathBuf,
    stream: UnixStream,
    id: HandoffId,
    drainable: MockDrainable,
    serve: thread::JoinHandle<handoff::Result<()>>,
}

/// An incumbent that has drained and sealed (flock released) for a handoff.
fn sealed() -> Rig {
    let temp = tempfile::tempdir().unwrap();
    let sock = temp.path().join("control.sock");
    let data = temp.path().join("data");
    let lock = DataDirLock::acquire(&data).unwrap();
    let incumbent = Incumbent::bind_cold_start(&sock, lock).unwrap();
    let drainable = MockDrainable::default();
    let d = drainable.clone();
    let serve = thread::spawn(move || incumbent.serve(d));
    let mut stream = connect_with_retry(&sock);
    let (_v, hello) = read_message(&mut stream).unwrap();
    assert!(matches!(hello, Message::Hello { .. }));
    let id = HandoffId::new();
    write_message(
        &mut stream,
        PROTO_MAX,
        &Message::HelloAck {
            proto_version_chosen: PROTO_MAX,
            handoff_id: id,
        },
    )
    .unwrap();
    write_message(
        &mut stream,
        PROTO_MAX,
        &Message::PrepareHandoff {
            handoff_id: id,
            successor_pid: 1,
            deadline_ms: 5000,
            drain_grace_ms: 1000,
        },
    )
    .unwrap();
    assert!(matches!(
        read_message(&mut stream).unwrap().1,
        Message::Drained { .. }
    ));
    write_message(
        &mut stream,
        PROTO_MAX,
        &Message::SealRequest { handoff_id: id },
    )
    .unwrap();
    assert!(matches!(
        read_message(&mut stream).unwrap().1,
        Message::SealComplete { .. }
    ));
    Rig {
        _temp: temp,
        sock,
        data,
        stream,
        id,
        drainable,
        serve,
    }
}

/// Does `sock` answer with an incumbent's `Hello`?
fn serves_hello(sock: &PathBuf) -> bool {
    let Ok(mut s) = UnixStream::connect(sock) else {
        return false;
    };
    s.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    matches!(read_message(&mut s), Ok((_, Message::Hello { .. })))
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// L1: S is lost while O is sealed and a successor holds the flock through a
/// slow init. O used to give up after 2s and exit; if the successor then died
/// nothing served. O now waits for as long as the successor holds the flock,
/// and resumes the moment it is released.
#[test]
fn recovery_waits_for_a_slow_successor_and_resumes_when_it_dies() {
    let r = sealed();
    let n = DataDirLock::acquire(&r.data).expect("successor takes the flock");
    drop(r.stream); // S is gone
    thread::sleep(Duration::from_millis(2600)); // past the old 2s window
    assert!(
        !r.serve.is_finished(),
        "O gave up while the successor held the flock"
    );
    assert_eq!(r.drainable.state.lock().unwrap().resume_calls, 0);
    drop(n); // the successor dies
    wait_for("O to resume", || {
        r.drainable.state.lock().unwrap().resumed == 1
    });
    wait_for("O's control socket", || serves_hello(&r.sock));
}

/// A successor that owns the control socket is the incumbent: O exits, and
/// `serve` returns `Ok`, however long the successor took.
#[test]
fn recovery_ends_when_a_successor_owns_the_control_socket() {
    let r = sealed();
    let _n = DataDirLock::acquire(&r.data).expect("successor takes the flock");
    drop(r.stream);
    thread::sleep(Duration::from_millis(2300));
    assert!(
        !r.serve.is_finished(),
        "O gave up before the successor bound"
    );
    // The successor rebinds the path (`bind_after_ready`).
    let _listener = handoff::bind_socket(&r.sock).unwrap();
    wait_for("O to exit", || r.serve.is_finished());
    assert!(r.serve.join().unwrap().is_ok());
    assert_eq!(r.drainable.state.lock().unwrap().resume_calls, 0);
}

/// L2b for any successor: if a successor rebound the control socket and then
/// went away, O's resume republishes its own, so a retry can reach it.
#[test]
fn resume_after_abort_republishes_the_control_socket() {
    let mut r = sealed();
    // A (version-1) successor rebound the path before S aborted and killed it.
    let stale = handoff::bind_socket(&r.sock).unwrap();
    assert!(!serves_hello(&r.sock), "the path is the successor's");
    write_message(
        &mut r.stream,
        PROTO_MAX,
        &Message::ResumeAfterAbort { handoff_id: r.id },
    )
    .unwrap();
    assert!(matches!(
        read_message(&mut r.stream).unwrap().1,
        Message::Resumed { .. }
    ));
    drop(stale);
    drop(r.stream); // S is done; O goes back to accepting
    wait_for("O's control socket", || serves_hello(&r.sock));
}

/// The same after O lost S: recovery that acquires the flock republishes. The
/// successor that rebound the path is dead (nothing listens), so O is the
/// incumbent.
#[test]
fn recovery_republishes_the_control_socket() {
    let r = sealed();
    drop(handoff::bind_socket(&r.sock).unwrap()); // a dead successor's socket
    drop(r.stream);
    wait_for("O to resume", || {
        r.drainable.state.lock().unwrap().resumed == 1
    });
    wait_for("O's control socket", || serves_hello(&r.sock));
}

/// L3: a live process owns the control socket and the flock is free because it
/// released it to seal for the next handoff. A stale O waiting in recovery
/// must not take it, not even for a moment (the next successor acquires
/// without waiting): it exits.
#[test]
fn recovery_does_not_take_a_flock_the_incumbent_released_to_seal() {
    let r = sealed();
    let _incumbent = handoff::bind_socket(&r.sock).unwrap(); // live, not accepting
    drop(r.stream);
    wait_for("O to exit", || r.serve.is_finished());
    assert!(r.serve.join().unwrap().is_ok());
    assert_eq!(r.drainable.state.lock().unwrap().resume_calls, 0);
    // The flock was never taken: the next successor gets it.
    DataDirLock::acquire(&r.data).expect("the flock is free");
}
