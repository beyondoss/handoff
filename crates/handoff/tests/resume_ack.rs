//! O's answer to `ResumeAfterAbort`, and what a failed `resume_after_abort`
//! does to O. A scripted supervisor drives a real `Incumbent`.

mod common;

use std::os::unix::net::UnixStream;
use std::thread;

use handoff::frame::{read_message, write_message};
use handoff::protocol::{HandoffId, Message, PROTO_MAX};
use handoff::{DataDirLock, Error, Incumbent};

use common::{MockDrainable, connect_with_retry};

struct Rig {
    _temp: tempfile::TempDir,
    stream: UnixStream,
    id: HandoffId,
    drainable: MockDrainable,
    serve: thread::JoinHandle<handoff::Result<()>>,
}

/// Cold-start an incumbent, connect, and complete Hello at `proto`.
fn rig(proto: u16, drainable: MockDrainable) -> Rig {
    let temp = tempfile::tempdir().unwrap();
    let sock = temp.path().join("control.sock");
    let lock = DataDirLock::acquire(&temp.path().join("data")).unwrap();
    let incumbent = Incumbent::bind_cold_start(&sock, lock).unwrap();
    let d = drainable.clone();
    let serve = thread::spawn(move || incumbent.serve(d));
    let mut stream = connect_with_retry(&sock);
    let (_v, hello) = read_message(&mut stream).unwrap();
    assert!(matches!(hello, Message::Hello { .. }));
    let id = HandoffId::new();
    write_message(
        &mut stream,
        proto,
        &Message::HelloAck {
            proto_version_chosen: proto,
            handoff_id: id,
        },
    )
    .unwrap();
    Rig {
        _temp: temp,
        stream,
        id,
        drainable,
        serve,
    }
}

fn send(r: &mut Rig, m: Message) {
    write_message(&mut r.stream, PROTO_MAX, &m).unwrap();
}

fn recv(r: &mut Rig) -> Message {
    read_message(&mut r.stream).unwrap().1
}

fn drain(r: &mut Rig) {
    let id = r.id;
    send(
        r,
        Message::PrepareHandoff {
            handoff_id: id,
            successor_pid: 1,
            deadline_ms: 5000,
            drain_grace_ms: 1000,
        },
    );
    assert!(matches!(recv(r), Message::Drained { .. }));
}

fn seal(r: &mut Rig) {
    drain(r);
    let id = r.id;
    send(r, Message::SealRequest { handoff_id: id });
    assert!(matches!(recv(r), Message::SealComplete { .. }));
}

#[test]
fn resume_after_abort_is_answered_with_resumed() {
    let mut r = rig(PROTO_MAX, MockDrainable::default());
    seal(&mut r);
    let id = r.id;
    send(&mut r, Message::ResumeAfterAbort { handoff_id: id });
    match recv(&mut r) {
        Message::Resumed { handoff_id } => assert_eq!(handoff_id, r.id),
        other => panic!("expected Resumed, got {other:?}"),
    }
    assert_eq!(r.drainable.state.lock().unwrap().resumed, 1);
}

/// A failed `resume_after_abort` is terminal: O says so (`ResumeFailed`) and
/// `serve` returns the error instead of accepting the next session.
#[test]
fn failed_resume_is_reported_and_ends_serve() {
    let d = MockDrainable::default();
    d.state.lock().unwrap().resume_should_fail = true;
    let mut r = rig(PROTO_MAX, d);
    seal(&mut r);
    let id = r.id;
    send(&mut r, Message::ResumeAfterAbort { handoff_id: id });
    match recv(&mut r) {
        Message::ResumeFailed { handoff_id, .. } => assert_eq!(handoff_id, r.id),
        other => panic!("expected ResumeFailed, got {other:?}"),
    }
    match r.serve.join().unwrap() {
        Err(Error::ResumeFailed(_)) => {}
        other => panic!("serve must fail closed, got {other:?}"),
    }
    assert_eq!(r.drainable.state.lock().unwrap().resume_calls, 1);
}

/// P9: seal fails, then the resume that follows fails too. The session
/// cleanup used to call `resume_after_abort` a second time.
#[test]
fn failed_seal_and_failed_resume_call_resume_once() {
    let d = MockDrainable::default();
    {
        let mut s = d.state.lock().unwrap();
        s.seal_should_fail = true;
        s.resume_should_fail = true;
    }
    let mut r = rig(PROTO_MAX, d);
    drain(&mut r);
    let id = r.id;
    send(&mut r, Message::SealRequest { handoff_id: id });
    assert!(matches!(recv(&mut r), Message::SealFailed { .. }));
    match r.serve.join().unwrap() {
        Err(Error::ResumeFailed(_)) => {}
        other => panic!("serve must fail closed, got {other:?}"),
    }
    assert_eq!(
        r.drainable.state.lock().unwrap().resume_calls,
        1,
        "a failed resume is not retried"
    );
}

/// A version-1 peer (0.1.x) never sees a frame it cannot decode: on a link
/// that negotiated 1, `ResumeAfterAbort` gets no answer, and a failed resume
/// ends O without one.
#[test]
fn version_one_link_gets_no_ack() {
    let mut r = rig(1, MockDrainable::default());
    seal(&mut r);
    let id = r.id;
    send(&mut r, Message::ResumeAfterAbort { handoff_id: id });
    // The next frame is the heartbeat echo, not a `Resumed`.
    send(&mut r, Message::Heartbeat { ts_ms: 7 });
    assert!(matches!(recv(&mut r), Message::Heartbeat { .. }));

    let d = MockDrainable::default();
    d.state.lock().unwrap().resume_should_fail = true;
    let mut r = rig(1, d);
    seal(&mut r);
    let id = r.id;
    send(&mut r, Message::ResumeAfterAbort { handoff_id: id });
    assert!(read_message(&mut r.stream).is_err(), "closed, no frame");
    assert!(matches!(
        r.serve.join().unwrap(),
        Err(Error::ResumeFailed(_))
    ));
}
