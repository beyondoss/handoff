//! The successor (N) against a scripted supervisor: frames N must refuse, and
//! what N does when the supervisor is gone. The real `Successor` runs on one
//! end of a socketpair; the test writes the frames.

mod common;

use std::thread;

use handoff::Error;
use handoff::frame::{read_message, write_message};
use handoff::protocol::{HandoffId, Message};

use common::successor_rig;

/// A handshaken successor on a thread, plus the supervisor end and the
/// negotiated handoff id.
fn handshaken() -> (
    std::os::unix::net::UnixStream,
    HandoffId,
    thread::JoinHandle<handoff::Result<handoff::BegunSuccessor>>,
) {
    let rig = successor_rig();
    let mut sup = rig.supervisor;
    let n = thread::spawn(move || {
        rig.successor
            .handshake(b"wire-test".to_vec())?
            .wait_for_begin()
    });
    let (_v, hello) = read_message(&mut sup).unwrap();
    assert!(matches!(hello, Message::Hello { .. }));
    let id = HandoffId::new();
    write_message(
        &mut sup,
        handoff::protocol::PROTO_MAX,
        &Message::HelloAck {
            proto_version_chosen: handoff::protocol::PROTO_MAX,
            handoff_id: id,
        },
    )
    .unwrap();
    (sup, id, n)
}

/// P7: an `Abort` for another handoff must not abort N. The other frames N
/// reads before `Begin` are fenced by id; `Abort` was the one that was not.
#[test]
fn abort_with_a_foreign_id_does_not_abort_the_successor() {
    let (mut sup, _id, n) = handshaken();
    write_message(
        &mut sup,
        handoff::protocol::PROTO_MAX,
        &Message::Abort {
            handoff_id: HandoffId::new(),
            reason: "stale".into(),
        },
    )
    .unwrap();
    match n.join().unwrap() {
        Err(Error::Aborted(r)) => panic!("a foreign-id Abort aborted the successor: {r}"),
        Err(Error::Protocol(_)) => {}
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("a foreign-id Abort must not let N proceed"),
    }
}

/// The matching `Abort` still aborts N.
#[test]
fn abort_with_the_handoff_id_aborts_the_successor() {
    let (mut sup, id, n) = handshaken();
    write_message(
        &mut sup,
        handoff::protocol::PROTO_MAX,
        &Message::Abort {
            handoff_id: id,
            reason: "seal failed".into(),
        },
    )
    .unwrap();
    assert!(matches!(n.join().unwrap(), Err(Error::Aborted(r)) if r == "seal failed"));
}
