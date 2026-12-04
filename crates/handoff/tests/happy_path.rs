//! End-to-end Incumbent protocol: drive Hello → PrepareHandoff → SealRequest
//! → Commit and assert all the right Drainable methods got called.

mod common;

use std::thread;

use handoff::frame::{read_message, write_message};
use handoff::protocol::{HandoffId, Message, PROTO_MAX};
use handoff::{DataDirLock, Incumbent};

use common::{MockDrainable, connect_with_retry};

#[test]
fn full_sequence_commits_and_releases_flock() {
    let temp = tempfile::tempdir().unwrap();
    let sock_path = temp.path().join("control.sock");
    let data_dir = temp.path().join("data");

    let lock = DataDirLock::acquire(&data_dir).unwrap();
    let incumbent = Incumbent::bind_cold_start(&sock_path, lock).unwrap();

    let drainable = MockDrainable::default();
    let state = drainable.state.clone();
    let server_thread = thread::spawn(move || incumbent.serve(drainable));

    // Wait for the listener to be ready.
    let mut stream = connect_with_retry(&sock_path);

    // Read O's Hello and respond with HelloAck.
    let (_v, hello) = read_message(&mut stream).unwrap();
    assert!(matches!(hello, Message::Hello { .. }));
    let handoff_id = HandoffId::new();
    write_message(
        &mut stream,
        PROTO_MAX,
        &Message::HelloAck {
            proto_version_chosen: PROTO_MAX,
            handoff_id,
        },
    )
    .unwrap();

    // PrepareHandoff → expect Drained.
    write_message(
        &mut stream,
        PROTO_MAX,
        &Message::PrepareHandoff {
            handoff_id,
            successor_pid: 9999,
            deadline_ms: 5000,
            drain_grace_ms: 1000,
        },
    )
    .unwrap();
    let (_v, msg) = read_message(&mut stream).unwrap();
    assert!(matches!(msg, Message::Drained { .. }));
    assert!(
        state.lock().unwrap().drained,
        "drain should have been called"
    );

    // SealRequest → expect SealComplete.
    write_message(&mut stream, PROTO_MAX, &Message::SealRequest { handoff_id }).unwrap();
    let (_v, msg) = read_message(&mut stream).unwrap();
    match msg {
        Message::SealComplete {
            handoff_id: id,
            last_revision_per_shard,
            ..
        } => {
            assert_eq!(id, handoff_id);
            assert_eq!(last_revision_per_shard, vec![42]);
        }
        other => panic!("expected SealComplete, got {other:?}"),
    }
    assert!(state.lock().unwrap().sealed, "seal should have been called");

    // After SealComplete the incumbent must have released the flock. Verify
    // by acquiring it from the test process (a fresh, independent FD).
    let successor_lock =
        DataDirLock::acquire(&data_dir).expect("flock should be free after SealComplete");

    // Commit, and the successor owns the control socket: the server exits.
    write_message(&mut stream, PROTO_MAX, &Message::Commit { handoff_id }).unwrap();
    drop(stream);
    let successor = Incumbent::bind_cold_start(&sock_path, successor_lock).unwrap();

    let result = server_thread.join().expect("server panicked");
    drop(successor);
    assert!(
        result.is_ok(),
        "server exited with error: {:?}",
        result.err()
    );
    assert_eq!(state.lock().unwrap().resumed, 0, "should not have resumed");
}

/// A `Commit` is not proof that the successor will own the control socket. If
/// it dies first, O takes the flock back, republishes the socket and resumes
/// instead of exiting over nothing.
#[test]
fn commit_over_a_dead_successor_resumes() {
    let temp = tempfile::tempdir().unwrap();
    let sock_path = temp.path().join("control.sock");
    let data_dir = temp.path().join("data");
    let lock = DataDirLock::acquire(&data_dir).unwrap();
    let incumbent = Incumbent::bind_cold_start(&sock_path, lock).unwrap();
    let drainable = MockDrainable::default();
    let state = drainable.state.clone();
    let _server = thread::spawn(move || incumbent.serve(drainable));

    let mut stream = connect_with_retry(&sock_path);
    let (_v, _hello) = read_message(&mut stream).unwrap();
    let handoff_id = HandoffId::new();
    let send = |stream: &mut std::os::unix::net::UnixStream, m: Message| {
        write_message(stream, PROTO_MAX, &m).unwrap()
    };
    send(
        &mut stream,
        Message::HelloAck {
            proto_version_chosen: PROTO_MAX,
            handoff_id,
        },
    );
    send(
        &mut stream,
        Message::PrepareHandoff {
            handoff_id,
            successor_pid: 9999,
            deadline_ms: 5000,
            drain_grace_ms: 1000,
        },
    );
    assert!(matches!(
        read_message(&mut stream).unwrap().1,
        Message::Drained { .. }
    ));
    send(&mut stream, Message::SealRequest { handoff_id });
    assert!(matches!(
        read_message(&mut stream).unwrap().1,
        Message::SealComplete { .. }
    ));
    // The successor took the flock, then died: nothing owns the socket.
    drop(DataDirLock::acquire(&data_dir).unwrap());
    send(&mut stream, Message::Commit { handoff_id });
    drop(stream);

    // O answers on a fresh control socket once it has resumed.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut again = connect_with_retry(&sock_path);
        match read_message(&mut again) {
            Ok((_, Message::Hello { .. })) => break,
            _ if std::time::Instant::now() < deadline => {
                thread::sleep(std::time::Duration::from_millis(10))
            }
            other => panic!("O did not answer after resuming: {other:?}"),
        }
    }
    assert_eq!(state.lock().unwrap().resumed, 1);
    assert!(
        DataDirLock::acquire(&data_dir).is_err(),
        "O holds the flock again"
    );
}
