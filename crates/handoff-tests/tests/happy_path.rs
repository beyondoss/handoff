//! End-to-end happy path: cold-start O, run one full handoff, observe N
//! become the new incumbent. Validates the harness itself by exercising
//! every component without crash injection.

use std::time::Duration;

use handoff_tests::{FlockState, fixture};

#[test]
fn full_handoff_commits_and_n_serves() {
    let fx = fixture!();
    let primitive = fx.cold_start_primitive().spawn(Duration::from_secs(5));
    let o_pid = primitive.pid;

    // No crash injection — supervisor should run to completion and commit.
    let exit = fx.perform_handoff().run(Duration::from_secs(15));
    exit.assert_clean_exit();

    // Both phases must have fired on O.
    assert!(fx.marker_exists("drain-called"), "O should have drained");
    assert!(fx.marker_exists("seal-called"), "O should have sealed");

    // N reached every lifecycle milestone.
    assert!(fx.marker_exists("successor-handshake"));
    assert!(fx.marker_exists("successor-begin"));
    assert!(fx.marker_exists("successor-ready"));

    // Supervisor wrote the committed marker; not the aborted one.
    assert!(fx.marker_exists("supervisor-committed"));
    assert!(!fx.marker_exists("supervisor-aborted"));

    // Journal cleared on commit.
    assert!(
        !fx.journal_present(),
        "journal should be cleared after a successful commit"
    );

    // O exited cleanly on Commit; flock now held by N.
    let _ = primitive.wait_exit(Duration::from_secs(3));
    let _ = o_pid;
    match fx.flock_state() {
        FlockState::Held { alive: true, pid } => {
            assert_ne!(pid as u32, o_pid, "flock holder should not be the old O");
        }
        other => panic!("expected flock held by live N, got {other:?}"),
    }

    // Control socket has a server (N) again.
    assert!(fx.control_socket_serves(), "N should be serving");
}

/// A commit is reported only once the incumbent it handed off from is gone. N
/// owns the control socket as soon as `Commit` has been read, but O, parked in
/// its takeover wait, is still a process that can act (take the flock back if N
/// dies, kill the successor it was told about), and whatever S starts next would
/// run over it. So S, which sees N answer at once, keeps waiting until O has
/// exited, and only then clears the journal and returns `Committed`: the
/// supervisor's committed marker is written after O's last act.
#[test]
fn commit_is_reported_only_after_the_incumbent_has_exited() {
    let fx = fixture!();
    let primitive = fx
        .cold_start_primitive()
        .exit_delay(Duration::from_millis(1500))
        .spawn(Duration::from_secs(5));

    let exit = fx.perform_handoff().run(Duration::from_secs(15));
    exit.assert_clean_exit();
    assert!(fx.marker_exists("supervisor-committed"));

    let modified = |name: &str| {
        std::fs::metadata(fx.markers.join(format!("{name}.marker")))
            .and_then(|m| m.modified())
            .unwrap_or_else(|e| panic!("{name} marker: {e}"))
    };
    assert!(
        modified("incumbent-exiting") <= modified("supervisor-committed"),
        "S reported the commit while O was still running"
    );
    assert!(!fx.journal_present(), "the journal goes with the report");
    primitive
        .wait_exit(Duration::from_secs(3))
        .assert_clean_exit();
}

/// An incumbent that is still running when the commit window closes leaves the
/// commit unresolved: N owns the control socket, but S cannot say the handoff
/// is over while O could still act, so it returns `Error::Timeout` and the
/// journal stays at `Committed`. The next supervisor settles it before it does
/// anything else: it waits for O to be gone (it does not start a handoff over
/// it), clears the journal, and the handoff it then performs commits.
#[test]
fn a_commit_that_is_not_resolved_in_time_is_settled_before_the_next_handoff() {
    let fx = fixture!();
    let primitive = fx
        .cold_start_primitive()
        // Longer than S's 5 s window after the `Commit`.
        .exit_delay(Duration::from_secs(8))
        .spawn(Duration::from_secs(5));

    let first = fx.perform_handoff().run(Duration::from_secs(20));
    assert_eq!(
        first.status.code(),
        Some(3),
        "S gives up on a commit it cannot see resolved: {:?}",
        first.status
    );
    assert!(!fx.marker_exists("supervisor-committed"));
    assert_eq!(fx.journal_phase(), Some(handoff::state::Phase::Committed));
    assert!(primitive.alive(), "O is still running");
    assert!(fx.control_socket_serves(), "N is serving already");

    // The next supervisor settles first, then hands N off in turn.
    let second = fx.perform_handoff().run(Duration::from_secs(20));
    second.assert_clean_exit();
    assert!(fx.marker_exists("supervisor-resume-from-journal"));
    assert!(fx.marker_exists("supervisor-committed"));
    assert!(!fx.journal_present());
    let modified = |name: &str| {
        std::fs::metadata(fx.markers.join(format!("{name}.marker")))
            .and_then(|m| m.modified())
            .unwrap_or_else(|e| panic!("{name} marker: {e}"))
    };
    assert!(
        modified("incumbent-exiting") <= modified("supervisor-committed"),
        "the second handoff ran over an incumbent that had not exited"
    );
    primitive
        .wait_exit(Duration::from_secs(3))
        .assert_clean_exit();
}
