//! A successor that holds the flock and never takes over (a hung init) must not
//! leave the system with nothing serving: once the supervisor is gone, O waits
//! out the handoff's bound, kills it (identity checked by start id), takes the
//! flock back, republishes the control socket and resumes.

use std::time::{Duration, Instant};

use handoff_tests::{FlockState, fixture, points, read_marker_value};

const SPAWN: Duration = Duration::from_secs(5);
const HANDOFF: Duration = Duration::from_secs(15);

#[test]
fn o_reaps_a_hung_successor_after_the_supervisor_is_lost() {
    let fx = fixture!();
    let primitive = fx.cold_start_primitive().spawn(SPAWN);
    let o_pid = primitive.pid;

    let exit = fx
        .perform_handoff()
        .successor_hangs_after_flock()
        .deadline(Duration::from_secs(2))
        .drain_grace(Duration::from_secs(1))
        // N and O race for the flock the moment S is gone: O re-acquires it on
        // seeing EOF, N takes it after reading `Begin`. Either is a valid
        // outcome of the protocol (`supervisor_crashes_after_begin_sent_converges`
        // takes both), but this scenario needs N to hold it and hang, so S
        // stays connected, and O stays out of it, until N has had its turn.
        .stall_supervisor_at(points::S_AFTER_BEGIN_SENT, Duration::from_secs(2))
        .crash_supervisor_at(points::S_AFTER_BEGIN_SENT)
        .run(HANDOFF);
    exit.assert_crashed_at(&fx, points::S_AFTER_BEGIN_SENT);
    assert!(fx.wait_marker("successor-hung", Duration::from_secs(5)));
    let n_pid: u32 = read_marker_value(&fx.markers, "successor-pid")
        .expect("successor wrote its pid")
        .parse()
        .unwrap();
    assert!(
        matches!(fx.flock_state(), FlockState::Held { pid, alive: true } if pid as u32 == n_pid),
        "the hung successor holds the flock"
    );

    // O waits for the bound (10s past the point it lost S), kills N and
    // resumes.
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if matches!(fx.flock_state(), FlockState::Held { pid, alive: true } if pid as u32 == o_pid)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "O never took the flock back: {:?}",
            fx.flock_state()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(fx.wait_marker("resume-called", Duration::from_secs(5)));
    assert!(primitive.alive(), "O is serving again");
    assert!(
        !std::path::Path::new(&format!("/proc/{n_pid}")).exists()
            || std::fs::read_to_string(format!("/proc/{n_pid}/stat"))
                .map(|s| s.contains(") Z"))
                .unwrap_or(true),
        "the hung successor was killed"
    );
    assert!(
        fx.control_socket_serves(),
        "O answers on the control socket"
    );
}

/// O dies after `SealComplete` (its process, and with it any supervisor
/// embedded in it) while N holds the flock and hangs in init. Nobody is left to
/// kill N. The service manager restarts the unit; its cold start must not
/// refuse for ever: it waits out the handoff's bound, kills N (identity checked
/// by start id), takes the flock and serves.
#[test]
fn a_cold_start_reaps_a_hung_successor_that_outlived_the_incumbent() {
    // The checker's world has one cold start (the original incumbent's): a
    // second one, started after the first died, has no slot there. The model
    // covers this scenario (`model_cold_start_reaps_hung_successor*`).
    let fx = fixture!().without_trace_check();
    let o = fx
        .cold_start_primitive()
        .crash_at(points::O_AFTER_SEAL_COMPLETE_SENT)
        .spawn(SPAWN);

    let exit = fx
        .perform_handoff()
        .successor_hangs_after_flock()
        .deadline(Duration::from_secs(2))
        .drain_grace(Duration::from_secs(1))
        // N takes the flock after reading `Begin`; S stays until it has.
        .stall_supervisor_at(points::S_AFTER_BEGIN_SENT, Duration::from_secs(2))
        .crash_supervisor_at(points::S_AFTER_BEGIN_SENT)
        .run(HANDOFF);
    exit.assert_crashed_at(&fx, points::S_AFTER_BEGIN_SENT);
    o.wait_exit(Duration::from_secs(5))
        .assert_crashed_at(&fx, points::O_AFTER_SEAL_COMPLETE_SENT);
    assert!(fx.wait_marker("successor-hung", Duration::from_secs(5)));
    let n_pid: u32 = read_marker_value(&fx.markers, "successor-pid")
        .expect("successor wrote its pid")
        .parse()
        .unwrap();
    assert!(
        matches!(fx.flock_state(), FlockState::Held { pid, alive: true } if pid as u32 == n_pid),
        "the hung successor holds the flock and nothing else is alive"
    );

    // The restart: the cold start waits the bound (10s floor), kills N, serves.
    let _ = std::fs::remove_file(fx.markers.join("serving.marker"));
    let cold = fx.cold_start_primitive().spawn(Duration::from_secs(40));
    assert!(
        matches!(fx.flock_state(), FlockState::Held { pid, alive: true } if pid == cold.pid as i32),
        "the cold start holds the flock"
    );
    assert!(fx.control_socket_serves(), "the cold start answers");
    assert!(
        !std::path::Path::new(&format!("/proc/{n_pid}")).exists()
            || std::fs::read_to_string(format!("/proc/{n_pid}/stat"))
                .map(|s| s.contains(") Z"))
                .unwrap_or(true),
        "the hung successor was killed"
    );
}
