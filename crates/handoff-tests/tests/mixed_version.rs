//! A new build against a 0.1.x build. The fleet that runs 0.1.4 upgrades one
//! process at a time, so a new supervisor hands off from a 0.1.4 incumbent and
//! a 0.1.4 supervisor drives a new incumbent. Both negotiate protocol version
//! 1 and must still commit, and must still abort cleanly.
//!
//! These need the 0.1.4 fixture binaries, which this workspace cannot build
//! (it is 0.2.x), so they are `#[ignore]`d here and run by CI's
//! `mixed-version` job. Locally, build them from the `v0.1.4` tag
//! (`cargo build -p handoff-tests --bins` in a checkout of it) and run
//!
//! ```text
//! HANDOFF_V014_BIN_DIR=<that target>/debug \
//!   cargo test -p handoff-tests --test mixed_version -- --ignored --test-threads=1
//! ```

use std::path::PathBuf;
use std::time::Duration;

use handoff_tests::{Fixture, FlockState, primitive_points};

const SPAWN: Duration = Duration::from_secs(5);
const HANDOFF: Duration = Duration::from_secs(15);

fn old(name: &str) -> PathBuf {
    let dir = std::env::var_os("HANDOFF_V014_BIN_DIR")
        .expect("HANDOFF_V014_BIN_DIR must name the 0.1.4 target/debug directory");
    let p = PathBuf::from(dir).join(name);
    assert!(p.exists(), "{} not found", p.display());
    p
}

fn new(name: &str) -> PathBuf {
    match name {
        "handoff-test-primitive" => PathBuf::from(env!("CARGO_BIN_EXE_handoff-test-primitive")),
        _ => PathBuf::from(env!("CARGO_BIN_EXE_handoff-test-supervisor")),
    }
}

const P: &str = "handoff-test-primitive";
const S: &str = "handoff-test-supervisor";

/// Pair `(incumbent, supervisor, successor)` versions.
fn fixture(
    o: &dyn Fn(&str) -> PathBuf,
    s: &dyn Fn(&str) -> PathBuf,
    n: &dyn Fn(&str) -> PathBuf,
) -> Fixture {
    Fixture::new(n(P), s(S)).with_incumbent_binary(o(P))
}

fn commits(fx: &Fixture) {
    let primitive = fx.cold_start_primitive().spawn(SPAWN);
    let exit = fx.perform_handoff().run(HANDOFF);
    exit.assert_clean_exit();
    assert!(fx.marker_exists("supervisor-committed"));
    primitive
        .wait_exit(Duration::from_secs(5))
        .assert_clean_exit();
    assert!(matches!(
        fx.flock_state(),
        FlockState::Held { alive: true, .. }
    ));
    // And a second handoff against the successor.
    fx.perform_handoff().run(HANDOFF).assert_clean_exit();
}

fn aborts_cleanly(fx: &Fixture) {
    let primitive = fx.cold_start_primitive().spawn(SPAWN);
    let o_pid = primitive.pid;
    let exit = fx
        .perform_handoff()
        .crash_successor_at(primitive_points::N_BEFORE_ANNOUNCE_READY)
        .run(HANDOFF);
    assert_eq!(exit.status.code(), Some(2), "aborted: {:?}", exit.status);
    assert!(primitive.alive());
    assert!(fx.wait_marker("resume-called", Duration::from_secs(3)));
    match fx.flock_state() {
        FlockState::Held { pid, alive: true } => assert_eq!(pid as u32, o_pid),
        other => panic!("flock not held by live O: {other:?}"),
    }
    // O's control socket is reachable: a retry commits.
    fx.perform_handoff().run(HANDOFF).assert_clean_exit();
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn new_supervisor_hands_off_from_an_old_incumbent() {
    commits(&fixture(&old, &new, &new));
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn old_supervisor_hands_off_to_a_new_successor_from_a_new_incumbent() {
    commits(&fixture(&new, &old, &new));
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn old_supervisor_with_new_incumbent_and_old_successor() {
    commits(&fixture(&new, &old, &old));
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn new_supervisor_with_an_old_incumbent_and_an_old_successor() {
    commits(&fixture(&old, &new, &old));
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn new_supervisor_abort_with_an_old_incumbent() {
    aborts_cleanly(&fixture(&old, &new, &new));
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn old_supervisor_abort_with_a_new_incumbent() {
    aborts_cleanly(&fixture(&new, &old, &old));
}
