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

use handoff::kernel::{incumbent as ik, successor as nk, supervisor as sk};
use handoff::protocol::{Message, PROTO_MAX};
use handoff_tests::conformance::{Item, parse, read_dir};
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

/// Which of the three roles run this build (true) and which 0.1.4 (false).
#[derive(Clone, Copy)]
struct Pair {
    o: bool,
    s: bool,
    n: bool,
}

/// The version a link negotiates: this build speaks `PROTO_MAX`, 0.1.4 only 1.
fn link(a_new: bool, b_new: bool) -> u16 {
    if a_new && b_new { PROTO_MAX } else { 1 }
}

/// Pair `(incumbent, supervisor, successor)` versions. The 0.1.x processes do
/// not trace, so the model check on drop is off; [`versions_negotiated`] reads
/// what the new ones recorded.
fn fixture(
    o: &dyn Fn(&str) -> PathBuf,
    s: &dyn Fn(&str) -> PathBuf,
    n: &dyn Fn(&str) -> PathBuf,
) -> Fixture {
    Fixture::new(n(P), s(S))
        .with_incumbent_binary(o(P))
        .without_trace_check()
}

/// Every link a new process recorded negotiated what the pairing allows: 1
/// whenever the other end is 0.1.4, `PROTO_MAX` between two new builds.
/// `incumbents[k]` is whether handoff `k`'s incumbent is new.
fn versions_negotiated(fx: &Fixture, pair: Pair, incumbents: &[bool]) {
    std::thread::sleep(Duration::from_millis(300));
    let procs = read_dir(&fx.trace_dir).expect("read traces");
    let parsed: Vec<_> = procs
        .iter()
        .map(|p| parse(p).expect("a new process's records obey the batch rules"))
        .collect();
    // S's successful connects to an incumbent, in time: handoff k's is k-th.
    let mut connects: Vec<u64> = parsed
        .iter()
        .flat_map(|p| &p.items)
        .filter_map(|i| match i {
            Item::SExec(e)
                if e.act == sk::Action::ConnectO
                    && matches!(&e.step, Some(s) if matches!(s.event, sk::Event::Done { .. })) =>
            {
                Some(e.pre)
            }
            _ => None,
        })
        .collect();
    connects.sort_unstable();
    let mut seen = 0;
    for parsed in &parsed {
        for item in &parsed.items {
            match item {
                // S, on each handoff: the incumbent link, then the successor's.
                Item::SExec(e) => {
                    let Some(step) = &e.step else { continue };
                    let sk::Event::Done { proto } = step.event else {
                        continue;
                    };
                    let want = match e.act {
                        sk::Action::ConnectO => {
                            let k = connects.iter().position(|&t| t == e.pre).unwrap();
                            link(incumbents[k.min(incumbents.len() - 1)], pair.s)
                        }
                        _ => link(true, pair.n),
                    };
                    assert_eq!(proto, want, "S's {:?}", e.act);
                    seen += 1;
                }
                // An incumbent, as the supervisor's peer.
                Item::IStep(s) => {
                    if let ik::Event::Connected { proto } = s.event {
                        assert_eq!(proto, link(true, pair.s), "an incumbent's session");
                        seen += 1;
                    }
                }
                // A successor, as the supervisor's peer.
                Item::NExec(e) => {
                    if let Some(step) = &e.step
                        && let nk::Event::Frame(Message::HelloAck {
                            proto_version_chosen,
                            ..
                        }) = &step.event
                    {
                        assert_eq!(
                            *proto_version_chosen,
                            link(true, pair.s),
                            "a successor's HelloAck"
                        );
                        seen += 1;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(seen > 0, "no new process recorded a negotiation");
}

fn commits(fx: &Fixture, pair: Pair) {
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
    versions_negotiated(fx, pair, &[pair.o, pair.n]);
}

fn aborts_cleanly(fx: &Fixture, pair: Pair) {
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
    versions_negotiated(fx, pair, &[pair.o, pair.o]);
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn new_supervisor_hands_off_from_an_old_incumbent() {
    commits(
        &fixture(&old, &new, &new),
        Pair {
            o: false,
            s: true,
            n: true,
        },
    );
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn old_supervisor_hands_off_to_a_new_successor_from_a_new_incumbent() {
    commits(
        &fixture(&new, &old, &new),
        Pair {
            o: true,
            s: false,
            n: true,
        },
    );
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn old_supervisor_with_new_incumbent_and_old_successor() {
    commits(
        &fixture(&new, &old, &old),
        Pair {
            o: true,
            s: false,
            n: false,
        },
    );
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn new_supervisor_with_an_old_incumbent_and_an_old_successor() {
    commits(
        &fixture(&old, &new, &old),
        Pair {
            o: false,
            s: true,
            n: false,
        },
    );
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn new_supervisor_abort_with_an_old_incumbent() {
    aborts_cleanly(
        &fixture(&old, &new, &new),
        Pair {
            o: false,
            s: true,
            n: true,
        },
    );
}

#[test]
#[ignore = "needs HANDOFF_V014_BIN_DIR"]
fn old_supervisor_abort_with_a_new_incumbent() {
    aborts_cleanly(
        &fixture(&new, &old, &old),
        Pair {
            o: true,
            s: false,
            n: false,
        },
    );
}
