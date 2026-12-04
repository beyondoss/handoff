//! The conformance checker is not vacuous: a real trace passes, and the same
//! trace with one thing wrong is rejected by the rule that should catch it.

use std::time::Duration;

use handoff::trace::{Act, Rec};
use handoff_tests::conformance::{Process, check_processes, read_dir};
use handoff_tests::fixture;

const SPAWN: Duration = Duration::from_secs(5);
const HANDOFF: Duration = Duration::from_secs(15);

/// One committed handoff, read back.
fn committed_trace() -> Vec<Process> {
    let fx = fixture!().without_trace_check();
    let _primitive = fx.cold_start_primitive().spawn(SPAWN);
    fx.perform_handoff().run(HANDOFF).assert_clean_exit();
    // Wait for N to have bound and listened (its `successor-ready` marker).
    assert!(fx.wait_marker("successor-ready", Duration::from_secs(5)));
    std::thread::sleep(Duration::from_millis(200));
    read_dir(&fx.trace_dir).expect("read the trace")
}

fn clone(procs: &[Process]) -> Vec<Process> {
    procs
        .iter()
        .map(|p| Process {
            pid: p.pid,
            recs: p.recs.clone(),
        })
        .collect()
}

fn rejected(procs: &[Process], needle: &str) {
    match check_processes(procs) {
        Ok(()) => panic!("a tampered trace passed (wanted a rejection mentioning {needle:?})"),
        Err(e) => assert!(e.contains(needle), "rejected for the wrong reason: {e}"),
    }
}

#[test]
fn a_real_trace_passes() {
    let t = committed_trace();
    check_processes(&t).expect("a real committed handoff conforms");
}

/// Rule (a): an action that no batch asked for.
#[test]
fn an_invented_action_is_rejected() {
    let mut t = clone(&committed_trace());
    let p = t
        .iter_mut()
        .find(|p| p.recs.iter().any(|r| matches!(r, Rec::SStart { .. })))
        .unwrap();
    let at = p
        .recs
        .iter()
        .position(|r| matches!(r, Rec::Begin { act: Act::S(_), .. }))
        .unwrap();
    let extra = p.recs[at].clone();
    p.recs.insert(at, extra);
    rejected(&t, "S");
}

/// Rule (a): a skipped action.
#[test]
fn a_skipped_action_is_rejected() {
    let mut t = clone(&committed_trace());
    let p = t
        .iter_mut()
        .find(|p| p.recs.iter().any(|r| matches!(r, Rec::SStart { .. })))
        .unwrap();
    // Drop the first non-yielding action's `Begin` and its `End`.
    let at = p
        .recs
        .iter()
        .position(|r| matches!(r, Rec::End { yielded: false, .. }))
        .unwrap();
    p.recs.remove(at);
    p.recs.remove(at - 1);
    rejected(&t, "ran");
}

/// Rule (a): a step that is not the kernel's `step(before, event)`.
#[test]
fn a_step_the_kernel_would_not_take_is_rejected() {
    let mut t = clone(&committed_trace());
    let p = t
        .iter_mut()
        .find(|p| p.recs.iter().any(|r| matches!(r, Rec::SStart { .. })))
        .unwrap();
    for r in &mut p.recs {
        if let Rec::S(s) = r {
            s.actions.reverse();
            break;
        }
    }
    rejected(&t, "step(before, event)");
}

/// Rule (b): O's `SealComplete` cannot be read before O wrote it.
#[test]
fn a_frame_read_before_it_was_sent_is_rejected() {
    let mut t = clone(&committed_trace());
    // O is the process with no successor-side records and no S records.
    let o = t
        .iter_mut()
        .find(|p| {
            !p.recs
                .iter()
                .any(|r| matches!(r, Rec::SStart { .. } | Rec::N(_)))
        })
        .unwrap();
    let later = 60_000_000_000u64;
    for r in &mut o.recs {
        match r {
            Rec::I(s) => s.t += later,
            Rec::Begin { t, .. } | Rec::End { t, .. } => *t += later,
            Rec::Bind { pre, post, .. } | Rec::Lock { pre, post, .. } => {
                *pre += later;
                *post += later;
            }
            _ => {}
        }
    }
    rejected(&t, "model");
}

/// No scenario is exempt from the model. The checker used to take a recorded
/// "model gap" per scenario, which skipped the refinement for it; every one was
/// closed and the mechanism removed. The only scenarios that skip the whole
/// trace check are those the model's bound or the trace format cannot cover,
/// and they are named here: adding one is a decision to make in this list.
#[test]
fn no_scenario_is_exempt_from_the_model() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let gap = ["model", "_gap"].concat();
    let mut skipping: Vec<String> = vec![];
    let mut stack = vec![dir.join("src"), dir.join("tests")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read dir").flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&path).expect("read source");
                assert!(
                    !text.contains(&gap),
                    "{} mentions a per-scenario model exemption; close the gap instead",
                    path.display()
                );
                let call = [".without_trace", "_check()"].concat();
                if text.contains(&call) {
                    skipping.push(path.file_name().unwrap().to_string_lossy().into_owned());
                }
            }
        }
    }
    skipping.sort();
    assert_eq!(
        skipping,
        // 0.1.x binaries do not trace (`mixed_version`); a hundred handoffs
        // exceed the model's bound (`stress`); `conformance` reads the trace
        // itself; `hung_successor` restarts the incumbent after it died, a
        // second cold start the checker's world has no slot for.
        [
            "conformance.rs",
            "hung_successor.rs",
            "mixed_version.rs",
            "stress.rs"
        ],
        "the scenarios that skip the trace check changed"
    );
}
