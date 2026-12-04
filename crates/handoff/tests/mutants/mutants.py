# Mutant table, executed by run.py (`mutant(id, props, file, old, new)`).
# `old` must occur in `src/kernel/<file>`; every occurrence is replaced.

mutant("M1", ["P1", "P3"], "incumbent.rs", """        a.push(Action::AcquireLock { retry: false });
        s.wait = Wait::AbortAcquire;""", """        a.push(Action::CallResume);
        s.wait = Wait::AbortResume { was_sealed: true };""")

mutant("M2", ["P2"], "incumbent.rs", """            s.session.drained = true;
            a.push(Action::Send(Message::Drained {""", """            s.session.drained = true;
            a.push(Action::ReleaseLock);
            s.lock = false;
            a.push(Action::Send(Message::Drained {""")

mutant("M4", ["P4"], "supervisor.rs", """        (Wait::CheckOAfterTimeout, Event::PeerAlive) => abort_after_begin(
            &mut s,
            &mut a,
            "ready phase timed out waiting for Ready".to_string(),
        ),""", """        (Wait::CheckOAfterTimeout, Event::PeerAlive) => commit(&mut s, &mut a),""")

mutant("M5", ["P5"], "supervisor.rs", """    a.push(Action::DisarmChild);
    s.child_armed = false;""", """    a.push(Action::DisarmChild);
    a.push(Action::KillChild);
    s.child_armed = false;""")

mutant("M6", ["P6"], "incumbent.rs", """            a.push(Action::Crash(points::O_AFTER_COMMIT_RECV));
            end(s, a, Outcome::Committed);""", """            a.push(Action::Crash(points::O_AFTER_COMMIT_RECV));
            a.push(Action::CallResume);
            s.wait = Wait::AbortResume { was_sealed: true };""")

mutant("M7", ["P7"], "incumbent.rs", """            if s.session.active != Some(handoff_id) {
                return fail(s, a, Reason::Unexpected("SealRequest for unknown id"));""", """            if s.session.active.is_none() {
                return fail(s, a, Reason::Unexpected("SealRequest for unknown id"));""")

mutant("M7b", ["P7"], "successor.rs", """            Message::Abort { handoff_id, reason } if handoff_id == id => {""", """            Message::Abort { handoff_id: _, reason } if true => {""")

mutant("M8", ["P8"], "supervisor.rs", """            a.push(Action::Journal(Phase::Draining));""", """            a.push(Action::Journal(Phase::Sealing));""")

mutant("M9", ["P9", "P9b"], "incumbent.rs", """        (Wait::SealFailedResume, Event::ResumeOk) => {
            s.session.drained = false;
            s.session.active = None;""", """        (Wait::SealFailedResume, Event::ResumeOk) => {
            s.session.active = None;""")

mutant("M9b", ["P9"], "incumbent.rs", """        (Wait::SealFailedResume, Event::ResumeErr(e)) => resume_failed(&mut s, &mut a, e, None),""", """        (Wait::SealFailedResume, Event::ResumeErr(_)) => fail(&mut s, &mut a, Reason::Hook),""")

mutant("M10c", ["P10"], "supervisor.rs", """        (Wait::AwaitOwner, Event::Owner(Peer::O)) => {
            a.push(Action::Return(Done::Aborted(
                "successor exited after Ready".to_string(),
            )));""", """        (Wait::AwaitOwner, Event::Owner(Peer::O)) => {
            a.push(Action::Return(Done::Committed));""")

mutant("M10d", ["P10", "L1"], "supervisor.rs", """    a.push(Action::ProbeOwner);
    s.wait = Wait::AwaitOwner;""", """    a.push(Action::Return(Done::Committed));
    s.wait = Wait::Finished;""")

mutant("M10", ["P10"], "supervisor.rs", """abort_and_clear(&mut s, &mut a, &reason, Done::Aborted(reason.clone()));""", """abort_and_clear(&mut s, &mut a, &reason, Done::Committed);""")

mutant("M11", ["L1"], "incumbent.rs", """            if s.session.sealed {
                fail(
                    &mut s,""", """            if false {
                fail(
                    &mut s,""")

mutant("M11b", ["L1"], "successor.rs", """        (Wait::Begun { .. } | Wait::Announced, Event::SendFailed) => {""", """        (Wait::Begun { .. } | Wait::Announced, Event::SendFailed) if false => {""")

mutant("M11d", ["L1", "P10"], "incumbent.rs", """            a.push(Action::AwaitTakeover);
            s.wait = Wait::CommitAcquire;""", """            a.push(Action::Exit(ExitKind::Committed));
            s.wait = Wait::Exited;""")

mutant("M11e", ["L4"], "incumbent.rs", """            if s.killed {
                a.push(Action::Exit(ExitKind::SuccessorStuck));
                s.wait = Wait::Exited;
            } else {""", """            if true {
                a.push(Action::Exit(ExitKind::SuccessorStuck));
                s.wait = Wait::Exited;
            } else {""")

mutant("M11c", ["L1"], "supervisor.rs", """            a.push(Action::ReleaseChild);""", """            a.push(Action::KillChild);""")

mutant("M12", ["L2", "P10"], "supervisor.rs", """    abort_n(a, s.id, &reason);
    a.push(Action::KillChild);
    abort_tail(s, a, reason);""", """    abort_n(a, s.id, &reason);
    abort_tail(s, a, reason);""")

mutant("M13", ["L2b"], "incumbent.rs", """        (Wait::AbortAcquire, Event::AcquireOk) => {
            s.lock = true;
            a.push(Action::Rebind);
            s.wait = Wait::AbortRebind;
        }""", """        (Wait::AbortAcquire, Event::AcquireOk) => {
            s.lock = true;
            a.push(Action::CallResume);
            s.wait = Wait::AbortResume { was_sealed: true };
        }""")

mutant("M14b", ["L3"], "supervisor.rs", """            (Wait::Probe(Some(n)), Event::Probed(owner)) if owner != n => {""", """            (Wait::Probe(Some(n)), Event::Probed(owner)) if false && owner != n => {""")

mutant("M14", ["L3", "P9", "P9b"], "incumbent.rs", """            s.session = Session::default();
""", """""")

mutant("M14c", ["P11"], "supervisor.rs", """            (Wait::Reap, Event::ReapFailed) => (Wait::Finished, vec![Action::ReturnErr]),""", """            (Wait::Reap, Event::ReapFailed) => (Wait::Delete, vec![Action::DeleteJournal]),""")
