//! Refinement: the recorded run is a path of the model.
//!
//! Each process's records are a sequence of *items* (an action and the step its
//! result started, a bare step, a flock attempt, a bind, a heartbeat frame).
//! This module finds an interleaving of those sequences, consistent with the
//! timestamps, that the model takes: every item becomes one or more of the
//! model's [`Act`]s, each must be in `Proto::actions` at that point, and the
//! kernels' state the model computes must be the state the process recorded.
//! Nothing here restates a transition: the model's `next_state` makes them.
//!
//! # Timing
//!
//! An item's span is `[pre, post]`. Item A may be linearized next only if no
//! other process's next item surely finished before A started
//! (`post < A.pre`): the Wing-Gong search over linearizations, so a timestamp
//! race between processes never fails a conforming trace. Items that are one
//! transition of the model (the Hello exchanges) take the union of their
//! spans. A process death nobody recorded (SIGKILL, a crash point's `_exit`,
//! exiting after its last record) is an optional `Crash` the search inserts
//! only when nothing else is enabled, after the process's last item.
//!
//! # Normalization
//!
//! The model's payloads are not the real ones (pids, deadlines, error text,
//! reports, handoff ids), so kernel states, queues and frames are compared by
//! their `Debug` text with string contents and digit runs masked and the
//! handoff ids renamed to the model's.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use stateright::Model;

use super::*;
use crate::conformance::{Item, Parsed, REx, SEx, terminal};
use handoff::trace::Act as TAct;

/// Real `HandoffId`s, renamed to the model's.
struct Norm {
    ids: Vec<(String, String)>,
}

impl Norm {
    fn text(&self, dbg: String) -> String {
        let mut s = dbg;
        for (real, tok) in &self.ids {
            s = s.replace(real, tok);
        }
        // Payload flags the consumer sets (the model's are defaults).
        for f in ["accept_closed", "healthz_ok", "supervisor_gone_payload"] {
            for v in ["true", "false"] {
                s = s.replace(&format!("{f}: {v}"), &format!("{f}: B"));
            }
        }
        for f in [
            "last_revision_per_shard",
            "advertised_revision_per_shard",
            "listening_on",
            "build_id",
        ] {
            s = blank_list(&s, f);
        }
        mask(&s)
    }

    fn of<T: std::fmt::Debug + ?Sized>(&self, x: &T) -> String {
        self.text(format!("{x:?}"))
    }
}

/// `field: [anything]` -> `field: [_]`.
fn blank_list(s: &str, field: &str) -> String {
    let key = format!("{field}: [");
    let mut out = String::new();
    let mut rest = s;
    while let Some(at) = rest.find(&key) {
        let start = at + key.len();
        out.push_str(&rest[..start]);
        let mut depth = 1;
        let mut end = start;
        for (i, c) in rest[start..].char_indices() {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                end = start + i;
                break;
            }
        }
        out.push('_');
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// String contents and digit runs out.
fn mask(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut esc = false;
    let mut digits = false;
    for c in s.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
                out.push('"');
            }
            continue;
        }
        if c == '"' {
            in_str = true;
            digits = false;
            out.push('"');
        } else if c.is_ascii_digit() {
            if !digits {
                out.push('#');
            }
            digits = true;
        } else {
            digits = false;
            out.push(c);
        }
    }
    out
}

/// An action only a cold start runs, or the exit that ends it.
fn is_cold_act(a: &ik::Action) -> bool {
    matches!(
        a,
        ik::Action::ColdTry | ik::Action::Exit(ik::ExitKind::ColdStarted)
    )
}

/// Which stream: 0 is S, then one per process slot, then one per slot's
/// heartbeat thread.
const S: usize = 0;
const fn slot(p: usize) -> usize {
    1 + p
}
const fn hb(p: usize) -> usize {
    1 + MAX_PROCS + p
}
const NSTREAMS: usize = 1 + 2 * MAX_PROCS;
/// The most handoffs one run may hold: slot `k` is handoff `k`'s successor.
const MAX_HANDOFFS: usize = MAX_PROCS - 1;
const FOREVER: u64 = u64::MAX;

/// How to build an act once the model's state is known (the `what` label of an
/// `Exec` act is the model's own head).
#[derive(Clone, Debug)]
enum Mk {
    Fixed(Act),
    SExec { fail: bool },
    OExec { p: usize, fail: bool },
    NExec { p: usize, fail: bool },
}

#[derive(Clone, Debug)]
enum Chk {
    /// The model's next S action is this one.
    HeadS(sk::Action),
    HeadR(sk::resume::Action),
    HeadI(usize, ik::Action),
    HeadN(usize, nk::Action),
    /// The frame the model would deliver is this one.
    RecvS(sk::Peer, Message),
    RecvI(usize, Message),
    RecvN(usize, Message),
    /// After the acts, the model's kernel is where the process recorded it.
    StepS(sk::State, Vec<sk::Action>),
    /// The shell ran this S action; the model had already run it.
    Swallowed(String, String),
    StepR(sk::resume::Wait, Vec<sk::resume::Action>),
    StepI(usize, ik::State, Vec<ik::Action>),
    StepN(usize, nk::State, Vec<nk::Action>),
}

#[derive(Clone, Debug)]
struct Plan {
    /// What it is, for diagnostics.
    what: String,
    lo: u64,
    hi: u64,
    consume: Vec<(usize, usize)>,
    acts: Vec<Mk>,
    pre: Vec<Chk>,
    post: Vec<Chk>,
    /// Takes the next swallowed S action.
    swallows: bool,
}

struct Ctx {
    proto: Proto,
    norm: Norm,
    streams: Vec<Vec<Item>>,
    hbs: [Vec<(u64, u64, bool, bool)>; MAX_PROCS],
    /// Items of the S stream before this index are a first supervisor's
    /// `resume_from_journal` over no journal: nothing in the model.
    s_silent: usize,
    /// Where each S process's items start.
    s_bounds: Vec<usize>,
    /// Items of P0's stream before this index are its cold start.
    p0_silent: usize,
    /// A cold start ran in slot `COLD` after the original incumbent died.
    cold: bool,
    /// Spawn time per slot (a successor that left no records still died after).
    spawn_t: [u64; MAX_PROCS],
}

#[derive(Clone)]
struct Search {
    cur: [usize; NSTREAMS],
    hbcur: [usize; MAX_PROCS],
    last_end: [u64; NSTREAMS],
    /// S actions the model ran together with the event that decided them
    /// (`s_fuse`: local actions and the `Return`): the shell's executions of
    /// them, still to come, are checked against these and change nothing.
    swallow: Vec<String>,
}

fn span(item: &Item) -> (u64, u64) {
    match item {
        Item::IStep(s) => (
            s.t,
            if matches!(s.event, ik::Event::Connected { .. }) {
                FOREVER
            } else {
                s.t
            },
        ),
        Item::NStep(s) => (
            s.t,
            if matches!(s.event, nk::Event::Handshake { .. }) {
                FOREVER
            } else {
                s.t
            },
        ),
        Item::SStep(s) => (s.t, s.t),
        Item::RStep(s) => (s.t, s.t),
        Item::IExec(e) => (
            e.pre,
            match (&e.act, e.post) {
                (ik::Action::Exit(_), _) => FOREVER,
                (_, Some(p)) => p,
                (_, None) => e.pre,
            },
        ),
        Item::NExec(e) => (e.pre, e.post.unwrap_or(e.pre)),
        Item::SExec(e) => (e.pre, e.post.unwrap_or(e.pre)),
        Item::RExec(e) => (e.pre, e.post.unwrap_or(e.pre)),
        Item::SStart { t, .. } | Item::RStart { t, .. } | Item::IStart { t, .. } => (*t, *t),
        Item::Lock { pre, post, .. } | Item::Bind { pre, post, .. } => (*pre, *post),
    }
}

/// The step an exec started, if any.
fn event_of<S, E: Clone, A>(e: &crate::conformance::Ex<S, E, A>) -> Option<E> {
    e.step.as_ref().map(|s| s.event.clone())
}

pub fn run(parsed: Vec<Parsed>) -> Result<(), String> {
    let is_s = |p: &Parsed| {
        p.items.iter().any(|i| {
            matches!(
                i,
                Item::SStart { .. } | Item::SExec(_) | Item::RStart { .. } | Item::RExec(_)
            )
        })
    };
    let (sprocs, rest): (Vec<Parsed>, Vec<Parsed>) = parsed.into_iter().partition(is_s);
    // S processes, by when they started.
    let first_t = |p: &Parsed| p.items.first().map_or(0, |i| span(i).0);
    let mut sprocs = sprocs;
    sprocs.sort_by_key(first_t);

    // Handoff k's successor is slot k: S's k-th start, in time.
    let mut starts: Vec<(u64, handoff::HandoffId)> = vec![];
    for p in &sprocs {
        for i in &p.items {
            if let Item::SStart { t, id, .. } = i {
                starts.push((*t, *id));
            }
        }
    }
    starts.sort_by_key(|x| x.0);
    if starts.len() > MAX_HANDOFFS {
        return Err(format!(
            "{} handoffs in one run: the model's bound is {MAX_HANDOFFS}",
            starts.len()
        ));
    }
    let mut spawns: Vec<(u64, u32, usize)> = vec![];
    for p in &sprocs {
        for &(t, pid) in &p.spawns {
            let k = starts.iter().filter(|(st, _)| *st <= t).count();
            spawns.push((t, pid, k));
        }
    }
    let mut spawn_t = [0u64; MAX_PROCS];
    let mut by_slot: [Option<Parsed>; MAX_PROCS] = std::array::from_fn(|_| None);
    let mut rest = rest;
    for &(t, pid, k) in &spawns {
        if k == 0 || k > MAX_HANDOFFS {
            return Err(format!("successor pid {pid} spawned outside a handoff"));
        }
        spawn_t[k] = t;
        if let Some(at) = rest.iter().position(|p| p.pid == pid) {
            by_slot[k] = Some(rest.remove(at));
        }
    }
    // What is left is the original incumbent, and after it a cold start (the
    // service manager restarting the unit), which has the last slot.
    rest.sort_by_key(|p| p.items.first().map_or(0, |i| span(i).0));
    if rest.len() > 2 || (rest.len() == 2 && by_slot[COLD].is_some()) {
        return Err(format!(
            "processes the model has no slot for: {:?}",
            rest.iter().map(|p| p.pid).collect::<Vec<_>>()
        ));
    }
    by_slot[0] = if rest.is_empty() {
        None
    } else {
        Some(rest.remove(0))
    };
    let mut cold = false;
    if let Some(c) = rest.pop() {
        by_slot[COLD] = Some(c);
        cold = true;
    }

    // Ids: the model's `hid(k)` for the k-th handoff.
    let mut ids = vec![];
    for (k, (_, id)) in starts.iter().enumerate() {
        let tok = format!("<H{}>", (b'a' + k as u8) as char);
        ids.push((id.0.hyphenated().to_string(), tok.clone()));
        ids.push((hid(k as u8 + 1).0.hyphenated().to_string(), tok));
    }

    // The protocol version the links speak: S's first `Done`.
    let mut proto_v = PV;
    'find: for p in &sprocs {
        for i in &p.items {
            if let Item::SExec(e) = i
                && let Some(sk::Event::Done { proto }) = event_of(e)
            {
                proto_v = proto;
                break 'find;
            }
        }
    }
    // A supervisor-less trace (a lone incumbent) has nothing to check.
    if sprocs.is_empty() {
        return Ok(());
    }

    let mut s_items = vec![];
    let mut s_bounds = vec![];
    for p in &sprocs {
        s_bounds.push(s_items.len());
        s_items.extend(p.items.iter().cloned());
    }
    // A first supervisor's resume is silent only over no journal.
    let mut s_silent = 0;
    if matches!(s_items.first(), Some(Item::RStart { .. })) {
        s_silent = s_items
            .iter()
            .position(|i| matches!(i, Item::SStart { .. }))
            .unwrap_or(s_items.len());
        for i in &s_items[..s_silent] {
            if let Item::RExec(e) = i
                && let Some(sk::resume::Event::Journal(Some(_))) = event_of(e)
            {
                return Err(
                    "the first supervisor found a journal: the model's first supervisor starts clean"
                        .into(),
                );
            }
        }
    }

    let mut streams: Vec<Vec<Item>> = vec![vec![]; NSTREAMS];
    streams[S] = s_items;
    let mut hbs: [Vec<_>; MAX_PROCS] = std::array::from_fn(|_| vec![]);
    let mut p0_silent = 0;
    for (k, p) in by_slot.iter().enumerate() {
        if let Some(p) = p {
            streams[slot(k)] = p.items.clone();
            hbs[k] = p.heartbeats.clone();
            hbs[k].sort_by_key(|h| h.0);
            if k == 0 {
                // Its cold start (`acquire_cold_start`'s items and the bind)
                // is the model's initial state.
                p0_silent = p
                    .items
                    .iter()
                    .position(|i| match i {
                        Item::IStep(_) => true,
                        Item::IExec(e) => !is_cold_act(&e.act),
                        _ => false,
                    })
                    .unwrap_or(p.items.len());
            }
        }
    }

    if std::env::var_os("REFINE_DEBUG").is_some() {
        for (i, st) in streams.iter().enumerate() {
            eprintln!("stream {i}: {} items; spawn_t {:?}", st.len(), spawn_t);
        }
    }
    let ctx = Ctx {
        proto: Proto {
            max_crashes: 200,
            max_faults: 200,
            max_handoffs: MAX_HANDOFFS as u8,
            restart: true,
            max_restarts: MAX_HANDOFFS as u8,
            retry: true,
            proto: proto_v,
            ext: EXT_ALL,
            cold_start: true,
            hang_n: true,
            ..main_cfg()
        },
        norm: Norm { ids },
        streams,
        hbs,
        s_silent,
        s_bounds,
        p0_silent,
        cold,
        spawn_t,
    };
    let w = ctx.proto.init_states().remove(0);
    let mut st = Search {
        cur: [0; NSTREAMS],
        hbcur: [0; MAX_PROCS],
        last_end: [0; NSTREAMS],
        swallow: vec![],
    };
    for k in 0..MAX_PROCS {
        st.last_end[slot(k)] = ctx.spawn_t[k];
    }
    let mut seen = HashSet::new();
    let mut best = Best::default();
    let mut path = vec![];
    // The search recurses once per linearized step, and a long wait (a probe
    // that connects every 20 ms for a second) is hundreds of steps: a test
    // thread's 2 MB stack is not enough, so the search gets its own.
    let found = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("refine".into())
            .stack_size(1 << 30)
            .spawn_scoped(scope, || ctx.dfs(w, st, &mut seen, &mut best, &mut path))
            .expect("spawn the refinement search")
            .join()
            .expect("the refinement search panicked")
    });
    if found {
        Ok(())
    } else {
        Err(best.report(&ctx))
    }
}

#[derive(Default)]
struct Best {
    depth: usize,
    path: Vec<String>,
    stuck: Vec<String>,
}

impl Best {
    fn report(&self, ctx: &Ctx) -> String {
        let tail = self.path.len().saturating_sub(12);
        format!(
            "the model forbids this run. {} steps linearized; the last ones:\n  {}\nthen nothing could go on:\n  {}\n(handoff ids and payloads are normalized; pids in the model are slots P0..P3)\nproto {}",
            self.depth,
            self.path[tail..].join("\n  "),
            self.stuck.join("\n  "),
            ctx.proto.proto
        )
    }
}

impl Ctx {
    fn remaining(&self, st: &Search) -> bool {
        (0..NSTREAMS).any(|s| s < 4 && st.cur[s] < self.streams[s].len())
            || (0..MAX_PROCS).any(|p| st.hbcur[p] < self.hbs[p].len())
    }

    fn dfs(
        &self,
        w: W,
        st: Search,
        seen: &mut HashSet<u64>,
        best: &mut Best,
        path: &mut Vec<String>,
    ) -> bool {
        if !self.remaining(&st) {
            return true;
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (st.cur, st.hbcur).hash(&mut h);
        w.hash(&mut h);
        if !seen.insert(h.finish()) {
            return false;
        }
        let mut stuck = vec![];
        let mut cands: Vec<(usize, Plan)> = vec![];
        for s in 0..=MAX_PROCS {
            for plan in self.plans(&w, &st, s, &mut stuck) {
                cands.push((s, plan));
            }
        }
        for p in 0..MAX_PROCS {
            if let Some(plan) = self.hb_plan(&st, p) {
                cands.push((hb(p), plan));
            }
        }
        // The earliest start first: the real order is usually the one taken.
        cands.sort_by_key(|(_, p)| p.lo);
        let his = self.next_his(&st);
        for (_, plan) in cands {
            // A may go next only if no other process's next item surely
            // finished before A started.
            if let Some((t, hi)) = his
                .iter()
                .find(|(t, hi)| !plan.consume.iter().any(|(c, _)| c == t) && *hi < plan.lo)
            {
                stuck.push(format!(
                    "{}: out of order (stream {t}'s next step ended at {hi}, before this began at {})",
                    plan.what, plan.lo
                ));
                continue;
            }
            match self.apply(&w, &plan) {
                Ok((w2, early)) => {
                    let mut st2 = st.clone();
                    if plan.swallows {
                        st2.swallow.remove(0);
                    }
                    st2.swallow.extend(early);
                    for &(c, n) in &plan.consume {
                        // A stream's end is its own last item's, not the union
                        // a joint plan spans.
                        let end = if c >= hb(0) {
                            let h = &self.hbs[c - hb(0)][st.hbcur[c - hb(0)] + n - 1];
                            h.1
                        } else {
                            let it = &self.streams[c][st.cur[c] + n - 1];
                            let (lo, hi) = raw_span(it);
                            if hi == FOREVER { lo } else { hi }
                        };
                        if c >= hb(0) {
                            st2.hbcur[c - hb(0)] += n;
                        } else {
                            st2.cur[c] += n;
                        }
                        st2.last_end[c] = st2.last_end[c].max(end);
                    }
                    path.push(plan.what.clone());
                    if path.len() > best.depth {
                        best.depth = path.len();
                        best.path = path.clone();
                    }
                    if self.dfs(w2, st2, seen, best, path) {
                        return true;
                    }
                    path.pop();
                }
                Err(e) => stuck.push(format!("{}: {e}", plan.what)),
            }
        }
        // Nothing went: a successor may have hung (it leaves no record), or a
        // process may have died where nobody saw it.
        for p in 1..MAX_PROCS {
            if !(w.ps[p].alive
                && w.ps[p].succ.is_some()
                && !w.ps[p].hung
                && st.cur[slot(p)] == self.streams[slot(p)].len())
            {
                continue;
            }
            let act = Act::NHang(p);
            let mut v = vec![];
            self.proto.actions(&w, &mut v);
            if !v.contains(&act) {
                continue;
            }
            if let Some(w2) = self.proto.next_state(&w, act) {
                path.push(format!("(unrecorded hang of P{p})"));
                let d = self.dfs(w2, st.clone(), seen, best, path);
                if d {
                    return true;
                }
                path.pop();
            }
        }
        for who in self.deaths(&w, &st) {
            let act = Act::Crash(who);
            let lo = match who {
                Who::S | Who::SPanic => st.last_end[S],
                Who::P(p) => st.last_end[slot(p)],
            };
            // Only after everything that surely finished before it.
            if his.iter().any(|(_, hi)| *hi < lo) {
                continue;
            }
            let mut v = vec![];
            self.proto.actions(&w, &mut v);
            if !v.contains(&act) {
                continue;
            }
            if let Some(w2) = self.proto.next_state(&w, act) {
                path.push(format!("(unrecorded death of {who:?})"));
                let d = self.dfs(w2, st.clone(), seen, best, path);
                if d {
                    return true;
                }
                path.pop();
            }
        }
        if path.len() >= best.depth {
            best.depth = path.len();
            best.path = path.clone();
            best.stuck = stuck;
        }
        false
    }

    /// Processes that may have died unseen: alive in the model, all their
    /// items done.
    fn deaths(&self, w: &W, st: &Search) -> Vec<Who> {
        let mut out = vec![];
        if w.s.alive
            && (st.cur[S] == self.streams[S].len()
                || self.s_bounds.iter().skip(1).any(|&b| b == st.cur[S]))
        {
            out.push(Who::S);
        }
        for p in 0..MAX_PROCS {
            if w.ps[p].alive && st.cur[slot(p)] == self.streams[slot(p)].len() {
                out.push(Who::P(p));
            }
        }
        out
    }

    /// `(stream, hi)` of the next item of every stream.
    fn next_his(&self, st: &Search) -> Vec<(usize, u64)> {
        let mut m = vec![];
        for s in 0..=MAX_PROCS {
            if let Some(i) = self.streams[s].get(st.cur[s]) {
                m.push((s, span(i).1));
            }
        }
        for p in 0..MAX_PROCS {
            if let Some(h) = self.hbs[p].get(st.hbcur[p]) {
                m.push((hb(p), h.1));
            }
        }
        m
    }

    fn hb_plan(&self, st: &Search, p: usize) -> Option<Plan> {
        let &(pre, post, _ok, incumbent) = self.hbs[p].get(st.hbcur[p])?;
        let e = if incumbent {
            Ext::OHeartbeat(p)
        } else {
            Ext::NHeartbeat(p)
        };
        Some(Plan {
            what: format!("P{p} heartbeat thread writes a frame ({incumbent})"),
            lo: pre,
            hi: post,
            consume: vec![(hb(p), 1)],
            acts: vec![Mk::Fixed(Act::Ext(e))],
            pre: vec![],
            post: vec![],
            swallows: false,
        })
    }

    fn mk(&self, w: &W, m: &Mk) -> Act {
        match m {
            Mk::Fixed(a) => a.clone(),
            Mk::SExec { fail } => Act::SExec {
                fail: *fail,
                what: w.s.q.first().map(lbl).unwrap_or_default(),
            },
            Mk::OExec { p, fail } => Act::OExec {
                p: *p,
                fail: *fail,
                what: w.ps[*p].iq.first().map(lbl).unwrap_or_default(),
            },
            Mk::NExec { p, fail } => Act::NExec {
                p: *p,
                fail: *fail,
                what: w.ps[*p].nq.first().map(lbl).unwrap_or_default(),
            },
        }
    }

    fn head_check(&self, w: &W, c: &Chk) -> Result<(), String> {
        let n = &self.norm;
        let eq = |what: &str, real: String, model: Option<String>| match model {
            Some(m) if m == real => Ok(()),
            Some(m) => Err(format!(
                "{what}: the shell ran {real} where the model has {m}"
            )),
            None => Err(format!(
                "{what}: the shell ran {real}; the model has nothing queued"
            )),
        };
        match c {
            Chk::HeadS(a) => eq("S", n.of(a), w.s.q.first().map(|x| n.of(x))),
            Chk::HeadR(a) => eq(
                "S resume",
                n.of(a),
                w.s.rk
                    .as_ref()
                    .and_then(|(_, q)| q.first())
                    .map(|x| n.of(x)),
            ),
            Chk::HeadI(p, a) => eq(
                &format!("P{p}"),
                n.of(a),
                w.ps[*p].iq.first().map(|x| n.of(x)),
            ),
            Chk::HeadN(p, a) => eq(
                &format!("P{p}"),
                n.of(a),
                w.ps[*p].nq.first().map(|x| n.of(x)),
            ),
            Chk::Swallowed(real, expected) if real != expected => Err(format!(
                "S: the shell ran {real} where the model, which ran it with the event that decided it, expects {expected}"
            )),
            Chk::RecvS(peer, m) => {
                let c = match peer {
                    sk::Peer::O => &w.ochan,
                    sk::Peer::N => &w.nchan,
                };
                eq(
                    "S receives",
                    n.of(m),
                    c.as_ref().and_then(|c| c.p2s.first()).map(|x| n.of(x)),
                )
            }
            Chk::RecvI(p, m) => eq(
                &format!("P{p} receives"),
                n.of(m),
                w.ochan
                    .as_ref()
                    .and_then(|c| c.s2p.first())
                    .map(|x| n.of(x)),
            ),
            Chk::RecvN(p, m) => eq(
                &format!("P{p} receives"),
                n.of(m),
                w.nchan
                    .as_ref()
                    .and_then(|c| c.s2p.first())
                    .map(|x| n.of(x)),
            ),
            _ => Ok(()),
        }
    }

    fn post_check(&self, w: &W, c: &Chk) -> Result<(), String> {
        let n = &self.norm;
        let eq = |what: &str, real: String, model: String| {
            if real == model {
                Ok(())
            } else {
                Err(format!(
                    "{what}: recorded {real}, the model computes {model}"
                ))
            }
        };
        match c {
            Chk::StepS(after, actions) => match self.fused(w, actions) {
                // The model ran a prefix with the event; what it has left is
                // the rest, and its kernel is gone if it returned.
                Some(k) if k > 0 => eq(
                    "S kernel after the actions it ran with the event",
                    n.of(&actions[k..]),
                    n.of(&w.s.q),
                ),
                _ => eq(
                    "S kernel",
                    n.of(&(Some(after), actions)),
                    n.of(&(w.s.k.as_ref(), &w.s.q)),
                ),
            },
            Chk::StepR(after, actions) => eq(
                "S resume",
                n.of(&Some((after, actions))),
                n.of(&w.s.rk.as_ref().map(|(a, b)| (a, b))),
            ),
            Chk::StepI(p, after, actions) => eq(
                &format!("P{p} incumbent kernel"),
                n.of(&(Some(after), actions)),
                n.of(&(w.ps[*p].inc.as_ref(), &w.ps[*p].iq)),
            ),
            Chk::StepN(p, after, actions) => eq(
                &format!("P{p} successor kernel"),
                n.of(&(Some(after), actions)),
                n.of(&(w.ps[*p].succ.as_ref(), &w.ps[*p].nq)),
            ),
            _ => Ok(()),
        }
    }

    /// How many of `actions` the model already ran (`s_fuse`), when what it has
    /// left is the rest.
    fn fused(&self, w: &W, actions: &[sk::Action]) -> Option<usize> {
        let k = actions.len().checked_sub(w.s.q.len())?;
        let n = &self.norm;
        (n.of(&actions[k..]) == n.of(&w.s.q)).then_some(k)
    }

    /// Apply a plan; also the S actions the model ran early.
    fn apply(&self, w: &W, plan: &Plan) -> Result<(W, Vec<String>), String> {
        for c in &plan.pre {
            self.head_check(w, c)?;
        }
        let mut w = w.clone();
        for m in &plan.acts {
            let act = self.mk(&w, m);
            let mut v = vec![];
            self.proto.actions(&w, &mut v);
            if !v.contains(&act) {
                return Err(format!("the model does not enable {act:?} here"));
            }
            w = self
                .proto
                .next_state(&w, act)
                .ok_or_else(|| "no next state".to_string())?;
        }
        let mut early = vec![];
        for c in &plan.post {
            self.post_check(&w, c)?;
            if let Chk::StepS(_, actions) = c
                && let Some(k) = self.fused(&w, actions)
            {
                early.extend(actions[..k].iter().map(|a| self.norm.of(a)));
            }
        }
        Ok((w, early))
    }
}

/// An item's span without the conservative stretch `span` gives joint items.
fn raw_span(item: &Item) -> (u64, u64) {
    match item {
        Item::IStep(s) => (s.t, s.t),
        Item::NStep(s) => (s.t, s.t),
        other => span(other),
    }
}

fn plan(what: String, lo: u64, hi: u64, stream: usize) -> Plan {
    Plan {
        what,
        lo,
        hi,
        consume: vec![(stream, 1)],
        acts: vec![],
        pre: vec![],
        post: vec![],
        swallows: false,
    }
}

impl Ctx {
    fn plans(&self, w: &W, st: &Search, s: usize, stuck: &mut Vec<String>) -> Vec<Plan> {
        let Some(item) = self.streams[s].get(st.cur[s]) else {
            return vec![];
        };
        if s == S {
            self.s_plans(w, st, item, stuck)
        } else {
            self.p_plans(w, st, s - 1, item, stuck)
        }
    }

    fn s_plans(&self, w: &W, st: &Search, item: &Item, stuck: &mut Vec<String>) -> Vec<Plan> {
        let silent = st.cur[S] < self.s_silent;
        let (lo, hi) = span(item);
        if let Some(expected) = st.swallow.first() {
            // The model already ran this one.
            let Item::SExec(e) = item else {
                stuck.push(format!("S: {item:?} where {expected} is still to be run"));
                return vec![];
            };
            let mut p = plan(
                format!("S: {:?} (already run in the model)", e.act),
                lo,
                hi,
                S,
            );
            p.pre = vec![Chk::Swallowed(self.norm.of(&e.act), expected.clone())];
            p.swallows = true;
            return vec![p];
        }
        match item {
            Item::SStart { state, actions, .. } => {
                let mut p = plan("S starts a handoff".into(), lo, hi, S);
                p.acts = vec![Mk::Fixed(Act::SStart)];
                p.post = vec![Chk::StepS(state.clone(), actions.clone())];
                vec![p]
            }
            Item::RStart { wait, actions, .. } => {
                let mut p = plan("S restarts: resume_from_journal".into(), lo, hi, S);
                if !silent {
                    // A supervisor process that came back, or the settle a
                    // handoff runs over the journal it finds.
                    p.acts = vec![Mk::Fixed(if w.s.alive {
                        Act::SSettle
                    } else {
                        Act::SRestart
                    })];
                    p.post = vec![Chk::StepR(*wait, actions.clone())];
                }
                vec![p]
            }
            Item::RExec(e) => self.r_plans(st, e, silent, stuck),
            Item::SExec(e) => self.s_exec_plans(w, st, e, stuck),
            other => {
                stuck.push(format!("S: unexpected item {other:?}"));
                vec![]
            }
        }
    }

    fn r_plans(&self, st: &Search, e: &REx, silent: bool, stuck: &mut Vec<String>) -> Vec<Plan> {
        use sk::resume::{Action as A, Event as E};
        let (lo, hi) = span(&Item::RExec(e.clone()));
        let mut p = plan(format!("S resume: {:?}", e.act), lo, hi, S);
        if silent {
            return vec![p];
        }
        let ev = event_of(e);
        let act = match (&e.act, &ev) {
            (_, None) => Act::SResume { fail: false },
            (A::ReadJournal, Some(E::Journal(_)))
            | (A::ProbeIncumbent, Some(E::Probed { .. }))
            | (A::ReapSuccessor, Some(E::Reaped))
            | (A::DeleteJournal, Some(E::DeleteOk)) => Act::SResume { fail: false },
            (A::ReadJournal, Some(E::JournalReadFailed))
            | (A::DeleteJournal, Some(E::DeleteFailed)) => Act::SResume { fail: true },
            (A::ProbeIncumbent, Some(E::ProbeTimedOut)) => {
                // The model's `SResumeGaveUp` also ends the return that follows.
                if matches!(
                    self.streams[S].get(st.cur[S] + 1),
                    Some(Item::RExec(n)) if n.act == A::ReturnTimedOut
                ) {
                    p.consume = vec![(S, 2)];
                }
                Act::SResumeGaveUp
            }
            (a, ev) => {
                stuck.push(format!("S resume: {a:?} with {ev:?} is not in the model"));
                return vec![];
            }
        };
        p.acts = vec![Mk::Fixed(act)];
        p.pre = vec![Chk::HeadR(e.act.clone())];
        if let Some(s) = &e.step {
            p.post = vec![Chk::StepR(s.after, s.actions.clone())];
        }
        vec![p]
    }

    fn s_exec_plans(&self, w: &W, st: &Search, e: &SEx, stuck: &mut Vec<String>) -> Vec<Plan> {
        use sk::Event as E;
        let (lo, hi) = span(&Item::SExec(e.clone()));
        let mut base = plan(format!("S: {:?}", e.act), lo, hi, S);
        base.pre = vec![Chk::HeadS(e.act.clone())];
        if let Some(s) = &e.step {
            base.post = vec![Chk::StepS(s.after.clone(), s.actions.clone())];
        }
        let ev = event_of(e);
        let one = |mut p: Plan, act: Mk| {
            p.acts = vec![act];
            p
        };
        match (&e.act, ev) {
            (sk::Action::ConnectO, Some(E::Done { .. })) => {
                let o = w.sock_owner;
                let Some(Item::IStep(os)) = self.streams[slot(o)].get(st.cur[slot(o)]) else {
                    stuck.push(format!(
                        "S connected to P{o}, which recorded no accept to match"
                    ));
                    return vec![];
                };
                if !matches!(os.event, ik::Event::Connected { .. }) {
                    stuck.push(format!(
                        "S connected to P{o}, whose next step is {:?}",
                        os.event
                    ));
                    return vec![];
                }
                let mut p = one(base, Mk::Fixed(Act::SConnectOk));
                p.consume.push((slot(o), 1));
                p.lo = p.lo.min(os.t);
                p.hi = p.hi.max(os.t);
                p.post
                    .push(Chk::StepI(o, os.after.clone(), os.actions.clone()));
                vec![p]
            }
            (sk::Action::ConnectO, Some(E::StepFailed)) => vec![
                one(base.clone(), Mk::Fixed(Act::SConnectFail { ghost: true })),
                one(base, Mk::Fixed(Act::SConnectFail { ghost: false })),
            ],
            (sk::Action::SpawnN, Some(E::Spawned)) => vec![one(base, Mk::Fixed(Act::SSpawnOk))],
            (sk::Action::SpawnN, Some(E::StepFailed)) => {
                vec![one(base, Mk::Fixed(Act::SSpawnFail))]
            }
            (sk::Action::HelloN, Some(E::Done { .. })) => {
                let n = w.n_idx;
                if n >= MAX_PROCS {
                    stuck.push("HelloN with no successor".into());
                    return vec![];
                }
                let items = &self.streams[slot(n)][st.cur[slot(n)]..];
                // Hello out, HelloAck in, the handshake done: what the model's
                // `SHelloOk` is. `wait_for_begin`'s step stays its own item.
                let mut k = 0;
                for (i, it) in items.iter().enumerate().take(4) {
                    let ok = match (i, it) {
                        (0, Item::NStep(s)) => matches!(s.event, nk::Event::Handshake { .. }),
                        (1, Item::NExec(x)) => matches!(x.act, nk::Action::Send { .. }),
                        (2, Item::NExec(x)) => x.act == nk::Action::ReadFrame,
                        (3, Item::NExec(x)) => x.act == nk::Action::Handshook,
                        _ => false,
                    };
                    if !ok {
                        break;
                    }
                    k += 1;
                }
                if k == 0 {
                    stuck.push(format!(
                        "S completed Hello with P{n}, which recorded no Hello"
                    ));
                    return vec![];
                }
                let mut p = one(base, Mk::Fixed(Act::SHelloOk));
                p.consume.push((slot(n), k));
                for it in &items[..k] {
                    let (a, b) = raw_span(it);
                    p.lo = p.lo.min(a);
                    p.hi = p.hi.max(b);
                }
                vec![p]
            }
            (sk::Action::HelloN, Some(E::StepFailed)) => {
                vec![one(base, Mk::Fixed(Act::SHelloFail))]
            }
            (sk::Action::Read { .. } | sk::Action::ReadMore, Some(E::Recv(m))) => {
                let peer = match &e.act {
                    sk::Action::Read { peer, .. } => *peer,
                    _ => match w.s.reading {
                        Some(p) => p,
                        None => {
                            stuck.push("ReadMore before any Read".into());
                            return vec![];
                        }
                    },
                };
                let mut p = one(base, Mk::Fixed(Act::SRecv));
                p.pre.push(Chk::RecvS(peer, m));
                vec![p]
            }
            (sk::Action::Read { .. } | sk::Action::ReadMore, Some(E::ReadFailed(_))) => {
                vec![one(base, Mk::Fixed(Act::SEof))]
            }
            (sk::Action::Read { .. } | sk::Action::ReadMore, Some(E::Timeout { wall_clock })) => {
                vec![one(base, Mk::Fixed(Act::STimeout { wall: wall_clock }))]
            }
            (sk::Action::ProbeOwner, Some(E::Owner { .. } | E::OwnerForeign { .. })) => {
                vec![one(base, Mk::Fixed(Act::SProbe))]
            }
            (sk::Action::ProbeOwner, Some(E::OwnerTimeout)) => {
                vec![one(base, Mk::Fixed(Act::SOwnerTimeout))]
            }
            (sk::Action::CheckChild, Some(E::ChildAlive | E::ChildDead)) => {
                vec![one(base, Mk::Fixed(Act::SCheckChild))]
            }
            (sk::Action::CheckPeer(_), Some(E::PeerAlive | E::PeerGone)) => {
                vec![one(base, Mk::Fixed(Act::SCheckPeer))]
            }
            (_, None) => vec![one(base, Mk::SExec { fail: false })],
            (a, Some(ev @ (E::SendFailed(_) | E::JournalFailed)))
                if !matches!(a, sk::Action::ConnectO) =>
            {
                let _ = ev;
                vec![one(base, Mk::SExec { fail: true })]
            }
            (a, ev) => {
                stuck.push(format!("S: {a:?} yielding {ev:?} is not in the model"));
                vec![]
            }
        }
    }

    fn p_plans(
        &self,
        w: &W,
        st: &Search,
        p: usize,
        item: &Item,
        stuck: &mut Vec<String>,
    ) -> Vec<Plan> {
        let at = st.cur[slot(p)];
        let (lo, hi) = span(item);
        let who = format!("P{p}");
        let silent_prefix = p == 0 && at < self.p0_silent;
        let is_cold = self.cold && p == COLD;
        // The original incumbent's cold start is the model's initial state.
        if silent_prefix && matches!(item, Item::IStart { .. } | Item::IExec(_) | Item::IStep(_)) {
            return vec![plan(format!("{who}: cold start"), lo, hi, slot(p))];
        }
        match item {
            Item::IStart { state, actions, .. } => {
                let mut pl = plan(format!("{who} starts cold"), lo, hi, slot(p));
                pl.acts = vec![Mk::Fixed(Act::CStart)];
                pl.post = vec![Chk::StepI(p, state.clone(), actions.clone())];
                vec![pl]
            }
            Item::IStep(s) => match &s.event {
                ik::Event::Connected { .. } => {
                    stuck.push(format!(
                        "{who}: accepted a connection, waiting for S's side"
                    ));
                    vec![]
                }
                ik::Event::ConnectFailed => {
                    let mk = |extra: bool| {
                        let mut pl = plan(
                            format!("{who} accepts a connection that fails"),
                            lo,
                            hi,
                            slot(p),
                        );
                        pl.acts = if extra {
                            vec![
                                Mk::Fixed(Act::Ext(Ext::ClientGhost(p))),
                                Mk::Fixed(Act::OAcceptGhost(p)),
                            ]
                        } else {
                            vec![Mk::Fixed(Act::OAcceptGhost(p))]
                        };
                        pl.post = vec![Chk::StepI(p, s.after.clone(), s.actions.clone())];
                        pl
                    };
                    vec![mk(false), mk(true)]
                }
                other => {
                    stuck.push(format!("{who}: a step with no action before it: {other:?}"));
                    vec![]
                }
            },
            Item::IExec(e) => {
                use ik::Event as E;
                let mut base = plan(format!("{who}: {:?}", e.act), lo, hi, slot(p));
                base.pre = vec![Chk::HeadI(p, e.act.clone())];
                if let Some(s) = &e.step {
                    base.post = vec![Chk::StepI(p, s.after.clone(), s.actions.clone())];
                }
                let ev = event_of(e);
                let one = |mut b: Plan, a: Act| {
                    b.acts = vec![Mk::Fixed(a)];
                    vec![b]
                };
                match (&e.act, ev) {
                    (ik::Action::ReadFrame, Some(E::Frame(m))) => {
                        let mut b = base;
                        b.pre.push(Chk::RecvI(p, m));
                        one(b, Act::ORecv(p))
                    }
                    (ik::Action::ReadFrame, Some(E::Eof)) => one(base, Act::OEof(p)),
                    (
                        ik::Action::CallDrain { .. }
                        | ik::Action::CallSeal
                        | ik::Action::CallResume,
                        Some(E::DrainOk(_) | E::SealOk(_) | E::ResumeOk),
                    ) => one(base, Act::OHook { p, ok: true }),
                    (
                        ik::Action::CallDrain { .. }
                        | ik::Action::CallSeal
                        | ik::Action::CallResume,
                        Some(E::DrainErr | E::SealErr(_) | E::ResumeErr(_)),
                    ) => one(base, Act::OHook { p, ok: false }),
                    (
                        ik::Action::AcquireLock { .. } | ik::Action::AwaitTakeover,
                        Some(E::AcquireOk),
                    ) => one(base, Act::OAcqOk(p)),
                    (
                        ik::Action::AcquireLock { .. } | ik::Action::AwaitTakeover,
                        Some(E::AcquireErr),
                    ) => one(base, Act::OAcqErr(p)),
                    (
                        ik::Action::AcquireLock { .. } | ik::Action::AwaitTakeover,
                        Some(E::TakenOver),
                    ) => one(base, Act::OTakenOver(p)),
                    (
                        ik::Action::AcquireLock { .. } | ik::Action::AwaitTakeover,
                        Some(E::TakeoverTimedOut),
                    ) => one(base, Act::OTimeout(p)),
                    // The model's `OKill` yields `TakenOver` itself when the
                    // successor bound in the meantime.
                    (ik::Action::KillSuccessor, Some(E::SuccessorKilled | E::TakenOver)) => {
                        one(base, Act::OKill(p))
                    }
                    (ik::Action::Rebind, Some(E::RebindOk)) => one(base, Act::ORebind(p)),
                    (ik::Action::ColdTry, Some(E::AcquireOk | E::ColdHeld { .. })) => {
                        one(base, Act::OColdTry(p))
                    }
                    (_, None) => {
                        let mut b = base;
                        b.acts = vec![Mk::OExec { p, fail: false }];
                        vec![b]
                    }
                    (ik::Action::Send(_) | ik::Action::SendHeartbeat, Some(E::SendFailed)) => {
                        let mut b = base;
                        b.acts = vec![Mk::OExec { p, fail: true }];
                        vec![b]
                    }
                    (a, ev) => {
                        stuck.push(format!("{who}: {a:?} yielding {ev:?} is not in the model"));
                        vec![]
                    }
                }
            }
            Item::NStep(s) => match &s.event {
                nk::Event::Handshake { .. } => {
                    // With S's side alive this is the joint `SHelloOk`, which
                    // takes the item with it. With S gone (or its end of the
                    // connection closed) N handshakes alone, and the write or
                    // the read that follows fails.
                    let mut pl = plan(
                        format!("{who} handshakes against a closed connection"),
                        lo,
                        hi,
                        slot(p),
                    );
                    pl.acts = vec![Mk::Fixed(Act::NHello(p))];
                    pl.post = vec![Chk::StepN(p, s.after.clone(), s.actions.clone())];
                    vec![pl]
                }
                nk::Event::WaitForBegin => {
                    // The model's `SHelloOk` already took this step.
                    let mut pl = plan(format!("{who} calls wait_for_begin"), lo, hi, slot(p));
                    pl.post = vec![Chk::StepN(p, s.after.clone(), s.actions.clone())];
                    vec![pl]
                }
                nk::Event::Announce(_) => {
                    let mut pl = plan(format!("{who} announces readiness"), lo, hi, slot(p));
                    pl.acts = vec![Mk::Fixed(Act::NAnnounce(p))];
                    pl.post = vec![Chk::StepN(p, s.after.clone(), s.actions.clone())];
                    vec![pl]
                }
                other => {
                    stuck.push(format!("{who}: a step with no action before it: {other:?}"));
                    vec![]
                }
            },
            Item::NExec(e) => {
                use nk::Event as E;
                if matches!(
                    w.ps[p].succ.as_ref().map(|k| k.wait),
                    Some(nk::Wait::Init | nk::Wait::Ack)
                ) && w.ps[p].nq.is_empty()
                {
                    stuck.push(format!("{who}: in its handshake, waiting for S's side"));
                    return vec![];
                }
                let mut base = plan(format!("{who}: {:?}", e.act), lo, hi, slot(p));
                base.pre = vec![Chk::HeadN(p, e.act.clone())];
                if let Some(s) = &e.step {
                    base.post = vec![Chk::StepN(p, s.after.clone(), s.actions.clone())];
                }
                match (&e.act, event_of(e)) {
                    (nk::Action::ReadFrame, Some(E::Frame(m))) => {
                        base.pre.push(Chk::RecvN(p, m));
                        base.acts = vec![Mk::Fixed(Act::NRecv(p))];
                        vec![base]
                    }
                    (nk::Action::ReadFrame, Some(E::ReadFailed)) => {
                        base.acts = vec![Mk::Fixed(Act::NEof(p))];
                        vec![base]
                    }
                    (_, None) => {
                        base.acts = vec![Mk::NExec { p, fail: false }];
                        vec![base]
                    }
                    (nk::Action::Send { .. }, Some(E::SendFailed)) => {
                        base.acts = vec![Mk::NExec { p, fail: true }];
                        vec![base]
                    }
                    (a, ev) => {
                        stuck.push(format!("{who}: {a:?} yielding {ev:?} is not in the model"));
                        vec![]
                    }
                }
            }
            Item::Lock { ok, .. } => {
                let mut pl = plan(format!("{who} takes the flock: {ok}"), lo, hi, slot(p));
                // A successor's own acquire between `Begin` and `Ready`; a
                // failed attempt that it retries is not a transition (one that
                // is the end of it is an unrecorded death).
                if *ok && !silent_prefix && p > 0 && !is_cold {
                    pl.acts = vec![Mk::Fixed(Act::NAcquire(p))];
                }
                vec![pl]
            }
            Item::Bind { ok, .. } => {
                let mut pl = plan(
                    format!("{who} binds the control socket: {ok}"),
                    lo,
                    hi,
                    slot(p),
                );
                if !silent_prefix && p > 0 && !is_cold {
                    pl.acts = vec![Mk::Fixed(if *ok {
                        Act::NBind(p)
                    } else {
                        Act::Ext(Ext::NBindFail(p))
                    })];
                }
                vec![pl]
            }
            other => {
                stuck.push(format!("{who}: unexpected item {other:?}"));
                vec![]
            }
        }
    }
}
