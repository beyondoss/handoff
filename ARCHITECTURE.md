# handoff Architecture

Takes a running stateful daemon (incumbent), drains its in-flight connections, seals its on-disk state, and hands listener FDs + data-dir ownership to a freshly-spawned successor binary — with no TCP connections dropped and no acked writes lost.

## Roles

Three processes participate in any swap:

| Role | Symbol | What It Owns | Lifetime |
|------|--------|--------------|----------|
| Supervisor | S | Bound listener FDs, spawn policy | Entire service lifetime |
| Incumbent | O | Data-dir flock, active writer segments, accept loop | Until `Commit` received |
| Successor | N | Nothing until `Begin` | Spawned by S; takes ownership on `Begin` |

The supervisor is the only long-lived process. Primitives (O and N) come and go; the supervisor's FDs keep the kernel-side sockets open across swaps so the accept queue absorbs gaps.

## Data Flow

### Happy path

```
TRIGGER arrives at supervisor
        │
        ▼
S: try_lock(in_flight)? ──HELD──► Error::HandoffInProgress (caller)
        │
      ACQUIRED
        │
        ▼
S connects to O's Unix socket
O → S: Hello(incumbent, pid, build_id, proto range)
S → O: HelloAck(chosen_version, handoff_id)
        │
        ▼
S creates socketpair(S-end, N-end)
S forks+execs N with:
  HANDOFF_ROLE=successor
  HANDOFF_SOCK_FD=<n_end_fd>
  LISTEN_FDS=<count>       (listener FDs dup2'd to FD 3, 4, …)
  LISTEN_FDNAMES=<names>
        │
        ▼
N → S: Hello(successor, pid)
S → N: HelloAck(chosen_version, handoff_id)   ← S verifies pid matches spawned child
        │
        ▼
        │── DRAIN ──────────────────────────────────────────────────────┐
        │                                                                │
S → O: PrepareHandoff(handoff_id, successor_pid, deadline_ms,          │
                       drain_grace_ms)                                  │
O: stops calling accept(); cancels background tasks;                   │
   drains in-flight RESP/HTTP; fsyncs (no acked write lost)            │
O → S: Drained(open_conns_remaining, accept_closed)                    │
        │                                                                │
        │── SEAL ─────────────────────────────────────────────────────  │
        │                                                                │
S → O: SealRequest(handoff_id)                                         │
O: per shard — flush, write footer, fsync, close segment               │
O: drops DataDirLock (flock released ← critical ordering)             │
O → S: SealComplete(handoff_id, last_revision_per_shard,               │
                    data_dir_fingerprint)                               │
        │                                                                │
        │── BEGIN / READY ────────────────────────────────────────────  │
        │                                                                │
S → N: Begin(handoff_id)                                               │
N: take_listener("resp"|"http") from inherited FDs                     │
N: acquire DataDirLock (always succeeds — O released it)              │
N: open state from sealed snapshot; start accept loop                  │
N → S: Ready(handoff_id, listening_on, healthz_ok,                     │
             advertised_revision_per_shard)                            │
        │                                                                │
        │── COMMIT ───────────────────────────────────────────────────  │
        │                                                                │
S: disarms ChildGuard (N is not killed from this point)                │
S → O: Commit(handoff_id)   ← best-effort; failure logged, not fatal  │
O: waits until a live process owns the control socket (N has bound    │
   it), then exits; if N died first, O takes the flock back,          │
   republishes its socket and resumes                                  │
S: connects to the control socket until an incumbent answers `Hello`; │
   its pid says who: N, once O has exited → clears the journal and     │
   returns HandoffOutcome{committed:true, child:N}; O → clears the     │
   journal, returns committed:false (N died after Ready). The journal  │
   stays at `Committed` until then.                                    │
        └────────────────────────────────────────────────────────────────┘
```

### Abort paths

```
Abort trigger (any phase)
        │
        ├─ N crashes before Ready ──► kernel releases N's flock FD
        │                             S sends ResumeAfterAbort → O
        │                             O re-acquires flock, republishes its control
        │                             socket, calls resume_after_abort, answers Resumed
        │
        ├─ N doesn't send Ready before deadline_ms (and O is still connected)
        │         S sends Abort → N, kills + reaps it
        │         S sends ResumeAfterAbort → O; O resumes and answers Resumed
        │         (if O is gone S leaves N running instead: see "Why S leaves N alone")
        │
        ├─ N exited after writing Ready (S checks the child before it commits)
        │         S sends ResumeAfterAbort → O (nothing to kill)
        │
        ├─ N dies after S sent Commit and before it bound the control socket
        │         O does not exit on Commit until it sees N own the socket:
        │         the flock frees, O takes it, republishes, resumes
        │         S's probe is answered by O: committed:false ("successor
        │         exited after Ready")
        │
        ├─ N holds the flock and never binds (hung init), S gone or after Commit
        │         O waits to its bound (the handoff deadline, at least 10 s;
        │         10 s after a Commit), checks the successor's start id and
        │         kills it, takes the flock, republishes, resumes
        │
        ├─ O sends SealFailed (flock still held by O)
        │         S sends Abort → N (kill + reap)
        │         O calls resume_after_abort immediately (re-opens writer)
        │         Returns HandoffOutcome{committed:false}
        │
        ├─ O's resume_after_abort fails (any path)
        │         O answers ResumeFailed (version 2) and exits: serve returns
        │         Error::ResumeFailed. S returns Error::ResumeFailed.
        │
        └─ S crashes during handoff
                  N reads EOF (before Begin: exits) or fails its Ready write
                  (after Begin: S can no longer abort, so N, which holds the
                  flock, takes over)
                  O observes EOF on control socket:
                    if sealed → wait for the flock while a successor holds it, to
                      the handoff's bound; exit when a live process owns the
                      control socket; if the flock frees, take it, republish
                      the socket, resume; at the bound kill the successor
                    if only drained → call resume_after_abort (flock still held)
                  S on restart → resume_from_journal():
                    waits until an incumbent answers (and, unless it is the
                    journaled incumbent, until that one is gone), kills the
                    journaled successor unless it is the incumbent, clears
                    the journal

ChildGuard (Rust RAII) ──► kills + reaps N on any early return from
                            perform_handoff; disarmed on Ready recv,
                            before the Commit write to O
```

## Concepts & Terminology

| Term | What It Controls | NOT |
|------|-----------------|-----|
| `Supervisor` | Spawns successors, drives the protocol, serializes handoffs via `Mutex` | Not a process supervisor like systemd; it's embedded in code |
| `Incumbent` | The Unix socket server inside the primitive process; runs `serve()` on a dedicated thread | Not the process itself — it's a library object the daemon spawns a thread for |
| `Drainable` | Consumer contract: the three lifecycle hooks S calls on O during a swap | Not a generic drain abstraction; specific to handoff ordering |
| `DataDirLock` | RAII `flock(LOCK_EX)` on `<data_dir>/.handoff.lock` + atomic pidfile | Not a mutex; cross-process kernel lock; held by exactly one primitive |
| `HandoffId` | UUID assigned by S in `HelloAck`; tags every message in one swap | Not a transaction id; not persisted to the data dir |
| `Phase` | Journal state machine value; written atomically after each protocol step | Not an in-memory state variable; only used for crash recovery |
| `ChildGuard` | Kills + reaps the spawned child on any early return from `perform_handoff`; disarmed on `Ready` recv so N survives even if the Commit write to O fails | Not visible outside `supervisor.rs`; pure RAII safety net |
| `InheritedListeners` | FD map populated from `LISTEN_FDS`/`LISTEN_FDNAMES`; consumed by `take()` | Not a listener pool; once taken, the entry is gone |
| Seal | Per-shard: flush buffer, write segment footer, fsync, close file | Not a DB-style "seal" on rows; it's the WAL segment close operation |
| Drain | Stop accepting, finish in-flight requests, fsync — before seal | Not a graceful shutdown; O keeps serving reads after drain |

## Core Mechanisms

### Listener inheritance

The supervisor binds sockets once at cold start and passes them to every child via `pre_exec` FD dup2 (FDs 3, 4, … in `LISTEN_FDS` order). The control socket goes to `FD 3 + len(listeners)`. Each spawned child receives a clean FD table with exactly these FDs preserved; all other FDs are CLOEXEC and close on exec. See `supervisor.rs:spawn_successor()`.

**The caller may build the successor** (`Supervisor::with_command`): a cleared environment, its own `pre_exec` (a cgroup, an inherited descriptor above the range), piped output. The handoff then adds its `HANDOFF_*` and `LISTEN_*` variables and registers the fd `pre_exec` last. Nothing on the wire changes.

The kernel-level socket (and its accept queue) is never closed. Connections arriving during the O→N transition queue in the kernel and N's first `accept()` picks them up. The listen socket never goes "down" from a client's perspective.

**Adoption is validated, not assumed.** `LISTEN_FDS`/`LISTEN_FDNAMES`/`LISTEN_PID` are systemd's variables, so they can reach a process from something other than a handoff supervisor, and `FromRawFd` checks nothing. `role.rs` therefore:

1. Ignores the whole block when `LISTEN_PID` is present and names another process (systemd's activation contract). This supervisor cannot set `LISTEN_PID` — the child's pid is only knowable after `fork`, and `Command`'s environment is materialized before `pre_exec` — so its *absence* is not suspicious; successor identity is verified on the wire by the `Hello` pid check instead.
2. Skips any advertised slot that `fstat` does not report as a socket, and requires the listening state plus the right address family (`InheritedListeners::take` for TCP, `take_unix` for `AF_UNIX`) before handing back a typed listener. A refused slot is left untouched rather than wrapped — a wrapper would close a descriptor belonging to something else when it drops.

**Adopted descriptors get `FD_CLOEXEC`, and listeners keep their blocking mode.** `FD_CLOEXEC` is re-armed on every adopted descriptor (the parent's `dup2` cleared it so the FD would survive `execve`; leaving it clear leaks listeners and the control socket into every subprocess the daemon later spawns, and a leaked control-socket copy holds the supervisor's EOF open, hiding the primitive's death). `O_NONBLOCK` is cleared on the control socket only: it is a status flag of the open file description, which an inherited listener shares with the incumbent while it is still serving, so changing it on the listener changes it under the incumbent (0.1.4 to 0.2.0 cleared it, turning an incumbent's async accept loop blocking and stalling its drain). A listener therefore arrives in whatever mode its owners set; a successor that wants blocking `accept()` must not change the shared flag, and an async runtime that sets it non-blocking agrees with an async incumbent.

### Control socket ownership and access control

A control connection can drain and seal the daemon, so the socket is a privileged surface, not just an IPC detail:

- **Bound `0600`, atomically.** `sock::bind_socket` binds a short staging name in the target directory, chmods it, then `rename(2)`s it over the published path. The socket is never reachable while its mode is still `0777 & ~umask`, and a rebind never leaves a window where the path is missing (which the previous unlink-then-bind sequence did — a client connecting inside it gets `ENOENT`, and a second binder racing in it silently steals the name).
- **Peer-uid checked.** Every accepted connection's uid is read from the kernel (`SO_PEERCRED` on Linux, `getpeereid(3)` elsewhere) — latched at `connect(2)`, so it cannot be forged or raced. The daemon's own euid and root are accepted; everything else is refused. Mode bits alone are not sufficient: they can be loosened by an operator, and some filesystems ignore them.
- **Path length validated up front.** `Supervisor::new` and every bind reject a path that does not fit in `sockaddr_un.sun_path` (108 bytes on Linux, 104 elsewhere) with `Error::SocketPathTooLong`, instead of surfacing an opaque `EINVAL` mid-handoff or, on some BSDs, binding a silently truncated path.

### Accept-loop resilience

`Incumbent::serve` distinguishes "this *connection* failed" from "this *listener* is broken", because leaving the loop is far more expensive than it looks: the process keeps serving traffic but stops answering the control socket, so it can never be handed off again and the only way to deploy a new build is a hard restart — the downtime this crate exists to avoid.

| `accept(2)` error | Response |
|---|---|
| `EINTR`, `ECONNABORTED`, `EPROTO`, `EPERM` | Retry immediately (the peer went away, or a firewall hook rejected it) |
| `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, `EAGAIN` | Sleep and retry, exponential 5 ms → 1 s, reset on the next success; the connection stays queued in the backlog |
| anything else (`EBADF`, `EINVAL`, `ENOTSOCK`, …) | Fatal — the listener is unusable and retrying would spin |

### Flock ordering (the load-bearing piece)

O releases the flock in `SealRequest` handling (`incumbent.rs:run_session_loop`), immediately after `drainable.seal()` succeeds — before sending `SealComplete`, before receiving `Commit`, before exiting. This is the critical ordering:

1. O's seal writes and fsyncs all data. No further writes possible.
2. O drops `DataDirLock` (RAII: closes the flock FD).
3. S sends `Begin` to N.
4. N calls `DataDirLock::acquire()` — always succeeds because O released it.
5. N opens sealed state, starts accepting.

If the flock were held until `Commit`, step 4 would block (or fail) until O exited, forcing N to wait. Releasing it right after seal is safe because O has nothing left to write.

### Wire framing

Every message is a length-prefixed frame over a `UnixStream`:

```
[0..4]  u32 frame_len  (little-endian; covers bytes 4..4+frame_len)
[4..6]  u16 proto_version
[6..]   postcard-encoded Message variant
```

Frame size is capped at 1 MiB (`MAX_FRAME_BYTES`) to bound allocation on the reader side. The `Message` enum's variant discriminant is encoded by postcard as part of the payload — no separate type byte. See `frame.rs`.

**Reads are resumable.** Every protocol read is armed with `SO_RCVTIMEO`, and `read_exact` discards what it already consumed when a read fails — so a frame straddling a timeout boundary leaves the stream mid-frame and the next read interprets payload bytes as a length prefix, corrupting every frame after it. `FrameAccumulator` owns the partial bytes instead: a timeout is a *suspension* (`Ok(None)`), and the caller decides whether to keep waiting or give up. Callers use `has_partial()` to tell "peer has gone silent" (nothing buffered — treat as peer-dead) from "peer is mid-frame" (buffered bytes prove liveness; only the wall-clock budget applies).

**Writes are bounded and signal-safe.** Control-socket frames go out through `write_frame` → `sock::send_all`, which uses `MSG_NOSIGNAL` (Linux) or `SO_NOSIGPIPE` (macOS/BSD): a peer that died mid-handoff yields `EPIPE`, never a process-killing `SIGPIPE`. Rust's runtime ignores `SIGPIPE` by default, but that is a property of the embedding *binary*, not of this library. Endpoints also carry `SO_SNDTIMEO` (`CONTROL_WRITE_TIMEOUT`, 10 s), since a peer that stops reading would otherwise park the writer in an unbounded `write(2)` — the one place in the handoff where neither the liveness clock nor the deadline is running, both being enforced on the read side.

### Protocol negotiation

Both sides announce `proto_min`/`proto_max` in `Hello`. `negotiate_version()` picks the highest version in the intersection. If ranges are disjoint, returns `Error::VersionMismatch` and the connection is closed before any handoff begins. `PROTO_MIN` is 1 and `PROTO_MAX` is 2.

| Version | Adds | Behaviour on a link that negotiated less |
|---------|------|------------------------------------------|
| 1 | the protocol of 0.1.x | |
| 2 | `Resumed` / `ResumeFailed`, O's answer to `ResumeAfterAbort` and `Abort` | On a version-1 link O sends neither and S does not wait for one: `abort_after_begin` ends with `Aborted` as before. A 0.1.x peer never sees a frame it cannot decode. |

Everything else in this release (O's recovery wait, `Rebind`, N taking over when its `Ready` write fails, S's `CheckChild` / `CheckPeer`, the settle-and-reap in `resume_from_journal`, a failed resume ending O) changes what a process does, not what it sends, so it needs no version: it holds against a 0.1.x peer to the extent that peer cooperates. Mixed fleets that matter: a new S handing off from a 0.1.4 incumbent and a 0.1.4 S driving a new incumbent both negotiate version 1. `model_one_handoff_version_one_links` runs the new kernels on version-1 links, and `crates/handoff-tests/tests/mixed_version.rs` runs real 0.1.4 fixture binaries against the new ones (every pairing of incumbent, supervisor and successor, commit and abort; `#[ignore]`d, they need the 0.1.4 build in `HANDOFF_V014_BIN_DIR`). New messages are appended to the `Message` enum, so existing discriminants do not move.

### Journal (crash recovery)

After each acknowledged protocol step, S writes a `StateJournal` to disk atomically (write `.bin.tmp` → rename). It records the incumbent's pid and start id, the successor's pid and start id, and the phase. The journal is cleared when the handoff is over and its report is true: an `Aborted` report only after the clear succeeded (a clear that fails ends the handoff with the error instead: L2), and a `Committed` report only once the commit has **resolved**. A commit is resolved when the process that owns the control socket answers `Hello` and either it is O (N died, O took the flock back and resumed) or it is N **and O has exited** (a zombie counts as exited). Until then O may still be parked in its takeover wait, and it can act on a handoff that has ended: take the flock back over a successor that died, or kill the one it was told about. So the journal stays at `Committed` until S has seen that, and nothing starts over it:

- `resume_from_journal()` (a restart) and **`perform_handoff` itself** (a handoff in the same process, or in a fresh `Supervisor` after `SIGHUP`, which is how the embedded runtime runs) settle a journal they find before they go on. `perform_handoff` reads the journal first; if there is one it runs `resume_from_journal`, and if that fails the handoff does not start.
- The settle waits (up to `SETTLE_TIMEOUT`, 60 s from its first probe; `Error::Timeout` and the journal kept if it runs out) until an incumbent answers on the control socket: each attempt connects, reads the `Hello` and drops the connection, so an incumbent that lost its supervisor runs its own recovery. An incumbent that is still recovering (waiting for the flock, or a successor still initializing) does not accept, so S waits; the one that answers holds the flock. An answer counts (it is the kernel's rule) when it is from the journaled incumbent (it resumed) or when that incumbent is gone: by `(pid, start id)` where the platform has a start id, by pid alone where it has none or the journal is 0.1.x's (a reused pid then makes the wait run out and fail: the safe side).
- If the `Hello`'s pid is the journaled successor, the successor took over: nothing to do.
- Otherwise the successor is an orphan. It holds nothing and cannot take over by itself (it can only be handed the flock), but it could take the flock the next handoff's incumbent releases, so it is killed. The kill is guarded by identity, not by pid: the journal records the successor's start id (`process::start_id`: `/proc/<pid>/stat` start time on Linux, `proc_pidinfo` on macOS, `sysctl` on FreeBSD) and S signals the pid only while that start id still matches, so a reused pid is never signalled. Where no start id is available (other Unixes, or a 0.1.x journal, which has none) nothing is killed.

Journal writes use `postcard` serialization; the rename makes each write crash-safe on POSIX filesystems. `StateJournal` gained `successor_start` and `incumbent_start` at the end; a 0.1.x journal still reads (the missing fields are `None`; its `incumbent_pid` was the supervisor's own) and 0.1.x ignores the extra fields.

S, O and N must share a pid namespace: the pids in the `Hello`s are compared and signalled as S sees them (this was already so for the successor's), and "O is gone" is S's reading of O's pid and start id. A commit whose incumbent S cannot see exit within `OWNER_PROBE_TIMEOUT` of the `Commit` (a teardown that takes longer than 5 s, or a pid S cannot see) ends in `Error::Timeout` with N serving and the journal at `Committed`, which the next handoff settles.

An embedded supervisor (S is a thread of O's process) can never see O gone: it is O, and S dies with the process. It reports `Committed` never; the process exiting is the report. The journal it leaves at `Committed` is settled by the next handoff (the incumbent N answers its own probe) or by a cold start's first handoff, which costs one probe.

### Stale lock breaking

`DataDirLock::acquire_or_break_stale()` handles the case where the lockfile holds a PID that is no longer alive:

1. Try `acquire()`. If it succeeds, done.
2. If `LockHeld`, read the pidfile and call `kill(pid, 0)`. Only `ESRCH` counts as dead: `EPERM` means the process exists but runs as another user (a daemon restarted under a different service account, or an operator recovering as non-root), and reading that as "dead" would send the stale-break path after a live holder.
3. If the PID is alive: return `StaleLockBreakRefused`. Never break a live holder.
4. If the PID is dead: retry `acquire()` on the same lockfile inode. The kernel released the flock when the holder process died, so the second attempt succeeds. If something is still genuinely holding the flock (an inherited FD outliving the named holder, or a brief PID-reuse race), the retry returns `LockHeld` again and we surface `StaleLockBreakRefused`.

We deliberately do **not** unlink the lockfile and acquire on a fresh inode: that path can split-brain invariant #1 by leaving two processes each holding "the lock" on separate inodes if the original inode's flock is still held. The pidfile is advisory; the kernel-level flock on the existing inode is the source of truth.

See `lock.rs:acquire_or_break_stale()`.

**Filesystem requirement.** `flock(2)` excludes only the contenders a single kernel sees. Local filesystems (ext4, xfs, btrfs, zfs, apfs, ufs) are the supported configuration; NFS, CIFS/SMB, 9p, and FUSE without lock forwarding either emulate `flock` with different (per-process) semantics or degrade to a purely local lock that two hosts will both "acquire". Two containers bind-mounting one host directory are fine (same kernel); two hosts sharing network storage are not. A lock that does not exclude produces exactly the two-writer failure this crate exists to prevent, and the holder cannot detect it — put the data directory on a local filesystem.

## Decision kernels

Every protocol decision is a pure function `step(state, event) -> (state, Vec<Action>)` in `crates/handoff/src/kernel/`: the incumbent's session loop and `serve` recovery, the supervisor's phases and `resume_from_journal`, and the successor's handshake, `wait_for_begin` and `announce_ready`. The shells (`incumbent.rs`, `supervisor.rs`, `role.rs`) own sockets, the child process, the journal file, heartbeat threads and every timeout. They turn what happened into an `Event`, call `step`, and execute every returned `Action`; there is no branch in a shell that the kernel lacks (a best-effort action is the kernel's decision that its failure does not matter).

Batch rules, shared by the three kernels: the actions of one step run in order; a succeeding action without a payload lets the batch continue; a failing action produces its failure event and discards the rest of the batch (what `?` did before the extraction); a result-yielding action (hook call, read, connect, flock acquire) is last in its batch and produces exactly one event. Crash-injection points are kernel actions (`Action::Crash`), so their order relative to the other actions is the kernel's.

Result-yielding actions added with the fixes: `Rebind`, the retrying `AcquireLock`, `AwaitTakeover` and `KillSuccessor` (incumbent), `CheckChild`, `CheckPeer` and `ProbeOwner` (supervisor), and `ProbeIncumbent` / `ReapSuccessor` in `resume`. What the environment answers them with (the flock is free, the socket is ours, a process listens on it, who answered a probe and whether the incumbent had exited) is the model's world; what to do about it is the kernel's (a probe answer it is not satisfied by is asked for again).

The supervisor kernel has two journal clears. `JournalClear` is strict: a failure yields `JournalFailed` and the handoff ends in `Error::Io`, because an `Aborted` report is made only over a clear journal (L2). `JournalClearBestEffort` is for a `Committed` report (the handoff took; a journal that stays is at `Committed`, which the next handoff or restart settles) and for reports that are errors anyway.

Two shapes the kernels make explicit that the old inline code left implicit: the incumbent's cleanup `resume_after_abort` and the flock re-acquire after a session error are `serve`-level decisions taken after `EndSession`, and the supervisor's `ChildGuard` kill is an action (`KillChild`) before every error return; the guard's `Drop` only covers a panic.

### Do the shells do what the kernels decide? Trace conformance

Two checks close the gap between the kernels (proved by the model) and the shells that run them.

**Exhaustive matches.** No `match` in a shell over a kernel `Action`, `Event`, `Failure` or `Done` has a catch-all arm, so a new kernel variant is a compile error in every shell. `crates/handoff/tests/shell_exhaustive.rs` scans `incumbent.rs`, `supervisor.rs` and `role.rs` and fails on one.

**Traces.** With the `trace` cargo feature and `HANDOFF_TRACE_DIR` set, each shell appends to `<dir>/<pid>.trace` one record per kernel step (`state_before`, event, actions, `state_after`), one per executed action (before it runs and when it returns, so a process that dies inside it leaves a `Begin` with no `End`), and one per effect the kernels do not see: a `DataDirLock::acquire` attempt, a control-socket bind, the successor's pid, a heartbeat frame a thread wrote (`crates/handoff/src/trace.rs`). Timestamps are `CLOCK_MONOTONIC`, stamped before an effect others can observe (a write) and after an observation (a read). Off, none of it is compiled.

`handoff-tests` runs every fixture process with it and, when a `Fixture` drops, checks the files (`crates/handoff-tests/src/conformance/`): (a) per process, the batch rules above hold (actions in order, none skipped or invented, a failure ends its batch, a result-yielding action is followed by one event it can yield, each step starts where the last ended, and `step(before, event)` is the recorded `(after, actions)`); (b) the processes' records, as one interleaving consistent with the timestamps (a Wing-Gong search, so a timing race between processes never fails a conforming trace), are a path of the Stateright model: each becomes the model's `Act`, must be in `Proto::actions` there, and must leave the kernels where the process recorded them. The refinement module is a child of `protocol_model.rs` (`pub mod refine`, behind the `conformance` feature of `handoff-tests`, where that file is also compiled), so it uses the model's own `actions`/`next_state` and restates no transition. A process death nobody recorded is an optional `Crash` the search inserts only when nothing else is enabled. Payloads the model does not carry (pids, deadlines, error text, reports) and handoff ids are normalized before kernel states are compared.

A trace the model forbids is a finding, recorded with `Fixture::model_gap("...")` on the scenario (the batch rules still run); nothing in the model is loosened for it. `crates/handoff-tests/tests/conformance.rs` shows the checker rejects a trace with an invented action, a skipped action, a step the kernel would not take, and a frame read before it was sent.

## State Machine

### Journal phase machine (supervisor-side)

```
Idle ──start──► Negotiating ──drain ack──► Draining ──seal ack──► Sealing
                                                                       │
                                                                  seal OK
                                                                       │
                                                                       ▼
                                                    ResumingAfterAbort ◄── AwaitingReady
                                                           ▲                     │
                                                           │                 Ready recv
                                                           │                     │
                                                     Aborting ◄── N timeout      ▼
                                                                            Committed
```

| From | Event | To | What S Actually Does |
|------|-------|----|---------------------|
| `Idle` | `perform_handoff` called | `Negotiating` | Connects to O, spawns N, Hello/HelloAck with both |
| `Negotiating` | `Drained` recv | `Draining` | Sends `SealRequest` |
| `Draining` | `SealComplete` recv | `Sealing` | Sends `Begin` to N |
| `Sealing` | `SealFailed` recv | `Idle` | Kills N; returns `HandoffOutcome{committed:false}` |
| `Sealing` | timeout | `Aborting` | Kills N; journal cleared |
| `Sealing` | `Begin` sent | `AwaitingReady` | Waits for N's `Ready` |
| `AwaitingReady` | `Ready` recv, N alive (`CheckChild`) | `Committed` | Disarms `ChildGuard`; sends `Commit` (best-effort) to O; journals `Committed` (best-effort) and probes the control socket; N is now authoritative regardless of Commit outcome |
| `AwaitingReady` | `Ready` recv, N already exited | `ResumingAfterAbort` | Nothing to kill; sends `ResumeAfterAbort` to O |
| `AwaitingReady` | timeout, O still connected (`CheckPeer`) | `ResumingAfterAbort` | Kills N; sends `ResumeAfterAbort` to O |
| `AwaitingReady` | timeout, O gone | `Idle` | Releases N (it is left to take over alone, reaped by a thread); returns `Error::Timeout`; journal kept |
| `AwaitingReady` | N error / EOF | `ResumingAfterAbort` | Kills N; sends `ResumeAfterAbort` to O |
| `Committed` | N answers and O is gone | `Idle` | Journal cleared (best effort); returns `HandoffOutcome{committed:true, child:N}` |
| `Committed` | O answers (N died, O resumed) | `Idle` | Journal cleared (strict); returns `HandoffOutcome{committed:false}` |
| `Committed` | nobody answers by the bound, or a foreign pid answers | `Idle` | Returns `Error::Timeout` / `Error::UnexpectedMessage`; the journal stays at `Committed` for the next handoff or restart to settle |
| `ResumingAfterAbort` | `Resumed` recv (version 2) | `Idle` | Journal cleared (strict: if that fails, `Error::Io` instead); returns `HandoffOutcome{committed:false}` |
| `ResumingAfterAbort` | `ResumeFailed` recv | `Idle` | Journal cleared; returns `Error::ResumeFailed` |
| `ResumingAfterAbort` | version-1 link | `Idle` | Journal cleared at once; returns `HandoffOutcome{committed:false}` (0.1.x never answers) |

### Incumbent session state machine (O-side, per supervisor connection)

```
Idle ──HelloAck──► Active
                      │
              PrepareHandoff
                      │
                   Drained ──SealRequest──► Sealed ──Commit──► Committed (waits for N to own the socket; then serve() returns Ok(()))
                      │                        │
                 Abort/EOF              Abort / ResumeAfterAbort / EOF
                      │                        │
               resume_after_abort       re-acquire flock + resume_after_abort
                      │                        │
                      └──────────► Idle (keep accepting)
```

| From | Message | To | What O Actually Does |
|------|---------|-----|---------------------|
| `Active` | `PrepareHandoff` | `Drained` | Calls `drainable.drain(deadline)`; sends `Drained` |
| `Drained` | `SealRequest` | `Sealed` | Calls `drainable.seal()`; drops `DataDirLock`; sends `SealComplete` |
| `Drained` | `SealRequest` (seal fails) | `Active` | Calls `resume_after_abort()`; sends `SealFailed`; resets `active=None` |
| `Sealed` | `Commit` | `CommitAcquire` | Closes the session and waits (`AwaitTakeover`, bound `COMMIT_TAKEOVER` = 10 s) until a live process owns the control socket, then `serve()` returns `Ok(())`. If the flock frees first (N died) it takes it, republishes the socket and resumes; at the bound it kills the successor named in `PrepareHandoff` (start id checked) and does the same |
| `Sealed` | `ResumeAfterAbort` | `Active` | Re-acquires `DataDirLock`, republishes the control socket (`Rebind`), calls `resume_after_abort()`; sends `Resumed` (version 2) |
| `Sealed` | EOF (S crash) | recovery | Waits for the flock while a successor holds it; a live process on the control socket is the incumbent and O exits (`serve` returns `Ok`); a free flock with no such owner is taken, the socket republished, `resume_after_abort()` called |
| `Drained` | EOF (S crash) | `Active` | Calls `resume_after_abort()` (flock never released) |
| Any | `Abort` | `Active` | Conditionally calls `resume_after_abort()` + re-acquire and rebind if sealed; sends `Resumed` (version 2) |
| any resume | `resume_after_abort()` fails | — | Sends `ResumeFailed` (version 2) and exits: `serve` returns `Error::ResumeFailed` |

## Why It Behaves This Way

### Why O releases the flock before commit (not at exit)

After `seal()`, O has no remaining writes. Its data is on disk. Holding the flock until `Commit` would prevent N from acquiring it and opening state, extending the window during which N can't accept new connections. Releasing immediately after seal is safe: O serves only in-flight reads from sealed (read-only) files for the remainder of its life.

### Why listener FDs flow via env vars, not over the control socket

Passing FDs over Unix sockets (`SCM_RIGHTS`) requires an established connection and correct `sendmsg`/`recvmsg` sequencing. The supervisor-to-child relationship is via `fork+exec` — using `pre_exec` + `dup2` into the target FD slots is simpler, more reliable (no timing dependency on the socket being writable), and matches the systemd socket activation convention that existing tooling (systemd, test harnesses) already understands.

### Why the library has no async runtime dependency

The control socket carries one peer at a time, at low throughput, during rare swap events. Synchronous `std::os::unix::net::UnixStream` I/O on a dedicated OS thread is sufficient. Pulling in tokio would force all consumers of the library to match its runtime version. Consumers bridge to their own runtime via channels (`std::sync::mpsc`) where `Drainable` methods need async behavior.

### Why `ChildGuard` instead of manual cleanup

`perform_handoff` has many early-return paths (network errors, timeouts, unexpected messages). Without a guard, each early return would need to kill + reap the spawned child. `ChildGuard` drops automatically on every path except the explicit `disarm()`. See `supervisor.rs:ChildGuard`.

### Why `ChildGuard` is disarmed before the `Commit` write

After `Ready` is received, N holds the data-dir flock and binds the control socket right after (`announce_and_bind`), so it is the new incumbent regardless of what happens to O. The `Commit` write to O is best-effort: O decides for itself when to leave (it waits to see N own the socket).

If `ChildGuard` were still armed when the `Commit` write failed (e.g. O crashed right after sending `SealComplete`), the `?` propagation would drop the guard and kill N, leaving the system with neither incumbent. Disarming before the write means a dead O cannot take N down with it. The same logic applies to the journal-update that follows: journal failures are logged but not propagated, because the handoff is already committed.

### Why the state journal uses rename, not O_DSYNC write

`write tmp + rename` produces an atomic view: the on-disk file is always either the old complete state or the new complete state, never a partial write. `O_DSYNC` only ensures the write itself is durable — it doesn't prevent a torn record if the supervisor crashes mid-write. `rename(2)` is atomic with respect to crash consistency on every supported filesystem — Linux ext4/XFS/btrfs, macOS APFS, and BSD UFS/ZFS — so the guarantee is not Linux-specific.

### Liveness: heartbeats during drain/seal + two-tier supervisor timeout

The supervisor enforces two independent timeouts on every read from a peer:

- **Liveness (per-recv, `LIVENESS_TIMEOUT = 10s`).** Each `recv` waits at most this long. Any received frame — including a `Heartbeat` — resets the clock. A peer emitting heartbeats every 2s during a long-running hook is therefore *not* declared dead, no matter how long that hook takes.
- **Wall-clock (per-phase budget) + `WIRE_SLACK`.** Regardless of heartbeats, the supervisor aborts once the configured budget elapses: `drain_grace` for the drain phase, `deadline` (overall) for everything else. Each cap is extended by `WIRE_SLACK` (1 s) on the supervisor's read side. The peer's clock for a phase starts when it deserializes the request (`T_s + δ_net`), and a reply produced after running to that budget still has to traverse `δ_net + δ_serialize` on the way back; without the slack, the supervisor would abort a frame already on the wire. The slack is conservative — Unix-socket round-trip + frame serialization is well under 1 s — and is not a tuning knob.

The per-recv timeout is armed with `SO_RCVTIMEO` (`UnixStream::set_read_timeout`) before each read. macOS and the BSDs reject `setsockopt` with `EINVAL` for *any* option once a socket is fully shut down (`SS_CANTRCVMORE | SS_CANTSENDMORE`) — exactly the state a peer that closed its end leaves behind — whereas Linux accepts it and the following read simply returns EOF. The supervisor therefore arms the timeout through a helper (`arm_recv_timeout`) that, on `EINVAL`, confirms via a non-blocking peek that the read cannot block (the peer is gone: a buffered frame is delivered, otherwise EOF) and proceeds to read without the timeout. This keeps the read path identical across platforms — crucially, a peer that sends a complete frame (e.g. `Ready`) and then exits still has that frame drained from the socket buffer rather than being dropped as a spurious abort.

The incumbent feeds this design by spawning a background heartbeat thread for the duration of `Drainable::drain` and `Drainable::seal`. The thread writes a `Heartbeat` frame every `HEARTBEAT_INTERVAL` (2s). When the hook returns, an RAII guard signals the thread to stop and joins it before the main thread sends the next protocol frame — so there is never concurrent writing on the control socket. The 5× safety margin (2s heartbeat vs 10s liveness) absorbs scheduler hiccups.

The seal-wait loop additionally skips `SealProgress` frames so a consumer with a multi-shard seal can emit explicit progress (`shards_sealed`, `shards_total`, `last_revision`) on top of the implicit heartbeat liveness signal. The payload is consumed silently today; a future version may surface it in metrics.

The default budgets (`deadline = 300s`, `drain_grace = 60s`) are generous. Tuning guidance: set `deadline` to `p99(drain) + p99(seal) + 30s` for your workload. The library does not interrupt long-but-progressing hooks; it does abort once the wall-clock cap is exceeded.

### Recovery after losing S while sealed, and the wait after `Commit`

When S disappears after `SealComplete`, O has released the flock, so a successor may hold it and be anywhere between "has not started" and "has bound the control socket". O used to retry the flock for 2 s and then exit. If the successor was still initializing, O left while N went on to fail its `Ready` write (S is gone) and exit too: neither served (L1). O now waits while the flock is held (`recover_acquire`, polling every 25 ms), up to a bound. The wait after a `Commit` is the same wait (`AwaitTakeover`): a `Commit` promises that N will own the control socket, it does not prove it. Three things end the wait:

- the flock frees (the successor died): O takes it, **republishes its own control socket** (`Rebind`) and resumes. The path may point at a socket the dead successor bound, and O's own binding was replaced by it, so a fresh bind is the only way the next handoff can reach O;
- the control socket path no longer names the file O bound **and a live process listens on it**: that process is the incumbent, and O exits (`serve` returns `Ok`). The test is made before the acquire and also when the flock is free, because an incumbent between handoffs has released the flock to seal: if a stale O grabbed it, even for a moment, the next successor (which acquires without waiting) would fail (L3);
- the acquire itself fails (an I/O error): `serve` returns it.

**A successor that holds the flock and neither binds nor dies (a hung init)** used to keep O waiting for ever. The wait now has a bound: after a `Commit`, `COMMIT_TAKEOVER` (10 s: the successor has sent `Ready`, so what is left is a `bind`); after losing S, the handoff's own deadline as O reckons it from `PrepareHandoff` (plus the supervisor's 1 s wire slack), and never less than `RECOVER_FLOOR` (10 s), because a successor's init may use all of the deadline. At the bound O re-checks that nobody took over (`KillSuccessor` yields `TakenOver` if so), then kills the successor named in `PrepareHandoff`, only if its start id is still the one read when `PrepareHandoff` arrived (a reused pid is never signalled), waits up to 10 s for the flock, and goes on as for a dead successor. If the successor cannot be identified (a platform without a start id) or the kill fails, or the flock does not come free, `serve` returns `Error::Timeout` (`ExitKind::SuccessorStuck`): nothing serves and O cannot fix it, so it ends instead of waiting for ever. The supervisor's own wait after a `Commit` (`OWNER_PROBE_TIMEOUT`, 5 s, from the instant it began to send the `Commit`) is shorter than `COMMIT_TAKEOVER`, so S has stopped reporting that N owns the socket before O may kill N (a compile-time assertion keeps the order). A dead O leaves nobody to kill a hung successor, so the cold start does it (next section).

### Cold start over a hung successor (`acquire_cold_start`)

If O dies after `SealComplete` (with it, an embedded supervisor) while N holds the flock and hangs in init, nobody kills N: the service manager restarts the unit, and a plain `DataDirLock::acquire` would refuse the held flock on every restart. A consumer that starts cold calls `acquire_cold_start(data_dir, control_socket, journal)` instead of `DataDirLock::acquire`, then `Incumbent::bind_cold_start` as before. It is the incumbent kernel started by `State::cold_start()` (`Action::ColdTry`), so its decisions are the recovery's arms, not a second copy:

- the flock is free: taken, as before (`ColdStarted`);
- held, and the journal (phase `Sealing`, `AwaitingReady` or `Committed`) names the holder as the successor (the pidfile pid equals `successor_pid`, and `process::start_id` of that pid equals the journaled `successor_start`), and nobody listens on the control socket (`ColdHeld { named: true, listener: false }`): the holder is a hung or still initializing successor. The cold start waits like O's recovery (`recover_acquire`), polling for the flock and for the control socket. The bound is the handoff's deadline from the journal (`started_at_unix_ms + deadline_ms`, new in 0.2.2; a journal without it gives the floor) plus the wire slack, never less than `RECOVER_FLOOR`. If a process binds the control socket meanwhile it is the incumbent and the cold start returns `Error::Superseded` without killing anything. At the bound `KillSuccessor` re-checks the bind, then signals the journaled pid only while its start id still matches, waits up to 10 s for the flock and takes it;
- anything else (no journal, other pid or start id, no start id on this platform, a live incumbent, a kill that fails or a flock that does not free) keeps the old behaviour: `Error::LockHeld`, or `Error::Timeout` after a failed kill.

Journals written by 0.2.0 and 0.2.1 read with `deadline_ms = None`. `acquire_cold_start` is traced like the other shells (`Rec::IStart`, then its steps and actions): the original incumbent's cold start is the model's initial state, and the conformance checker's second cold-start slot (`COLD`, the model's `CStart`, `OColdTry`) refines a restart after the incumbent died, so `hung_successor` is trace-checked with the rest. An unrecorded successor hang is inserted by the search (`NHang`) where nothing else can go on.

### Why N takes over when its `Ready` write fails

After `Begin`, N holds the flock. If writing `Ready` fails, S is gone, and a supervisor that is gone cannot abort. Exiting there (what N did) can leave neither process serving; staying makes N the incumbent. So `announce_ready` returns `Ok` (the kernel's `Announced { supervisor_gone: true }`), `announce_and_bind` binds, and O, waiting for the flock, sees the control socket change hands and exits.

### Why S checks N before it commits, and what it reports

N can die between writing `Ready` and S reading it; the `Ready` is still in the socket buffer. After `Ready`, S asks `waitpid(WNOHANG)` whether N has exited (`CheckChild`) and, if so, aborts and tells O to resume (there is nothing to kill: `ForgetChild`). That check is only a fast path. N can still die after it, and the old protocol then sent `Commit`, O exited on it, and S returned `committed: true` over a system with nothing serving. Two changes close that:

- O does not exit on `Commit` until it sees N own the control socket (above), and takes the flock back if N died first;
- S returns `Committed` only after it observes the owner: after the `Commit` it connects to the control socket until an incumbent answers `Hello` and compares the pid with the successor's (`ProbeOwner`, `Owner(N)`) and O's (`Owner(O)`: N died, O resumed, S returns `committed: false`, "successor exited after Ready"). An answer from N counts only once O has exited (see "Journal"): O is parked until it sees N own the socket, and a handoff that began over it could be undone by it. Nobody answering by the bound, or only N answering while O still runs, is `Error::Timeout`, an unknown outcome that O's own wait settles and that leaves the journal at `Committed`. The bound is `OWNER_PROBE_TIMEOUT`, measured from the instant S began to send the `Commit` (not from the probe's first attempt, which journal writes can delay), so the order against O's `COMMIT_TAKEOVER`, which starts when O has read it, is the const assertion's and not a coincidence of scheduling. The probe connection is dropped after the `Hello`; whoever answered sees EOF and goes back to accepting.

What the report means: it is true at the instant S read the `Hello` with O already gone; a process that dies after that died after the report. Nothing but the clear of the journal (and a crash point) is between the observation and the `Return`.

*Older peers.* A 0.1.x incumbent exits on `Commit` as before, so with one a successor that dies between `Ready` and its bind leaves nothing serving and nobody to recover it; the new S still does not report it as committed (its probe times out: `Error::Timeout`). A 0.1.x supervisor still returns after `CheckChild`, but a new incumbent's wait makes the commit recoverable. The wait is O's local decision and needs no negotiation.

### Why S leaves N alone when the `Ready` wait times out and O is gone

Aborting rolls back to O. If O's connection is closed (`CheckPeer`), O cannot resume and killing N destroys the only process that can still become the incumbent. S releases N (`ReleaseChild`), returns `Error::Timeout`, and keeps the journal; N's `Ready` write then fails and N takes over. A reaper thread waits on the child so it never lingers as a zombie of the long-lived supervisor.

### Why a failed resume is terminal

`resume_after_abort` failing leaves the consumer's writer state unknown. O used to end the session, call the hook a second time from the cleanup, and keep accepting. Now any failed resume ends O (fail closed): it tells S (`ResumeFailed`, version 2) and `serve` returns `Error::ResumeFailed`; the hook runs at most once per abort (P9). The process exits and its supervisor restarts it from the data on disk.

### Why `resume_from_journal` waits before it kills

`resume_from_journal` kills only the successor, and only after an incumbent other than N answered. At that point O (or whoever answered) holds the flock, and N holds nothing, so killing N cannot take the incumbent with it, and not killing it would let it grab the flock the next handoff's incumbent releases (L3). Before an incumbent answers nothing is killed: a successor that is about to take over must be left alone, and a successor that is hung leaves the supervisor waiting until `SETTLE_TIMEOUT`.

### Why a handoff retries a refused connect

A successor that committed binds the control socket just after the prior incumbent exits. A handoff (or a supervisor restart) in that gap would find nobody listening, so `connect_incumbent` retries a refusal for 2 s. Other errors fail at once.

### The supervisor embedded in the incumbent

`handoff-support`'s `runtime.rs` (beyond's `rustlib/handoff-support`) runs S **inside the incumbent's process**: `SIGHUP` spawns a `{name}-handoff-supervisor` thread that runs `perform_handoff` (`runtime.rs:134-175`, `run_supervisor` at `:181`), and `Incumbent::serve` runs on another thread of the same process (`runtime.rs:325-336`); N is a child of that process and survives it (instd's unit uses `KillMode=process`). So there are two faults and the model has both (`embedded`): the process dies (O and S together: N, once it has been sent `Begin`, takes over by itself, before that at most one serves and the service manager cold-restarts; L1 judges the pair as one crash), or the supervisor thread panics alone (its `ChildGuard` kills N if still armed and O recovers; after the `Commit` N is disarmed). `perform_handoff` and `serve` talk over the control socket as two processes would. `serve` returns `Ok(())` when N took over, and the process then exits (`HandoffExit::HandoffCommitted`); any `Err` from `serve` drops the commit channel and ends the run loop too (`HandoffExit::Shutdown`, `runtime.rs:95-113`).

## Trust Boundaries

**What the library verifies:**

- Successor's announced `pid` in `Hello` matches the PID returned by `Command::spawn()` — prevents a rogue process from connecting and posing as N.
- Protocol version is within the negotiated range — rejects version mismatches before any handoff begins.
- `handoff_id` in every message matches the active handoff — rejects replayed or cross-session messages.
- Frame length is ≤ 1 MiB — prevents unbounded allocation from a malformed peer.
- `Commit` is not accepted before `SealComplete` — protocol ordering is enforced.
- The connecting peer's uid (from `SO_PEERCRED`/`getpeereid`) is the daemon's own or root — on both the control socket and the reference supervisor's trigger socket.
- Inherited listener descriptors are open sockets of the expected family and listening state, and `LISTEN_PID`, when present, names this process.
- A binary named by a trigger client is on the configured allowlist.

**What passes through unchecked:**

- `build_id` in `Hello` — logged but not validated; no signature or hash check.
- `healthz_ok` in `Ready` — S records it but does not abort if false; policy is left to the consumer.
- `advertised_revision_per_shard` in `Ready` — S records it but does not compare against O's `SealComplete` revisions; cross-shard consistency is the consumer's responsibility.
- The content of the data dir after seal — S does not verify the `data_dir_fingerprint` from `SealComplete`; N opens whatever state it finds.

**Why these boundaries are where they are:**

The library is embedded in a trusted, same-host supervisor process. All three roles (S, O, N) are spawned by the same operator and no external network is involved, so the checks stop at *which local user* is talking — there is no cryptographic authentication of message contents.

The socket path alone is not treated as the boundary, though. Filesystem permissions on a Unix socket depend on the process umask and are ignored by some filesystems, and a multi-tenant host routinely has unprivileged local users who should not be able to drain a database. So the sockets are bound `0600` *and* every peer's uid is checked; the reference supervisor additionally refuses to exec a binary a client names unless it is on an allowlist. These are cheap, and they change "any local uid can force a drain+seal" into "a local uid that is already the service account or root can".

## Package Structure

| File | What It Does |
|------|-------------|
| `crates/handoff/src/lib.rs` | Re-exports public surface; no logic |
| `crates/handoff/src/protocol.rs` | Wire message enum + framing constants; `negotiate_version()` |
| `crates/handoff/src/frame.rs` | `read_message` / `write_message` / `write_frame`; `FrameAccumulator` (resumable reads); 1 MiB frame cap |
| `crates/handoff/src/sock.rs` | Unix-socket mechanics: `sun_path` validation, atomic `0600` bind, peer-uid lookup, FD flag normalization, SIGPIPE-safe writes |
| `crates/handoff/src/kernel/` | The decision kernels: pure `step(state, event) -> (state, Vec<Action>)` for O (`incumbent.rs`), S (`supervisor.rs`) and N (`successor.rs`). No I/O, no clock. See "Decision kernels" |
| `crates/handoff/src/supervisor.rs` | Shell for S: executes the supervisor kernel's actions (`perform_handoff()`, `resume_from_journal()`); `ChildGuard`; journal writes; `spawn_successor()` pre_exec dance |
| `crates/handoff/src/incumbent.rs` | Shell for O: `Incumbent::serve()` accepts, runs Hello, then executes the incumbent kernel's actions; heartbeat threads |
| `crates/handoff/src/drainable.rs` | `Drainable` trait + report types (`DrainReport`, `SealReport`, `StateSnapshot`) |
| `crates/handoff/src/role.rs` | `detect_role()`; successor typestate chain  (`Successor → HandshookSuccessor → BegunSuccessor`); `InheritedListeners` |
| `crates/handoff/src/lock.rs` | `DataDirLock` RAII flock; `acquire_or_break_stale()` |
| `crates/handoff/src/state.rs` | `StateJournal` + `Phase`; atomic write-rename persistence |
| `crates/handoff/src/error.rs` | `Error` enum; `mpsc` channel conversions |
| `crates/handoff/src/metrics.rs` | `tracing` event name constants and metric name constants |
| `crates/handoff-supervisor/src/main.rs` | Reference supervisor binary: TOML config, cold-start spawn, Unix trigger socket (`handoff [binary]` command) |

## Configuration

### `handoff-supervisor` TOML config

| Field | Default | What It Controls at Runtime |
|-------|---------|----------------------------|
| `control_socket` | (required) | Path where the incumbent's `Incumbent::bind()` listens; S connects here at handoff start |
| `binary` | (required) | Default executable for primitive spawns; overridable per trigger command |
| `args` | `[]` | Argv passed to every primitive spawn |
| `env` | `[]` | Extra env vars merged into every spawn's environment |
| `listeners` | `[]` | Sockets S binds at startup; inherited by every primitive via LISTEN_FDS |
| `trigger_socket` | (required) | Unix socket S listens on for `handoff [binary]` trigger commands; bound `0600`, peer-uid checked, 10 s I/O timeout and 4 KiB command cap per client |
| `allowed_uids` | `[]` | Extra uids permitted to issue trigger commands (S's own uid and root always are) |
| `allowed_binaries` | `[]` | Paths a trigger client may name in `handoff <binary>`, in addition to `binary`. Compared after canonicalization; anything else is refused — an unrestricted override is a "run this file as the supervisor's user" primitive |
| `journal` | `None` | If set, S writes phase journal here for crash recovery |
| `drain_grace_secs` | `25` | Budget S gives O for the drain phase before sending `Drained`; S's read for the reply extends `WIRE_SLACK` (1 s) past this cap |
| `deadline_secs` | `60` | Overall handoff deadline (post-drain through Ready); S's reads for `SealComplete` and `Ready` extend `WIRE_SLACK` (1 s) past this cap |

### `SpawnSpec` (library API)

| Field | Default | What It Controls at Runtime |
|-------|---------|----------------------------|
| `deadline` | `60s` | Overall timeout from PrepareHandoff to Ready; exceeded → N killed, O resumes |
| `drain_grace` | `25s` | Timeout for `Drainable::drain()` to return; `+1s` wire buffer before timeout fires |

## Failure Modes

| Failure | What Actually Happens | Recovery |
|---------|----------------------|----------|
| N crashes before `Ready` | Socketpair EOF; `ChildGuard` kills + reaps N; S sends `ResumeAfterAbort` to O | O re-acquires flock, republishes its control socket, calls `resume_after_abort()`, answers `Resumed`, keeps serving |
| N exits after writing `Ready`, before S reads it | S's `CheckChild` finds it exited; S sends `ResumeAfterAbort` to O | Same as above |
| N doesn't send `Ready` before `deadline_ms` | `read_until` times out; S sends `Abort` to N, kills it; sends `ResumeAfterAbort` to O | Same as above. If O is gone, S leaves N running and returns `Error::Timeout` |
| O's `resume_after_abort()` fails | O answers `ResumeFailed` and exits | S returns `Error::ResumeFailed` (not `committed: false`); the process is restarted |
| O's `seal()` returns error | O sends `SealFailed`; O immediately calls `resume_after_abort()` (flock never released); S kills N | O stays incumbent; `HandoffOutcome{committed:false}` returned; retry is safe |
| O crashes after `SealComplete` (Commit write fails) | `ChildGuard` already disarmed at `Ready` recv; Commit write error is logged, not propagated; N holds flock, is the new incumbent | `HandoffOutcome{committed:true, child:N}` returned; O is dead |
| S crashes during handoff (any phase) | Before `Begin`, N exits on socketpair EOF; after it, N's `Ready` write fails and N takes over. O observes EOF and self-recovers based on phase | If sealed: O waits for the flock while a successor holds it, exits when a live process owns the control socket, otherwise takes the flock, republishes the socket and resumes. If drained: O resumes. On S restart `resume_from_journal` waits for an incumbent, kills the journaled successor unless it is that incumbent, and clears the journal |
| Concurrent `perform_handoff` calls | Second caller gets `Error::HandoffInProgress` immediately from `try_lock` | Caller serializes retries; no protocol message sent to O or N |
| Second `PrepareHandoff` with different `handoff_id` | O returns `Error::HandoffInProgress`; session closes | S observes disconnect; must start fresh session |
| Frame > 1 MiB received | `Error::FrameTooLarge`; connection closed | Peer has a bug; reconnect |
| Protocol version mismatch | `Error::VersionMismatch`; connection closed before any handoff begins | Upgrade either S or the primitive |
| Stale pidfile, holder dead | `acquire_or_break_stale()` detects `ESRCH` from `kill(pid, 0)`; retries `acquire()` on the same lockfile inode | Automatic; no manual intervention |
| `accept()` fails transiently (`ECONNABORTED`, `EMFILE`, …) | O retries, backing off 5 ms → 1 s on resource exhaustion; the serve loop survives | Automatic; the queued connection is picked up when capacity returns |
| Control frame straddles a receive timeout | `FrameAccumulator` retains the partial frame; the read resumes where it stopped | Automatic; no stream desynchronization |
| Control peer is an unauthorized local uid | Connection refused before any protocol frame is read; logged at WARN | Add the uid to `allowed_uids` if it is legitimate |
| Stale pidfile, holder alive | `Error::StaleLockBreakRefused` — refuses to evict a live process | Manual investigation required; indicates two supervisors for one data dir |

## Observability

The library emits `tracing` events at each phase transition. The `metrics.rs` module exports **string constants** for the recommended counter/histogram names — the library does **not** itself register or update any metric. Consumers wire the constants into their own metrics backend (Prometheus, OpenTelemetry, …) so dashboards stay consistent across daemons that embed `handoff`. Treat the table below as a naming contract, not a list of values the library publishes.

| Metric Name | Type | What It Measures |
|-------------|------|-----------------|
| `handoff_handoffs_total` | counter | Total handoffs attempted |
| `handoff_failures_total` | counter | Handoffs that returned an error |
| `handoff_rolled_back_total` | counter | Handoffs aborted with resume (O kept serving) |
| `handoff_seal_failures_total` | counter | `SealFailed` messages received |
| `handoff_duration_seconds` | histogram | Wall time from PrepareHandoff to Commit |
| `handoff_drain_seconds` | histogram | Wall time for `Drainable::drain()` |
| `handoff_seal_seconds` | histogram | Wall time for `Drainable::seal()` |
| `handoff_begin_to_ready_seconds` | histogram | Wall time from `Begin` sent to `Ready` received |

| Tracing Event | Phase |
|---------------|-------|
| `handoff.prepare` | `PrepareHandoff` sent to O |
| `handoff.drained` | `Drained` received from O |
| `handoff.seal` | `SealRequest` sent to O |
| `handoff.seal_complete` | `SealComplete` received, flock released |
| `handoff.ready` | `Ready` received from N |
| `handoff.commit` | `Commit` sent to O |
| `handoff.abort` | `Abort` sent (either peer) |
| `handoff.resume` | `ResumeAfterAbort` processed; O back to serving |

## Public API

```rust
// Consumer implements this in their daemon.
pub trait Drainable: Send + Sync {
    fn drain(&self, deadline: Instant) -> Result<DrainReport>;
    fn seal(&self) -> Result<SealReport>;
    fn resume_after_abort(&self) -> Result<()>;
    fn snapshot_state(&self) -> StateSnapshot;
}

// In the primitive's startup sequence:
pub fn detect_role() -> Result<Role>;     // Role::ColdStart | Role::Successor

// Successor-side protocol: three typestate types enforce call ordering at
// compile time. Out-of-order calls (e.g. take_listener before wait_for_begin)
// don't compile — there's no path from Successor to BegunSuccessor without
// passing through every preceding state.
pub struct Successor;
impl Successor {
    pub fn handshake(self, build_id: Vec<u8>) -> Result<HandshookSuccessor>;
    pub fn listener_names(&self) -> Vec<String>;
}

pub struct HandshookSuccessor;
impl HandshookSuccessor {
    pub fn wait_for_begin(self) -> Result<BegunSuccessor>;
    pub fn handoff_id(&self) -> HandoffId;
    pub fn listener_names(&self) -> Vec<String>;
}

pub struct BegunSuccessor;
impl BegunSuccessor {
    /// `None` if the name was not passed, was already taken, or the
    /// descriptor is not a listening socket of the expected family.
    pub fn take_listener(&mut self, name: &str) -> Option<TcpListener>;
    pub fn take_unix_listener(&mut self, name: &str) -> Option<UnixListener>;
    pub fn handoff_id(&self) -> HandoffId;
    pub fn listener_names(&self) -> Vec<String>;
    /// Send `Ready`. Caller must NOT bind the control socket until the
    /// prior incumbent has exited (i.e. its `serve()` returned). Prefer
    /// `announce_and_bind` unless you have a specific reason to delay bind.
    pub fn announce_ready(self, snapshot: ReadinessSnapshot) -> Result<()>;
    /// Send `Ready` and bind the control socket as the new incumbent in
    /// one call — the only safe ordering for the successor-side rebind.
    pub fn announce_and_bind(
        self,
        snapshot: ReadinessSnapshot,
        socket_path: &Path,
        lock: DataDirLock,
    ) -> Result<Incumbent>;
}

pub struct Incumbent;
impl Incumbent {
    /// Cold-start bind. Takes over the path from any stale binding via
    /// bind-then-rename (mode `0600`, no missing-path window); safe only
    /// when no prior incumbent is alive on this path. From a successor,
    /// use `Successor::announce_and_bind` instead.
    pub fn bind_cold_start(socket_path: &Path, lock: DataDirLock) -> Result<Self>;
    pub fn with_build_id(self, build_id: Vec<u8>) -> Self;
    pub fn serve<D: Drainable + 'static>(self, drainable: D) -> Result<()>;
    // serve() returns Ok(()) after Commit; call process::exit(0) after it returns.
}

pub struct DataDirLock;
impl DataDirLock {
    pub fn acquire(data_dir: &Path) -> Result<Self>;
    pub fn acquire_or_break_stale(data_dir: &Path) -> Result<Self>;
}

// In the supervisor process:
pub mod supervisor {
    pub struct Supervisor;
    impl Supervisor {
        pub fn new(socket_path: &Path) -> Result<Self>;
        pub fn with_listener(self, name: impl Into<String>, fd: RawFd) -> Self;
        pub fn with_journal(self, path: PathBuf) -> Self;
        pub fn with_build_id(self, build_id: Vec<u8>) -> Self;
        pub fn perform_handoff(&self, spec: SpawnSpec) -> Result<HandoffOutcome>;
        // Returns Error::HandoffInProgress immediately if another thread is inside.
        pub fn resume_from_journal(&self) -> Result<Option<StateJournal>>;
        // Call once at startup before the first perform_handoff.
    }
}
```

### Crash-injection points (test-only)

The `crash-points` cargo feature on the `handoff` crate makes named protocol
boundaries injectable via the `HANDOFF_CRASH_AT` env var, terminating the
process with `_exit(99)` on match. Production builds (the feature off) elide
the calls entirely. See `crates/handoff-tests/` for the integration harness
that uses these points to verify recovery from every documented crash
scenario.

## Correctness Invariants

The numbered list is the original statement of the invariants; the table below it is the property inventory the Stateright model checks. Properties marked *model* are checked in `crates/handoff/tests/protocol_model.rs`, which drives the production kernels (`kernel/`) rather than a copy of them; *integration* means a test in `crates/handoff-tests` or `crates/handoff/tests` runs real processes or sockets for it.

1. At most one process holds the flock at any time. (P1, P2)
2. Flock is released only after seal succeeds, or after a seal-failure that leaves no committed-but-orphaned state. (P2)
3. No acked write is lost across a handoff: `Drainable::drain` must fsync before returning. (Consumer contract; not checkable here.)
4. The listener socket never closes from the kernel's perspective; the accept queue absorbs the gap between O's last accept and N's first accept. (Integration: `happy_path`, `stress`.)
5. N refuses to write until it holds the flock. (P3)
6. An aborted handoff returns the system to the pre-handoff observable state with no resource leaks. (L2, L2b)
7. The protocol is resumable from any acknowledged state on supervisor restart (state journal at configurable path; default `/var/lib/beyond/handoff/<svc>/state.bin`). (P8, L3)

### Property inventory

*Safety* (`Property::always`):

| # | Property | Checked by | Status |
|---|----------|------------|--------|
| P1 | single-writer: at most one live process is writing, and every writer holds the flock | model `P1 single-writer` (all configs); integration `happy_path`, `crash_matrix` | holds |
| P2 | seal-before-release: O releases the flock only after `seal` returned Ok | model `P2 seal-before-release`; integration `abort_seal_failed` | holds |
| P3 | successor-writes-under-lock: N is writing only while it holds the flock | model `P3 successor-writes-under-lock` (the consumer's acquire-then-write is the model's, so only an O that resumes without the lock turns it red, in the retry config) | holds |
| P4 | commit-implies-ready: S sends `Commit` / disarms `ChildGuard` only after `Ready` with the same id (`ReleaseChild`, used when O is gone and S gives up on `Ready`, is not a disarm-to-commit: N is left to take over, nothing is committed) | model `P4 commit-implies-ready`; integration `crash_matrix::supervisor_crashes_after_ready_recv_n_takes_over` | holds |
| P5 | no-orphan-kill: after S received `Ready`, nothing kills N | model `P5 no-orphan-kill`; integration `wire_race::ready_in_flight_past_deadline_*` | holds |
| P6 | committed-resumes-only-over-dead-N: after `Commit`, O takes the flock back and resumes only over a dead N (it exits on seeing N own the control socket). N is the successor of the handoff O committed to: with two handoffs a later successor is not it (the property used to compare against the latest handoff's N) | model `P6 committed-resumes-only-over-dead-N`; integration `happy_path::commit_over_a_dead_successor_resumes`, `crash_matrix::incumbent_crashes_after_commit_recv` | holds (this replaces "committed is terminal": O used to exit blindly on `Commit`, which left nothing serving when N died before binding) |
| P7 | id-fencing: a frame with a foreign handoff id does not have its own effect | model `P7 id-fencing` (stale-id config); integration `protocol_violations`, `concurrent_handoff`, `successor_wire` | holds (N's `Abort` was the one frame that ignored the id; it now fails N with a protocol error, like a `Begin` with a foreign id) |
| P8 | journal-truthful: the journal never shows a phase later than S has acknowledged | model `P8 journal-truthful`; integration `crash_matrix` journal-phase asserts | holds |
| P9 | no-double-resume: `resume_after_abort` is called at most once per abort, whether it succeeds or fails (a failed hook is not retried by the library) | model `P9 no-double-resume`; refinement `P9b` (never again after a successful resume); integration `resume_ack::failed_seal_and_failed_resume_call_resume_once` | holds: a failed resume is terminal for O (`serve` returns `Error::ResumeFailed`), so the session cleanup that used to call it a second time never runs |
| P10 | reported-state-true: judged **when S's `Return` executes** and again at quiescence. At report time, `committed: true` => N is alive, holds the flock, serves and owns the control socket; `committed: false` => (where S's evidence is O's own answer: `Resumed`, or a probe answered by O) O is alive, holds the flock, serves and owns the socket. At quiescence, unless a process crashed after the report: `committed: true` => N serves; `committed: false` => O serves (or O is dead and nothing serves) | model `P10 reported-state-true`; integration `crash_matrix::successor_dies_after_ready_before_s_reads_it`, `successor_crashes_before_ready_and_o_cannot_resume`, `happy_path::commit_over_a_dead_successor_resumes` | holds: S returns `Committed` only after it observed N answering `Hello` on the control socket **with O already gone** (`ProbeOwner`; an N that answers beside a still-running O is not yet a resolved commit); the observation and the `Return` run back to back (the model runs them as one transition: local actions only between them, and a crash point in between pins S so that only its own steps, or its death, fall there), so a later death is a death after the report. Not judged at report time: an abort whose evidence is `SealFailed` (O's resume is still running) or a version-1 peer (never answers), and a `Resumed` read after its sender died (an answer already on the wire is stale evidence, not a wrong decision); those are judged at quiescence. The ack on `ResumeAfterAbort` makes S return `Error::ResumeFailed` instead of `committed: false` over an O whose resume failed |
| P11 | journal-kept-over-unidentified-orphan (`retry-no-start-id` config): when a restart finds the journaled successor alive and cannot verify it is the process S spawned (no start id: any platform but Linux, macOS, FreeBSD; or a 0.1.x journal), it signals nothing, fails with `Error::OrphanedSuccessor { pid }` and keeps the journal | model `P11 journal-kept-over-unidentified-orphan` | holds |

*Liveness / convergence* (checked as "every quiescent state satisfies": no process step, timeout, S start or S restart is enabled):

| # | Property | Checked by | Status |
|---|----------|------------|--------|
| L1 | after any single crash (no other fault) the number serving at quiescence is: S crashed (or its thread panicked), 1; N crashed before S received its `Ready`, 1 (O resumes); N crashed after `Ready` while O has not decided to exit, 1 (O decides on seeing N own the control socket, so N's death before that decision sends O back to resume); O crashed after S received `SealComplete`, 1 (N must take over). Embedded (`embedded` config: S is a thread of O's process) the process crash is one fault: once `Begin` was sent and N is alive, 1; before it, at most 1. At most 1 where the victim was the sole owner: N after O decided to exit, O before S received `SealComplete`, anything after S reported | model `L1 single-crash-converges`; integration `crash_matrix` (`supervisor_crashes_after_begin_with_slow_successor_converges`, `supervisor_crashes_after_begin_sent_converges`, ...), `recovery` | holds. O's recovery after losing S while sealed waits for the flock while a successor holds it, to a bound (L4), and exits only when a live process owns the control socket (`TakenOver`); if the holder dies the flock frees and O resumes. N takes over when its `Ready` write fails (S is gone: it cannot abort, and N holds the flock) instead of exiting. A `Ready` timeout with O gone releases N instead of killing it (`CheckPeer`, `ReleaseChild`) |
| L2 | an aborted handoff (no crash, resume hook not failing) leaves O serving and holding the flock, no live N, the journal clear | model `L2 abort-restores`; integration `abort_pre_ready`, `abort_seal_failed`, `incumbent_seal_failure_keeps_o_alive` | holds, including when the journal file cannot be removed (`Ext::ClearBroken`): the strict `JournalClear` before an `Aborted` report fails the handoff with `Error::Io` instead, with O serving and N gone, and the next handoff or restart settles the journal. Before that fix the abort was reported over a journal that stayed, and L2 was red in the `ext` configurations |
| L2b | the same, and O's control socket is the one bound (a retry can reach O) | model `L2b abort-restores-control-socket`; integration `recovery::resume_after_abort_republishes_the_control_socket` | holds: after a post-seal resume O binds a fresh control socket at the path (`Rebind`, after the flock and before `resume_after_abort`), so a successor that rebound the path and was then killed leaves nothing behind. This is what makes N's early rebind (right after `Ready`) safe, on every protocol version |
| L3 | after S restart and `resume_from_journal`, a new handoff commits. A timer that fires aborts any handoff (a spurious timeout is a slow peer, and no code can tell it from a hung one), so the commit is owed in every run where no timer fired (`timer_fired`, a ghost over every read, Hello, probe, settle and takeover timeout); with fair timers, where a timer fires only when nothing else can progress, in every run. With free timers a run in which one fired owes what L1 and P10 say: exactly one process serves and the report is true | model `L3 retry-completes`; integration `crash_matrix::restarted_supervisor_reaps_the_orphaned_successor`, `recovery::recovery_does_not_take_a_flock_the_incumbent_released_to_seal` | holds. The restart settles the old handoff: it waits for an incumbent to answer, and for the journaled incumbent to be gone unless it is the one that answered, and kills the journaled successor unless it is that incumbent, so an orphaned successor cannot take the flock the next handoff's O releases and a parked O cannot act over the next handoff; a stale O in recovery exits instead of taking a flock the incumbent released to seal; a handoff retries a refused connect for 2 s (a committed successor binds just after O exits). The old statement's dependence on a slow restart and a prompt successor is gone: the settle makes the restart wait for them |
| L6 | O died after `SealComplete` and a successor holds the flock and hangs: the service manager's cold start (`acquire_cold_start`) reaps it and serves: no live hung process holds the flock at quiescence and exactly one serves (owed while the service manager has a start left, and where the platform has a start id; without one the cold start refuses and kills nothing). P5 for the cold start: it signals only the process the journal identified, and only one that is hung | model `L6 cold-start-reaps-hung-successor` and `P5` (`cold`, `cold-embedded`, `cold-no-start-id` configs); integration `hung_successor::a_cold_start_reaps_a_hung_successor_that_outlived_the_incumbent` | holds |
| L4 | a hung successor (alive, holds the flock, never binds) is reaped: unless O crashed (nobody is left to do it), no live hung process holds the flock at quiescence, and with no other fault O serves | model `L4 hung-successor-reaped` (`hung-successor`, `embedded-hung-successor` configs); integration `hung_successor::o_reaps_a_hung_successor_after_the_supervisor_is_lost` | holds: O's takeover wait is bounded (`COMMIT_TAKEOVER`; the handoff deadline, at least `RECOVER_FLOOR`), and at the bound O kills the successor named in `PrepareHandoff` after checking its start id |
| L5 | a `Committed` report is made over a clear journal (the clear runs before the `Return`), unless removing the file fails; then the journal stays at `Committed` and the next handoff or restart settles it | model `L5 committed-clears-journal` | holds |

Bound: one handoff, at most two crashes and two faults (hook Err, journal failure, spawn failure, successor hang); retry configuration: one crash, one fault, an S restart and a second handoff; stale-id configuration: one foreign-id frame. Further configurations: resume hook that cannot fail, fair timers (a timer fires only if nothing else can progress), slow S restart with prompt successors, `version-one-links` (every link negotiated version 1: no answers, the old abort tail), `embedded` (S is a thread of O's process: a crash takes both, plus a separate S-thread panic whose guard kills an armed N), `hung-successor` and `embedded-hung-successor` (one crash; N can hang), `cold` (two crashes), `cold-embedded` (one) and `cold-no-start-id` (the service manager cold-starts the unit, up to three times, once O has died; 61240 / 10230 / 66326 unique states), and `retry-no-start-id` (a restart cannot identify the orphan). Unique states: 8287 / 19941 / 11833 (main / retry / stale ids). Timeouts are free nondeterministic events. O's takeover timeout is enabled only once S has left its commit window (its `AwaitOwner` state, which begins when the `Commit` send is queued; S's probe is bounded from that instant and its bound is the shorter, enforced by a const assertion); S's probe timeout, and every other timer, any time. S's two probes report what the world answered (`Supervisor::probe_owner`: who answered, and whether O had exited when it did; `settle_incumbent`: the same for the journaled incumbent) and the kernel decides what that means: an answer from another process beside a still-running O is probed for again (`ProbeOwner`, `ProbeIncumbent`), and only the bounds, which the shell owns, end that. `perform_handoff` settles any journal it finds before it starts (`SSettle`, the same `resume_from_journal`). An embedded S dies when its process exits (it cannot see O gone), so it never reports `Committed` (`reach-embedded: committed, O exited, N serving`). Slots: P0 is the incumbent and P`k` the successor of handoff `k`; the exhaustive configurations run two handoffs, the trace checker up to three. Not modelled: a 0.1.x incumbent's blind exit on `Commit` (the kernels are the new ones on every link), a failed kill of the successor (`KillFailed`), heartbeat frames, `bind_after_ready` failing, a journal that cannot be removed, hook panics and probe connections in the configurations below that leave the `Ext` transitions off, `Rebind` failing, partial frames, pid reuse (the reap's identity check), the 60 s settle bound being short of a slow successor. **No counterexample is recorded for these configurations: their `expect_red` lists are empty**, and a new one would be recorded there, never absorbed by editing a property.

**Deep run** (`deep_three_crashes_two_faults_two_handoffs` and `..._fair_timers`, ignored, run in release by CI's `deep-model` job): three crashes, two faults, two handoffs with an S restart between them. **Every property holds, with timers free (1,293,195 unique states, about 3 s, within 600 MB) and with fair timers (300,372)**; every reachability property the bound can reach is reached (with fair timers `reach: aborted after Begin, O resumed` is not: it takes a timer that fires while something can still progress). The run used to be red in P6 and P10 (both timer modes) and in L1 and L3 (free timers). The causes were three, and each is now enforced in code or fixed in the model, not argued:

1. *A second handoff started while the first handoff's O was still parked.* S's `OwnerTimeout` (5 s) or its crash ended handoff 1 before O (10 s) had resolved, and a retry then ran over an O that could still take the flock back over a dead successor, or kill the one it had been told about (`KillSuccessor` signals the successor named in its own `PrepareHandoff`). Now the commit is resolved before anything starts over it (see "Journal"): S reports only once O is gone or answering, the journal records the unresolved commit, and `perform_handoff` and the restart settle it first. The M16 mutant (the journal cleared at the commit, as before) is red in P6 and P10 in the retry and deep configurations.
2. *Bookkeeping that was right for one handoff.* P6 compared against the latest handoff's N (`n_idx`) instead of the successor O had committed to; L1's victim classification used the previous handoff's N for the window between `SStart` and the new spawn (`n_idx` is now the new handoff's slot from `SStart`); the journal's successor was the latest N rather than the one the journal names (`disk_n`, `disk_o`); a successor that outlived its handoff could write its frames into the next handoff's channel, and could not see its own connection close.
3. *L3 under free timers* could not hold as "commits": a timer that fires aborts any handoff. It is now stated as above.

`DEEP_CRASHES` / `DEEP_FAULTS` lower the bound; `DEEP_SHOW=1` is not needed any more (`check` prints every counterexample); `REACH_SHOW=<prefix>` prints how a reachability property is reached.

`Proto::ext` adds the `Ext` transitions: heartbeat frames from O's hook thread and N's `HeartbeatGuard` (interleavable sends on the same link, at most two unread), a probe that connects to the control socket and drops, `bind_after_ready` failing after `Ready`, `JournalClear` failing, and a hook panicking. They are off in every configuration above (the state counts there are unchanged). With all of them on (179,674 states at the main bound) every property holds. One of them used to turn **L2** red and was recorded in `expect_red`: a journal that cannot be removed (now `Ext::ClearBroken`, a permanent condition, one fault) after an abort left the journal and the abort was reported anyway. The strict `JournalClear` before an `Aborted` report now fails the handoff with `Error::Io` instead (a `Committed` report keeps the best-effort clear: the handoff took, and the journal stays at `Committed`, which the next handoff or restart settles: L5). `bind_after_ready` failing is green: before O leaves on `Commit` it waits to see N own the control socket, so N dying at the bind leaves O the incumbent (the first version of this transition, against a kernel in which O exited on `Commit`, turned **P10** red). With heartbeats, probes and a hook panic alone (85,925 states) every property holds.

Two victim classifications in L1 are the model's reading of "sole owner" and are worth a reviewer's eye: O crashing after S received `SealComplete` owes exactly one server only while N is alive and S has not decided to abort (once S decides to roll back it kills N, and O is the owner again); the other victims are as listed in the row.

Every property has a kernel mutant that turns it red. The sweep is `mise run test:mutants:rs` (`crates/handoff/tests/mutants/run.py`; the table is `mutants.py` beside it). It probes every configuration of `protocol_model.rs` (`probe_configs`, ignored, prints the red properties without asserting) on the pristine tree, applies each mutant to `src/kernel/*.rs`, probes again, and requires the mutant's property among the newly red ones; the file is restored from memory afterwards. The mutants, and the property each turns red (others in parentheses):

| Property | Mutant (kernel) |
|----------|-----------------|
| P1 (P3 in the retry config) | M1: sealed `Abort`/`ResumeAfterAbort` resumes without re-acquiring the flock (`kernel/incumbent.rs::abort`) |
| P2 (P1) | M2: `DrainOk` also releases the flock |
| P4 | M4: `Ready` timeout commits instead of aborting (`kernel/supervisor.rs`) |
| P5 | M5: `commit` also kills N after disarming |
| P6 (P10) | M6: `Commit` makes O resume at once, without waiting for the flock or for N to own the socket; M16: the journal is cleared at the commit instead of once it has resolved, so a restart or the next handoff starts over a parked O (retry and deep configs); M19: an N that answers beside a still-running O is reported as committed instead of probed for again (deep configs); M20: a restart's settle takes that answer too (deep configs: P6, P10, L1, L3) |
| P7 | M7: `SealRequest` id check weakened to "any active id" (stale-`SealRequest` config); M7b: N's `Abort` id check removed (stale-`Abort` config) |
| P8 | M8: `Journal(Draining)` written as `Journal(Sealing)` |
| P9, P9b | M9: resume after `SealFailed` leaves `drained` set, so cleanup resumes again; M9b: a failed resume after `SealFailed` ends the session instead of ending O, so the cleanup resumes again |
| P10 | M10: `SealFailed` reported as committed; M10c: a probe answered by O (N died, O resumed) is reported as committed; M10d: S reports `Committed` without probing the control socket (L5) |
| L1 (P10) | M11d: O exits on `Commit` without waiting for N to own the socket (the pre-fix behaviour: N dying after `Ready` leaves nothing serving); M11: EOF while sealed treated as a clean close, no flock re-acquire (fair-timers config); M11b: N exits instead of taking over when S is gone (main config); M11c: S kills N on a `Ready` timeout although O is gone (main config) |
| L2 (P10) | M12: post-`Begin` abort does not kill N; M15: the clear before an `Aborted` report made best effort, so a journal that cannot be removed is reported over (`ext` config); M17: `Aborted` after O answered the probe leaves the journal |
| L5 | M18: `Committed` reported without clearing the journal |
| L2b | M13: O resumes after a sealed abort without republishing the control socket (version-1-links config, where N rebinds right after `Ready`) |
| P5, L6 | MC1: a cold start kills a holder it could not identify; MC2: it kills the named holder without waiting out the bound |
| L4 | M11e: O gives up (exits) at the takeover bound instead of killing the hung successor |
| P11 | M14c: a restart over an unidentifiable live orphan clears the journal anyway (`retry-no-start-id` config) |
| L3 | M14b: a restart does not reap the orphaned successor (retry config); M14 (P9, P9b): session state not reset on a new connection |
