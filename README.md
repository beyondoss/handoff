# handoff

Replace the binary of a running stateful daemon: no dropped connections, no lost writes, no visible socket close.

## What you get

- **No dropped connections.** The supervisor holds listener FDs across swaps. The kernel's accept queue absorbs the gap between old and new processes.
- **No lost writes.** The old process drains in-flight requests and fsyncs before the new one touches the data directory. The protocol enforces this ordering.
- **No split-brain.** Exactly one process holds the data-directory flock at any time. The new binary cannot write until the old one releases it.
- **Automatic rollback.** If the new binary fails before declaring ready, the old process reacquires the flock, reopens its writer state, and resumes serving. No manual intervention.

## How it works

Three roles: a **supervisor** that holds listener FDs and drives the swap, an **incumbent** (old binary) that drains and seals its state, and a **successor** (new binary) that takes over when the incumbent confirms it's clean. The protocol is acknowledged at every phase; a crash at any point leaves the system in a recoverable state.

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the wire protocol, state machine, and correctness invariants.

## Platforms

Linux, macOS, and the BSDs. The mechanism is plain POSIX — `fork`/`exec` FD inheritance, `flock`, Unix-domain control sockets, and signals — with no Linux-only syscalls. Windows is unsupported: it has no `fork`/`exec` FD inheritance and no `flock`, so the handoff model doesn't map without a separate backend.

## Integrate your daemon

### 1. Implement `Drainable`

```rust
use handoff::{Drainable, DrainReport, SealReport, StateSnapshot, error::Result};
use std::time::Instant;

struct MyDrainable {
    db: Arc<MyDatabase>,
}

impl Drainable for MyDrainable {
    fn drain(&self, deadline: Instant) -> Result<DrainReport> {
        // Stop accepting new connections and writes.
        // Finish in-flight requests. Fsync before returning.
        self.db.stop_writes();
        self.db.drain_inflight(deadline)?;
        self.db.fsync()?;
        Ok(DrainReport { open_conns_remaining: 0, accept_closed: true })
    }

    fn seal(&self) -> Result<SealReport> {
        // Flush each shard, write its footer, fsync, close the file.
        // The library releases your DataDirLock immediately after this returns.
        let revisions = self.db.seal_active_segments()?;
        Ok(SealReport {
            last_revision_per_shard: revisions,
            data_dir_fingerprint: self.db.fingerprint(),
        })
    }

    fn resume_after_abort(&self) -> Result<()> {
        // Successor failed. Reopen your writer state and restart accepting.
        // Called at most once per abort. If it returns `Err` the incumbent
        // cannot serve, so it exits (`serve` returns `Error::ResumeFailed`)
        // and the supervisor reports `Error::ResumeFailed`: let your own
        // supervisor restart the process.
        self.db.reopen_writer()?;
        Ok(())
    }

    fn snapshot_state(&self) -> StateSnapshot {
        StateSnapshot {
            shard_count: self.db.shard_count(),
            open_conns: self.db.open_conns(),
            last_revision_per_shard: self.db.revisions(),
        }
    }
}
```

### 2. Detect role at startup

```rust
use handoff::{detect_role, Role, DataDirLock, Incumbent};
use handoff::drainable::ReadinessSnapshot;

fn main() -> anyhow::Result<()> {
    let socket_path = Path::new("/run/my-daemon/handoff.sock");
    let data_dir = Path::new("/var/lib/my-daemon/data");

    match handoff::detect_role()? {
        Role::ColdStart { mut inherited } => {
            // First boot, or supervisor's initial spawn.
            // Bind own listener if none was inherited.
            let listener = inherited
                .take("http")
                .unwrap_or_else(|| TcpListener::bind("0.0.0.0:8080").unwrap());

            let lock = DataDirLock::acquire_or_break_stale(data_dir)?;
            let db = MyDatabase::open(data_dir)?;
            let incumbent = Incumbent::bind_cold_start(socket_path, lock)?;

            let drainable = MyDrainable { db: Arc::clone(&db) };
            thread::spawn(move || incumbent.serve(drainable));

            serve(listener, db);
        }

        Role::Successor(s) => {
            // Spawned by the supervisor during a swap.
            // handshake/wait_for_begin use consuming typestates so the compiler
            // enforces call order: Successor → HandshookSuccessor → BegunSuccessor.
            let s = s.handshake(build_id())?;
            let mut s = s.wait_for_begin()?; // blocks until incumbent has sealed and released flock

            let listener = s.take_listener("http").expect("supervisor must pass http listener");
            let lock = DataDirLock::acquire(data_dir)?; // always succeeds; incumbent released it
            let db = MyDatabase::open(data_dir)?; // opens sealed snapshot

            // Send Ready and bind in one call. This is the safe path: by the
            // time the bind runs, the supervisor has read Ready and is
            // committing the prior incumbent (or is gone, and cannot abort),
            // so we can take over the control-socket path. If the supervisor
            // aborts instead it kills us and the prior incumbent republishes
            // its own control socket.
            let incumbent = s.announce_and_bind(
                ReadinessSnapshot {
                    listening_on: vec!["0.0.0.0:8080".into()],
                    healthz_ok: true,
                    advertised_revision_per_shard: db.revisions(),
                },
                socket_path,
                lock,
            )?;

            let drainable = MyDrainable { db: Arc::clone(&db) };
            thread::spawn(move || incumbent.serve(drainable));

            serve(listener, db);
        }
    }
    Ok(())
}
```

## Trigger a handoff

### Reference supervisor binary

```toml
# handoff.toml
control_socket = "/run/my-daemon/handoff.sock"
trigger_socket = "/run/my-daemon/handoff.trigger"
binary         = "/usr/local/bin/my-daemon"
drain_grace_secs = 25
deadline_secs    = 60

# The trigger socket is bound 0600 and only accepts connections from the
# supervisor's own uid or root; list any other uid that may trigger swaps.
allowed_uids = []
# A trigger client may only name a binary listed here (or `binary` above).
allowed_binaries = ["/usr/local/bin/my-daemon-v2"]

[[listeners]]
name = "http"
addr = "0.0.0.0:8080"
```

```sh
# Start the supervisor (it cold-starts your daemon):
handoff-supervisor --config handoff.toml

# Later, swap to a new build of the configured binary:
echo "handoff" | socat - UNIX-CONNECT:/run/my-daemon/handoff.trigger
# ok: handoff_id=... committed=true abort_reason=None

# Or name a binary from `allowed_binaries`; anything else is refused:
echo "handoff /usr/local/bin/my-daemon-v2" | socat - UNIX-CONNECT:/run/my-daemon/handoff.trigger
```

### Embedded in code

```rust
use handoff::supervisor::{Supervisor, SpawnSpec};
use std::time::Duration;

let sup = Supervisor::new(Path::new("/run/my-daemon/handoff.sock"))?
    .with_listener("http", tcp_listener.as_raw_fd());
sup.resume_from_journal()?; // clear any prior crash state
// Optional: build the successor yourself (`.with_command(|spec| ...)`) when it needs
// a cleared environment, a `pre_exec` of its own or piped output.

let outcome = sup.perform_handoff(SpawnSpec {
    binary: PathBuf::from("/usr/local/bin/my-daemon-v2"),
    drain_grace: Duration::from_secs(25),
    deadline: Duration::from_secs(60),
    ..Default::default()
})?;

if outcome.committed {
    println!("swap complete; new pid {}", outcome.child.unwrap().id());
} else {
    println!("aborted: {:?}", outcome.abort_reason);
    // incumbent is still serving; retry when ready
}
```

## Integration notes for embedders

If the supervisor runs inside the incumbent's process (a `SIGHUP` handler that spawns a thread calling `perform_handoff`, with `Incumbent::serve` on another thread, as beyond's `handoff-support` does), these behaviours changed and the embedding runtime must handle them:

1. **`serve()` returns `Ok(())` later.** After a `Commit` the incumbent no longer exits at once: it returns only when a live process owns the control socket (the successor has bound it), normally within milliseconds, at most `COMMIT_TAKEOVER` (10 s) if the successor is slow. `Ok(())` means "the successor owns the socket" (committed or taken over); the process should exit then, as before.
2. **`serve()` may resume after a `Commit`.** If the successor dies before it binds, the incumbent takes the flock back, republishes its control socket, calls `resume_after_abort` and keeps serving; `serve()` does not return. Nothing for the embedder to do, but `resume_after_abort` can now run after a `Commit`.
3. **`serve()` has a new terminal error.** `Err(Error::Timeout("successor to take over the control socket"))`: a successor holds the flock, never took over, and could not be killed (no start id on this platform, or the kill failed). Like `Err(Error::ResumeFailed(_))` and a lost flock it is **terminal: the process must exit** (instd's runtime already does: a dropped commit channel ends `wait_for_exit` with `Shutdown`), not keep running without a serve loop, so the service manager restarts it.
4. **`perform_handoff` outcomes.** `committed: true` now means the successor answered `Hello` on the control socket. `committed: false` with `abort_reason = "successor exited after Ready"` can arrive after the `Commit` was sent (the incumbent has resumed). A new `Err(Error::Timeout("successor to take over the control socket"))` means the outcome is unknown: nobody answered for 5 s; the incumbent may be waiting for the successor, so "predecessor still serving" is not a safe thing to log for an `Err`. A later `SIGHUP` handoff can fail to connect until the incumbent settles.
5. **The incumbent may kill the successor.** At the takeover bound (10 s after a `Commit`; after losing the supervisor, the handoff deadline and at least 10 s) the incumbent kills the successor named in `PrepareHandoff` if its start id still matches. In an embedding process that spawned the successor, the killed child stays a zombie until its `Child` is waited on.
6. **A panicking supervisor thread** still kills the successor while it is armed (before the `Commit`); a process death after `Begin` leaves the successor to take over by itself (it holds the flock, and its `Ready` write fails). Keep the service manager from killing the successor with the process (`KillMode=process`).
7. **`resume_from_journal` can fail with `Error::OrphanedSuccessor { pid }`** where the successor's identity cannot be verified (a platform without a start id, or a 0.1.x journal): the journal is kept; kill the process or delete the journal.

## Crates

- [`handoff`](./crates/handoff): the library. Sync, no async runtime dependency. Implement `Drainable`; spawn `Incumbent::serve` on a dedicated thread.
- [`handoff-supervisor`](./crates/handoff-supervisor): reference supervisor binary for local development, tests, and simple deployments. Production hosts link the library directly.

## Build

```sh
cargo build --workspace --release
```

## License

MIT
