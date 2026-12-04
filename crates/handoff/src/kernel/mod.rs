//! Pure decision kernels for the handoff protocol.
//!
//! Every protocol decision lives in one of three functions of the shape
//! `step(state, event) -> (state, Vec<Action>)`, with no I/O, no clock and no
//! randomness:
//!
//! - [`incumbent`]: O's session loop and the `serve` recovery path.
//! - [`supervisor`]: S's `perform_handoff` phases and `resume_from_journal`.
//! - [`successor`]: N's handshake, `wait_for_begin` and `announce_ready`.
//!
//! The shells (`incumbent.rs`, `supervisor.rs`, `role.rs`) own all I/O, the
//! heartbeat threads and the timeouts. They turn what happened into an
//! `Event`, call `step`, and execute every returned `Action`. The Stateright
//! model in `tests/protocol_model.rs` calls these same functions, so a change
//! to a decision is a change to what the model checks.
//!
//! # Batch rules (shared by all three kernels)
//!
//! The actions of one `step` run in order. An action that succeeds and has no
//! payload to report lets the batch continue. An action that fails produces
//! the failure event named in its doc and discards the rest of the batch, as
//! `?` would. Actions documented as *result-yielding* (a hook call, a read, a
//! connect) are always last in their batch and produce exactly one event on
//! success or failure.

pub mod incumbent;
pub mod successor;
pub mod supervisor;

/// A static name carried by a kernel value (a crash point, a message kind).
/// An alias so the `trace` feature's `Deserialize` can leak the string instead
/// of borrowing it.
pub type Name = &'static str;
