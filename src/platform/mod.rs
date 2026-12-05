//! Platform plumbing that must behave identically from the caller's
//! point of view on every supported OS.
//!
//! * [`process`] — the platform shell used by `exec` sessions and
//!   whole-tree child termination (Unix: process groups, Windows: Job
//!   Objects with `KILL_ON_JOB_CLOSE`);
//! * [`signal`] — the unified shutdown wait that backs the contractual
//!   exit codes 130/143 (design-v3 §5).
//!
//! Nothing here may change the exec contract (`output` / `exit_code` /
//! `signal` / `status` / `human`, one-shot semantics, stderr merged into
//! the output) or the exit-code table.

pub mod process;
pub mod signal;
