//! The platform shell for `exec` sessions and whole-tree child
//! termination.
//!
//! Exec semantics that must hold on every OS:
//!
//! * the child runs the operator's snippet through the platform shell —
//!   `/bin/sh -c "<snippet> 2>&1"` on Unix, `cmd.exe /S /C "<snippet>
//!   2>&1"` on Windows (ComSpec; `/S` plus one raw quoted argument is the
//!   only `cmd /C` form that is deterministic for arbitrary command
//!   strings — no quote-stripping guesswork);
//! * stderr is merged into stdout by the shell itself (`2>&1`), for both
//!   streaming and collection-style sessions;
//! * terminating a session kills the shell **and everything it spawned**,
//!   never the shell alone:
//!   - Unix: every exec child is spawned into its own process group and
//!     killed via `kill(-pgid, SIGKILL)`;
//!   - Windows: every exec child is scoped into a Job Object created
//!     with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` **before it runs a
//!     single instruction** — the shell is spawned suspended, joined
//!     into the job, and only then resumed, so a fast-exiting shell can
//!     never leave grandchildren outside the job. The job handle is
//!     owned by [`Child`] and lives exactly as long as it, and
//!     termination uses `TerminateJobObject`;
//! * reaping after a kill is strictly time-boxed (never an unbounded
//!   wait on a cleanup path);
//! * a normally-completed session also sweeps leftover tree members so
//!   both platforms agree on the lifetime of processes the operator
//!   backgrounded: the Windows job does this implicitly when its handle
//!   is released, and the Unix process group is swept explicitly.
//!
//! Windows spawn failures are total: if the job, the join or the resume
//! step fails, the (suspended, never-run or job-contained) child is
//! killed and the error surfaces — a successfully spawned [`Child`]
//! always carries its job.

use std::io;
use std::process::ExitStatus;
use std::time::Duration;

use tokio::process;

/// Hard upper bound for reaping a killed tree member. Cleanup must never
/// introduce unbounded waits of its own: past this bound the member is
/// dead (the kill was delivered) and only the orphan reaping of the
/// runtime may be left to finish.
pub const REAP_BOUND: Duration = Duration::from_secs(1);

/// Build the platform shell command that runs `snippet` once, with
/// stderr merged into stdout.
///
/// This is the only sanctioned way to build an `exec` command; the
/// tree-scoping (own process group on Unix, Job Object on Windows) is
/// applied by [`Child::spawn`] itself, so it holds for every scoped
/// child — shells and direct processes alike.
#[cfg(unix)]
pub fn shell_command(snippet: &str) -> process::Command {
    let mut command = process::Command::new("/bin/sh");
    command.arg("-c").arg(format!("{snippet} 2>&1"));
    command
}

/// Build the platform shell command that runs `snippet` once, with
/// stderr merged into stdout.
///
/// The Windows variant is `cmd /S /C "<raw command>"`: with `/S`, cmd
/// strips exactly the outer quotes and executes the enclosed string
/// verbatim, for arbitrary snippets — no quote-stripping guesswork.
/// The command string is passed via `raw_arg` because std's MSVCRT-style
/// backslash/quote escaping would survive cmd's parsing unremoved.
#[cfg(windows)]
pub fn shell_command(snippet: &str) -> process::Command {
    use std::os::windows::process::CommandExt as _;

    let program =
        std::env::var_os("ComSpec").unwrap_or_else(|| std::ffi::OsString::from("cmd.exe"));
    let mut command = process::Command::new(program);
    {
        let raw = command.as_std_mut();
        raw.arg("/S");
        raw.arg("/C");
        raw.raw_arg(format!("\"{snippet} 2>&1\""));
    }
    command
}

// ---------------------------------------------------------------------------
// Windows Job Object plumbing
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod job {
    use std::io;
    use std::mem::size_of;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    /// A Job Object handle closed on drop. Closing the handle terminates
    /// any still-living members (`KILL_ON_JOB_CLOSE`), so the drop is
    /// itself the last-resort tree sweep.
    pub(super) struct JobHandle(HANDLE);

    impl JobHandle {
        /// Create a job whose members die with the handle.
        pub(super) fn new_kill_on_close() -> io::Result<Self> {
            // SAFETY: plain handle creation, no attributes, no name.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
                // SAFETY: an all-zero job-info struct is a valid default
                // (POD with no niche), configured right below.
                unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` is a valid, correctly sized job-info struct.
            let set = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const core::ffi::c_void,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if set == 0 {
                let error = io::Error::last_os_error();
                // SAFETY: the handle we just created and still own.
                unsafe { CloseHandle(job) };
                return Err(error);
            }
            Ok(Self(job))
        }

        /// Join `process` (a still-live child handle) into the job.
        pub(super) fn assign(&self, process: HANDLE) -> io::Result<()> {
            // SAFETY: both handles are valid and owned at this point.
            let assigned = unsafe { AssignProcessToJobObject(self.0, process) };
            if assigned == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        /// Terminate every member of the job (the exit code is fixed:
        /// tree kills are abnormal terminations).
        pub(super) fn terminate(&self) -> io::Result<()> {
            // SAFETY: the handle is owned and was created by us.
            let terminated = unsafe { TerminateJobObject(self.0, 1) };
            if terminated == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        /// Terminate once more (a member may have appeared between the
        /// caller's kill and now), then close the handle.
        pub(super) fn close_terminated(self) {
            let _ = self.terminate();
        }
    }

    impl Drop for JobHandle {
        fn drop(&mut self) {
            // SAFETY: owned handle, dropped exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    // SAFETY: a kernel HANDLE is a plain, value-typed reference to a
    // kernel object (no thread affinity); every operation used here
    // (assign/terminate/close) is safe from any thread, and the handle
    // is owned (single-close enforced by Drop) — the same reasoning the
    // `windows` crate uses for its own handle wrappers. [`Child`] moves
    // into tokio tasks (`exec` pumps), so the exec plumbing requires it.
    unsafe impl Send for JobHandle {}
    // SAFETY: see above — the handle itself is never mutated in place
    // behind a shared reference.
    unsafe impl Sync for JobHandle {}
}

// ---------------------------------------------------------------------------
// Windows spawn scaffolding: scope the child before it runs
// ---------------------------------------------------------------------------

#[cfg(windows)]
/// Resume the suspended, freshly spawned child `pid`.
///
/// Every thread owned by the pid is resumed (a `CREATE_SUSPENDED` child
/// has exactly one at this point — its initial thread, which cannot
/// have created more while suspended). The ToolHelp snapshot cannot
/// publish the initial thread before `CreateProcessW` returns, so the
/// enumeration is deterministic, not a poll.
fn resume_suspended_child(pid: Option<u32>) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    let Some(pid) = pid else {
        return Err(io::Error::other("the suspended child has no pid"));
    };

    // SAFETY: plain snapshot enumeration; the snapshot handle is owned
    // here and closed on every return path below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: an all-zeroed THREADENTRY32 with `dwSize` set is the
    // required initialization shape of the enumeration API.
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut threads = Vec::new();
    // SAFETY: `entry` is initialized as required; the snapshot handle is
    // owned by this scope.
    let mut more = unsafe { Thread32First(snapshot, &mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            threads.push(entry.th32ThreadID);
        }
        more = unsafe { Thread32Next(snapshot, &mut entry) };
    }
    // SAFETY: snapshot handle owned here, closed exactly once.
    unsafe { CloseHandle(snapshot) };

    if threads.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the suspended child exposes no thread to resume",
        ));
    }
    for tid in threads {
        // SAFETY: a plain, non-inheritable open of our own child's
        // thread with the minimal access needed for ResumeThread; the
        // returned handle is owned and closed below.
        let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, tid) };
        if thread.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the thread handle was just opened and is owned here.
        let resumed = unsafe { ResumeThread(thread) };
        // SAFETY: owned handle, closed exactly once before returning.
        unsafe { CloseHandle(thread) };
        if resumed == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        // CREATE_SUSPENDED hands us the initial thread with exactly one
        // suspend, so the previous count reported by ResumeThread must be
        // exactly 1. Anything else collapses the scoping guarantee and
        // goes to the in-job failure cleanup — no retry masks it:
        // * 0: the thread was never suspended, so the creation flags were
        //   not honored and the child may already have run unscoped;
        // * >1: some extra suspension is held elsewhere; a single resume
        //   would leave the thread STILL suspended while this function
        //   reported success — a hang, and lying about it.
        if resumed != 1 {
            return Err(io::Error::other(format!(
                "unexpected suspend count {resumed} where exactly 1 is required"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Child
// ---------------------------------------------------------------------------

/// A spawned tree-scoped child: the platform shell plus everything the
/// platform needs to terminate the whole tree it creates.
pub struct Child {
    inner: process::Child,
    /// The child's process-group id. `shell_command` makes every exec
    /// child its own group leader, so the pgid equals the original pid.
    #[cfg(unix)]
    pgid: Option<i32>,
    /// The job scoping the child and everything it spawns. Present for
    /// every successfully spawned child; `None` means the job was
    /// already released after the tree died (reaped kill or completed
    /// sweep) — never a degraded state.
    #[cfg(windows)]
    job: Option<job::JobHandle>,
}

impl Child {
    /// Spawn `command` as a tree-scoped child, attaching whatever the
    /// platform needs for whole-tree termination.
    ///
    /// * Unix: the child is put into its own process group (group id =
    ///   child pid) before the spawn, for every scoped command — shells
    ///   built by [`shell_command`] and direct processes (the SSH pivot)
    ///   alike. No post-spawn step exists to race, and no un-grouped
    ///   spawn can escape the tree-kill discipline.
    /// * Windows: the job is created first (so a job failure never
    ///   leaves a child behind), the child is spawned suspended, joined
    ///   into the job, and only then resumed. The suspended child has
    ///   not run a single instruction when it joins the job, so a
    ///   fast-exiting shell cannot leave grandchildren outside it; any
    ///   failure on the path kills the never-run child and surfaces the
    ///   error — a successful [`Child`] is never without its job.
    pub fn spawn(mut command: process::Command) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;

            // Own process group: the scoped child dies as a whole
            // without any chance of signalling the hub/edge process
            // itself.
            command.as_std_mut().process_group(0);
            let inner = command.spawn()?;
            let pgid = inner.id().map(|pid| pid as i32);
            Ok(Self { inner, pgid })
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;

            // Suspend-at-spawn is the scoping primitive: the initial
            // thread exists but has not run, so the join below cannot
            // race with a fast exit or with any process the snippet
            // would spawn.
            command
                .as_std_mut()
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);

            let job = job::JobHandle::new_kill_on_close()?;
            let inner = command.spawn()?;
            // Failed setup behind an existing child must not leak it:
            // the child is suspended here, so killing it can never
            // leave orphaned grandchildren (there are none).
            let fail_spawn = |mut inner: process::Child, error| {
                let _ = inner.start_kill();
                error
            };
            let Some(handle) = inner.raw_handle() else {
                return Err(fail_spawn(
                    inner,
                    io::Error::other("the suspended child carries no process handle"),
                ));
            };
            if let Err(error) = job.assign(handle) {
                // The suspended child may already have been terminated
                // out from under the handle; either way nothing has
                // run, so the kill below is complete cleanup.
                return Err(fail_spawn(inner, error));
            }
            if let Err(error) = resume_suspended_child(inner.id()) {
                // Resume failed: the child is (still) suspended or
                // freshly resumed, but in both cases it was job-scoped
                // before this point, and the kill below is total.
                return Err(fail_spawn(inner, error));
            }
            Ok(Self {
                inner,
                job: Some(job),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let inner = command.spawn()?;
            Ok(Self { inner })
        }
    }

    /// The shell's process id, if it has not been reaped yet.
    pub fn id(&self) -> Option<u32> {
        self.inner.id()
    }

    /// Take the shell's stdin pipe, if it was piped.
    pub fn take_stdin(&mut self) -> Option<process::ChildStdin> {
        self.inner.stdin.take()
    }

    /// Take the shell's stdout pipe, if it was piped.
    pub fn take_stdout(&mut self) -> Option<process::ChildStdout> {
        self.inner.stdout.take()
    }

    /// Wait for the shell to exit, then sweep leftover tree members so
    /// processes the snippet backgrounded do not outlive the session.
    /// (On Windows the sweep is the handle release itself — every job
    /// member dies with it; on Unix the process group is swept.)
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.inner.wait().await?;
        self.sweep();
        Ok(status)
    }

    /// Kill the whole tree (the shell and everything it spawned) and
    /// reap the shell within `bound`.
    ///
    /// The tree kill is delivered synchronously before any wait, so even
    /// a reap that outlives `bound` leaves nothing running: only the
    /// runtime's orphan reaping may be left to finish (logged, never an
    /// unbounded wait). The kill scope is released at the end, making a
    /// later [`Drop`] a no-op (guard against PID/PGID reuse).
    pub async fn kill_and_reap(&mut self, bound: Duration, why: &str) {
        self.kill_tree(why);
        match tokio::time::timeout(bound, self.inner.wait()).await {
            Ok(Ok(_status)) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, why, "reap failed after tree kill");
            }
            Err(_) => {
                tracing::warn!(
                    why,
                    bound = ?bound,
                    "reap did not finish in time; the tree is killed, the member is left to the runtime"
                );
            }
        }
        self.release_scope();
    }

    /// Deliver the tree kill for the current cancellation path.
    /// Non-blocking: the request goes out before any waits happen.
    fn kill_tree(&mut self, why: &str) {
        #[cfg(unix)]
        {
            match self.pgid {
                Some(pgid) => {
                    // The group kill reaches the whole tree first ...
                    // SAFETY: kill(2) is non-blocking and async-signal-safe.
                    let group = unsafe { libc::kill(-pgid, libc::SIGKILL) };
                    // ... and the direct signal guarantees the shell dies
                    // even if a caller skipped shell_command's dedicated
                    // group (group kill would then be an ESRCH no-op).
                    // SAFETY: see above.
                    let _ = unsafe { libc::kill(pgid, libc::SIGKILL) };
                    if group != 0 {
                        let error = io::Error::last_os_error();
                        // ESRCH is the expected answer for an already-dead
                        // tree; anything else deserves a log line.
                        if error.raw_os_error() != Some(libc::ESRCH) {
                            tracing::warn!(%error, why, "process-group kill failed");
                        }
                    }
                }
                None => {
                    tracing::debug!(
                        why,
                        "kill scope already released (explicit path completed); nothing to signal"
                    );
                }
            }
        }
        #[cfg(windows)]
        {
            match self.job.as_ref() {
                Some(job) => {
                    if let Err(error) = job.terminate() {
                        tracing::warn!(%error, why, "job termination failed");
                    }
                }
                None => {
                    // The job was already released, which only happens
                    // after the tree was confirmed dead (bounded reap or
                    // completed sweep) — there is nothing to terminate.
                    // The direct kill is a defensive no-op for a shell
                    // that somehow outlived its confirmed death.
                    tracing::debug!(
                        why,
                        "job already released; tree confirmed dead, re-sending a direct kill"
                    );
                    let _ = self.inner.start_kill();
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (why,);
            let _ = self.inner.start_kill();
        }
    }

    /// Sweep leftover tree members after a natural exit, so a backgrounded
    /// process cannot outlive the session on either platform — and
    /// release the kill scope (a later [`Drop`] is then a no-op).
    fn sweep(&mut self) {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid.take() {
                // SAFETY: non-blocking group probe-kill on a group we own.
                let result = unsafe { libc::kill(-pgid, libc::SIGKILL) };
                if result != 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        tracing::warn!(%error, "process-group sweep failed");
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            // Releasing the handle terminates any still-living member
            // (members are normally long gone after a natural exit).
            if let Some(job) = self.job.take() {
                job.close_terminated();
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = ();
        }
    }

    /// Release the kill scope after an explicit path delivered its kill
    /// (or confirmed natural death): the captured ids/handle are taken
    /// so a later [`Drop`] is a no-op — which is also the reuse
    /// protection. A reaped tree's group id could otherwise be recycled
    /// by a future unrelated process-group leader, and dispatching
    /// signals to captured-but-stale ids could hit it.
    fn release_scope(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
        #[cfg(windows)]
        {
            if let Some(job) = self.job.take() {
                job.close_terminated();
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = ();
        }
    }
}

impl Drop for Child {
    /// Losing supervision must not leak a live tree: any drop without a
    /// prior explicit path (`wait`/`kill_and_reap`) synchronously kills
    /// the whole tree here. Explicit paths released the scope first, so
    /// this is a no-op after them — and only signals freshly captured,
    /// still-owned ids, never recycled ones.
    ///
    /// The synchronous kill is non-blocking on both platforms (signal
    /// dispatch / `TerminateJobObject`); reaping a member killed here is
    /// left to the OS/runtime, which is acceptable precisely because
    /// the alternative (no kill on drop) leaks running processes.
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid.take() {
                // SAFETY: kill(2) is non-blocking and async-signal-safe.
                let _ = unsafe { libc::kill(-pgid, libc::SIGKILL) };
                // SAFETY: see above. Defensive direct signal: the shell
                // dies even if the group id would not match.
                let _ = unsafe { libc::kill(pgid, libc::SIGKILL) };
            }
        }
        #[cfg(windows)]
        {
            if let Some(job) = self.job.take() {
                let _ = job.terminate();
                // Dropping the handle closes the job: KILL_ON_JOB_CLOSE
                // terminates any straggler that appeared in between.
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = self.inner.start_kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn(snippet: &str) -> Child {
        let mut command = shell_command(snippet);
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped());
        Child::spawn(command).expect("spawn tree-scoped shell")
    }

    /// The exec pumps move [`Child`] into `tokio::spawn` tasks, so it must
    /// be `Send` + `Sync` on every platform (the Windows job hides a raw
    /// HANDLE, whose wrapper declares this explicitly).
    #[test]
    fn child_is_send_and_sync_for_exec_pump_tasks() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<Child>();
        assert_sync::<Child>();
    }

    /// Windows regression for the former spawn-then-assign race: the
    /// child is scoped into its job **before it runs** (suspend → join →
    /// resume), so a fast-exiting shell must never intermittently take a
    /// jobless path. Every spawn must succeed and carry its job, no
    /// matter how quickly the command exits.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_exiting_shells_are_job_scoped() {
        for round in 0..64 {
            let mut child = if round % 2 == 0 {
                spawn("exit 0")
            } else {
                spawn("echo fast")
            };
            assert!(
                child.job.is_some(),
                "round {round}: every spawn must carry its job (no jobless path)"
            );
            let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
                .await
                .expect("the fast child settles")
                .expect("wait stays alive");
            assert!(
                status.success(),
                "round {round}: the command itself failed: {status}"
            );
            assert!(
                child.job.is_none(),
                "round {round}: wait released the job, so the drop guard is unarmed"
            );
        }
    }

    /// Unix: a killed exec session must take its whole process group
    /// with it. Readiness is published by a grandchild (an inner `sh`
    /// plus its `sleep`), so the group provably holds more than just the
    /// shell before the kill; the group probe afterwards discriminates a
    /// real group kill from "kill the shell only" — the old defect
    /// leaves the sleeps alive in the group and the probe never goes
    /// quiet.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tree_kill_destroys_the_whole_process_group() {
        use std::time::Instant;
        use tokio::io::AsyncBufReadExt as _;

        let mut child = spawn("sh -c 'echo ready; sleep 300' & sleep 300");
        let pgid = child.id().expect("shell pid") as i32;
        assert_ne!(pgid, 0);

        // Readiness: the grandchild announced itself on our pipe. Do not
        // kill before the tree actually spawned.
        let stdout = child.take_stdout().expect("piped stdout");
        let mut reader = tokio::io::BufReader::new(stdout);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .expect("stdout read must not hang")
            .expect("stdout alive");
        assert_eq!(
            line.trim_end(),
            "ready",
            "the grandchild must publish readiness"
        );
        // SAFETY: harmless probe on a group we own.
        assert!(
            unsafe { libc::kill(-pgid, 0) } == 0,
            "the group must hold the spawned tree"
        );

        child.kill_and_reap(REAP_BOUND, "test tree kill").await;

        // The whole group (shell, inner sh, both sleeps) must be gone.
        // Zombied members are reaped by init within milliseconds; poll.
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            // SAFETY: harmless probe on a group we own.
            if unsafe { libc::kill(-pgid, 0) } != 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "process-group members survived the tree kill"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            child.pgid.is_none(),
            "the explicit path released the kill scope: no signal can hit a recycled group id"
        );
    }

    /// Unix: an unexpectedly dropped [`Child`] must not leak its tree —
    /// the drop guard synchronously kills the whole process group. This
    /// is the safety net behind the ssh pivot: losing supervision (link
    /// teardown drops the transport that owns the child) tears the
    /// tunnel process down with it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_child_kills_the_whole_process_group() {
        use std::time::Instant;
        use tokio::io::AsyncBufReadExt as _;

        let mut child = spawn("sh -c 'echo ready; sleep 300' & sleep 300");
        let pgid = child.id().expect("shell pid") as i32;

        // Readiness first: the tree exists before the drop claims it.
        let stdout = child.take_stdout().expect("piped stdout");
        let mut reader = tokio::io::BufReader::new(stdout);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .expect("stdout read must not hang")
            .expect("stdout alive");
        assert_eq!(line.trim_end(), "ready");
        // SAFETY: harmless probe on a group we own.
        assert!(
            unsafe { libc::kill(-pgid, 0) } == 0,
            "the group must hold the spawned tree before the drop"
        );

        drop(child);

        // No explicit path ran: the drop guard had to do the whole job.
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            // SAFETY: harmless probe on a group we own.
            if unsafe { libc::kill(-pgid, 0) } != 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the dropped tree survived the drop guard"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Unix: natural completion releases the kill scope, so a later drop
    /// is a no-op (and can never signal a recycled group id).
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn natural_wait_releases_the_drop_guard() {
        let mut child = spawn("exit 0");
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("fast child settles")
            .expect("wait alive");
        assert!(status.success());
        assert!(
            child.pgid.is_none(),
            "wait+sweep must disarm the drop guard"
        );
        drop(child);
    }

    /// Windows: the job must scope every spawned member (inner cmd plus
    /// ping) and a kill must reach them all. The parent-pid walk
    /// discriminates a real job termination from "terminate the shell
    /// only": in the broken case the cmd/ping grandchildren survive with
    /// the dead shell's pid as their parent and the descendant count
    /// never drops to zero.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn job_termination_kills_the_whole_tree() {
        use std::time::Instant;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        fn descendant_count(root: u32) -> Option<usize> {
            // SAFETY: plain snapshot enumeration of the process list.
            let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
            if snapshot == INVALID_HANDLE_VALUE {
                return None; // cannot observe; caller surfaces it
            }
            let mut processes: Vec<(u32, u32)> = Vec::new(); // (pid, ppid)
                                                             // SAFETY: entry is a valid, correctly sized snapshot record
                                                             // once dwSize is set right below; the snapshot is owned here.
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = unsafe { Process32FirstW(snapshot, &mut entry) };
            while more != 0 {
                processes.push((entry.th32ProcessID, entry.th32ParentProcessID));
                more = unsafe { Process32NextW(snapshot, &mut entry) };
            }
            // SAFETY: snapshot handle owned here.
            unsafe { CloseHandle(snapshot) };

            let mut found = Vec::new();
            let mut frontier = vec![root];
            while let Some(current) = frontier.pop() {
                for (pid, ppid) in &processes {
                    if *ppid == current {
                        found.push(*pid);
                        frontier.push(*pid);
                    }
                }
            }
            Some(found.len())
        }

        let mut child = spawn("cmd /C ping -n 60 127.0.0.1");
        let root = child.id().expect("shell pid");

        // Readiness: the tree must provably exist (inner cmd + ping)
        // before the kill claims to cover it.
        let deadline = Instant::now() + Duration::from_secs(15);
        let observed = loop {
            let count = descendant_count(root).expect("process snapshot readable");
            if count >= 2 {
                break count;
            }
            assert!(
                Instant::now() < deadline,
                "job tree never appeared (last descendant count: {count})"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(
            observed >= 2,
            "the tree must have at least two members before the kill"
        );

        child.kill_and_reap(REAP_BOUND, "test job tree kill").await;

        // Every member (the shell, the inner cmd, ping) must be gone.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let count = descendant_count(root).expect("process snapshot readable");
            if count == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "job members survived the tree kill (count: {count})"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
