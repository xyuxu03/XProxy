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
//!   - Windows: every exec child is assigned to a Job Object created
//!     with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; the job handle is
//!     owned by [`Child`] and lives exactly as long as it, and
//!     termination uses `TerminateJobObject`;
//! * reaping after a kill is strictly time-boxed (never an unbounded
//!   wait on a cleanup path);
//! * a normally-completed session also sweeps leftover tree members so
//!   both platforms agree on the lifetime of processes the operator
//!   backgrounded: the Windows job does this implicitly when its handle
//!   is released, and the Unix process group is swept explicitly.
//!
//! Degradations are logged, never silent: if a Windows child could not
//! be joined into its job (it exited before the assignment), the kill
//! paths fall back to the direct child and say so.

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
/// This is the only sanctioned way to build an `exec` command: the
/// Unix variant also puts the future child into its own process group
/// (the group the whole-tree kill targets).
#[cfg(unix)]
pub fn shell_command(snippet: &str) -> process::Command {
    use std::os::unix::process::CommandExt as _;

    let mut command = process::Command::new("/bin/sh");
    command.arg("-c").arg(format!("{snippet} 2>&1"));
    // Own process group: the exec session must die as a whole without
    // any chance of signalling the hub/edge process itself.
    command.as_std_mut().process_group(0);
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
    /// The job containing the child and everything it spawns. `None`
    /// only in the logged degraded case where the child could not be
    /// joined (it exited before the assignment).
    #[cfg(windows)]
    job: Option<job::JobHandle>,
}

impl Child {
    /// Spawn `command` as a tree-scoped child, attaching whatever the
    /// platform needs for whole-tree termination.
    ///
    /// The Unix process group is configured by [`shell_command`] before
    /// the spawn; the Windows job is created here (first, so a job
    /// failure never leaves a child behind) and the child is joined
    /// into it immediately.
    pub fn spawn(mut command: process::Command) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let inner = command.spawn()?;
            let pgid = inner.id().map(|pid| pid as i32);
            Ok(Self { inner, pgid })
        }
        #[cfg(windows)]
        {
            let job = job::JobHandle::new_kill_on_close()?;
            let mut inner = command.spawn()?;
            let handle = match inner.raw_handle() {
                Some(handle) => handle,
                None => {
                    // Nothing may linger behind a failed setup: the child
                    // already exists, so kill it before surfacing the error.
                    let _ = inner.start_kill();
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        "the exec shell exited before its job handle could be taken",
                    ));
                }
            };
            match job.assign(handle) {
                Ok(()) => Ok(Self {
                    inner,
                    job: Some(job),
                }),
                Err(error) if inner.try_wait().ok().flatten().is_some() => {
                    // A fast-exiting shell can beat the join (inherent
                    // spawn-then-assign race): the tree is just the shell
                    // and it is already gone. Degrade honestly.
                    tracing::warn!(
                        error = %error,
                        "exec shell exited before it could join its job object"
                    );
                    Ok(Self { inner, job: None })
                }
                Err(error) => {
                    // A live child that cannot be joined must not run
                    // unscoped: kill it and surface the failure.
                    let _ = inner.start_kill();
                    Err(error)
                }
            }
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
    /// unbounded wait).
    pub async fn kill_and_reap(&mut self, bound: Duration, why: &str) {
        self.kill_tree(why);
        match tokio::time::timeout(bound, self.inner.wait()).await {
            Ok(Ok(_status)) => {
                // Release the job (it terminates any straggler that
                // appeared later); the direct kill already ran.
                #[cfg(windows)]
                if let Some(job) = self.job.take() {
                    job.close_terminated();
                }
            }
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
                    tracing::warn!(why, "tree kill skipped: the child id was never captured");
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
                    tracing::warn!(
                        why,
                        "job-less child (degraded spawn): falling back to killing the shell only"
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
    /// process cannot outlive the session on either platform.
    fn sweep(&mut self) {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid {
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
