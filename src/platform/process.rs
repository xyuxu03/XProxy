use std::io;
use std::process::ExitStatus;
use std::time::Duration;

use tokio::process;

pub const REAP_BOUND: Duration = Duration::from_secs(1);

#[cfg(unix)]
pub fn shell_command(snippet: &str) -> process::Command {
    let mut command = process::Command::new("/bin/sh");
    command.arg("-c").arg(format!("{snippet} 2>&1"));
    command
}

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

    pub(super) struct JobHandle(HANDLE);

    impl JobHandle {
        pub(super) fn new_kill_on_close() -> io::Result<Self> {
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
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
                unsafe { CloseHandle(job) };
                return Err(error);
            }
            Ok(Self(job))
        }

        pub(super) fn assign(&self, process: HANDLE) -> io::Result<()> {
            let assigned = unsafe { AssignProcessToJobObject(self.0, process) };
            if assigned == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub(super) fn terminate(&self) -> io::Result<()> {
            let terminated = unsafe { TerminateJobObject(self.0, 1) };
            if terminated == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub(super) fn close_terminated(self) {
            let _ = self.terminate();
        }
    }

    impl Drop for JobHandle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    unsafe impl Send for JobHandle {}
    unsafe impl Sync for JobHandle {}
}

#[cfg(windows)]
fn resume_suspended_child(pid: Option<u32>) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    let Some(pid) = pid else {
        return Err(io::Error::other("the suspended child has no pid"));
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut threads = Vec::new();
    let mut more = unsafe { Thread32First(snapshot, &mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            threads.push(entry.th32ThreadID);
        }
        more = unsafe { Thread32Next(snapshot, &mut entry) };
    }
    unsafe { CloseHandle(snapshot) };

    if threads.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the suspended child exposes no thread to resume",
        ));
    }
    for tid in threads {
        let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, tid) };
        if thread.is_null() {
            return Err(io::Error::last_os_error());
        }
        let resumed = unsafe { ResumeThread(thread) };
        unsafe { CloseHandle(thread) };
        if resumed == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        if resumed != 1 {
            return Err(io::Error::other(format!(
                "unexpected suspend count {resumed} where exactly 1 is required"
            )));
        }
    }
    Ok(())
}

pub struct Child {
    inner: process::Child,
    #[cfg(unix)]
    pgid: Option<i32>,
    #[cfg(windows)]
    job: Option<job::JobHandle>,
}

impl Child {
    pub fn spawn(mut command: process::Command) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;

            command.as_std_mut().process_group(0);
            let inner = command.spawn()?;
            let pgid = inner.id().map(|pid| pid as i32);
            Ok(Self { inner, pgid })
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;

            command
                .as_std_mut()
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);

            let job = job::JobHandle::new_kill_on_close()?;
            let inner = command.spawn()?;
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
                return Err(fail_spawn(inner, error));
            }
            if let Err(error) = resume_suspended_child(inner.id()) {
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

    pub fn id(&self) -> Option<u32> {
        self.inner.id()
    }

    pub fn take_stdin(&mut self) -> Option<process::ChildStdin> {
        self.inner.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<process::ChildStdout> {
        self.inner.stdout.take()
    }

    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.inner.wait().await?;
        self.sweep();
        Ok(status)
    }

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

    fn kill_tree(&mut self, why: &str) {
        #[cfg(unix)]
        {
            match self.pgid {
                Some(pgid) => {
                    let group = unsafe { libc::kill(-pgid, libc::SIGKILL) };
                    let _ = unsafe { libc::kill(pgid, libc::SIGKILL) };
                    if group != 0 {
                        let error = io::Error::last_os_error();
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

    fn sweep(&mut self) {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid.take() {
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
            if let Some(job) = self.job.take() {
                job.close_terminated();
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = ();
        }
    }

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
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid.take() {
                let _ = unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = unsafe { libc::kill(pgid, libc::SIGKILL) };
            }
        }
        #[cfg(windows)]
        {
            if let Some(job) = self.job.take() {
                let _ = job.terminate();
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

    #[test]
    fn child_is_send_and_sync_for_exec_pump_tasks() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<Child>();
        assert_sync::<Child>();
    }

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

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tree_kill_destroys_the_whole_process_group() {
        use std::time::Instant;
        use tokio::io::AsyncBufReadExt as _;

        let mut child = spawn("sh -c 'echo ready; sleep 300' & sleep 300");
        let pgid = child.id().expect("shell pid") as i32;
        assert_ne!(pgid, 0);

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
        assert!(
            unsafe { libc::kill(-pgid, 0) } == 0,
            "the group must hold the spawned tree"
        );

        child.kill_and_reap(REAP_BOUND, "test tree kill").await;

        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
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

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_child_kills_the_whole_process_group() {
        use std::time::Instant;
        use tokio::io::AsyncBufReadExt as _;

        let mut child = spawn("sh -c 'echo ready; sleep 300' & sleep 300");
        let pgid = child.id().expect("shell pid") as i32;

        let stdout = child.take_stdout().expect("piped stdout");
        let mut reader = tokio::io::BufReader::new(stdout);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .expect("stdout read must not hang")
            .expect("stdout alive");
        assert_eq!(line.trim_end(), "ready");
        assert!(
            unsafe { libc::kill(-pgid, 0) } == 0,
            "the group must hold the spawned tree before the drop"
        );

        drop(child);

        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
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
            let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
            if snapshot == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut processes: Vec<(u32, u32)> = Vec::new();
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = unsafe { Process32FirstW(snapshot, &mut entry) };
            while more != 0 {
                processes.push((entry.th32ProcessID, entry.th32ParentProcessID));
                more = unsafe { Process32NextW(snapshot, &mut entry) };
            }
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
