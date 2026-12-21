//! Cross-platform child-process tree lifetime management.
//!
//! Windows uses a Job Object with KILL_ON_JOB_CLOSE. Assignment occurs
//! immediately after spawn; std::process does not expose a suspended primary
//! thread handle, so this is not a race-free sandbox against a child that
//! spawns descendants before assignment.

use std::io;

#[cfg(windows)]
mod windows {
    use std::{
        ffi::c_void,
        io,
        mem::{size_of, zeroed},
        os::windows::io::AsRawHandle,
        process::Child,
    };

    type Handle = *mut c_void;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct ExtendedLimitInformation {
        basic_limit_information: BasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: i32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    pub(super) struct Job {
        handle: Handle,
    }

    impl Job {
        pub(super) fn new() -> io::Result<Self> {
            // SAFETY: null attributes and name request a private unnamed job.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: zero is a valid baseline for the documented structure;
            // only the KILL_ON_JOB_CLOSE flag is enabled.
            let mut limits: ExtendedLimitInformation = unsafe { zeroed() };
            limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let result = unsafe {
                SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    &limits as *const _ as *const c_void,
                    size_of::<ExtendedLimitInformation>() as u32,
                )
            };
            if result == 0 {
                let error = io::Error::last_os_error();
                // SAFETY: handle was returned by CreateJobObjectW and is owned here.
                unsafe { CloseHandle(handle) };
                return Err(error);
            }
            Ok(Self { handle })
        }

        pub(super) fn assign(&self, child: &Child) -> io::Result<()> {
            // SAFETY: Child owns a live process handle for the duration of this call.
            let result =
                unsafe { AssignProcessToJobObject(self.handle, child.as_raw_handle() as Handle) };
            if result == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub(super) fn terminate(&self) -> io::Result<()> {
            // SAFETY: this job was created and is exclusively owned by this guard.
            let result = unsafe { TerminateJobObject(self.handle, 1) };
            if result == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // Explicit termination is used in addition to KILL_ON_JOB_CLOSE:
            // some host job configurations may keep the job alive after this
            // process closes its handle.
            // SAFETY: this guard owns the handle and drops it exactly once.
            unsafe {
                TerminateJobObject(self.handle, 1);
                CloseHandle(self.handle);
            }
        }
    }
}

/// Owns the process-tree boundary for one child process.
pub(crate) struct ProcessTreeGuard {
    #[cfg(windows)]
    job: windows::Job,
}

impl ProcessTreeGuard {
    pub(crate) fn new() -> io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                job: windows::Job::new()?,
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }

    pub(crate) fn attach(&self, child: &std::process::Child) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.job.assign(child)
        }
        #[cfg(not(windows))]
        {
            let _ = child;
            Ok(())
        }
    }

    /// Close the process-tree boundary after the direct child has exited.
    /// On Windows, consuming the guard closes the Job Object and kills any
    /// remaining assigned descendants.
    pub(crate) fn finish(self) {}

    pub(crate) fn terminate(&self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.job.terminate()
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::ProcessTreeGuard;
    use std::process::Command;

    #[test]
    fn job_termination_stops_the_assigned_child() {
        let guard = ProcessTreeGuard::new().unwrap();
        let mut child = Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .spawn()
            .unwrap();
        guard.attach(&child).unwrap();
        guard.terminate().unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
    }

    #[test]
    fn dropping_job_guard_terminates_an_active_child() {
        let mut child = Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .spawn()
            .unwrap();
        {
            let guard = ProcessTreeGuard::new().unwrap();
            guard.attach(&child).unwrap();
        }
        let status = child.wait().unwrap();
        assert!(!status.success());
    }
}
