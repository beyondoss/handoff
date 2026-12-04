//! Process identity. A pid alone can be reused by an unrelated process once
//! its owner exits; a pid together with the process's start time cannot. The
//! supervisor records the successor's `(pid, start id)` in the journal so that
//! after a restart it signals the process it spawned and no other.

/// An opaque, stable value for the process `pid`: its start time. `None` when
/// the process does not exist or the platform offers no way to read it (the
/// caller then does not signal the process).
pub fn start_id(pid: u32) -> Option<u64> {
    imp::start_id(pid)
}

/// Can [`start_id`] read a start id on this platform? Where it cannot, nothing
/// that needs a process's identity (a kill by pid) may act.
pub const START_ID_SUPPORTED: bool = imp::SUPPORTED;

#[cfg(target_os = "linux")]
mod imp {
    pub const SUPPORTED: bool = true;

    pub fn start_id(pid: u32) -> Option<u64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // `pid (comm) state ...`; comm may contain spaces and parentheses, so
        // split after the last `)`. `starttime` is field 22; the first field
        // after `)` is field 3.
        let rest = stat.rsplit_once(')')?.1;
        rest.split_whitespace().nth(19)?.parse().ok()
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod imp {
    pub const SUPPORTED: bool = true;

    pub fn start_id(pid: u32) -> Option<u64> {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: `info` is a valid, writable `proc_bsdinfo`; `size` is its
        // size, so the kernel writes at most that many bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if n != size {
            return None;
        }
        // SAFETY: the kernel filled the whole struct (`n == size`).
        let info = unsafe { info.assume_init() };
        Some(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
    }
}

/// FreeBSD: `sysctl(KERN_PROC_PID)` returns the process's `kinfo_proc`, whose
/// `ki_start` is its start time. (The other BSDs have an equivalent with a
/// different struct and sysctl shape; until one is written there, they fail
/// closed like any platform without a start id.)
#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
mod imp {
    pub const SUPPORTED: bool = true;

    pub fn start_id(pid: u32) -> Option<u64> {
        let mut mib = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            pid as libc::c_int,
        ];
        let mut info = std::mem::MaybeUninit::<libc::kinfo_proc>::zeroed();
        let mut size = std::mem::size_of::<libc::kinfo_proc>();
        // SAFETY: `mib` names four ints and `info` is a writable `kinfo_proc`
        // of `size` bytes, so the kernel writes at most that many.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                info.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        // A pid that does not exist returns no entry (size 0).
        if r != 0 || size != std::mem::size_of::<libc::kinfo_proc>() {
            return None;
        }
        // SAFETY: the kernel filled the whole struct (`size` matches).
        let info = unsafe { info.assume_init() };
        if info.ki_pid != pid as libc::pid_t {
            return None;
        }
        Some(info.ki_start.tv_sec as u64 * 1_000_000 + info.ki_start.tv_usec as u64)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
mod imp {
    pub const SUPPORTED: bool = false;

    pub fn start_id(_pid: u32) -> Option<u64> {
        None
    }
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos", target_os = "freebsd")
))]
mod tests {
    use super::*;

    #[test]
    fn start_id_is_stable_for_a_live_process_and_absent_for_a_dead_one() {
        let me = std::process::id();
        let a = start_id(me).expect("own start id");
        assert_eq!(start_id(me), Some(a));

        // The tick is 10 ms on Linux; let the test process age past one.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let id = start_id(pid).expect("child start id");
        assert_ne!(id, a, "distinct processes have distinct start ids");
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(start_id(pid), None, "a reaped process has none");
    }
}
