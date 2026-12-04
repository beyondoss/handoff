//! Process identity. A pid alone can be reused by an unrelated process once
//! its owner exits; a pid together with the process's start time cannot. The
//! supervisor records the successor's `(pid, start id)` in the journal so that
//! after a restart it signals the process it spawned and no other.

/// An opaque, stable value for the process `pid`: its start time. `None` when
/// the process does not exist or the platform offers no way to read it (the
/// caller then does not signal the process).
pub fn start_id(pid: u32) -> Option<u64> {
    imp::info(pid).map(|i| i.start)
}

/// Is the process `pid` still running, as the process whose start id was
/// `start`? A zombie (exited, not yet reaped by its parent) is not running: it
/// holds nothing and will write nothing. With no `start` (the platform cannot
/// read one, or the identity was not recorded) any live process with the pid
/// counts, so a reused pid reads as the old process still running; the caller
/// then waits where it could not tell.
pub fn is_running(pid: u32, start: Option<u64>) -> bool {
    match (imp::info(pid), start) {
        (Some(i), Some(s)) => !i.zombie && i.start == s,
        (Some(i), None) => !i.zombie,
        (None, _) => !imp::SUPPORTED && pid_alive(pid),
    }
}

/// Does a process with this pid exist (it may be someone else's now, or a
/// zombie)?
pub fn pid_alive(pid: u32) -> bool {
    // Pid 0 and anything above `i32::MAX` would signal a process group (or
    // nothing): neither is a process.
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // Signal 0 only checks that the pid can be signalled.
    matches!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None),
        Ok(()) | Err(nix::errno::Errno::EPERM)
    )
}

/// What the platform says about a process: its start id and whether it is a
/// zombie.
struct Info {
    start: u64,
    zombie: bool,
}

/// Can [`start_id`] read a start id on this platform? Where it cannot, nothing
/// that needs a process's identity (a kill by pid) may act.
pub const START_ID_SUPPORTED: bool = imp::SUPPORTED;

#[cfg(target_os = "linux")]
mod imp {
    pub const SUPPORTED: bool = true;

    pub fn info(pid: u32) -> Option<super::Info> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // `pid (comm) state ...`; comm may contain spaces and parentheses, so
        // split after the last `)`. `state` is field 3 (the first field after
        // `)`) and `starttime` is field 22.
        let rest = stat.rsplit_once(')')?.1;
        let mut fields = rest.split_whitespace();
        let zombie = fields.next()? == "Z";
        Some(super::Info {
            start: fields.nth(18)?.parse().ok()?,
            zombie,
        })
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod imp {
    pub const SUPPORTED: bool = true;

    /// `SZOMB` in `<sys/proc.h>`.
    const SZOMB: u32 = 5;

    pub fn info(pid: u32) -> Option<super::Info> {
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
        Some(super::Info {
            start: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
            zombie: info.pbi_status == SZOMB,
        })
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

    /// `SZOMB` in `<sys/proc.h>`.
    const SZOMB: libc::c_char = 5;

    pub fn info(pid: u32) -> Option<super::Info> {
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
        Some(super::Info {
            start: info.ki_start.tv_sec as u64 * 1_000_000 + info.ki_start.tv_usec as u64,
            zombie: info.ki_stat == SZOMB,
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
mod imp {
    pub const SUPPORTED: bool = false;

    pub fn info(_pid: u32) -> Option<super::Info> {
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
