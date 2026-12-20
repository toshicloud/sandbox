//! The spawn helper's out-of-band plumbing around bwrap: the control pipe that cancels a spawn still walking, the
//! file bwrap reads its options from (`--args <fd>`), and the signals the helper passes on to its child.
//!
//! The local shell may hand the helper the read end of a control pipe, its number in [`CTRL_FD_ENV`], whose write
//! end it holds while it waits for the spawn: when the shell goes or cancels, the pipe hangs up, and a walk still
//! running stops at its next check instead of starting a box no one waits for. The fd is close-on-exec here and the
//! variable is taken out of every child's environment, so neither reaches the box.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

use crate::linux::argv::check_bwrap_args_limit;
use crate::linux::mounts::placeholders::Placeholders;
use crate::linux::mounts::{Mounts, WalkBudget, WalkError};
use crate::linux::plan::Plan;
use crate::linux::status_fd::linux::clear_cloexec_in_child;

/// The environment variable that names the control pipe's read end.
pub(crate) const CTRL_FD_ENV: &str = "TOSHI_SANDBOX_CTRL_FD";

/// The child a signal to the helper goes on to: bwrap, or pasta around it.
static CHILD: AtomicI32 = AtomicI32::new(0);
/// A signal that came while there was no child yet, for the spawn to pass on as soon as there is one.
static PENDING_SIG: AtomicI32 = AtomicI32::new(0);

/// The control pipe's read end, when the helper was given one.
pub(crate) struct CtrlWatcher {
    fd: Option<OwnedFd>,
}

impl CtrlWatcher {
    /// The pipe [`CTRL_FD_ENV`] names, made close-on-exec; none when it names no open descriptor above stderr.
    #[allow(unsafe_code)]
    pub(crate) fn from_env() -> CtrlWatcher {
        let fd = std::env::var(CTRL_FD_ENV)
            .ok()
            .and_then(|word| word.trim().parse::<RawFd>().ok())
            .filter(|fd| *fd >= 3)
            // SAFETY: F_GETFD only asks whether the number is an open descriptor.
            .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
            .map(|fd| {
                // SAFETY: the shell handed this open descriptor to the helper alone; it is owned from here on, and
                // made close-on-exec so bwrap and the command never inherit it.
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
                unsafe { OwnedFd::from_raw_fd(fd) }
            });
        CtrlWatcher { fd }
    }

    /// A watcher on `fd`.
    #[cfg(test)]
    pub(crate) fn from_fd(fd: OwnedFd) -> CtrlWatcher {
        CtrlWatcher { fd: Some(fd) }
    }

    /// Whether the pipe hung up, failed or was never open, without waiting; never with no pipe.
    #[allow(unsafe_code)]
    pub(crate) fn is_aborted(&self) -> bool {
        let Some(fd) = &self.fd else { return false };
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLHUP | libc::POLLERR | libc::POLLNVAL,
            revents: 0,
        };
        // SAFETY: one pollfd this call owns, and a zero timeout.
        let ready = unsafe { libc::poll(&mut poll, 1, 0) };
        ready > 0 && poll.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
    }
}

/// What `plan` covers now within the environment's walk budget, while `ctrl` stays open; when the walk stops first,
/// why the spawn fails closed.
pub(crate) fn prepare_mounts(
    plan: &Plan,
    ctrl: &CtrlWatcher,
) -> Result<(Mounts, Placeholders), String> {
    let prepared =
        Mounts::prepare_with_budget(plan, &WalkBudget::from_env(), &mut || ctrl.is_aborted())
            .map_err(|error| error.to_string())?;
    match ctrl.is_aborted() {
        true => Err(WalkError::Aborted.to_string()),
        false => Ok(prepared),
    }
}

/// `args`, bwrap's words after its program, with every option before its `--` moved into a new file, each word
/// followed by a NUL, and the file in their place: `--args <fd> -- <the rest>`. The kernel's argument limit then
/// bounds none of the mounts, and bwrap closes the fd once it has read it. The caller keeps the fd open until bwrap
/// starts, and passes it on with [`dies_with_us_and_inherit_fds`].
pub(crate) fn via_args_fd<S: AsRef<OsStr>>(args: &[S]) -> Result<(OwnedFd, Vec<OsString>), String> {
    check_bwrap_args_limit(args)?;
    let split = args
        .iter()
        .position(|arg| arg.as_ref() == "--")
        .ok_or("bwrap's words have no --")?;
    let mut data = Vec::new();
    for arg in &args[..split] {
        let bytes = arg.as_ref().as_encoded_bytes();
        if bytes.contains(&0) {
            return Err(format!("a bwrap word holds a NUL: {:?}", arg.as_ref()));
        }
        data.extend_from_slice(bytes);
        data.push(0);
    }
    let mut file = File::from(args_file().map_err(|error| format!("bwrap's args file: {error}"))?);
    file.write_all(&data)
        .and_then(|()| file.seek(SeekFrom::Start(0)).map(drop))
        .map_err(|error| format!("bwrap's args file: {error}"))?;
    let fd = OwnedFd::from(file);
    let mut words = vec![
        OsString::from("--args"),
        OsString::from(fd.as_raw_fd().to_string()),
    ];
    words.extend(args[split..].iter().map(|arg| arg.as_ref().to_os_string()));
    Ok((fd, words))
}

/// A new close-on-exec file no name reaches: a memfd sealed against exec (which `vm.memfd_noexec=2` requires), a
/// plain memfd on a kernel that knows no such seal, or, where neither can be made, an unnamed file in the spawn parent.
#[allow(unsafe_code)]
fn args_file() -> std::io::Result<OwnedFd> {
    for flags in [libc::MFD_CLOEXEC | libc::MFD_NOEXEC_SEAL, libc::MFD_CLOEXEC] {
        // SAFETY: a plain C string and flags.
        let fd = unsafe { libc::memfd_create(c"toshi-bwrap-args".as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: memfd_create made this descriptor for this call alone.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    let parent = crate::linux::spawn::parent().map_err(std::io::Error::other)?;
    let parent = std::ffi::CString::new(parent).map_err(std::io::Error::other)?;
    // SAFETY: a plain C string and flags; O_TMPFILE makes a file with no name in that folder.
    let fd = unsafe {
        libc::open(
            parent.as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    match fd {
        // SAFETY: open made this descriptor for this call alone.
        0.. => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// The child gets SIGKILL when the helper dies, however it dies, and never sees the control pipe's variable.
#[allow(unsafe_code)]
pub(crate) fn dies_with_us(command: &mut Command) {
    command.env_remove(CTRL_FD_ENV);
    // SAFETY: prctl is async-signal-safe and touches only the child.
    unsafe {
        command.pre_exec(
            || match libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            },
        );
    }
}

/// [`dies_with_us`], and `FD_CLOEXEC` cleared in the child on each of `fds`: the out-of-band status write ends,
/// `--bind-fd` / `--ro-bind-fd` descriptors, and bwrap's args file.
#[allow(unsafe_code)]
pub(crate) fn dies_with_us_and_inherit_fds(command: &mut Command, fds: Vec<i32>) {
    command.env_remove(CTRL_FD_ENV);
    // SAFETY: prctl and fcntl are async-signal-safe and touch only the child; `fds` is already allocated
    // before fork so the closure performs no heap allocation inside `pre_exec`.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for &fd in &fds {
                clear_cloexec_in_child(fd)?;
            }
            Ok(())
        });
    }
}

/// A signal that would end the helper goes on to its child instead, so the helper outlives it and cleans up. One
/// that comes before the child is there waits in `PENDING_SIG` for [`set_child`].
#[allow(unsafe_code)]
pub(crate) fn forward_signals() {
    extern "C" fn forward(signal: libc::c_int) {
        let child = CHILD.load(Ordering::SeqCst);
        if child > 0 {
            // SAFETY: kill is async-signal-safe.
            unsafe { libc::kill(child, signal) };
            return;
        }
        PENDING_SIG.store(signal, Ordering::SeqCst);
        // The spawn may have set its child between the load and the store, and missed this signal.
        let child = CHILD.load(Ordering::SeqCst);
        if child > 0 {
            let pending = PENDING_SIG.swap(0, Ordering::SeqCst);
            if pending != 0 {
                // SAFETY: kill is async-signal-safe.
                unsafe { libc::kill(child, pending) };
            }
        }
    }
    PENDING_SIG.store(0, Ordering::SeqCst);
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
        // SAFETY: the handler only touches atomics and calls kill.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = forward as extern "C" fn(libc::c_int) as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
}

/// Signals go on to `pid` from now, and one that came before it was there goes now.
#[allow(unsafe_code)]
pub(crate) fn set_child(pid: u32) {
    let pid = i32::try_from(pid).unwrap_or(0);
    CHILD.store(pid, Ordering::SeqCst);
    let pending = PENDING_SIG.swap(0, Ordering::SeqCst);
    if pending != 0 && pid > 0 {
        // SAFETY: kill only signals the child this helper started.
        unsafe { libc::kill(pid, pending) };
    }
}

/// The child is gone: no signal goes on to its id now.
pub(crate) fn clear_child() {
    CHILD.store(0, Ordering::SeqCst);
}
