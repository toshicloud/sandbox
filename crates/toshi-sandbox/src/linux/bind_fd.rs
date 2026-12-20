//! TOCTOU-hardened bind mounts via `bwrap --bind-fd` / `--ro-bind-fd` (`CVE-2024-42472`).
//!
//! Opening each canonical host bind target component-by-component with `O_PATH | O_NOFOLLOW | O_CLOEXEC`
//! pins the exact inode before `bwrap` starts: a symlink swapped into any path component between walk
//! time and spawn time fails closed with `ELOOP` instead of being followed across the mount boundary.

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::linux::spawn_ctrl::via_args_fd;

/// Reserved descriptors left below `RLIMIT_NOFILE` for stdio, status pipes, `--args`, and bwrap internals.
const FD_HEADROOM: usize = 64;
/// Upper bound on bind FDs opened for a single spawn so large workspaces never exhaust the descriptor table.
const MAX_BIND_FDS_CAP: usize = 512;

/// Maximum number of `--bind-fd` / `--ro-bind-fd` descriptors to open for one spawn under the current
/// `RLIMIT_NOFILE`.
#[allow(unsafe_code)]
pub(crate) fn max_bind_fds() -> usize {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is valid writable storage for `getrlimit`.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
    if rc != 0 {
        return MAX_BIND_FDS_CAP.min(128);
    }
    let cur = usize::try_from(lim.rlim_cur).unwrap_or(MAX_BIND_FDS_CAP);
    cur.saturating_sub(FD_HEADROOM).min(MAX_BIND_FDS_CAP)
}

/// Opens an absolute canonical path component-by-component from `/` using `O_PATH | O_NOFOLLOW | O_CLOEXEC`.
///
/// Fails closed if any component is missing, is `.` / `..`, or has been swapped to a symlink (`ELOOP`;
/// `CVE-2024-42472`).
#[allow(unsafe_code)]
pub(crate) fn open_path_nofollow(path: &str) -> Result<OwnedFd, String> {
    if !path.starts_with('/') {
        return Err(format!("bind mount path is not absolute: {path:?}"));
    }
    if path.as_bytes().contains(&0) {
        return Err(format!("bind mount path contains NUL: {path:?}"));
    }
    // SAFETY: static NUL-terminated C string; valid fd is owned immediately.
    let root_raw = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(format!(
            "open '/' for bind mount {path}: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `root_raw >= 0` was freshly opened for this call.
    let mut current = unsafe { OwnedFd::from_raw_fd(root_raw) };

    let segments: Vec<&str> = path.split('/').filter(|seg| !seg.is_empty()).collect();
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "." || *seg == ".." {
            return Err(format!(
                "refusing non-canonical component {seg:?} in bind mount {path}"
            ));
        }
        let c_seg = CString::new(seg.as_bytes())
            .map_err(|_| format!("invalid path segment in bind mount {path}"))?;
        let is_last = idx + 1 == segments.len();
        // On Linux, `O_PATH | O_NOFOLLOW` opens a symlink itself as an O_PATH descriptor rather than
        // failing with ELOOP; require `O_DIRECTORY` on every intermediate component and `fstat` the
        // opened descriptor to reject `S_IFLNK` on the leaf as well (CVE-2024-42472).
        let flags = if is_last {
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else {
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        // SAFETY: `current` is an open directory fd and `c_seg` is NUL-terminated.
        let next_raw = unsafe { libc::openat(current.as_raw_fd(), c_seg.as_ptr(), flags) };
        if next_raw < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                return Err(format!(
                    "refusing symlink or non-directory component {seg:?} while opening bind mount {path} ({err}; CVE-2024-42472)"
                ));
            }
            return Err(format!("open bind mount {path} at {seg:?}: {err}"));
        }
        // SAFETY: `next_raw >= 0` was freshly opened for this call; dropping `current` closes the parent fd.
        let next = unsafe { OwnedFd::from_raw_fd(next_raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fstat` on a valid `O_PATH` descriptor writes into `st` (Linux >= 3.6).
        if unsafe { libc::fstat(next.as_raw_fd(), &mut st) } != 0 {
            return Err(format!(
                "fstat bind mount {path} at {seg:?}: {}",
                io::Error::last_os_error()
            ));
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err(format!(
                "refusing symlink component {seg:?} while opening bind mount {path} (S_IFLNK; CVE-2024-42472)"
            ));
        }
        current = next;
    }
    Ok(current)
}

/// Rewrites eligible self-bound `--bind PATH PATH` and `--ro-bind PATH PATH` options before `--` into
/// `--bind-fd FD PATH` / `--ro-bind-fd FD PATH`, opening each target via [`open_path_nofollow`].
///
/// Leaves system root (`--ro-bind / /`), device placeholders (`--ro-bind /dev/null DEST`), and distinct
/// source-to-dest binds (such as `/etc/resolv.conf` and the mounted helper binary) untouched.
pub(crate) fn upgrade_binds_to_fds<S: AsRef<OsStr>>(
    args: &[S],
    fd_limit: usize,
) -> Result<(Vec<OwnedFd>, Vec<OsString>), String> {
    let split = args
        .iter()
        .position(|arg| arg.as_ref() == "--")
        .unwrap_or(args.len());
    let mut held_fds: Vec<OwnedFd> = Vec::new();
    let mut out: Vec<OsString> = Vec::with_capacity(args.len());

    let mut i = 0;
    while i < split {
        let word = args[i].as_ref();
        if (word == "--bind" || word == "--ro-bind") && i + 2 < split {
            let src = args[i + 1].as_ref();
            let dest = args[i + 2].as_ref();
            if src == dest
                && src != "/"
                && let Some(src_str) = src.to_str()
                && src_str.starts_with('/')
            {
                if held_fds.len() >= fd_limit {
                    return Err(format!(
                        "sandbox needs more than {fd_limit} --bind-fd/--ro-bind-fd descriptors (RLIMIT_NOFILE headroom); refusing to fall back to path-based bind mounts (CVE-2024-42472)"
                    ));
                }
                let fd = open_path_nofollow(src_str)?;
                let fd_flag = if word == "--bind" {
                    "--bind-fd"
                } else {
                    "--ro-bind-fd"
                };
                out.push(OsString::from(fd_flag));
                out.push(OsString::from(fd.as_raw_fd().to_string()));
                out.push(dest.to_os_string());
                held_fds.push(fd);
                i += 3;
                continue;
            }
            out.push(word.to_os_string());
            out.push(src.to_os_string());
            out.push(dest.to_os_string());
            i += 3;
            continue;
        }
        if matches!(
            word.to_str(),
            Some("--bind-fd" | "--ro-bind-fd" | "--ro-bind-data" | "--chmod")
        ) && i + 2 < split
        {
            out.push(word.to_os_string());
            out.push(args[i + 1].as_ref().to_os_string());
            out.push(args[i + 2].as_ref().to_os_string());
            i += 3;
            continue;
        }
        if matches!(
            word.to_str(),
            Some(
                "--dev"
                    | "--proc"
                    | "--tmpfs"
                    | "--dir"
                    | "--remount-ro"
                    | "--cap-drop"
                    | "--perms"
                    | "--json-status-fd"
                    | "--args"
            )
        ) && i + 1 < split
        {
            out.push(word.to_os_string());
            out.push(args[i + 1].as_ref().to_os_string());
            i += 2;
            continue;
        }
        out.push(word.to_os_string());
        i += 1;
    }
    out.extend(args[split..].iter().map(|arg| arg.as_ref().to_os_string()));
    Ok((held_fds, out))
}

/// Result of [`prepare_bwrap_args`]: open FDs kept alive until `spawn`, packed `--args` argv, and raw FDs
/// whose `FD_CLOEXEC` bit must be cleared in the child.
pub(crate) struct PreparedBwrapArgs {
    pub held_fds: Vec<OwnedFd>,
    pub args: Vec<OsString>,
    pub inherit_fds: Vec<RawFd>,
}

/// Upgrades eligible bind mounts to `--bind-fd` / `--ro-bind-fd`, packs options into a `--args <fd>` file,
/// and returns a [`PreparedBwrapArgs`] ready for `Command::spawn` + `dies_with_us_and_inherit_fds`.
pub(crate) fn prepare_bwrap_args<S: AsRef<OsStr>>(
    args: &[S],
    extra_inherit_fds: &[RawFd],
) -> Result<PreparedBwrapArgs, String> {
    let (mut held_fds, upgraded) = upgrade_binds_to_fds(args, max_bind_fds())?;
    let (args_fd, packed) = via_args_fd(&upgraded)?;
    let mut inherit_fds = Vec::with_capacity(extra_inherit_fds.len() + held_fds.len() + 1);
    inherit_fds.extend_from_slice(extra_inherit_fds);
    for fd in &held_fds {
        inherit_fds.push(fd.as_raw_fd());
    }
    inherit_fds.push(args_fd.as_raw_fd());
    held_fds.push(args_fd);
    Ok(PreparedBwrapArgs {
        held_fds,
        args: packed,
        inherit_fds,
    })
}

/// Closes every open file descriptor `>= 3` except `keep` (typically the helper `--status-fd`).
///
/// Defense-in-depth for `bwrap < 0.12.0` (e.g. Ubuntu 26.04 `bubblewrap 0.11.1`), which does not
/// close `--bind-fd` / `--ro-bind-fd` descriptors before execing the inner helper.
#[allow(unsafe_code)]
pub(crate) fn close_inherited_fds_except(keep: Option<RawFd>) -> io::Result<()> {
    let keep_u32 = keep
        .filter(|&fd| fd >= 3)
        .and_then(|fd| u32::try_from(fd).ok());
    let mut ranges: [(u32, u32); 2] = [(0, 0); 2];
    let count = match keep_u32 {
        None => {
            ranges[0] = (3, u32::MAX);
            1
        }
        Some(3) => {
            ranges[0] = (4, u32::MAX);
            1
        }
        Some(k) if k == u32::MAX => {
            ranges[0] = (3, u32::MAX - 1);
            1
        }
        Some(k) => {
            ranges[0] = (3, k - 1);
            ranges[1] = (k + 1, u32::MAX);
            2
        }
    };
    for &(first, last) in &ranges[..count] {
        // SAFETY: `SYS_close_range` takes three unsigned integer arguments `(first, last, flags)`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                first as libc::c_uint,
                last as libc::c_uint,
                0 as libc::c_uint,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) {
                return close_inherited_fds_procfs(keep);
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Fallback FD sweep for kernels `< 5.9` or seccomp filters where `SYS_close_range` returns `ENOSYS`/`EPERM`.
#[allow(unsafe_code)]
fn close_inherited_fds_procfs(keep: Option<RawFd>) -> io::Result<()> {
    // SAFETY: static NUL-terminated path; returned pointer is checked for null and closed below.
    let dir = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) };
    if dir.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dir` is non-null from `opendir`.
    let dir_fd = unsafe { libc::dirfd(dir) };
    let mut to_close = Vec::new();
    let mut read_err: Option<io::Error> = None;
    loop {
        // POSIX `readdir(3)` leaves `errno` untouched at EOF and sets it only on error.
        // SAFETY: `__errno_location()` returns a valid thread-local pointer on Linux.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `dir` is an open `DIR*`; `readdir` returns null on EOF or error.
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error().is_some_and(|code| code != 0) {
                read_err = Some(err);
            }
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated `c_char` array in a valid `dirent`.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if let Ok(fd) = name.to_string_lossy().parse::<RawFd>()
            && fd >= 3
            && Some(fd) != keep
            && fd != dir_fd
        {
            to_close.push(fd);
        }
    }
    // SAFETY: `dir` is still open and non-null.
    let close_rc = unsafe { libc::closedir(dir) };
    if let Some(err) = read_err {
        return Err(err);
    }
    if close_rc != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in to_close {
        // SAFETY: closing orphaned inherited descriptors before exec.
        if unsafe { libc::close(fd) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EBADF) {
                return Err(err);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::ScratchDir;

    #[test]
    fn upgrade_binds_rewrites_self_binds_and_preserves_system_and_placeholder_binds() {
        let dir = ScratchDir::canonical("bind-fd-upgrade");
        dir.mkdir("root/.git/hooks");
        dir.write("root/locked.txt", "ro\n");
        let root = dir.join("root").to_string_lossy().into_owned();
        let hooks = dir.join("root/.git/hooks").to_string_lossy().into_owned();
        let locked = dir.join("root/locked.txt").to_string_lossy().into_owned();
        let hidden = dir.join("root/.env").to_string_lossy().into_owned();

        let argv = vec![
            "--ro-bind".to_string(),
            "/".to_string(),
            "/".to_string(),
            "--bind".to_string(),
            root.clone(),
            root.clone(),
            "--ro-bind".to_string(),
            hooks.clone(),
            hooks.clone(),
            "--ro-bind".to_string(),
            locked.clone(),
            locked.clone(),
            "--ro-bind".to_string(),
            "/dev/null".to_string(),
            hidden.clone(),
            "--".to_string(),
            "--bind".to_string(),
            root.clone(),
            root.clone(),
        ];

        let (fds, out) = upgrade_binds_to_fds(&argv, 32).expect("upgrade succeeds");
        assert_eq!(fds.len(), 3, "expected 3 bind fds (root, hooks, locked)");

        // Root `/` remains path-based `--ro-bind / /`.
        assert_eq!(&out[0..3], &["--ro-bind", "/", "/"]);
        // Workspace root became `--bind-fd <fd> <root>`.
        assert_eq!(out[3], "--bind-fd");
        assert_eq!(out[4], fds[0].as_raw_fd().to_string().as_str());
        assert_eq!(out[5], root.as_str());
        // Hooks & locked file became `--ro-bind-fd <fd> <dest>`.
        assert_eq!(out[6], "--ro-bind-fd");
        assert_eq!(out[7], fds[1].as_raw_fd().to_string().as_str());
        assert_eq!(out[8], hooks.as_str());
        assert_eq!(out[9], "--ro-bind-fd");
        assert_eq!(out[10], fds[2].as_raw_fd().to_string().as_str());
        assert_eq!(out[11], locked.as_str());
        // `/dev/null` placeholder stayed `--ro-bind /dev/null <hidden>`.
        assert_eq!(&out[12..15], &["--ro-bind", "/dev/null", hidden.as_str()]);
        // Everything after `--` is untouched.
        assert_eq!(&out[15..], &["--", "--bind", root.as_str(), root.as_str()]);
    }

    #[test]
    fn open_path_nofollow_fails_closed_on_leaf_and_intermediate_symlinks() {
        let dir = ScratchDir::canonical("bind-fd-symlink");
        dir.mkdir("outside");
        dir.write("outside/secret.txt", "secret\n");
        dir.mkdir("ws");
        let outside = dir.join("outside");
        let leaf_link = dir.join("ws/link_dir");
        std::os::unix::fs::symlink(&outside, &leaf_link).expect("leaf symlink");

        // Leaf symlink must fail closed with ELOOP / CVE-2024-42472.
        let err = open_path_nofollow(leaf_link.to_str().expect("utf8"))
            .expect_err("leaf symlink must be rejected");
        assert!(err.contains("CVE-2024-42472"), "{err}");

        // Intermediate symlink must also fail closed with ELOOP / CVE-2024-42472.
        let via_mid = leaf_link.join("secret.txt");
        let err = open_path_nofollow(via_mid.to_str().expect("utf8"))
            .expect_err("intermediate symlink must be rejected");
        assert!(err.contains("CVE-2024-42472"), "{err}");

        // Non-canonical `..` segment must be rejected.
        let dotdot = format!("{}/../outside", dir.join("ws").display());
        assert!(open_path_nofollow(&dotdot).is_err());
    }

    #[test]
    fn upgrade_binds_fails_closed_when_fd_budget_is_exhausted() {
        let dir = ScratchDir::canonical("bind-fd-budget");
        dir.mkdir("a");
        dir.mkdir("b");
        dir.mkdir("c");
        let (a, b, c) = (
            dir.join("a").to_string_lossy().into_owned(),
            dir.join("b").to_string_lossy().into_owned(),
            dir.join("c").to_string_lossy().into_owned(),
        );
        let argv = vec![
            "--bind",
            &a,
            &a,
            "--bind",
            &b,
            &b,
            "--ro-bind",
            &c,
            &c,
            "--",
            "true",
        ];
        let err = upgrade_binds_to_fds(&argv, 2).expect_err(
            "exceeding fd budget must fail closed rather than falling back to path binds",
        );
        assert!(err.contains("CVE-2024-42472"), "{err}");
    }
}
