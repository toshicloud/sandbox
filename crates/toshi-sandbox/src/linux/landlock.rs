//! The Landlock domain the inner helper enters before the filter, in every network mode.
//!
//! bwrap's init process and the bridge's inner half run outside the filter, and a command that could ptrace one,
//! or open its `/proc/<pid>/mem`, would run outside it too: any domain stops a ptrace access to a process outside
//! it, so the helper enters one on every kernel, and on kernels with ABI 6+ (Linux 6.12+) this one also scopes
//! abstract unix sockets and signals to the box. On older kernels (ABI 1..5), best-effort negotiation gracefully
//! omits the `scoped` flags while reporting the effective negotiated ABI in telemetry; with open reads there it
//! handles a right only so that the domain exists (see [`negotiate`]). Making the bridge non-dumpable instead
//! wouldn't hold: `PR_SET_DUMPABLE` set before `execve` is reset to 1 when `socat` starts. With strict reads it is a read rule too, which can only allow: the reads list names every sibling
//! on the way down to `$HOME`, then the roots and `read_allows`. On ABI 2+ it handles the `REFER` right, since a
//! domain that doesn't refuses every move between folders.

/// The target Landlock ABI: signal and abstract-socket scoping came with ABI 6 (Linux 6.12+).
pub const ABI: i64 = 6;

/// The highest Landlock ABI whose fields this module knows how to negotiate.
pub const MAX_KNOWN_ABI: i64 = 7;

/// The file access rights the read rule handles.
pub const EXECUTE: u64 = 1 << 0;
pub const READ_FILE: u64 = 1 << 2;
pub const READ_DIR: u64 = 1 << 3;
pub const REFER: u64 = 1 << 13;

/// The right a domain with open reads handles on ABI 1..5, only so that it exists: no unprivileged process makes
/// a block device, whatever the domain allows.
pub const MAKE_BLOCK: u64 = 1 << 8;

/// The scopes enforced whenever kernel Landlock ABI >= 6.
pub const SCOPE_ABSTRACT_UNIX: u64 = 1 << 0;
pub const SCOPE_SIGNAL: u64 = 1 << 1;

/// Compatibility policy for Landlock ABI negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompatLevel {
    /// Gracefully downgrade unsupported fields on kernels older than ABI 6 while enforcing every feature
    /// supported by the running kernel (including `SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL` on ABI >= 6).
    BestEffort,
    /// Require the full target ABI (`ABI`) and fail if the kernel reports a lower version.
    HardRequirement,
}

/// The effective Landlock configuration negotiated for a given kernel ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiatedAbi {
    /// The raw ABI version reported by the running kernel.
    pub kernel_abi: i64,
    /// The effective ABI version used for ruleset creation (`1..=MAX_KNOWN_ABI`).
    pub effective_abi: i64,
    /// Compatibility level used for negotiation.
    pub compat: CompatLevel,
    /// `handled_access_fs` bitmask for `landlock_ruleset_attr`.
    pub handled_fs: u64,
    /// `scoped` bitmask for `landlock_ruleset_attr` (`SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL` on ABI >= 6, else 0).
    pub scoped: u64,
    /// Struct size in bytes passed to `landlock_create_ruleset` for this ABI.
    pub attr_size: usize,
}

impl NegotiatedAbi {
    /// Whether IPC scoping (`SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL`) is active.
    pub const fn is_scoped(&self) -> bool {
        self.scoped == (SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL)
    }

    /// Whether the answer makes a ruleset (non-empty `handled_fs` or `scoped`); `negotiate`'s always does.
    pub const fn has_ruleset(&self) -> bool {
        self.handled_fs != 0 || self.scoped != 0
    }
}

/// Structured Landlock setup error carrying `errno` and the negotiated ABI for out-of-band status reporting.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandlockError {
    pub errno: Option<i32>,
    pub abi: Option<i64>,
    pub detail: String,
}

/// Negotiates the effective Landlock ABI and ruleset parameters for `kernel_abi`.
///
/// Always enforces `SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL` whenever `kernel_abi >= 6`. Only omits `scoped`
/// under [`CompatLevel::BestEffort`] on kernels reporting ABI 1..=5, and omits `REFER` on ABI 1.
///
/// Every answer has a ruleset. Without strict reads on ABI 1..=5 there is no scope to make one, and a domain is
/// still needed to keep the command off the processes outside it, so it handles `MAKE_BLOCK`, with `REFER` on
/// ABI 2+, and [`restrict`] allows both beneath `/`: a domain that handles any file right refuses every move
/// between folders unless it handles and allows `REFER`. ABI 1 has no `REFER`, so there such moves fail, as
/// they do with strict reads.
pub fn negotiate(
    kernel_abi: i64,
    has_reads: bool,
    compat: CompatLevel,
) -> Result<NegotiatedAbi, String> {
    if kernel_abi < 1 {
        return Err(format!("kernel Landlock ABI {kernel_abi} is unsupported"));
    }
    if compat == CompatLevel::HardRequirement && kernel_abi < ABI {
        return Err(format!(
            "this kernel's Landlock ABI is {kernel_abi}, and hard requirement needs {ABI}"
        ));
    }
    let effective_abi = kernel_abi.min(MAX_KNOWN_ABI);
    let handled_fs = match (has_reads, effective_abi) {
        (true, 2..) => READ_FILE | READ_DIR | EXECUTE | REFER,
        (true, _) => READ_FILE | READ_DIR | EXECUTE,
        (false, 6..) => 0,
        (false, 2..) => MAKE_BLOCK | REFER,
        (false, _) => MAKE_BLOCK,
    };
    let scoped = if effective_abi >= 6 {
        SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL
    } else {
        0
    };
    let attr_size = if effective_abi >= 6 {
        24
    } else if effective_abi >= 4 {
        16
    } else {
        8
    };
    Ok(NegotiatedAbi {
        kernel_abi,
        effective_abi,
        compat,
        handled_fs,
        scoped,
        attr_size,
    })
}

/// The rights a rule on a path allows for `effective_abi`: a file's, or a folder's with its listing and
/// (on ABI 2+) moves.
pub fn allowed_for_abi(folder: bool, effective_abi: i64) -> u64 {
    match folder {
        true if effective_abi >= 2 => READ_FILE | EXECUTE | READ_DIR | REFER,
        true => READ_FILE | EXECUTE | READ_DIR,
        false => READ_FILE | EXECUTE,
    }
}

/// The rights a rule on a path allows at target ABI: a file's, or a folder's with its listing and moves.
#[cfg(test)]
pub fn allowed(folder: bool) -> u64 {
    allowed_for_abi(folder, ABI)
}

/// The rights the domain handles at target ABI: the read rule's with `reads`, none without.
#[cfg(test)]
pub fn handled(reads: Option<&[String]>) -> u64 {
    match reads {
        Some(_) => READ_FILE | READ_DIR | EXECUTE | REFER,
        None => 0,
    }
}

/// The Landlock ABI this kernel reports, or why it reports none.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn abi() -> Result<i64, String> {
    // SAFETY: the version query reads no attribute.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    match abi {
        abi if abi >= 1 => Ok(abi),
        _ => Err(format!(
            "this kernel has no Landlock: {}",
            std::io::Error::last_os_error()
        )),
    }
}

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;

#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

/// `struct landlock_ruleset_attr`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr`, which the kernel declares packed.
#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// Enters the domain this kernel negotiates, for good, on this thread and every process it starts (best effort:
/// `SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL` on ABI >= 6). A path in `reads` this host doesn't have gets no rule.
#[cfg(target_os = "linux")]
pub(crate) fn enter(reads: Option<&[String]>) -> Result<NegotiatedAbi, LandlockError> {
    let kernel_abi = abi().map_err(|detail| LandlockError {
        errno: std::io::Error::last_os_error().raw_os_error(),
        abi: None,
        detail,
    })?;
    let negotiated =
        negotiate(kernel_abi, reads.is_some(), CompatLevel::BestEffort).map_err(|detail| {
            LandlockError {
                errno: None,
                abi: Some(kernel_abi),
                detail,
            }
        })?;
    restrict(negotiated, reads)
}

/// Enters the domain `negotiated` describes, for good, on this thread and every process it starts: with
/// `reads`, the read rule; without, one rule on `/` that allows every right the domain handles, so it refuses
/// nothing on the file system (see [`negotiate`]).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn restrict(
    negotiated: NegotiatedAbi,
    reads: Option<&[String]>,
) -> Result<NegotiatedAbi, LandlockError> {
    use std::ffi::CString;

    let fail = |what: &str| {
        let err = std::io::Error::last_os_error();
        LandlockError {
            errno: err.raw_os_error(),
            abi: Some(negotiated.effective_abi),
            detail: format!("landlock: {what}: {err}"),
        }
    };

    debug_assert!(negotiated.has_ruleset(), "negotiate answers a ruleset");
    let attr = RulesetAttr {
        handled_access_fs: negotiated.handled_fs,
        handled_access_net: 0,
        scoped: negotiated.scoped,
    };
    debug_assert!(negotiated.attr_size <= std::mem::size_of::<RulesetAttr>());
    // SAFETY: the kernel reads the first `negotiated.attr_size` bytes of `attr` during the call.
    let ruleset = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            negotiated.attr_size,
            0u32,
        )
    };
    let ruleset = i32::try_from(ruleset)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| fail("the ruleset"))?;
    let close = |fd: i32| {
        // SAFETY: `fd` is one this function opened and closes once.
        unsafe { libc::close(fd) };
    };
    let added = match reads {
        Some(reads) => reads.iter().try_for_each(|path| {
            let Ok(name) = CString::new(path.as_str()) else {
                return Ok(());
            };
            match add_rule(ruleset, &name, |folder| {
                allowed_for_abi(folder, negotiated.effective_abi)
            }) {
                true => Ok(()),
                false => Err(path.as_str()),
            }
        }),
        None if negotiated.handled_fs != 0 => {
            match add_rule(ruleset, c"/", |_| negotiated.handled_fs) {
                true => Ok(()),
                false => Err("/"),
            }
        }
        None => Ok(()),
    };
    if let Err(path) = added {
        let error = fail(&format!("the rule for {path}"));
        close(ruleset);
        return Err(error);
    }
    // SAFETY: plain calls on this thread and a ruleset fd this function holds.
    let entered = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0u32) == 0
    };
    let error = (!entered).then(|| fail("restrict"));
    close(ruleset);
    error.map_or(Ok(negotiated), Err)
}

/// Adds to `ruleset` a rule beneath `path` that allows `allowed`'s answer for a folder (`true`) or a file. A
/// path this host doesn't have gets no rule; `false` when the kernel refuses the rule, with its errno set.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn add_rule(ruleset: i32, path: &std::ffi::CStr, allowed: impl FnOnce(bool) -> u64) -> bool {
    // SAFETY: `path` is a NUL-terminated path that lives across the call.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return true;
    }
    // SAFETY: `stat` is written by fstat on an fd this function holds.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let folder =
        unsafe { libc::fstat(fd, &mut stat) } == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
    let rule = PathBeneath {
        allowed_access: allowed(folder),
        parent_fd: fd,
    };
    // SAFETY: the kernel reads `rule` during the call; both fds are the caller's or this function's.
    let added = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule as *const PathBeneath,
            0u32,
        )
    };
    // SAFETY: `fd` is one this function opened and closes once.
    unsafe { libc::close(fd) };
    added == 0
}
