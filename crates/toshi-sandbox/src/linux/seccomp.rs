//! The seccomp filter the inner helper loads last, just before it runs the command.
//!
//! A filter sees a call's numbers and never `connect()`'s path, so it refuses `socket(AF_UNIX, ...)` itself: inside
//! the box no command reaches a unix socket. It refuses `io_uring_setup`, `io_uring_enter` and
//! `io_uring_register`, since a ring opens and connects sockets without `socket(2)`; the calls that reach another
//! process's memory or files, `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd` and
//! `process_madvise`, since a command that reaches the bridge's `socat` that way runs code where neither Landlock
//! nor this filter holds (the domain refuses them too, and alone refuses `/proc/<pid>/mem`, a path this filter
//! can't see); and every x32 number and every foreign architecture, which a rule on one number would let past.
//!
//! To prevent TTY input injection and virtual-console escape, it also refuses `ioctl` commands `TIOCSTI`
//! (`0x5412`) and `TIOCLINUX` (`0x541C`) (CVE-2017-5226, CVE-2023-28100, CVE-2023-1523). It loads only
//! `ARG1_LO` (offset 24), the low 32 bits of `args[1]` on little-endian x86_64 and aarch64. This matches
//! Linux `ksys_ioctl`'s truncation to `unsigned int cmd`, so setting the upper 32 bits cannot bypass the check
//! (CVE-2019-10063). All else is allowed.

/// One cBPF instruction, as `struct sock_filter` lays it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// The cBPF codes the filter uses.
pub const LD_ABS: u16 = 0x20;
pub const JEQ: u16 = 0x15;
pub const JGE: u16 = 0x35;
pub const RET: u16 = 0x06;

/// Offsets in `struct seccomp_data`: number, architecture and the low 32 bits of `args[0]` and `args[1]`
/// (`ARG0` and `ARG1_LO` respectively) on little-endian targets.
pub const NR: u32 = 0;
pub const ARCH: u32 = 4;
pub const ARG0: u32 = 16;
pub const ARG1_LO: u32 = 24;

/// What the filter answers: allow, or fail the call with `EPERM`.
pub const ALLOW: u32 = 0x7fff_0000;
pub const EPERM: u32 = 0x0005_0000 | 1;

/// The bit every x32 call number carries; x32 shares x86_64's audit architecture.
pub const X32: u32 = 0x4000_0000;

/// `AF_UNIX`.
const AF_UNIX: u32 = 1;

/// Terminal and virtual-console commands refused on every network mode.
pub const TIOCSTI: u32 = 0x5412;
pub const TIOCLINUX: u32 = 0x541C;

/// The io_uring family, refused on every network mode, whose numbers are the same on every architecture.
pub const IO_URING: [u32; 3] = [425, 426, 427];

/// `pidfd_getfd` and `process_madvise`, refused on every network mode, whose numbers are the same on every
/// architecture.
pub const PIDFD: [u32; 2] = [438, 440];

/// What the filter knows of an architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arch {
    /// Its audit number, `AUDIT_ARCH_*`.
    pub audit: u32,
    /// Its `socket(2)` number.
    pub socket: u32,
    /// Its `ioctl(2)` number.
    pub ioctl: u32,
    /// Its `ptrace(2)`, `process_vm_readv(2)` and `process_vm_writev(2)` numbers.
    pub trace: [u32; 3],
    /// Whether it has x32 numbers to refuse.
    pub x32: bool,
}

/// x86_64, from `arch/x86/entry/syscalls/syscall_64.tbl`.
pub const X86_64: Arch = Arch {
    audit: 0xc000_003e,
    socket: 41,
    ioctl: 16,
    trace: [101, 310, 311],
    x32: true,
};

/// aarch64, from `include/uapi/asm-generic/unistd.h`.
pub const AARCH64: Arch = Arch {
    audit: 0xc000_00b7,
    socket: 198,
    ioctl: 29,
    trace: [117, 270, 271],
    x32: false,
};

/// This architecture; `None` where the filter isn't written for it.
pub fn arch() -> Option<Arch> {
    match std::env::consts::ARCH {
        "x86_64" => Some(X86_64),
        "aarch64" => Some(AARCH64),
        _ => None,
    }
}

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

/// The filter's start: a foreign architecture or an x32 number is refused, then the number is loaded.
fn head(arch: Arch) -> Vec<Insn> {
    let mut out = vec![
        insn(LD_ABS, 0, 0, ARCH),
        insn(JEQ, 1, 0, arch.audit),
        insn(RET, 0, 0, EPERM),
        insn(LD_ABS, 0, 0, NR),
    ];
    if arch.x32 {
        out.extend([insn(JGE, 0, 1, X32), insn(RET, 0, 0, EPERM)]);
    }
    out
}

/// One rule per number of `numbers`, each answering `answer`.
fn answer_each(out: &mut Vec<Insn>, numbers: impl IntoIterator<Item = u32>, answer: u32) {
    for nr in numbers {
        out.extend([insn(JEQ, 0, 1, nr), insn(RET, 0, 0, answer)]);
    }
}

/// The accumulator holds the call number on entry and at the ioctl check. Both socket outcomes must return:
/// otherwise the loaded domain could look like a call number (`AF_NETLINK == 16 == X86_64.ioctl`).
fn tail(arch: Arch, out: &mut Vec<Insn>) {
    out.extend([
        insn(JEQ, 0, 4, arch.socket),
        insn(LD_ABS, 0, 0, ARG0),
        insn(JEQ, 0, 1, AF_UNIX),
        insn(RET, 0, 0, EPERM),
        insn(RET, 0, 0, ALLOW),
    ]);
    out.extend([
        insn(JEQ, 0, 4, arch.ioctl),
        insn(LD_ABS, 0, 0, ARG1_LO),
        insn(JEQ, 1, 0, TIOCSTI),
        insn(JEQ, 0, 1, TIOCLINUX),
        insn(RET, 0, 0, EPERM),
    ]);
    out.push(insn(RET, 0, 0, ALLOW));
}

/// The filter for `arch`.
pub fn program(arch: Arch) -> Vec<Insn> {
    let mut out = head(arch);
    answer_each(
        &mut out,
        IO_URING.into_iter().chain(PIDFD).chain(arch.trace),
        EPERM,
    );
    tail(arch, &mut out);
    out
}

/// This architecture's filter in the kernel's layout.
#[cfg(target_os = "linux")]
fn kernel_filter() -> Result<Vec<libc::sock_filter>, String> {
    let arch = arch().ok_or_else(|| {
        format!(
            "seccomp: no filter is written for {}",
            std::env::consts::ARCH
        )
    })?;
    let filter: Vec<libc::sock_filter> = program(arch)
        .into_iter()
        .map(|insn| libc::sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect();
    match u16::try_from(filter.len()) {
        Ok(_) => Ok(filter),
        Err(_) => Err("seccomp: the filter is too long".to_string()),
    }
}

/// Loads the filter for this architecture on this thread and every process it starts, for good.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn load() -> Result<(), String> {
    let mut filter = kernel_filter()?;
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: prctl reads `prog` and the filter it points to, both live across the call.
    let loaded = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const libc::sock_fprog,
            ) == 0
    };
    match loaded {
        true => Ok(()),
        false => Err(format!("seccomp: {}", std::io::Error::last_os_error())),
    }
}
