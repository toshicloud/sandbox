//! Out-of-band sandbox status pipes for `bwrap` (`--json-status-fd`) and the inner helper (`--status-fd`).
//!
//! Child stderr is never parsed to classify sandbox setup failures: a child command can print arbitrary text
//! (including `bwrap: ...`) or exit non-zero (such as `rg` returning 1) after sandbox setup succeeded.
//! Instead, two dedicated pipes carry deterministic startup status out of band:
//!
//! - `bwrap --json-status-fd <FD>` emits `{"child-pid": <pid>, ...}` once bubblewrap finishes mount and
//!   namespace setup and launches the inner helper. EOF without `child-pid` deterministically proves `bwrap`
//!   setup failed.
//! - The inner helper inherits a `pipe2(..., O_CLOEXEC)` write-end FD (cleared of `FD_CLOEXEC` only across
//!   the parent's `exec`, then immediately re-marked `FD_CLOEXEC` on inner helper entry). Any setup or `exec`
//!   failure writes structured JSON `{"phase": ..., "errno": ..., "abi": ..., "detail": ...}` and exits.
//!   A successful `execvp` closes the FD atomically with a 0-byte EOF, and the child process never holds it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Deterministic classification of sandbox startup from out-of-band status pipes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxStartOutcome {
    /// Both `bwrap` and the inner helper succeeded and handed off to the target command.
    Started { child_pid: u32 },
    /// Sandbox setup failed before the target command ran.
    SetupFailed {
        phase: String,
        errno: Option<i32>,
        abi: Option<i64>,
        detail: String,
    },
}

/// Structured failure record written by the inner helper on its `--status-fd` pipe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperStatus {
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<i64>,
    #[serde(default)]
    pub detail: String,
}

/// Parses the JSON stream emitted by `bwrap --json-status-fd`, returning the `child-pid` if present.
///
/// Receiving `{"child-pid": <pid>}` proves `bwrap` completed namespace and mount setup. Reaching EOF
/// without `child-pid` deterministically proves `bwrap` failed during setup.
pub fn parse_bwrap_status(bytes: &[u8]) -> Result<u32, String> {
    let stream = serde_json::Deserializer::from_slice(bytes).into_iter::<Value>();
    for item in stream {
        let Ok(value) = item else {
            continue;
        };
        if let Some(pid) = value
            .get("child-pid")
            .and_then(Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
        {
            return Ok(pid);
        }
    }
    Err("bwrap exited before reporting child-pid on --json-status-fd".to_string())
}

/// Parses the bytes read from the inner helper's `--status-fd` pipe until EOF.
///
/// A 0-byte EOF proves the inner helper completed setup and `execvp` atomically closed the `FD_CLOEXEC`
/// pipe. Any non-empty payload is a structured setup or exec failure.
pub fn parse_helper_status(bytes: &[u8]) -> Result<(), HelperStatus> {
    if bytes.is_empty() {
        return Ok(());
    }
    let trimmed = bytes.trim_ascii();
    if trimmed.is_empty() {
        return Ok(());
    }
    match serde_json::from_slice::<HelperStatus>(trimmed) {
        Ok(status) => Err(status),
        Err(_) => Err(HelperStatus {
            phase: "inner".to_string(),
            errno: None,
            abi: None,
            detail: String::from_utf8_lossy(trimmed).into_owned(),
        }),
    }
}

/// Combines `bwrap`'s `--json-status-fd` stream and the inner helper's `--status-fd` stream into a
/// deterministic [`SandboxStartOutcome`], without ever inspecting child stderr.
pub fn classify_start(bwrap_bytes: &[u8], helper_bytes: &[u8]) -> SandboxStartOutcome {
    let child_pid = match parse_bwrap_status(bwrap_bytes) {
        Ok(pid) => pid,
        Err(detail) => {
            return SandboxStartOutcome::SetupFailed {
                phase: "bwrap".to_string(),
                errno: None,
                abi: None,
                detail,
            };
        }
    };
    match parse_helper_status(helper_bytes) {
        Ok(()) => SandboxStartOutcome::Started { child_pid },
        Err(status) => SandboxStartOutcome::SetupFailed {
            phase: status.phase,
            errno: status.errno,
            abi: status.abi,
            detail: status.detail,
        },
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use std::fs::File;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use super::{HelperStatus, SandboxStartOutcome, parse_bwrap_status, parse_helper_status};

    /// An out-of-band pipe created with `pipe2(..., O_CLOEXEC)` in the parent.
    pub(crate) struct StatusPipe {
        read_fd: Option<OwnedFd>,
        write_fd: Option<OwnedFd>,
    }

    impl StatusPipe {
        /// Creates a pipe with `O_CLOEXEC` set atomically on both ends.
        #[allow(unsafe_code)]
        pub(crate) fn new_cloexec() -> io::Result<Self> {
            let mut fds = [-1 as libc::c_int; 2];
            // SAFETY: `fds` is a valid 2-element array written by `pipe2`.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: both descriptors were freshly opened by `pipe2` and are owned here.
            let (read_fd, write_fd) =
                unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
            Ok(Self {
                read_fd: Some(read_fd),
                write_fd: Some(write_fd),
            })
        }

        /// Raw FD number of the write end, valid until [`Self::close_write_end`] is called.
        pub(crate) fn write_raw_fd(&self) -> RawFd {
            self.write_fd
                .as_ref()
                .expect("write end still open")
                .as_raw_fd()
        }

        /// Closes the parent's copy of the write end immediately after spawning the child.
        pub(crate) fn close_write_end(&mut self) {
            self.write_fd.take();
        }

        /// Reads from the read end until EOF and returns all bytes.
        pub(crate) fn read_to_end(&mut self) -> io::Result<Vec<u8>> {
            let Some(fd) = self.read_fd.take() else {
                return Ok(Vec::new());
            };
            let mut file = File::from(fd);
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            Ok(buf)
        }

        /// Reads `bwrap --json-status-fd` line-by-line until a `child-pid` record arrives or EOF.
        ///
        /// Keeps the read end open inside the returned [`BwrapDrain`] so `bwrap` does not receive
        /// `SIGPIPE` when emitting its final `{"exit-code": ...}` record as the child exits.
        pub(crate) fn read_bwrap_start(&mut self) -> (Result<u32, String>, BwrapDrain) {
            let Some(fd) = self.read_fd.take() else {
                return (
                    Err("bwrap status pipe already closed".to_string()),
                    BwrapDrain(None),
                );
            };
            let mut reader = BufReader::new(File::from(fd));
            let mut accumulated = Vec::new();
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        return (parse_bwrap_status(&accumulated), BwrapDrain(Some(reader)));
                    }
                    Ok(_) => {
                        accumulated.extend_from_slice(line.as_bytes());
                        if let Ok(pid) = parse_bwrap_status(&accumulated) {
                            return (Ok(pid), BwrapDrain(Some(reader)));
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        return (
                            Err(format!("reading bwrap --json-status-fd: {error}")),
                            BwrapDrain(Some(reader)),
                        );
                    }
                }
            }
        }
    }

    /// Holds the `bwrap --json-status-fd` read end open until the child process has exited, preventing
    /// `SIGPIPE` when `bwrap` writes its exit status record.
    pub(crate) struct BwrapDrain(Option<BufReader<File>>);

    impl BwrapDrain {
        /// Drains any remaining bytes until EOF after `bwrap` has exited.
        pub(crate) fn finish(mut self) {
            if let Some(mut reader) = self.0.take() {
                let mut discard = Vec::new();
                let _ = reader.read_to_end(&mut discard);
            }
        }
    }

    /// Clears `FD_CLOEXEC` on `fd`. Intended for use inside `CommandExt::pre_exec` so the parent never
    /// exposes an inheritable descriptor to concurrent threads.
    ///
    /// # Safety
    /// `fd` must be an open file descriptor inherited by the child process.
    #[allow(unsafe_code)]
    pub(crate) unsafe fn clear_cloexec_in_child(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fcntl` is async-signal-safe and operates on the child's open `fd`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Sets `FD_CLOEXEC` on `fd` immediately when the inner helper starts so a successful `execvp`
    /// atomically closes the pipe with a 0-byte EOF and never leaks the descriptor into the command.
    #[allow(unsafe_code)]
    pub(crate) fn set_cloexec(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fcntl` on `fd` validates the descriptor and sets `FD_CLOEXEC`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Writes a structured [`HelperStatus`] JSON line to `fd` and closes `fd`.
    #[allow(unsafe_code)]
    pub(crate) fn write_helper_status(fd: RawFd, status: &HelperStatus) {
        if let Ok(mut payload) = serde_json::to_vec(status) {
            payload.push(b'\n');
            // SAFETY: `fd` is the dedicated status pipe passed to the inner helper.
            let mut file = unsafe { File::from_raw_fd(fd) };
            let _ = file.write_all(&payload);
            let _ = file.flush();
        } else {
            // SAFETY: close the status fd even if serialization failed.
            unsafe { libc::close(fd) };
        }
    }

    /// Collects the [`SandboxStartOutcome`] from both live pipes right after spawning `bwrap`.
    ///
    /// Returns the outcome together with [`BwrapDrain`], which the caller keeps alive until `bwrap` exits.
    pub(crate) fn collect_start_outcome(
        bwrap_pipe: &mut StatusPipe,
        helper_pipe: &mut StatusPipe,
    ) -> (SandboxStartOutcome, BwrapDrain) {
        let (bwrap_result, drain) = bwrap_pipe.read_bwrap_start();
        let helper_bytes = helper_pipe.read_to_end().unwrap_or_default();
        let outcome = match bwrap_result {
            Err(detail) => SandboxStartOutcome::SetupFailed {
                phase: "bwrap".to_string(),
                errno: None,
                abi: None,
                detail,
            },
            Ok(child_pid) => match parse_helper_status(&helper_bytes) {
                Ok(()) => SandboxStartOutcome::Started { child_pid },
                Err(status) => SandboxStartOutcome::SetupFailed {
                    phase: status.phase,
                    errno: status.errno,
                    abi: status.abi,
                    detail: status.detail,
                },
            },
        };
        (outcome, drain)
    }
}
