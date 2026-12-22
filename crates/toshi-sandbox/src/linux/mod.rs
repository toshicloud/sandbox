//! Linux sandboxing. Bubblewrap makes the mounts,
//! Landlock the read rule and the ptrace and signal scope, a seccomp filter refuses unix sockets, and `pasta` or
//! `socat` carry the network.
//!
//! `Prepare` turns a session's `SandboxPolicy` and the `PrepareInput`'s paths into a [`Plan`] and answers the
//! argv prefix `<helper> outer <plan> --`. It reads no file: the prefix is the same for every command under one
//! policy. What the plan covers on disk changes
//! between commands, so the spawn helper ([`helper`]) works it out at each spawn, outside the box, and then runs
//! bwrap. A Prepare with no helper to run, or without the paths the local shell resolves, answers
//! `Refusal::Unavailable`.
//!
//! Every spawn's own folder, the Probe's included, goes in one folder of this user's: [`spawn_parent`], named from
//! the uid and checked as a real folder of this user's alone, mode 0700. Each box binds that folder read-only over
//! itself after its roots, so no box, whatever a policy grants it, can rewrite another spawn's plan, socket or
//! helper while it runs. In `full`, a stage inside pasta's network namespace makes this machine's own addresses
//! local before bwrap starts, so a connection to one is refused the way loopback is.
//!
//! `Probe` runs the whole chain once and reports which network modes this host can carry. A policy whose
//! mechanism is `microvm` is refused as unavailable, never run in bwrap instead.

/// Fixtures for live tests that exercise the helper executable.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod test_support {
    pub use crate::scratch::ScratchDir;
    pub use libc;
}

mod argv;
#[cfg(target_os = "linux")]
mod bind_fd;
mod glob;
mod landlock;
#[cfg(any(target_os = "linux", test))]
mod mounts;
mod plan;
mod probe;
#[cfg(any(target_os = "linux", test))]
mod seccomp;
mod spawn;
#[cfg(target_os = "linux")]
mod spawn_ctrl;
pub mod status_fd;

pub use argv::{Bridge, Inner, SYSTEM_BINS};
pub use landlock::{CompatLevel, NegotiatedAbi};
pub use plan::{Network, Plan, Strict};
pub use spawn::{FAILED, NOT_FOUND, helper};
pub use status_fd::{
    HelperStatus, SandboxStartOutcome, classify_start, parse_bwrap_status, parse_helper_status,
};
use std::ffi::OsString;
use std::path::Path;
/// The mechanism this sandbox reports.
pub const MECHANISM: &str = "bwrap";

/// The word this crate's own binary takes as its first to run as the helper.
pub const HELPER: &str = "helper";

/// The folder every spawn's own folder goes in: one of this user's, mode 0700, under `/tmp`. Named from the uid
/// and never from the environment, so two policies and two spawn environments share it, and it moves with nothing
/// that exists at spawn time: the same folder fences a box started before and after `/run/user/<uid>` goes.
#[cfg(target_os = "linux")]
pub fn spawn_parent() -> Result<String, String> {
    spawn::parent()
}
/// The bubblewrap provider. It holds only its helper and default rules, never a mode, so one instance serves
/// sessions that alternate between [`PolicyMode::PolicyOnly`] and [`PolicyMode::Host`].
#[derive(Clone, Debug, Default)]
pub struct Bwrap {
    helper: Option<Vec<String>>,
    rules: Option<PolicyRules>,
}

impl Bwrap {
    /// No helper: `Probe` answers, and every `Prepare` is unavailable.
    pub fn new() -> Bwrap {
        Self::default()
    }

    /// Runs commands through `words`: an executable's absolute path, then the leading words on which it runs
    /// [`helper`] with the words after them.
    pub fn with_helper(mut self, words: Vec<String>) -> Bwrap {
        self.helper = Some(words);
        self
    }

    /// The provider whose spawn helper is the running executable, run with [`HELPER`] as its first word: what a
    /// binary that links this crate answers `Prepare` with, when its `main` hands its command line to [`entry`]
    /// before anything else. Off Linux, or when this executable's path isn't UTF-8, it has no helper, so every
    /// `Prepare` is unavailable.
    pub fn in_this_binary() -> Bwrap {
        let exe = std::env::current_exe()
            .ok()
            .filter(|_| cfg!(target_os = "linux"))
            .and_then(|exe| exe.into_os_string().into_string().ok());
        match exe {
            Some(exe) => Bwrap::new().with_helper(vec![exe, HELPER.to_string()]),
            None => Bwrap::new(),
        }
    }

    /// The helper's words, when they start with an absolute path: the local shell runs no other.
    fn helper_words(&self) -> Result<&[String], String> {
        match self.helper.as_deref() {
            Some(words @ [program, ..]) if Path::new(program).is_absolute() => Ok(words),
            Some([program, ..]) => {
                Err(format!("the spawn helper {program} isn't an absolute path"))
            }
            _ => Err("this build has no spawn helper".to_string()),
        }
    }
    /// The rules [`Bwrap::prepare`] uses in host mode in place of the bundled ones. The helper
    /// receives these same rules for its canonical-path checks at spawn time.
    pub fn with_rules(mut self, rules: PolicyRules) -> Self {
        self.rules = Some(rules);
        self
    }

    pub fn probe(&self) -> ProbeResult {
        probe::probe(self.helper.as_deref()).report(MECHANISM)
    }

    /// [`Bwrap::prepare_with_policy`] in the mode `policy.policy_preset` names: `"none"` is
    /// [`PolicyMode::PolicyOnly`], and `"host"` or an empty one [`PolicyMode::Host`] with this provider's rules.
    pub fn prepare(&self, request: &PrepareInput) -> Result<PreparedLaunch, SandboxError> {
        let policy = request.checked_policy()?;
        let mode = match (resolve_preset(policy, None)?, &self.rules) {
            (false, _) => PolicyMode::PolicyOnly,
            (true, Some(rules)) => PolicyMode::Host(rules),
            (true, None) => {
                PolicyMode::Host(PolicyRules::bundled().map_err(SandboxError::internal)?)
            }
        };
        self.prepare_with_policy(request, mode)
    }

    /// The launch for `request` in `mode`, which holds for this call alone. A `policy.policy_preset` that is
    /// unknown or names the other mode is the caller's error.
    pub fn prepare_with_policy(
        &self,
        request: &PrepareInput,
        mode: PolicyMode<'_>,
    ) -> Result<PreparedLaunch, SandboxError> {
        let policy = request.checked_policy()?;
        resolve_preset(policy, Some(mode))?;
        let unavailable = |reason: String| SandboxError::unavailable(format!("bwrap: {reason}"));
        let helper = self.helper_words().map_err(unavailable)?;
        if let Some(reason) = missing(request, mode) {
            return Err(unavailable(reason));
        }
        let plan = Plan::with_policy(policy, request, helper, mode)?;
        let mut argv_prefix = helper.to_vec();
        argv_prefix.extend(["outer".to_string(), plan.word(), "--".to_string()]);
        Ok(PreparedLaunch { argv_prefix })
    }
}

/// Use the running executable as the helper. Dispatch [`entry`] first in `main`.
pub fn in_this_binary() -> Bwrap {
    Bwrap::in_this_binary()
}

use crate::{
    PolicyMode, PolicyRules, PrepareInput, PreparedLaunch, ProbeResult, SandboxError,
    resolve_preset,
};
/// The exit code of [`helper`] on the words after the first, when `words`, a command line without its program,
/// start with [`HELPER`]; `None` for any other, which the binary runs as its own. Only the whole first word counts,
/// so no command or flag of the binary's own is taken for the helper's.
pub fn entry(words: &[OsString]) -> Option<i32> {
    match words.split_first() {
        Some((first, rest)) if first == HELPER => Some(helper(rest)),
        _ => None,
    }
}

/// The paths `request` leaves empty that a plan in `mode` needs, named: a terminal host that doesn't resolve them.
/// Only host mode protects anything beside the backend.
fn missing(request: &PrepareInput, mode: PolicyMode<'_>) -> Option<String> {
    let paths = [
        ("backend_root", &request.backend_root),
        ("git_dir", &request.git_dir),
        ("git_common_dir", &request.git_common_dir),
        ("hooks_dir", &request.hooks_dir),
        ("agent_home", &request.agent_home),
    ];
    let required = match mode {
        PolicyMode::PolicyOnly => &paths[..1],
        PolicyMode::Host(_) => &paths[..],
    };
    let missing: Vec<&str> = required
        .iter()
        .filter(|(_, value)| value.is_empty())
        .map(|(name, _)| *name)
        .collect();
    (!missing.is_empty()).then(|| format!("the request carries no {}", missing.join(", ")))
}

#[cfg(test)]
mod tests;
