//! Prepare OS sandbox launches without invoking a shell.
//!
//! Use [`linux::Bwrap`] on Linux and [`macos::Seatbelt`] on macOS.
//! Append the command and its arguments to [`PreparedLaunch::argv_prefix`].
#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[forbid(unsafe_code)]
mod glob;
pub mod linux;
#[forbid(unsafe_code)]
pub mod macos;
#[forbid(unsafe_code)]
pub mod policy;
#[forbid(unsafe_code)]
mod rules;
#[cfg(any(test, target_os = "linux"))]
mod scratch;

pub use rules::{DEFAULT_DENY_LISTS, PolicyRules};

/// Policy for one launch. Paths must be clean and absolute, home-relative or
/// supported glob patterns. Network modes: `none`, `proxied`, `full`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SandboxPolicy {
    pub policy_id: String,
    pub mechanism: String,
    pub network_mode: String,
    pub writable_roots: Vec<String>,
    pub read_denies: Vec<String>,
    pub read_exceptions: Vec<String>,
    pub write_denies: Vec<String>,
    pub write_exceptions: Vec<String>,
    pub strict_reads: bool,
    pub read_allows: Vec<String>,
    pub allow_ports: Vec<u32>,
    pub allow_bind: bool,
    pub cache_root: String,
    /// Values for policy expansion, not a child process environment.
    pub env: HashMap<String, String>,
}

/// Host-resolved paths. The backend must be one of the writable roots.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PrepareInput {
    pub policy: Option<SandboxPolicy>,
    pub backend_root: String,
    pub git_dir: String,
    pub git_common_dir: String,
    pub hooks_dir: String,
    pub agent_home: String,
    pub ssh_agent_sock: String,
}

impl PrepareInput {
    fn checked_policy(&self) -> Result<&SandboxPolicy, SandboxError> {
        let policy = self.policy.as_ref().ok_or_else(|| {
            SandboxError::invalid_argument("policy", "Prepare needs the session's policy")
        })?;
        if policy.mechanism == "microvm" {
            return Err(SandboxError::unavailable(
                "microvm sandbox is not implemented; use bwrap/seatbelt",
            ));
        }
        Ok(policy)
    }
}

/// Program followed by its fixed leading arguments. Never shell-quote these words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedLaunch {
    pub argv_prefix: Vec<String>,
}

/// A platform report with `supported`, `mechanism`, `platform` and optional `reason`.
pub type ProbeResult = serde_json::Value;

/// Why the platform could not prepare a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidArgument,
    Unavailable,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxError {
    pub kind: Refusal,
    pub field: Option<String>,
    pub message: String,
}

impl SandboxError {
    fn invalid_argument(field: &str, message: impl Into<String>) -> Self {
        Self {
            kind: Refusal::InvalidArgument,
            field: Some(field.to_owned()),
            message: message.into(),
        }
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: Refusal::Unavailable,
            field: None,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            kind: Refusal::Internal,
            field: None,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(field) = &self.field {
            write!(f, "{field}: ")?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for SandboxError {}
