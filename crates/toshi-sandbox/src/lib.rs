//! Prepare OS sandbox launches without invoking a shell.
//!
//! Use [`linux::Bwrap`] on Linux and [`macos::Seatbelt`] on macOS.
//! Append the command and its arguments to [`PreparedLaunch::argv_prefix`].
#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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

/// Per-call enforcement mode for [`linux::Bwrap::prepare_with_policy`] and
/// [`macos::Seatbelt::prepare_with_policy`].
///
/// Sandbox instances stay immutable and shareable across concurrent sessions that alternate
/// between [`PolicyMode::PolicyOnly`] and [`PolicyMode::Host`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyMode<'a> {
    /// Enforce only the session policy's explicit boundaries (`writable_roots`, `read_denies`,
    /// `write_denies`, operator denies, `strict_reads`, `TMPDIR` / `session_tmp_parent` isolation,
    /// and network/seccomp/Landlock/device isolation) with zero built-in host path protections.
    PolicyOnly,
    /// Enforce built-in or caller-supplied host path protections (`.git`/hooks/`HEAD`,
    /// `$HOME/.ssh`, `agent_home` and managed worktree carve-out, credential/protected/instruction
    /// lists) alongside the session policy.
    Host(&'a PolicyRules),
}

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
    /// Optional built-in host preset: empty/absent (legacy `"host"`), `"host"`, or `"none"`.
    /// Unknown values or conflicts with an explicit [`PolicyMode`] fail closed with
    /// [`Refusal::InvalidArgument`].
    pub policy_preset: String,
    /// Explicit operator-configured read denies, kept distinct from bundled host lists so
    /// bundled host read exceptions never reopen an operator deny.
    pub operator_read_denies: Vec<String>,
    /// Explicit operator-configured write denies, kept distinct from bundled host lists so
    /// bundled `.git` stripping, worktree/cache/TMPDIR carve-outs, or `write_exceptions`
    /// never weaken an operator deny.
    pub operator_write_denies: Vec<String>,
    /// Optional trusted parent directory of the session's `TMPDIR`. When set, sibling entries
    /// under this directory are masked in both [`PolicyMode::PolicyOnly`] and [`PolicyMode::Host`]
    /// so existing and future sibling session temp folders stay inaccessible even under broad
    /// writable roots.
    pub session_tmp_parent: String,
}

/// Validate `policy.policy_preset` and check compatibility with an optional explicit [`PolicyMode`].
/// Returns `true` for Host mode and `false` for PolicyOnly mode.
pub(crate) fn resolve_preset(
    policy: &SandboxPolicy,
    explicit: Option<PolicyMode<'_>>,
) -> Result<bool, SandboxError> {
    match policy.policy_preset.as_str() {
        "" => Ok(!matches!(explicit, Some(PolicyMode::PolicyOnly))),
        "host" => {
            if matches!(explicit, Some(PolicyMode::PolicyOnly)) {
                return Err(SandboxError::invalid_argument(
                    "policy.policy_preset",
                    "policy_preset \"host\" conflicts with PolicyOnly enforcement mode",
                ));
            }
            Ok(true)
        }
        "none" => {
            if matches!(explicit, Some(PolicyMode::Host(_))) {
                return Err(SandboxError::invalid_argument(
                    "policy.policy_preset",
                    "policy_preset \"none\" conflicts with Host enforcement mode",
                ));
            }
            Ok(false)
        }
        other => Err(SandboxError::invalid_argument(
            "policy.policy_preset",
            format!("{other:?} isn't a policy preset: none or host"),
        )),
    }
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

#[cfg(test)]
mod lib_tests {
    use super::*;

    #[test]
    fn sandbox_policy_additive_fields_default_and_round_trip_camel_case() {
        let legacy: SandboxPolicy = serde_json::from_str(r#"{"policyId":"p1"}"#).unwrap();
        assert_eq!(legacy.policy_preset, "");
        assert!(legacy.operator_read_denies.is_empty());
        assert!(legacy.operator_write_denies.is_empty());
        assert_eq!(legacy.session_tmp_parent, "");

        let raw = serde_json::json!({
            "policyId": "p2",
            "policyPreset": "none",
            "operatorReadDenies": ["**/.env*"],
            "operatorWriteDenies": ["**/.git"],
            "sessionTmpParent": "/var/tmp/toshi-sessions",
        });
        let parsed: SandboxPolicy = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(parsed.policy_preset, "none");
        assert_eq!(parsed.operator_read_denies, ["**/.env*"]);
        assert_eq!(parsed.operator_write_denies, ["**/.git"]);
        assert_eq!(parsed.session_tmp_parent, "/var/tmp/toshi-sessions");
        let back = serde_json::to_value(&parsed).unwrap();
        assert_eq!(back["policyPreset"], "none");
        assert_eq!(back["operatorReadDenies"], serde_json::json!(["**/.env*"]));
        assert_eq!(back["operatorWriteDenies"], serde_json::json!(["**/.git"]));
        assert_eq!(back["sessionTmpParent"], "/var/tmp/toshi-sessions");
    }

    #[test]
    fn resolve_preset_enforces_defaults_compatibility_and_unknown_rejection() {
        let rules = PolicyRules::empty();
        let mut p = SandboxPolicy::default();

        assert_eq!(resolve_preset(&p, None), Ok(true));
        assert_eq!(resolve_preset(&p, Some(PolicyMode::Host(&rules))), Ok(true));
        assert_eq!(resolve_preset(&p, Some(PolicyMode::PolicyOnly)), Ok(false));

        p.policy_preset = "host".into();
        assert_eq!(resolve_preset(&p, None), Ok(true));
        assert_eq!(resolve_preset(&p, Some(PolicyMode::Host(&rules))), Ok(true));
        let err = resolve_preset(&p, Some(PolicyMode::PolicyOnly)).unwrap_err();
        assert_eq!(err.kind, Refusal::InvalidArgument);
        assert_eq!(err.field.as_deref(), Some("policy.policy_preset"));

        p.policy_preset = "none".into();
        assert_eq!(resolve_preset(&p, None), Ok(false));
        assert_eq!(resolve_preset(&p, Some(PolicyMode::PolicyOnly)), Ok(false));
        let err = resolve_preset(&p, Some(PolicyMode::Host(&rules))).unwrap_err();
        assert_eq!(err.kind, Refusal::InvalidArgument);
        assert_eq!(err.field.as_deref(), Some("policy.policy_preset"));

        for bad in ["NONE", "HOST", "strict", "default", " "] {
            p.policy_preset = bad.into();
            for mode in [None, Some(PolicyMode::PolicyOnly), Some(PolicyMode::Host(&rules))] {
                let err = resolve_preset(&p, mode).unwrap_err();
                assert_eq!(err.kind, Refusal::InvalidArgument, "{bad}");
                assert_eq!(err.field.as_deref(), Some("policy.policy_preset"), "{bad}");
            }
        }
    }
}
