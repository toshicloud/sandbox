//! macOS Seatbelt sandboxing.
//!
//! `Prepare` renders a session's profile from its `SandboxPolicy` and returns the `sandbox-exec` argv prefix a
//! terminal host runs each command under. Every path is an SBPL parameter, `-D NAME=value`, never text in the
//! profile, so no path can change what the profile says; only the messages and the log tag are written into it,
//! escaped. `Probe` reports whether `sandbox-exec` runs on this host, which only macOS can. The renderer holds
//! nothing between calls.
//!
//! A policy whose mechanism is `microvm` is refused as unavailable, never falling back to Seatbelt.
//!
//! The profile comes from a [`Template`], and the paths the policy doesn't carry (the backend's root, the git
//! folders, the hooks folder, the agent's data folder, the session agent's socket) from the `PrepareInput`
//! itself, which the terminal host fills, since it is the one that sees the backend's files. [`Seatbelt::new`]
//! carries the template this build ships, `macos-profile.sbpl`; [`Seatbelt::bare`] carries
//! none. Without a template, or for a request without those paths, `Prepare` returns `Refusal::Unavailable`
//! rather than render a profile that wouldn't hold.
//!
//! [`Seatbelt::prepare_with_policy`] takes the [`PolicyMode`] per call: `Host` renders the host's own protections
//! from the rules it is given, and `PolicyOnly` renders none of them and needs only the backend's root. A
//! [`Seatbelt`] never changes between calls, so sessions in either mode can share one.

mod denies;
pub mod escape;
mod host;
mod probe;
mod render;
mod template;

use crate::{PolicyMode, PolicyRules, PrepareInput, PreparedLaunch, ProbeResult, SandboxError};
pub use denies::PROFILE;
pub use host::HostPaths;
pub use render::{
    MSG_DEFAULT_DENIED, MSG_PROTECTED, MSG_READ_DENIED, MSG_WRITE_DENIED, Rendered, SANDBOX_EXEC,
    render, render_with_policy,
};
use serde_json::{Value, json};
pub use template::{Denies, Template};
/// The mechanism this sandbox reports.
pub const MECHANISM: &str = "seatbelt";
pub struct Seatbelt {
    template: Option<Template>,
}

impl Default for Seatbelt {
    fn default() -> Seatbelt {
        Seatbelt::new()
    }
}

impl Seatbelt {
    /// The template this build ships, with the credential and protected paths its fixed rules hold. Should the
    /// deny lists it is paired with not parse, a defect a unit test catches, it carries none, so every `Prepare`
    /// is unavailable rather than rendered without them.
    pub fn new() -> Seatbelt {
        match denies::template() {
            Ok(template) => Seatbelt::bare().with_template(template),
            Err(_) => Seatbelt::bare(),
        }
    }

    /// No template: `Probe` answers, and every `Prepare` is unavailable.
    pub fn bare() -> Seatbelt {
        Seatbelt { template: None }
    }

    /// Renders profiles from `template`.
    pub fn with_template(mut self, template: Template) -> Seatbelt {
        self.template = Some(template);
        self
    }

    /// The probe's report: whether this provider runs here, and if not, why.
    pub fn probe(&self) -> ProbeResult {
        let runs = probe::sandbox_exec_runs();
        let mut report = json!({
            "supported": runs.is_ok() && self.template.is_some(),
            "mechanism": MECHANISM,
            "platform": std::env::consts::OS,
            "template": self.template.is_some(),
        });
        let reason = match (runs, &self.template) {
            (Err(reason), _) => Some(reason),
            (Ok(()), None) => Some("this build carries no seatbelt profile template".to_string()),
            (Ok(()), Some(_)) => None,
        };
        if let Some(reason) = reason {
            report["reason"] = Value::String(reason);
        }
        report
    }
    /// Use a caller-supplied SBPL source and expanded deny lists together.
    pub fn from_profile(profile: &str, rules: &PolicyRules) -> Result<Self, String> {
        Ok(Self::bare().with_template(denies::from_profile(profile, rules)?))
    }

    /// Prepares `request` with the deny lists this sandbox was built with, or, when the policy's preset is `none`,
    /// as [`PolicyMode::PolicyOnly`].
    pub fn prepare(&self, request: &PrepareInput) -> Result<PreparedLaunch, SandboxError> {
        let policy = request.checked_policy()?;
        if !crate::resolve_preset(policy, None)? {
            return self.prepare_with_policy(request, PolicyMode::PolicyOnly);
        }
        let template = self.template()?;
        let host = HostPaths::of(request).map_err(unavailable)?;
        render(template, policy, &host).map(launch)
    }

    /// Prepares `request` in `mode`, whatever deny lists this sandbox was built with. A policy whose preset names
    /// the other mode is refused.
    pub fn prepare_with_policy(
        &self,
        request: &PrepareInput,
        mode: PolicyMode<'_>,
    ) -> Result<PreparedLaunch, SandboxError> {
        let policy = request.checked_policy()?;
        crate::resolve_preset(policy, Some(mode))?;
        let template = self.template()?;
        let host = match mode {
            PolicyMode::PolicyOnly => HostPaths::of_policy_only(request),
            PolicyMode::Host(_) => HostPaths::of(request),
        }
        .map_err(unavailable)?;
        render_with_policy(template, policy, &host, mode).map(launch)
    }

    fn template(&self) -> Result<&Template, SandboxError> {
        self.template
            .as_ref()
            .ok_or_else(|| unavailable("this build carries no seatbelt profile template".into()))
    }
}

fn unavailable(reason: String) -> SandboxError {
    SandboxError::unavailable(format!("seatbelt: {reason}"))
}

fn launch(rendered: Rendered) -> PreparedLaunch {
    PreparedLaunch {
        argv_prefix: rendered.argv(),
    }
}

/// Classify a Seatbelt diagnostic by the message embedded in the profile.
pub fn classify_refusal(message: &str) -> Option<&'static str> {
    [
        MSG_DEFAULT_DENIED,
        MSG_READ_DENIED,
        MSG_WRITE_DENIED,
        MSG_PROTECTED,
    ]
    .into_iter()
    .find(|tag| message.contains(tag))
}

#[cfg(test)]
mod tests;
