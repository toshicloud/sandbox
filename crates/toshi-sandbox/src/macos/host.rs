//! The paths a Prepare carries beside the policy: the backend's root, its git folders and hooks folder, the
//! agent's data folder and the session agent's socket. The terminal host resolves each one, since it is the one
//! that sees the backend's files. The profile's rules name them all, so a Prepare without them can't render a
//! profile that holds.

use crate::PrepareInput;

/// The resolved paths a profile needs beyond the policy, each absolute. A [`crate::PolicyMode::PolicyOnly`] profile
/// reads none of `git_dir`, `git_common_dir`, `hooks_dir` and `agent_home`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostPaths {
    /// The backend's root, `BACKEND`, one of the policy's writable roots.
    pub backend_root: String,
    /// The repository's git dir, `GIT_DIR`; outside a repository, `<backend>/.git`.
    pub git_dir: String,
    /// The common git dir, `GIT_COMMON_DIR`, which a worktree shares with its main checkout; outside a
    /// worktree, the git dir.
    pub git_common_dir: String,
    /// The repository's resolved `core.hooksPath`, `HOOKS_DIR`; `<common git dir>/hooks` when it is unset.
    pub hooks_dir: String,
    /// The node's data folder, `TOSHI_AGENT_HOME`, where it lives now.
    pub agent_home: String,
    /// The session agent's socket, `SSH_AGENT_SOCK`, when the session has an `ssh_agent` binding.
    pub ssh_agent_sock: Option<String>,
    /// The session's own slave PTY path (`SESSION_TTY`, e.g. `/dev/ttys003`) when launched with a PTY.
    pub session_tty: Option<String>,
}

impl HostPaths {
    /// The host paths a [`crate::PolicyMode::PolicyOnly`] profile needs: the backend's root and the session agent's
    /// socket. No rule names the git folders, the hooks folder or the agent's data folder, so they stay empty here.
    pub fn of_policy_only(request: &PrepareInput) -> Result<HostPaths, String> {
        if request.backend_root.is_empty() {
            return Err("the request carries no backend_root".to_string());
        }
        Ok(HostPaths {
            backend_root: request.backend_root.clone(),
            ssh_agent_sock: ssh_agent_sock(request),
            ..HostPaths::default()
        })
    }

    /// The host paths `request` carries. An error names each one it leaves empty: a terminal host that doesn't
    /// resolve them, so this host can't prepare the sandbox.
    pub fn of(request: &PrepareInput) -> Result<HostPaths, String> {
        let required = [
            ("backend_root", &request.backend_root),
            ("git_dir", &request.git_dir),
            ("git_common_dir", &request.git_common_dir),
            ("hooks_dir", &request.hooks_dir),
            ("agent_home", &request.agent_home),
        ];
        let missing: Vec<&str> = required
            .iter()
            .filter(|(_, value)| value.is_empty())
            .map(|(name, _)| *name)
            .collect();
        if !missing.is_empty() {
            return Err(format!("the request carries no {}", missing.join(", ")));
        }
        Ok(HostPaths {
            backend_root: request.backend_root.clone(),
            git_dir: request.git_dir.clone(),
            git_common_dir: request.git_common_dir.clone(),
            hooks_dir: request.hooks_dir.clone(),
            agent_home: request.agent_home.clone(),
            ssh_agent_sock: ssh_agent_sock(request),
            session_tty: None,
        })
    }
}

fn ssh_agent_sock(request: &PrepareInput) -> Option<String> {
    (!request.ssh_agent_sock.is_empty()).then(|| request.ssh_agent_sock.clone())
}
