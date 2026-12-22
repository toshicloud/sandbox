//! A session's `SandboxPolicy` and the request's paths, checked and resolved into the [`Plan`] the spawn helper
//! carries out.
//!
//! `Prepare` makes the plan from those two alone and reads no file, so the argv prefix it answers is the same for
//! every command under one policy. The helper resolves what exists on disk at each spawn.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::Path;

use crate::PolicyMode;
use crate::PolicyRules;
use crate::PrepareInput;
use crate::SandboxError;
use crate::SandboxPolicy;
use crate::policy::{self, Denies, Form, MatchMode};
use crate::resolve_preset;
use serde::{Deserialize, Serialize};

use crate::linux::glob::{covers, is_glob};

/// What the helper sets up for one command, every path absolute and every list in the policy's order, each entry
/// once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Whether the built-in host protections apply: `.git` and its hooks, `$HOME/.ssh`, the agent's data folder and
    /// its worktree carve-out, and the disposable temp and cache folders. Without them only the policy's own
    /// boundaries hold. A plan that doesn't say has them.
    #[serde(default = "default_host_mode")]
    pub host_mode: bool,
    /// The rules that guard exact write exceptions, carried to the helper only when there are some.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_rules: Option<PolicyRules>,
    /// Read-write binds: the writable roots, then TMPDIR and the cache root when they aren't among them.
    pub roots: Vec<String>,
    /// The session temp root, only in host mode and when disjoint from the other roots and protected folders: what
    /// git keeps in a repository under it is disposable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmpdir: Option<String>,
    /// The folder that holds this session's temp folder beside other sessions': all of it but `session_tmpdir` is
    /// masked, whatever the roots grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tmp_parent: Option<String>,
    /// With `session_tmp_parent`, the session's TMPDIR directly inside it. Unlike `tmpdir` it is set even when a
    /// root holds both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tmpdir: Option<String>,
    /// The sandbox-private cache root, only in host mode and when disjoint from the other roots and protected folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_root: Option<String>,
    /// Empty, unreadable mounts: `read_denies`, then in host mode `$HOME/.ssh` and the agent's data folder.
    pub hidden: Vec<String>,
    /// `operator_read_denies`: hidden too, and never reopened by `exceptions`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operator_hidden: Vec<String>,
    /// What a hidden entry leaves readable: `read_exceptions`.
    pub exceptions: Vec<String>,
    /// Read-only binds inside a root, or over a whole one: `write_denies`, then in host mode the hooks folders.
    pub frozen: Vec<String>,
    /// `operator_write_denies`: frozen too, with no `.git`, cache, temp or `write_exceptions` exemption.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operator_frozen: Vec<String>,
    /// Exact paths a `frozen` instruction-path entry covers that stay writable (`write_exceptions`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_exceptions: Vec<String>,
    /// The repository's git folders, each bound on itself inside a root, beside every `.git` the walk finds. Empty
    /// outside host mode.
    pub git: Vec<String>,
    /// With strict reads, the Landlock read domain.
    pub strict: Option<Strict>,
    /// The command's network.
    pub network: Network,
    /// The helper as the box runs it: its program, then its leading words.
    pub helper: Vec<String>,
    /// The agent's data folder, the one hidden folder the backend may sit inside (a worktree the agent made), or
    /// empty when a deny names that folder itself, or an operator's one covers it, which then hides the backend too.
    /// Empty outside host mode.
    pub agent_home: String,
    /// When a `<agent_home>/**` deny was seen for a non-default `agent_home`, holds the default
    /// `$HOME/.local/share/toshi/agent` path so `mounts.rs` allows the carve-out only if it resolves
    /// to `agent_home` (symlinked default home) and denies any custom `TOSHI_AGENT_HOME`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_agent_home: String,
    /// The backend's root.
    pub backend: String,
    /// The session's `HOME` directory, used at spawn time to ensure `cache_root` never aliases `HOME` or an ancestor.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub home: String,
}

/// `sandbox.reads: strict`: `home` is unreadable but for `allows`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Strict {
    /// `$HOME`.
    pub home: String,
    /// `read_allows`.
    pub allows: Vec<String>,
}

/// A network mode, with what it carries on Linux.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum Network {
    /// A namespace of its own, which nothing connects out of.
    None,
    /// A namespace of its own, with the proxy's loopback port bridged in through a socket file.
    Proxied {
        /// The port `HTTP_PROXY` names.
        port: u16,
    },
    /// `pasta`'s user-mode stack, with the host's own addresses unmapped and `ports` forwarded in.
    Full {
        /// `allow_ports`.
        ports: Vec<u16>,
    },
}

fn default_host_mode() -> bool {
    true
}

/// The host's own paths, which only host mode protects.
struct HostPaths {
    git_dir: String,
    git_common_dir: String,
    hooks_dir: String,
    agent_home: String,
}

impl HostPaths {
    fn of(request: &PrepareInput) -> Result<HostPaths, SandboxError> {
        Ok(HostPaths {
            git_dir: host_path("git_dir", &request.git_dir)?,
            git_common_dir: host_path("git_common_dir", &request.git_common_dir)?,
            hooks_dir: host_path("hooks_dir", &request.hooks_dir)?,
            agent_home: host_path("agent_home", &request.agent_home)?,
        })
    }

    fn all(&self) -> [&String; 4] {
        [
            &self.agent_home,
            &self.git_dir,
            &self.git_common_dir,
            &self.hooks_dir,
        ]
    }
}

impl Plan {
    /// The plan for `policy` and `request`'s paths, the helper being `helper`, in host mode with the bundled
    /// rules. A `policy.policy_preset` of `"none"`, a path that isn't absolute and clean, a pattern that isn't
    /// absolute, `~/` or `**/`, or a network mode it can't carry is the caller's error.
    pub fn of(
        policy: &SandboxPolicy,
        request: &PrepareInput,
        helper: &[String],
    ) -> Result<Plan, SandboxError> {
        resolve_preset(policy, true)?;
        let rules = PolicyRules::bundled().map_err(SandboxError::internal)?;
        Self::with_policy(policy, request, helper, PolicyMode::Host(rules))
    }

    /// [`Plan::of`] in `mode`, which the caller has checked against `policy.policy_preset`.
    pub(super) fn with_policy(
        policy: &SandboxPolicy,
        request: &PrepareInput,
        helper: &[String],
        mode: PolicyMode<'_>,
    ) -> Result<Self, SandboxError> {
        let home = env_path(&policy.env, "HOME")?;
        let backend = host_path("backend_root", &request.backend_root)?;
        let host = match mode {
            PolicyMode::Host(rules) => Some((HostPaths::of(request)?, rules)),
            PolicyMode::PolicyOnly => None,
        };
        let protected: Vec<&String> = host.iter().flat_map(|(paths, _)| paths.all()).collect();

        let mut roots = Vec::new();
        for root in &policy.writable_roots {
            push(&mut roots, folder_of("policy.writable_roots", root, &home)?);
        }
        if !roots.contains(&backend) {
            return Err(SandboxError::invalid_argument(
                "policy.writable_roots",
                format!("{backend}, the backend's root, isn't one of them"),
            ));
        }
        let mut tmpdir = None;
        let mut tmp_env = None;
        if policy.env.contains_key("TMPDIR") {
            let tmp = env_path(&policy.env, "TMPDIR")?;
            if shared_temp(&tmp) {
                return Err(SandboxError::invalid_argument(
                    "policy.env",
                    format!(
                        "TMPDIR {tmp} is, or holds, a temp folder other sessions and programs write too, not one of this session's own"
                    ),
                ));
            }
            if host.is_some()
                && !roots
                    .iter()
                    .chain(protected.iter().copied())
                    .any(|other| overlaps(&tmp, other))
            {
                tmpdir = Some(tmp.clone());
            }
            tmp_env = Some(tmp.clone());
            push(&mut roots, tmp);
        }
        let session_tmp_parent = session_tmp_parent(policy, tmp_env.as_deref(), &home, &backend)?;
        let mut cache_root = None;
        if !policy.cache_root.is_empty() {
            let cache = folder_of("policy.cache_root", &policy.cache_root, &home)?;
            tmpdir = tmpdir.filter(|tmp| !overlaps(tmp, &cache));
            let disjoint = host.is_some()
                && cache != "/"
                && cache != home
                && !at_or_under(&home, &cache)
                && !shared_temp(&cache)
                && !overlaps(&cache, &backend)
                && !roots
                    .iter()
                    .filter(|other| *other != &cache)
                    .chain(tmp_env.iter())
                    .chain(protected.iter().copied())
                    .any(|other| overlaps(&cache, other));
            if disjoint {
                cache_root = Some(cache.clone());
            }
            push(&mut roots, cache);
        }

        let mut hidden = specs("policy.read_denies", &policy.read_denies, &home)?;
        let operator_hidden = specs(
            "policy.operator_read_denies",
            &policy.operator_read_denies,
            &home,
        )?;
        let mut exceptions = specs("policy.read_exceptions", &policy.read_exceptions, &home)?;
        let mut frozen = specs("policy.write_denies", &policy.write_denies, &home)?;
        let operator_frozen = specs(
            "policy.operator_write_denies",
            &policy.operator_write_denies,
            &home,
        )?;
        let mut git = Vec::new();
        let mut write_exceptions = Vec::new();
        let (mut open_home, mut check_home) = (String::new(), String::new());
        if let Some((paths, rules)) = &host {
            let HostPaths {
                git_dir,
                git_common_dir,
                hooks_dir,
                agent_home,
            } = paths;
            let default_home = join(&home, ".local/share/toshi/agent");
            let (exact_read, glob_read) = classify_agent_home_denies(&hidden, agent_home);
            let (exact_write, glob_write) = classify_agent_home_denies(&frozen, agent_home);
            let denied = exact_read
                || exact_write
                || covers(&operator_hidden, agent_home)
                || covers(&operator_frozen, agent_home);
            if !denied {
                open_home.clone_from(agent_home);
                if (glob_read || glob_write) && *agent_home != default_home {
                    check_home = default_home;
                }
            }
            merge_host_rules(
                rules,
                paths,
                &home,
                &mut hidden,
                &mut exceptions,
                &mut frozen,
            )?;
            push(&mut hidden, join(&home, ".ssh"));
            // `**/.git` as the policy engine resolved it too: a frozen `.git` missing in a non-git root would get a
            // placeholder file on the host, which every git lookup there then reads as a bogus gitdir. An operator's
            // own deny on one stays.
            let operator_git = [git_dir, git_common_dir].iter().any(|dir| {
                operator_frozen.contains(dir) || operator_frozen.contains(&format!("{dir}/**"))
            });
            let operator_every_git = operator_frozen.iter().any(|spec| spec == GIT);
            frozen.retain(|spec| {
                if spec == GIT {
                    operator_every_git
                } else {
                    (spec != git_dir && spec != git_common_dir)
                        || operator_every_git
                        || operator_git
                }
            });
            for hooks in [
                join(git_dir, "hooks"),
                join(git_common_dir, "hooks"),
                hooks_dir.clone(),
            ] {
                push(&mut frozen, hooks);
            }
            push(&mut git, git_dir.clone());
            push(&mut git, git_common_dir.clone());
            write_exceptions = plan_write_exceptions(
                policy,
                rules,
                &home,
                &backend,
                &roots,
                &frozen,
                &[&hidden, &operator_hidden, &operator_frozen],
                paths,
            )?;
            // After the exceptions: a managed worktree inside this folder may still be granted one.
            push(&mut hidden, agent_home.clone());
        } else if !policy.write_exceptions.is_empty() {
            return Err(SandboxError::invalid_argument(
                "policy.write_exceptions",
                "no host rules prove which paths are instruction files without host mode",
            ));
        }

        let strict = match policy.strict_reads {
            true => {
                let mut allows = Vec::new();
                for allow in &policy.read_allows {
                    push(&mut allows, folder_of("policy.read_allows", allow, &home)?);
                }
                Some(Strict {
                    home: home.clone(),
                    allows,
                })
            }
            false => None,
        };
        let network = match policy.network_mode.as_str() {
            "none" => Network::None,
            "proxied" => Network::Proxied {
                port: proxy_port(&policy.env)?,
            },
            "full" => Network::Full {
                ports: ports(&policy.allow_ports)?,
            },
            other => {
                return Err(SandboxError::invalid_argument(
                    "policy.network_mode",
                    format!("{other:?} isn't a network mode: none, proxied or full"),
                ));
            }
        };
        Ok(Plan {
            host_mode: host.is_some(),
            write_rules: host
                .as_ref()
                .filter(|_| !write_exceptions.is_empty())
                .map(|(_, rules)| (*rules).clone()),
            roots,
            tmpdir,
            session_tmpdir: tmp_env.filter(|_| session_tmp_parent.is_some()),
            session_tmp_parent,
            cache_root,
            hidden,
            operator_hidden,
            exceptions,
            frozen,
            operator_frozen,
            write_exceptions,
            git,
            strict,
            network,
            helper: helper.to_vec(),
            agent_home: open_home,
            default_agent_home: check_home,
            backend,
            home,
        })
    }

    /// The plan as the one argv word the helper reads.
    pub fn word(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The plan an argv word holds.
    pub fn parse(word: &str) -> Result<Plan, String> {
        serde_json::from_str(word)
            .map_err(|error| format!("the plan isn't one this helper reads: {error}"))
    }
}

/// Classify entries in `denies` that target `agent_home`:
/// - `exact`: a bare `<agent_home>` entry without `/**` (explicit operator deny, or an explicit
///   operator `@toshi_data` `/**` deny preserved by `toshi.policy-engine` regardless of rule order).
/// - `glob`: a `<agent_home>/**` entry (built-in `@toshi_data` when `agent_home` is the default
///   data dir, or an explicit operator deny on a custom `TOSHI_AGENT_HOME`).
fn classify_agent_home_denies(denies: &[String], agent_home: &str) -> (bool, bool) {
    let mut exact = false;
    let mut glob = false;
    for spec in denies {
        if spec == agent_home {
            exact = true;
        } else if spec.strip_suffix("/**") == Some(agent_home) {
            glob = true;
        }
    }
    (exact, glob)
}

/// `policy.session_tmp_parent`, checked: the folder directly over the session's TMPDIR `tmp`, one whose masking
/// hides neither HOME nor the backend.
fn session_tmp_parent(
    policy: &SandboxPolicy,
    tmp: Option<&str>,
    home: &str,
    backend: &str,
) -> Result<Option<String>, SandboxError> {
    let raw = &policy.session_tmp_parent;
    if raw.is_empty() {
        return Ok(None);
    }
    let bad = |why: &str| {
        SandboxError::invalid_argument("policy.session_tmp_parent", format!("{raw:?} {why}"))
    };
    let parent = policy::absolute(raw).map_err(|why| bad(&why))?;
    if parent.contains(['*', '?', '[', '{']) {
        return Err(bad("is a pattern, not a folder"));
    }
    if shared_temp(&parent) {
        return Err(bad("is, or holds, a temp folder every program writes"));
    }
    if at_or_under(home, &parent) {
        return Err(bad("is, or holds, HOME"));
    }
    if overlaps(&parent, backend) {
        return Err(bad("overlaps the backend's root"));
    }
    let Some(tmp) = tmp else {
        return Err(bad("needs a TMPDIR in policy.env"));
    };
    if Path::new(tmp).parent() != Some(Path::new(&parent)) {
        return Err(bad("isn't the folder TMPDIR is directly in"));
    }
    Ok(Some(parent))
}

/// Every `.git` folder: each is bound on itself, writable, so none is frozen whole but by an operator's deny.
const GIT: &str = "**/.git";

fn push(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn join(folder: &str, name: &str) -> String {
    match folder {
        "/" => format!("/{name}"),
        _ => format!("{folder}/{name}"),
    }
}

fn specs(field: &str, specs: &[String], home: &str) -> Result<Vec<String>, SandboxError> {
    let mut out = Vec::new();
    for spec in specs {
        push(&mut out, path_spec(field, spec, home)?);
    }
    Ok(out)
}

/// `allow_ports`, each a port.
fn ports(ports: &[u32]) -> Result<Vec<u16>, SandboxError> {
    let mut out = Vec::new();
    for &port in ports {
        match u16::try_from(port) {
            Ok(port) if port != 0 => {
                if !out.contains(&port) {
                    out.push(port);
                }
            }
            _ => {
                return Err(SandboxError::invalid_argument(
                    "policy.allow_ports",
                    format!("{port} isn't a port"),
                ));
            }
        }
    }
    Ok(out)
}

/// The loopback hosts `HTTP_PROXY` may name: the bridge reaches this machine over IPv4 only, so `[::1]` is out.
const PROXY_HOSTS: &[&str] = &["127.0.0.1", "localhost"];

/// The loopback port `HTTP_PROXY` names, for `proxied`.
fn proxy_port<S: BuildHasher>(env: &HashMap<String, String, S>) -> Result<u16, SandboxError> {
    let bad = |why: &str| SandboxError::invalid_argument("policy.env", format!("HTTP_PROXY {why}"));
    let url = env
        .get("HTTP_PROXY")
        .ok_or_else(|| bad("is unset, and proxied networking needs the proxy's port"))?;
    policy::proxy_port(
        url,
        PROXY_HOSTS,
        "isn't on this machine's IPv4 loopback address, the one the bridge reaches",
    )
    .map_err(|why| bad(&why))
}

/// The absolute path `env[name]` holds.
fn env_path<S: BuildHasher>(
    env: &HashMap<String, String, S>,
    name: &str,
) -> Result<String, SandboxError> {
    let value = env.get(name).map(String::as_str).unwrap_or_default();
    policy::env_path(value)
        .map_err(|why| SandboxError::invalid_argument("policy.env", format!("{name} {why}")))
}

/// A path the host resolved.
fn host_path(field: &str, value: &str) -> Result<String, SandboxError> {
    policy::host_path(value)
        .map_err(|why| SandboxError::invalid_argument(field, format!("{value:?} {why}")))
}

/// A folder the policy names whole: a path, or one ending in `/**`.
fn folder_of(field: &str, spec: &str, home: &str) -> Result<String, SandboxError> {
    let spec = path_spec(field, spec, home)?;
    let folder = spec.strip_suffix("/**").unwrap_or(&spec);
    if folder.starts_with("**/") || is_glob(folder) {
        return Err(SandboxError::invalid_argument(
            field,
            format!("{spec}: a folder here, not a pattern"),
        ));
    }
    Ok(folder.to_string())
}

/// A path spec as the helper matches it: absolute, or a pattern that starts with `**/`. A spec that starts with
/// `~/`, or is `~`, is under `home`, as the deny lists write their paths there; bwrap takes no `~`.
fn path_spec(field: &str, spec: &str, home: &str) -> Result<String, SandboxError> {
    let checked = match spec.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            policy::absolute(&format!("{}{rest}", home.trim_end_matches('/')))
        }
        _ => policy::path_spec(spec),
    };
    checked.map_err(|why| SandboxError::invalid_argument(field, format!("{spec:?} {why}")))
}

/// Validate and filter `policy.write_exceptions`: exact clean absolute paths only (globs fail closed with
/// `INVALID_ARGUMENT`, as does any exception under rules that name no instruction path), each kept only when it is
/// one of the rules' `instruction_paths`, strictly inside `roots`, and matches no `protected_paths`,
/// `credential_paths`, entry of `denies` (the read denies and both operator lists), non-instruction `frozen` deny,
/// git metadata, or `agent_home` (unless inside a managed worktree root).
#[allow(clippy::too_many_arguments)]
fn plan_write_exceptions(
    policy: &SandboxPolicy,
    lists: &PolicyRules,
    home: &str,
    backend: &str,
    roots: &[String],
    frozen: &[String],
    denies: &[&[String]],
    paths: &HostPaths,
) -> Result<Vec<String>, SandboxError> {
    let raw = &policy.write_exceptions;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if lists.instruction_paths.is_empty() {
        return Err(SandboxError::invalid_argument(
            "policy.write_exceptions",
            "the host rules name no instruction path, so none can be excepted",
        ));
    }
    let agent_home = &paths.agent_home;
    let git_paths = [&paths.git_dir, &paths.git_common_dir, &paths.hooks_dir];
    let instructions = Denies::new(
        &lists.instruction_paths,
        Path::new(backend),
        MatchMode::Exact,
        Some(Path::new(home)),
    );
    let blocked = {
        let expanded_instructions: Vec<String> = lists
            .instruction_paths
            .iter()
            .map(|p| path_spec("rules.instruction_paths", p, home))
            .collect::<Result<_, _>>()?;
        let mut patterns = lists.protected_paths.clone();
        patterns.extend(lists.credential_paths.iter().cloned());
        patterns.extend(denies.iter().copied().flatten().cloned());
        for spec in frozen {
            if !expanded_instructions.contains(spec) && !patterns.contains(spec) {
                patterns.push(spec.clone());
            }
        }
        Denies::new(
            &patterns,
            Path::new(backend),
            MatchMode::Apfs,
            Some(Path::new(home)),
        )
    };
    let mut out = Vec::new();
    for spec in raw {
        let path = exact_write_exception("policy.write_exceptions", spec, home)?;
        if !roots.iter().any(|root| at_or_under(&path, root)) {
            continue;
        }
        if git_paths.iter().any(|dir| at_or_under(&path, dir)) {
            continue;
        }
        if !agent_home.is_empty()
            && at_or_under(&path, agent_home)
            && !roots
                .iter()
                .any(|r| is_managed_worktree(r, agent_home) && at_or_under(&path, r))
        {
            continue;
        }
        let form = Form::of(Path::new(backend), Path::new(&path));
        if !instructions.matches(&form)
            || blocked.matches(&form)
            || denies.iter().any(|specs| covers(specs, &path))
        {
            continue;
        }
        push(&mut out, path);
    }
    Ok(out)
}

/// Merge `rules`'s credential, exception, protected, and instruction lists into the plan's
/// host-mode lists, validating every pattern and deduplicating against entries already expanded by
/// the caller. Bare `**/.git` is omitted from blanket write denies (surgical subpaths and
/// `plan.git` decide unless an operator denied it), and fixed `**/.git/` subpaths also cover
/// `git_dir`, `git_common_dir`, and `hooks_dir` to match macOS Seatbelt.
fn merge_host_rules(
    rules: &PolicyRules,
    paths: &HostPaths,
    home: &str,
    hidden: &mut Vec<String>,
    exceptions: &mut Vec<String>,
    frozen: &mut Vec<String>,
) -> Result<(), SandboxError> {
    for spec in &rules.credential_paths {
        push(hidden, path_spec("rules.credential_paths", spec, home)?);
    }
    for spec in &rules.credential_path_exceptions {
        push(
            exceptions,
            path_spec("rules.credential_path_exceptions", spec, home)?,
        );
    }
    for spec in &rules.protected_paths {
        let expanded = path_spec("rules.protected_paths", spec, home)?;
        if expanded == GIT {
            continue;
        }
        if let Some(rest) = expanded.strip_prefix("**/.git/") {
            let fixed = |part: &&str| !part.trim_end_matches("/**").contains(['*', '?']);
            let direct = Some(rest).filter(fixed);
            let nested = rest.strip_prefix("**/").filter(fixed);
            if let Some(rest) = direct.or(nested) {
                push(frozen, join(&paths.git_dir, rest));
                push(frozen, join(&paths.git_common_dir, rest));
            }
            if expanded == "**/.git/hooks/**" {
                push(
                    frozen,
                    format!("{}/**", paths.hooks_dir.trim_end_matches('/')),
                );
            }
        }
        push(frozen, expanded);
    }
    for spec in &rules.instruction_paths {
        push(frozen, path_spec("rules.instruction_paths", spec, home)?);
    }
    Ok(())
}

/// An exact absolute path for `policy.write_exceptions`: rejects globs (`*`, `?`, `[`, `{`), `**/`, and `/`.
fn exact_write_exception(field: &str, spec: &str, home: &str) -> Result<String, SandboxError> {
    if spec.contains(['*', '?', '[', '{']) || spec.starts_with("**/") {
        return Err(SandboxError::invalid_argument(
            field,
            format!("{spec:?}: an exact path here, not a pattern"),
        ));
    }
    let checked = match spec.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            policy::absolute(&format!("{}{rest}", home.trim_end_matches('/')))
        }
        _ => policy::absolute(spec),
    };
    let path =
        checked.map_err(|why| SandboxError::invalid_argument(field, format!("{spec:?} {why}")))?;
    if path == "/" || is_glob(&path) {
        return Err(SandboxError::invalid_argument(
            field,
            format!("{spec:?}: an exact path here, not a pattern or root"),
        ));
    }
    Ok(path)
}

/// Whether `dir` is, or holds, a temp folder that every program writes: `/tmp` or `/var/tmp` (or their parents
/// `/`, `/var`). A session's own `TMPDIR` lies below one of them.
pub(crate) fn shared_temp(dir: &str) -> bool {
    ["/tmp", "/var/tmp"]
        .iter()
        .any(|shared| at_or_under(shared, dir))
}

/// Whether one folder contains the other, including equality.
pub(crate) fn overlaps(a: &str, b: &str) -> bool {
    at_or_under(a, b) || at_or_under(b, a)
}

/// Whether `path` is `folder` or lies inside it.
pub(crate) fn at_or_under(path: &str, folder: &str) -> bool {
    folder == "/"
        || path == folder
        || path
            .strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether canonical `path` is strictly a managed worktree path `<home>/worktree/<project>/<name>`
/// (depth >= 3 under `home`, first segment `"worktree"`, second segment != `".trees"`, no `.`/`..`).
pub(crate) fn is_managed_worktree(path: &str, home: &str) -> bool {
    let Some(rel) = path
        .strip_prefix(home)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    if rel
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    let mut parts = rel.split('/');
    let first = parts.next();
    let second = parts.next();
    let third = parts.next();
    first == Some("worktree") && second.is_some_and(|proj| proj != ".trees") && third.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(tmpdir: &str) -> (SandboxPolicy, PrepareInput) {
        let mut policy = SandboxPolicy {
            writable_roots: vec!["/work".to_string()],
            network_mode: "none".to_string(),
            ..Default::default()
        };
        policy
            .env
            .insert("HOME".to_string(), "/workspace-home".to_string());
        policy.env.insert("TMPDIR".to_string(), tmpdir.to_string());
        let request = PrepareInput {
            backend_root: "/work".to_string(),
            git_dir: "/work/.git".to_string(),
            git_common_dir: "/work/.git".to_string(),
            hooks_dir: "/work/.git/hooks".to_string(),
            agent_home: "/workspace-home/.toshi".to_string(),
            ..Default::default()
        };
        (policy, request)
    }

    // Bug 6 regression: bwrap rejects shared temp folders (/tmp, /var/tmp, /var, /) as TMPDIR, while allowing a
    // session-private subfolder under /tmp or /var/tmp.
    #[test]
    fn shared_temp_folders_are_rejected_and_session_subfolders_are_allowed() {
        let helper = vec!["/usr/bin/helper".to_string()];
        for rejected in ["/tmp", "/var/tmp", "/var", "/"] {
            let (policy, request) = sample(rejected);
            let err = Plan::of(&policy, &request, &helper).expect_err(rejected);
            assert!(err.to_string().contains("TMPDIR"), "{rejected}: {err}");
        }
        for allowed in ["/tmp/toshi-s1", "/var/tmp/toshi-s1"] {
            let (policy, request) = sample(allowed);
            let plan = Plan::of(&policy, &request, &helper).expect(allowed);
            assert!(
                plan.roots.contains(&allowed.to_string()),
                "{allowed}: {:?}",
                plan.roots
            );
        }
    }

    fn proxy(url: &str) -> HashMap<String, String> {
        HashMap::from([("HTTP_PROXY".to_string(), url.to_string())])
    }

    #[test]
    fn the_proxy_stays_on_ipv4_loopback_because_the_bridge_reaches_only_that() {
        assert_eq!(proxy_port(&proxy("http://127.0.0.1:3128")).ok(), Some(3128));
        assert_eq!(proxy_port(&proxy("localhost:3128/")).ok(), Some(3128));
        let refused =
            proxy_port(&proxy("http://[::1]:3128")).expect_err("the bridge dials IPv4 only");
        assert!(refused.to_string().contains("IPv4 loopback"), "{refused}");
    }

    #[test]
    fn a_double_star_pattern_loses_its_trailing_slash() {
        assert_eq!(
            path_spec("f", "**/secrets/", "/h").ok().as_deref(),
            Some("**/secrets")
        );
        assert_eq!(
            path_spec("f", "~/.ssh/", "/h/").ok().as_deref(),
            Some("/h/.ssh")
        );
        assert!(path_spec("f", "**/a/../b", "/h").is_err());
    }

    #[test]
    fn write_exceptions_rejects_globs_and_filters_protected_or_outside_paths() {
        let helper = vec!["/usr/bin/helper".to_string()];
        for bad in ["/work/**/AGENTS.md", "**/AGENTS.md", "/work/AGENTS.*", "/"] {
            let (mut policy, request) = sample("/tmp/toshi-s1");
            policy.write_exceptions = vec![bad.to_string()];
            let err = Plan::of(&policy, &request, &helper).expect_err(bad);
            assert_eq!(err.kind, crate::Refusal::InvalidArgument, "{bad}: {err}");
            assert_eq!(
                err.field.clone(),
                Some("policy.write_exceptions".to_string()),
                "{bad}: {err}"
            );
        }
        let (mut policy, request) = sample("/tmp/toshi-s1");
        policy.write_exceptions = vec![
            "/work/AGENTS.md".to_string(),
            "/work/.github/skills/foo/SKILL.md".to_string(),
            "/work/.git/hooks/pre-commit".to_string(),
            "/work/.toshi/agent.json".to_string(),
            "/outside/AGENTS.md".to_string(),
        ];
        let plan = Plan::of(&policy, &request, &helper).expect("valid plan");
        assert_eq!(
            plan.write_exceptions,
            ["/work/AGENTS.md", "/work/.github/skills/foo/SKILL.md"]
        );
    }

    #[test]
    fn cache_root_is_tracked_only_when_disjoint_from_backend_and_protected_roots() {
        let helper = vec!["/usr/bin/helper".to_string()];
        let (mut policy, request) = sample("/tmp/toshi-s1");
        policy.cache_root = "/workspace-home/.cache/toshi-sandbox/0123456789abcdef".to_string();
        policy.writable_roots.push(policy.cache_root.clone());
        let plan = Plan::of(&policy, &request, &helper).expect("disjoint cache_root plans");
        assert_eq!(plan.cache_root.as_deref(), Some(policy.cache_root.as_str()));

        for overlapping in [
            "/work",
            "/work/sub",
            "/workspace-home",
            "/workspace-home/.toshi/cache",
            "/tmp/toshi-s1/cache",
            "/tmp",
            "/",
        ] {
            let (mut policy, request) = sample("/tmp/toshi-s1");
            policy.cache_root = overlapping.to_string();
            policy.writable_roots.push(policy.cache_root.clone());
            let plan =
                Plan::of(&policy, &request, &helper).expect("overlapping cache_root still plans");
            assert_eq!(
                plan.cache_root, None,
                "{overlapping} must not be marked disjoint"
            );
        }
    }
}
