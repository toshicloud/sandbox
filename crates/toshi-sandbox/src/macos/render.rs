//! A session's profile and its `sandbox-exec` argv, rendered from a [`Template`] and the policy.
//!
//! Every path is a parameter, `-D NAME=value`, never text in the profile: two policies that differ only in
//! their paths render the same profile. Only the messages and the log tag are written into the text, escaped.

mod cache_root;

use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::path::Path;

use crate::SandboxError;
use crate::SandboxPolicy;
use crate::policy::{self, Denies as MatchDenies, Form, MatchMode};

use crate::macos::escape::{glob_regex, regex_literal, sbpl_text, whole_folder};
use crate::macos::host::HostPaths;
use crate::macos::template::{Anchors, Template, anchor, drift, named_params};

/// The program a prepared command runs under.
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// The message on a refusal no rule names.
pub const MSG_DEFAULT_DENIED: &str = "toshi-agent sandbox: not allowed by this session's profile";
/// The message on a refused read.
pub const MSG_READ_DENIED: &str = "toshi-agent sandbox: reading this path is denied";
/// The message on a refused write.
pub const MSG_WRITE_DENIED: &str = "toshi-agent sandbox: writing this path is denied";
/// The message on a write to a protected path.
pub const MSG_PROTECTED: &str =
    "toshi-agent sandbox: a protected path, which a sandboxed command can't change";

/// A rendered profile and the parameters it is run with, in a fixed order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    /// The profile's text.
    pub profile: String,
    /// Each `(param "NAME")`'s value.
    pub params: Vec<(String, String)>,
}

impl Rendered {
    /// `sandbox-exec -p <profile> -D NAME=value …`, the prefix a command's own argv follows.
    pub fn argv(&self) -> Vec<String> {
        let mut argv = vec![
            SANDBOX_EXEC.to_string(),
            "-p".to_string(),
            self.profile.clone(),
        ];
        for (name, value) in &self.params {
            argv.push("-D".to_string());
            argv.push(format!("{name}={value}"));
        }
        argv
    }
}

/// The parameters as they are set, each name once.
#[derive(Default)]
struct Params(Vec<(String, String)>);

impl Params {
    fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push((name.into(), value.into()));
    }

    /// One numbered parameter per value, `<family>_<n>` from `first` on; the indices it used.
    fn family(&mut self, family: &str, first: usize, values: &[String]) -> Vec<usize> {
        let indices: Vec<usize> = (first..first + values.len()).collect();
        for (n, value) in indices.iter().zip(values) {
            self.set(format!("{family}_{n}"), value.clone());
        }
        indices
    }

    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(set, _)| set == name)
    }
}

/// Bare `.git` pattern: surgical subpaths protect config/hooks/info without locking index/objects/refs.
const GIT_PATTERN: &str = "**/.git";

/// A profile for `policy` on a host whose resolved paths are `host`.
pub fn render(
    template: &Template,
    policy: &SandboxPolicy,
    host: &HostPaths,
) -> Result<Rendered, SandboxError> {
    let mut draft = template.draft();
    let mut params = Params::default();
    let home = env_path(&policy.env, "HOME")?;
    params.set("HOME", home.clone());
    let git_dir = host_path("git_dir", &host.git_dir)?;
    params.set("GIT_DIR", git_dir.clone());
    let git_common_dir = host_path("git_common_dir", &host.git_common_dir)?;
    params.set("GIT_COMMON_DIR", git_common_dir.clone());
    let hooks_dir = host_path("hooks_dir", &host.hooks_dir)?;
    params.set("HOOKS_DIR", hooks_dir.clone());
    let agent_home = host_path("agent_home", &host.agent_home)?;
    params.set("TOSHI_AGENT_HOME", agent_home.clone());
    let anchors = Anchors {
        home: &home,
        git_dir: &git_dir,
        git_common_dir: &git_common_dir,
        hooks_dir: &hooks_dir,
        agent_home: &agent_home,
    };
    let (covered_reads, covered_writes) = (
        template.covered_reads(&anchors),
        template.covered_writes(&anchors),
    );
    let listed = template.listed(&anchors);
    let policy_writes = specs("policy.write_denies", &policy.write_denies, &home)?;
    let has_blanket_git = policy_writes.iter().any(|spec| spec == GIT_PATTERN);
    let (mut read_denies, mut write_denies) = (Vec::new(), Vec::new());
    merge(
        &mut read_denies,
        specs("policy.read_denies", &policy.read_denies, &home)?,
    );
    merge(&mut write_denies, policy_writes);
    merge(&mut write_denies, listed.writes.clone());
    merge(&mut write_denies, listed.instruction_writes.clone());
    merge(&mut read_denies, listed.reads);

    // Reads.
    let mut read_allows_list = Vec::new();
    if policy.strict_reads {
        draft.enable(anchor::HOME_STRICT)?;
        read_allows_list = policy
            .read_allows
            .iter()
            .map(|spec| folder_of("policy.read_allows", spec, &home))
            .collect::<Result<Vec<_>, _>>()?;
        draft.number(
            anchor::READ_ALLOW,
            "READ_ALLOW",
            params.family("READ_ALLOW", 0, &read_allows_list),
        )?;
    }
    let (mut read_folders, mut read_patterns) = (Vec::new(), Vec::new());
    for spec in &read_denies {
        if covered_reads.contains(spec) {
            continue;
        }
        match whole_folder(spec) {
            Some(folder) => read_folders.push(folder.to_string()),
            None => read_patterns.push(glob_regex(spec)),
        }
    }
    let read_folder_ids = params.family("READ_DENY", 0, &read_folders);
    draft.number(
        anchor::READ_DENY_SUBPATH,
        "READ_DENY",
        read_folder_ids.clone(),
    )?;
    let read_pattern_ids = params.family("READ_DENY", read_folders.len(), &read_patterns);
    draft.number(
        anchor::READ_DENY_REGEX,
        "READ_DENY",
        read_pattern_ids.clone(),
    )?;
    let mut exceptions = specs("policy.read_exceptions", &policy.read_exceptions, &home)?;
    merge(&mut exceptions, listed.exceptions);
    let excepted: Vec<String> = exceptions.iter().map(|spec| glob_regex(spec)).collect();
    let excepts = params.family("READ_EXCEPT", 0, &excepted);
    draft.number(anchor::READ_EXCEPT, "READ_EXCEPT", excepts.clone())?;

    // Writes.
    let roots = policy
        .writable_roots
        .iter()
        .map(|root| folder_of("policy.writable_roots", root, &home))
        .collect::<Result<Vec<_>, _>>()?;
    let backend = host_path("backend_root", &host.backend_root)?;
    if !roots.contains(&backend) {
        return Err(SandboxError::invalid_argument(
            "policy.writable_roots",
            format!(
                "{backend}, the backend's root, isn't one of them, and its clause would widen the sandbox"
            ),
        ));
    }
    let scopes: Vec<String> = roots
        .iter()
        .filter(|root| **root != backend)
        .cloned()
        .collect();
    draft.enable(anchor::BACKEND)?;
    params.set("BACKEND", backend.clone());
    draft.number(
        anchor::WRITE_SCOPE,
        "WRITE_SCOPE",
        params.family("WRITE_SCOPE", 0, &scopes),
    )?;
    let tmp = if policy.env.contains_key("TMPDIR") {
        let tmp = env_path(&policy.env, "TMPDIR")?;
        if shared_temp(&tmp) {
            return Err(SandboxError::invalid_argument(
                "policy.env",
                format!(
                    "TMPDIR {tmp} is, or holds, a temp folder other sessions and programs write too, not one of this session's own"
                ),
            ));
        }
        draft.enable(anchor::TMPDIR)?;
        draft.enable(anchor::TMPDIR_GIT_FILE)?;
        params.set("TMPDIR_REGEX", format!("^{}(/|$)", regex_literal(&tmp)));
        Some(tmp)
    } else {
        None
    };
    let cache = if policy.cache_root.is_empty() {
        None
    } else {
        draft.enable(anchor::CACHE_GIT_FILE)?;
        let cache = folder_of("policy.cache_root", &policy.cache_root, &home)?;
        params.set("CACHE_ROOT", cache.clone());
        Some(cache)
    };
    let disjoint_cache = cache_root::disjoint_cache_root(
        cache.as_deref(),
        &cache_root::CacheDisjointInputs {
            home: &home,
            backend: &backend,
            roots: &roots,
            tmp: tmp.as_deref(),
            protected: &[&agent_home, &git_dir, &git_common_dir, &hooks_dir],
            read_denies: &read_denies,
            write_denies: &write_denies,
        },
    );
    // The later .git allow must never reopen a workspace or a protected tree in either direction.
    let mut tmpdir_git_tmp: Option<&str> = None;
    if let Some(tmp) = tmp.as_deref() {
        let mut protected = roots.iter().chain(cache.iter()).chain([
            &agent_home,
            &git_dir,
            &git_common_dir,
            &hooks_dir,
        ]);
        if !protected.any(|other| overlaps(tmp, other)) {
            draft.enable(anchor::TMPDIR_GIT_DIR)?;
            draft.enable(anchor::TMPDIR_GIT_HOOKS_DENY)?;
            tmpdir_git_tmp = Some(tmp);
            params.set(
                "TMPDIR_GIT_REGEX",
                format!("^{}/[^/]+/(.*/)?\\.git(/.*)?$", regex_literal(tmp)),
            );
            params.set(
                "TMPDIR_ROOT_GIT_REGEX",
                format!("^{}/\\.git(/|$)", regex_literal(tmp)),
            );
        }
    }
    let git_dirs = [git_dir.as_str(), git_common_dir.as_str()];
    let (mut write_folders, mut write_patterns) = (Vec::new(), Vec::new());
    let mut cache_exempt_patterns: Vec<bool> = Vec::new();
    let (mut inst_folders, mut prot_folders) = (Vec::new(), Vec::new());
    let (mut inst_patterns, mut prot_patterns) = (Vec::new(), Vec::new());
    // Repeat read-backed denies and any other write deny the disposable .git allow could reopen.
    // Only built-in git metadata is writable; TMPDIR_GIT_HOOKS_DENY already restores both hook rules.
    let (mut again_inst_folders, mut again_prot_folders) = (Vec::new(), Vec::new());
    let (mut again_inst_patterns, mut again_prot_patterns) = (Vec::new(), Vec::new());
    for spec in &write_denies {
        let read_denied = read_denies.contains(spec);
        let instruction_only = !read_denied
            && listed.instruction_writes.contains(spec)
            && !listed.writes.contains(spec);
        // Strip bare `**/.git` and (when it came alongside `**/.git`, as `policy-engine` resolves it)
        // `git_dir`/`git_common_dir` from blanket write denies unless also read-denied, so normal git
        // index/objects/refs writes stay allowed while explicit standalone `git_dir` denies are kept.
        if !read_denied
            && (spec == GIT_PATTERN
                || (has_blanket_git && (spec == &git_dir || spec == &git_common_dir)))
        {
            continue;
        }
        if covered_writes.contains(spec) || git_form_covered(spec, &git_dirs, &covered_writes) {
            continue;
        }
        let repeat_tmp = tmpdir_git_tmp.filter(|_| {
            !matches!(
                spec.as_str(),
                "**/.git"
                    | "**/.git/config"
                    | "**/.git/**/config"
                    | "**/.git/**/config.worktree"
                    | "**/.git/**/commondir"
                    | "**/.git/**/gitdir"
                    | "**/.git/hooks/**"
                    | "**/.git/**/hooks/**"
            )
        });
        match whole_folder(spec) {
            Some(folder) => {
                let idx = write_folders.len();
                if instruction_only {
                    inst_folders.push(idx);
                    if repeat_tmp.is_some_and(|tmp| at_or_under(folder, tmp)) {
                        again_inst_folders.push(idx);
                    }
                } else {
                    prot_folders.push(idx);
                    if read_denied || repeat_tmp.is_some_and(|tmp| at_or_under(folder, tmp)) {
                        again_prot_folders.push(idx);
                    }
                }
                write_folders.push(folder.to_string());
            }
            None => {
                let idx = write_patterns.len();
                let cache_exempt = disjoint_cache.is_some()
                    && !read_denied
                    && spec.starts_with("**/")
                    && !spec.starts_with("**/.git");
                cache_exempt_patterns.push(cache_exempt);
                if instruction_only {
                    inst_patterns.push(idx);
                    if repeat_tmp.is_some() {
                        again_inst_patterns.push(idx);
                    }
                } else {
                    prot_patterns.push(idx);
                    if read_denied || repeat_tmp.is_some() {
                        again_prot_patterns.push(idx);
                    }
                }
                write_patterns.push(glob_regex(spec));
            }
        }
    }
    let worktree_roots: Vec<String> = roots
        .iter()
        .filter(|root| {
            is_managed_worktree(root, &agent_home)
                && !read_folders.iter().any(|folder| at_or_under(root, folder))
                && !write_folders.iter().any(|folder| at_or_under(root, folder))
        })
        .cloned()
        .collect();
    let write_exceptions = exact_write_exceptions(
        &policy.write_exceptions,
        &home,
        &roots,
        &worktree_roots,
        &[
            git_dir.as_str(),
            git_common_dir.as_str(),
            hooks_dir.as_str(),
        ],
        &agent_home,
        &listed.instruction_writes,
        &listed.writes,
        &write_denies,
        &read_denies,
    )?;
    let write_except_ids = params.family("WRITE_EXCEPT", 0, &write_exceptions);
    let write_except_line =
        |n: usize| format!(r#"(allow file-write* (literal (param "WRITE_EXCEPT_{n}")))"#);
    // A read deny is kept from writes too, after every write allow, so no writable root reopens it. A path a read
    // exception names is left to the rules before: writable inside a writable root, and nowhere else.
    let mut next = read_folders.len() + read_patterns.len();
    let (mut kept_folders, mut kept_patterns) = (Vec::new(), Vec::new());
    for spec in &read_denies {
        if write_denies.contains(spec)
            || covered_writes.contains(spec)
            || git_form_covered(spec, &git_dirs, &covered_writes)
        {
            continue;
        }
        let (value, kept, found) = match whole_folder(spec) {
            Some(folder) => (
                folder.to_string(),
                &mut kept_folders,
                read_folders.iter().position(|f| f == folder),
            ),
            None => {
                let regex = glob_regex(spec);
                let found = read_patterns
                    .iter()
                    .position(|p| *p == regex)
                    .map(|i| read_folders.len() + i);
                (regex, &mut kept_patterns, found)
            }
        };
        // A read deny the fixed rules hide from reads has no READ_DENY parameter yet.
        let index = found.unwrap_or_else(|| {
            params.set(format!("READ_DENY_{next}"), value);
            next += 1;
            next - 1
        });
        kept.push(format!("READ_DENY_{index}"));
    }
    let kept_from = |clause: &str, names: &[String]| {
        names
            .iter()
            .map(|name| unless_excepted(clause, "WRITE_DENY", name, &excepts))
            .collect::<Result<Vec<_>, _>>()
    };
    let again = |clause: &str, family: &[usize], first: usize| -> Vec<String> {
        family
            .iter()
            .map(|i| clause.replace("WRITE_DENY_<n>", &format!("WRITE_DENY_{}", first + i)))
            .collect()
    };
    let again_regex = |family: &[usize]| -> Vec<String> {
        let base = write_folders.len();
        family
            .iter()
            .map(|&i| {
                let name = format!("WRITE_DENY_{}", base + i);
                if cache_exempt_patterns[i] {
                    anchor::WRITE_DENY_REGEX.replace(
                        "(regex (param \"WRITE_DENY_<n>\"))",
                        &format!(r#"(require-all (regex (param "{name}")) (require-not (subpath (param "CACHE_ROOT"))))"#),
                    )
                } else {
                    anchor::WRITE_DENY_REGEX.replace("WRITE_DENY_<n>", &name)
                }
            })
            .collect()
    };
    let mut tail_lines = again(anchor::WRITE_DENY, &again_inst_folders, 0);
    tail_lines.extend(again_regex(&again_inst_patterns));
    if !tail_lines.is_empty() {
        tail_lines.extend(write_except_ids.iter().copied().map(write_except_line));
    }
    tail_lines.extend(again(anchor::WRITE_DENY, &again_prot_folders, 0));
    tail_lines.extend(again_regex(&again_prot_patterns));
    tail_lines.extend(kept_from(anchor::WRITE_DENY, &kept_folders)?);
    tail_lines.extend(kept_from(anchor::WRITE_DENY_REGEX, &kept_patterns)?);
    draft.append_lines(anchor::WRITE_DENY, tail_lines)?;
    let _write_folder_ids = params.family("WRITE_DENY", 0, &write_folders);
    let _write_pattern_ids = params.family("WRITE_DENY", write_folders.len(), &write_patterns);
    // Precedence in Writes: instruction denies -> exact write_exceptions -> protected/operator denies.
    draft.number(
        anchor::WRITE_DENY,
        "WRITE_DENY",
        inst_folders.iter().copied(),
    )?;
    let mut main_write_lines = again_regex(&inst_patterns);
    main_write_lines.extend(write_except_ids.iter().copied().map(write_except_line));
    main_write_lines.extend(again(anchor::WRITE_DENY, &prot_folders, 0));
    main_write_lines.extend(again_regex(&prot_patterns));
    draft.replace_commented(anchor::WRITE_DENY_REGEX, main_write_lines)?;
    // Carve out strictly managed worktree roots (`<TOSHI_AGENT_HOME>/worktree/<project>/<name>`,
    // never `.trees` or sibling folders) after the TOSHI_AGENT_HOME denies, then immediately
    // re-apply all read/write/credential/git/hook denies so `<worktree>/.git`, hooks, and
    // credentials stay denied while disposable `$TMPDIR/<subdir>/.git` rules below remain intact.
    if !worktree_roots.is_empty() {
        let wt_ids = params.family("WORKTREE_ROOT", 0, &worktree_roots);
        let wt_read_ids: Vec<usize> = wt_ids
            .iter()
            .zip(&worktree_roots)
            .filter(|(_, root)| {
                !policy.strict_reads
                    || read_allows_list
                        .iter()
                        .any(|allow| at_or_under(root, allow))
            })
            .map(|(n, _)| *n)
            .collect();
        draft.number(
            anchor::WORKTREE_READ,
            "WORKTREE_ROOT",
            wt_read_ids.iter().copied(),
        )?;
        let mut wt_lines: Vec<String> = wt_ids
            .iter()
            .map(|n| {
                anchor::WORKTREE_WRITE.replace("WORKTREE_ROOT_<n>", &format!("WORKTREE_ROOT_{n}"))
            })
            .collect();
        for n in &read_folder_ids {
            wt_lines.push(
                anchor::READ_DENY_SUBPATH.replace("READ_DENY_<n>", &format!("READ_DENY_{n}")),
            );
        }
        for n in &read_pattern_ids {
            wt_lines
                .push(anchor::READ_DENY_REGEX.replace("READ_DENY_<n>", &format!("READ_DENY_{n}")));
        }
        // Constrain replayed read exceptions strictly to authorized readable worktree subpaths so
        // an exception such as `**/.env.example` never reopens sibling worktrees or strict-read dirs.
        for wt in &wt_read_ids {
            for ex in &excepts {
                wt_lines.push(format!(
                    r#"(allow file-read* (require-all (subpath (param "WORKTREE_ROOT_{wt}")) (regex (param "READ_EXCEPT_{ex}"))))"#
                ));
            }
        }
        wt_lines.extend(again(anchor::WRITE_DENY, &inst_folders, 0));
        wt_lines.extend(again_regex(&inst_patterns));
        for (&id, path) in write_except_ids.iter().zip(&write_exceptions) {
            if worktree_roots.iter().any(|wt| at_or_under(path, wt)) {
                wt_lines.push(write_except_line(id));
            }
        }
        wt_lines.extend(again(anchor::WRITE_DENY, &prot_folders, 0));
        wt_lines.extend(again_regex(&prot_patterns));
        draft.replace_commented(anchor::WORKTREE_WRITE, wt_lines)?;
    }
    // A credential path stays put: no rename or unlink of it or of a folder above it, in any writable root, save a
    // path a read exception names, such as `.env.example` under `**/.env.*`.
    let pins: Vec<String> = listed
        .pins
        .iter()
        .map(|spec| {
            whole_folder(spec).map_or_else(
                || glob_regex(spec),
                |folder| format!("^{}(/|$)", regex_literal(folder)),
            )
        })
        .collect();
    let pinned = params
        .family("CRED_PIN", 0, &pins)
        .into_iter()
        .map(|n| {
            unless_excepted(
                anchor::CRED_PIN,
                "CRED_PIN",
                &format!("CRED_PIN_{n}"),
                &excepts,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    draft.append_lines(anchor::CRED_PIN, pinned)?;
    let targets: Vec<&str> = read_denies
        .iter()
        .chain(&write_denies)
        .filter_map(|spec| whole_folder(spec))
        .chain([
            git_dir.as_str(),
            git_common_dir.as_str(),
            hooks_dir.as_str(),
            agent_home.as_str(),
            home.as_str(),
        ])
        .collect();
    let guards: Vec<String> = rename_guards(&roots, &targets).into_iter().collect();
    // A later rule wins, so the guards go after every write allow, wherever the template puts one.
    draft.number_last(
        anchor::RENAME_GUARD,
        "RENAME_GUARD",
        params.family("RENAME_GUARD", 0, &guards),
    )?;

    // Network.
    let ports = match policy.network_mode.as_str() {
        "full" => {
            for clause in anchor::FULL {
                draft.expect(clause)?;
            }
            true
        }
        "proxied" => {
            for clause in anchor::FULL {
                draft.disable(clause)?;
            }
            draft.enable(anchor::PROXIED)?;
            params.set("PROXY_PORT", proxy_port(&policy.env)?.to_string());
            if policy.allow_bind {
                draft.enable(anchor::BIND)?;
            }
            policy.allow_bind
        }
        "none" => {
            for clause in anchor::FULL {
                draft.disable(clause)?;
            }
            false
        }
        other => {
            return Err(SandboxError::invalid_argument(
                "policy.network_mode",
                format!("{other:?} isn't a network mode: none, proxied or full"),
            ));
        }
    };
    if ports {
        let ports = policy
            .allow_ports
            .iter()
            .map(|&port| match port {
                1..=65535 => Ok(port.to_string()),
                _ => Err(SandboxError::invalid_argument(
                    "policy.allow_ports",
                    format!("{port} isn't a port"),
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        draft.number(
            anchor::ALLOW_PORT,
            "ALLOW_PORT",
            params.family("ALLOW_PORT", 0, &ports),
        )?;
    }
    if let Some(sock) = &host.ssh_agent_sock {
        draft.enable(anchor::SSH_AGENT)?;
        params.set("SSH_AGENT_SOCK", host_path("ssh_agent_sock", sock)?);
    }
    let session_tty = host
        .session_tty
        .as_deref()
        .or_else(|| policy.env.get("SESSION_TTY").map(String::as_str));
    if let Some(tty) = session_tty {
        let valid = validate_session_tty(tty)?;
        draft.enable(anchor::SESSION_TTY_RW)?;
        draft.enable(anchor::SESSION_TTY_IOCTL)?;
        params.set("SESSION_TTY", valid);
    }

    let log_tag = sbpl_text(&format!("toshi-agent {}", policy.policy_id));
    let profile = draft.finish(|name| {
        let text = match name {
            "LOG_TAG" => return Some(log_tag.clone()),
            "MSG_DEFAULT_DENIED" => MSG_DEFAULT_DENIED,
            "MSG_READ_DENIED" => MSG_READ_DENIED,
            "MSG_WRITE_DENIED" => MSG_WRITE_DENIED,
            "MSG_PROTECTED" => MSG_PROTECTED,
            _ => return None,
        };
        Some(sbpl_text(text))
    })?;
    if let Some(name) = named_params(&profile)
        .into_iter()
        .find(|name| !params.has(name))
    {
        return Err(drift(format!(
            "names the parameter {name}, which the renderer gives no value"
        )));
    }
    Ok(Rendered {
        profile,
        params: params.0,
    })
}

/// The paths whose rename or unlink would move a target out from under its rule, sorted: for each writable root
/// W and each target P strictly under it, each folder A with W ⊂ A ⊆ P's parent, and P itself. P stands in for
/// the target of a link: the policy sends a deny as written and as resolved without saying which is which, and
/// the renderer can't look, so every target gets its own guard. None is at or above a root, since a guard there
/// would refuse renaming the whole root.
fn rename_guards(roots: &[String], targets: &[&str]) -> BTreeSet<String> {
    let mut guards = BTreeSet::new();
    for target in targets {
        let mut path = target.trim_end_matches('/');
        while roots.iter().any(|root| is_under(path, root)) {
            if !roots.iter().any(|root| at_or_under(root, path)) {
                guards.insert(path.to_string());
            }
            path = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        }
    }
    guards
}

/// One copy of `clause`, a deny whose filter names `<family>_<n>`, its filter naming `name`. With `excepts`, the
/// filter is narrowed by a `require-not` per `READ_EXCEPT_<j>`, so a path a read exception names is left to the
/// rules before it rather than opened: no write allow is ever added for one.
fn unless_excepted(
    clause: &str,
    family: &str,
    name: &str,
    excepts: &[usize],
) -> Result<String, SandboxError> {
    let marker = format!("{family}_<n>");
    let param = format!("(param \"{marker}\"))");
    let found = clause
        .find(&param)
        .and_then(|at| Some((clause[..at].rfind('(')?, at + param.len())));
    let Some((start, end)) = found else {
        return Err(drift(format!(
            "clause {clause} has no filter on (param \"{marker}\")"
        )));
    };
    let filter = clause[start..end].replace(&marker, name);
    let filter = if excepts.is_empty() {
        filter
    } else {
        let nots: String = excepts
            .iter()
            .map(|j| format!(" (require-not (regex (param \"READ_EXCEPT_{j}\")))"))
            .collect();
        format!("(require-all {filter}{nots})")
    };
    Ok(format!("{}{filter}{}", &clause[..start], &clause[end..]))
}

/// Whether `path` is `folder` or inside it.
fn at_or_under(path: &str, folder: &str) -> bool {
    path.trim_end_matches('/') == folder.trim_end_matches('/') || is_under(path, folder)
}

fn overlaps(a: &str, b: &str) -> bool {
    at_or_under(a, b) || at_or_under(b, a)
}

/// Whether `path` is strictly inside `root`.
fn is_under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('/');
    path.strip_prefix(root)
        .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
}

/// Whether `path` is strictly a managed worktree path `<agent_home>/worktree/<project>/<name>`
/// (depth >= 3 under `agent_home`, first segment `"worktree"`, second segment != `".trees"`,
/// and no empty/`.`/`..` segments).
fn is_managed_worktree(path: &str, agent_home: &str) -> bool {
    let home = agent_home.trim_end_matches('/');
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

/// Whether `spec`, a write deny the policy resolved from a `**/.git…` pattern for one of `git_dirs`, is held by
/// the fixed rule written for every `.git` folder. A git dir named `.git` is matched by the pattern itself; one
/// inside a `.git` folder, as a worktree's or a submodule's is, by the pattern's `**/.git/**/<rest>` form.
fn git_form_covered(spec: &str, git_dirs: &[&str], covered: &BTreeSet<String>) -> bool {
    git_dirs.iter().any(|dir| {
        let Some(rest) = spec
            .strip_prefix(dir)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        else {
            return false;
        };
        if dir.ends_with("/.git") {
            return covered.contains(&format!("**/.git{rest}"));
        }
        let Some(rest) = rest.strip_prefix('/').filter(|_| dir.contains("/.git/")) else {
            return false;
        };
        covered.contains(&format!(
            "**/.git/**/{}",
            rest.strip_prefix("**/").unwrap_or(rest)
        ))
    })
}

/// Whether `dir` is, or holds, a temp folder that every program, or every program of this user, writes:
/// `/tmp`, `/var/tmp` or the per-user `/var/folders/<a>/<b>/<T or C>`, each also under `/private`. A session's own
/// TMPDIR lies below one of them.
fn shared_temp(dir: &str) -> bool {
    let dir = match dir.strip_prefix("/private") {
        Some("") => "/",
        Some(rest) if rest.starts_with('/') => rest,
        _ => dir,
    };
    ["/tmp", "/var/tmp", "/var/folders"]
        .iter()
        .any(|shared| at_or_under(shared, dir))
        || dir
            .strip_prefix("/var/folders/")
            .is_some_and(|rest| rest.split('/').count() <= 3)
}

/// Adds each of `more` to `into` that isn't there already, so a rule the policy and the deny lists both name
/// renders once.
fn merge(into: &mut Vec<String>, more: Vec<String>) {
    for spec in more {
        if !into.contains(&spec) {
            into.push(spec);
        }
    }
}

/// Each of `specs` as a rule compares it.
fn specs(field: &str, specs: &[String], home: &str) -> Result<Vec<String>, SandboxError> {
    specs
        .iter()
        .map(|spec| path_spec(field, spec, home))
        .collect()
}

/// The loopback hosts `HTTP_PROXY` may name.
const PROXY_HOSTS: &[&str] = &["127.0.0.1", "localhost", "[::1]"];

/// The loopback port `HTTP_PROXY` names, for `proxied`.
fn proxy_port<S: BuildHasher>(env: &HashMap<String, String, S>) -> Result<u16, SandboxError> {
    let bad = |why: &str| SandboxError::invalid_argument("policy.env", format!("HTTP_PROXY {why}"));
    let url = env
        .get("HTTP_PROXY")
        .ok_or_else(|| bad("is unset, and proxied networking needs the proxy's port"))?;
    policy::proxy_port(url, PROXY_HOSTS, "isn't on this machine's loopback address")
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

/// Validates a macOS slave PTY path (`SESSION_TTY`): must strictly match `^/dev/ttys[0-9]+$` with
/// no injection characters, extra path segments, whitespace, or control bytes.
fn validate_session_tty(value: &str) -> Result<String, SandboxError> {
    let valid = value
        .strip_prefix("/dev/ttys")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    if !valid {
        return Err(SandboxError::invalid_argument(
            "session_tty",
            format!("{value:?} must match ^/dev/ttys[0-9]+$"),
        ));
    }
    Ok(value.to_string())
}

/// A folder the policy names whole: a path, or one ending in `/**`.
fn folder_of(field: &str, spec: &str, home: &str) -> Result<String, SandboxError> {
    let spec = path_spec(field, spec, home)?;
    whole_folder(&spec).map(str::to_string).ok_or_else(|| {
        SandboxError::invalid_argument(field, format!("{spec}: a folder here, not a pattern"))
    })
}

/// Validate `policy.write_exceptions` as exact clean absolute paths (rejecting globs and `/`), keeping only
/// those inside `roots`, matching `instruction_writes` (when present), and never covered by `protected_writes`,
/// operator `write_denies`, `read_denies`, git metadata, or non-worktree `agent_home`.
#[allow(clippy::too_many_arguments)]
fn exact_write_exceptions(
    raw: &[String],
    home: &str,
    roots: &[String],
    worktree_roots: &[String],
    git_paths: &[&str],
    agent_home: &str,
    instruction_writes: &[String],
    protected_writes: &[String],
    all_write_denies: &[String],
    read_denies: &[String],
) -> Result<Vec<String>, SandboxError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let root = Path::new(roots.first().map_or("/", String::as_str));
    let home_path = Some(Path::new(home));
    let instructions = (!instruction_writes.is_empty())
        .then(|| MatchDenies::new(instruction_writes, root, MatchMode::Exact, home_path));
    let mut blocked_patterns = protected_writes.to_vec();
    blocked_patterns.extend(read_denies.iter().cloned());
    for spec in all_write_denies {
        if !instruction_writes.contains(spec) && !blocked_patterns.contains(spec) {
            blocked_patterns.push(spec.clone());
        }
    }
    let blocked = MatchDenies::new(&blocked_patterns, root, MatchMode::Apfs, home_path);
    let mut out = Vec::new();
    for spec in raw {
        if spec.contains(['*', '?', '[', '{']) || spec.starts_with("**/") {
            return Err(SandboxError::invalid_argument(
                "policy.write_exceptions",
                format!("{spec:?}: an exact path here, not a pattern"),
            ));
        }
        let path = path_spec("policy.write_exceptions", spec, home)?;
        if path == "/" {
            return Err(SandboxError::invalid_argument(
                "policy.write_exceptions",
                format!("{spec:?}: an exact path here, not root"),
            ));
        }
        if !roots.iter().any(|r| at_or_under(&path, r))
            || git_paths.iter().any(|dir| at_or_under(&path, dir))
            || (at_or_under(&path, agent_home)
                && !worktree_roots.iter().any(|wt| at_or_under(&path, wt)))
        {
            continue;
        }
        let form = Form::of(root, Path::new(&path));
        if instructions.as_ref().is_some_and(|ins| !ins.matches(&form)) || blocked.matches(&form) {
            continue;
        }
        if !out.contains(&path) {
            out.push(path);
        }
    }
    Ok(out)
}

/// A path spec as a rule compares it: absolute, or a pattern that starts with `**/`. A spec that starts with `~/`,
/// or is `~`, is under `home`, as the deny lists write their paths there.
fn path_spec(field: &str, spec: &str, home: &str) -> Result<String, SandboxError> {
    let checked = match spec.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            policy::absolute(&format!("{}{rest}", home.trim_end_matches('/')))
        }
        _ => policy::path_spec(spec),
    };
    checked.map_err(|why| SandboxError::invalid_argument(field, format!("{spec:?} {why}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(url: &str) -> HashMap<String, String> {
        HashMap::from([("HTTP_PROXY".to_string(), url.to_string())])
    }

    #[test]
    fn the_proxy_may_name_any_loopback_host_including_ipv6() {
        for url in [
            "http://127.0.0.1:3128",
            "localhost:3128/",
            "http://[::1]:3128/",
        ] {
            assert_eq!(proxy_port(&proxy(url)).ok(), Some(3128), "{url}");
        }
        assert!(proxy_port(&proxy("http://10.0.0.2:3128")).is_err());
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
}
