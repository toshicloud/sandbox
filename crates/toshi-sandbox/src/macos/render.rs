//! A session's profile and its `sandbox-exec` argv, rendered from a [`Template`] and the policy.
//!
//! Every path is a parameter, `-D NAME=value`, never text in the profile: two policies that differ only in
//! their paths render the same profile. Only the messages and the log tag are written into the text, escaped.

mod cache_root;
mod session_tmp;

use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::path::Path;

use crate::policy::{self, Denies as MatchDenies, Form, MatchMode};
use crate::{PolicyMode, SandboxError, SandboxPolicy};

use crate::macos::denies;
use crate::macos::escape::{glob_regex, regex_literal, sbpl_text, whole_folder};
use crate::macos::host::HostPaths;
use crate::macos::template::{Anchors, Denies, Template, anchor, drift, named_params};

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

/// A profile for `policy` on a host whose resolved paths are `host`, in host mode with `template`'s own deny
/// lists. A policy whose preset is `none` is refused.
pub fn render(
    template: &Template,
    policy: &SandboxPolicy,
    host: &HostPaths,
) -> Result<Rendered, SandboxError> {
    crate::resolve_preset(policy, true)?;
    render_profile(template, policy, host, true)
}

/// A profile for `policy` from `template`'s text in `mode`, whatever deny lists `template` carries: `Host`'s rules
/// replace them, and `PolicyOnly` has none.
pub fn render_with_policy(
    template: &Template,
    policy: &SandboxPolicy,
    host: &HostPaths,
    mode: PolicyMode<'_>,
) -> Result<Rendered, SandboxError> {
    crate::resolve_preset(policy, matches!(mode, PolicyMode::Host(_)))?;
    match mode {
        PolicyMode::PolicyOnly => render_profile(template, policy, host, false),
        PolicyMode::Host(rules) => {
            let template = denies::with_rules(template, rules)
                .map_err(|why| SandboxError::invalid_argument("rules", why))?;
            render_profile(&template, policy, host, true)
        }
    }
}

/// The folders only a host profile's rules name, each resolved.
struct HostDirs {
    git_dir: String,
    git_common_dir: String,
    hooks_dir: String,
    agent_home: String,
}

impl HostDirs {
    fn of(host: &HostPaths) -> Result<HostDirs, SandboxError> {
        Ok(HostDirs {
            git_dir: host_path("git_dir", &host.git_dir)?,
            git_common_dir: host_path("git_common_dir", &host.git_common_dir)?,
            hooks_dir: host_path("hooks_dir", &host.hooks_dir)?,
            agent_home: host_path("agent_home", &host.agent_home)?,
        })
    }

    fn all(&self) -> [&str; 4] {
        [
            &self.git_dir,
            &self.git_common_dir,
            &self.hooks_dir,
            &self.agent_home,
        ]
    }

    fn is_git_dir(&self, spec: &str) -> bool {
        spec == self.git_dir || spec == self.git_common_dir
    }
}

fn render_profile(
    template: &Template,
    policy: &SandboxPolicy,
    host: &HostPaths,
    host_mode: bool,
) -> Result<Rendered, SandboxError> {
    let mut draft = template.draft();
    let mut params = Params::default();
    let home = env_path(&policy.env, "HOME")?;
    params.set("HOME", home.clone());
    let mut listed = Denies::default();
    let (mut covered_reads, mut covered_writes) = (BTreeSet::new(), BTreeSet::new());
    // `Some` in a host profile alone: everything the host's own protections need hangs off it.
    let dirs = if host_mode {
        let dirs = HostDirs::of(host)?;
        params.set("GIT_DIR", dirs.git_dir.clone());
        params.set("GIT_COMMON_DIR", dirs.git_common_dir.clone());
        params.set("HOOKS_DIR", dirs.hooks_dir.clone());
        params.set("TOSHI_AGENT_HOME", dirs.agent_home.clone());
        let anchors = Anchors {
            home: &home,
            git_dir: &dirs.git_dir,
            git_common_dir: &dirs.git_common_dir,
            hooks_dir: &dirs.hooks_dir,
            agent_home: &dirs.agent_home,
        };
        covered_reads = template.covered_reads(&anchors);
        covered_writes = template.covered_writes(&anchors);
        listed = template.listed(&anchors);
        Some(dirs)
    } else {
        // A template without one of these is refused: its fixed rules may hold other host paths the renderer
        // doesn't know, which a policy-only profile must not carry.
        for clause in anchor::HOST_BLOCK {
            draft.disable(clause)?;
        }
        if !policy.write_exceptions.is_empty() {
            return Err(SandboxError::invalid_argument(
                "policy.write_exceptions",
                "a policy-only profile has no instruction paths to make an exception to",
            ));
        }
        None
    };
    // The operator's own denies. No exception, carve-out or omission meant for the host's lists applies to one, also
    // when the policy's other lists or the host's name the same path.
    let (mut op_reads, mut op_writes) = (Vec::new(), Vec::new());
    merge(
        &mut op_reads,
        specs(
            "policy.operator_read_denies",
            &policy.operator_read_denies,
            &home,
        )?,
    );
    merge(
        &mut op_writes,
        specs(
            "policy.operator_write_denies",
            &policy.operator_write_denies,
            &home,
        )?,
    );
    let policy_writes = specs("policy.write_denies", &policy.write_denies, &home)?;
    let has_blanket_git = policy_writes.iter().any(|spec| spec == GIT_PATTERN);
    if let Some(dirs) = &dirs
        && op_writes
            .iter()
            .any(|spec| spec.strip_suffix("/**").unwrap_or(spec) == GIT_PATTERN)
    {
        // The git folders `**/.git` was resolved to are the operator's too.
        let resolved = policy_writes.iter().filter(|spec| dirs.is_git_dir(spec));
        let resolved = resolved.cloned().collect();
        merge(&mut op_writes, resolved);
    }
    let (mut other_reads, mut write_denies) = (Vec::new(), Vec::new());
    merge(
        &mut other_reads,
        specs("policy.read_denies", &policy.read_denies, &home)?,
    );
    merge(&mut other_reads, listed.reads.clone());
    other_reads.retain(|spec| !op_reads.contains(spec));
    let read_denies = [other_reads.as_slice(), op_reads.as_slice()].concat();
    merge(&mut write_denies, policy_writes);
    merge(&mut write_denies, listed.writes.clone());
    merge(&mut write_denies, listed.instruction_writes.clone());
    merge(&mut write_denies, op_writes.clone());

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
    for spec in &other_reads {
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
    // The operator's read denies come after every exception, so none reopens one.
    let op_read_base = read_folders.len() + read_patterns.len();
    let op_read_values: Vec<String> = op_reads
        .iter()
        .map(|spec| whole_folder(spec).map_or_else(|| subtree_regex(spec), str::to_string))
        .collect();
    let op_read_ids = params.family("READ_DENY", op_read_base, &op_read_values);
    let op_read_lines: Vec<String> = op_reads
        .iter()
        .zip(&op_read_ids)
        .map(|(spec, n)| {
            let clause = match whole_folder(spec) {
                Some(_) => anchor::READ_DENY_SUBPATH,
                None => anchor::READ_DENY_REGEX,
            };
            clause.replace("READ_DENY_<n>", &format!("READ_DENY_{n}"))
        })
        .collect();
    let mut except_lines: Vec<String> = excepts
        .iter()
        .map(|n| anchor::READ_EXCEPT.replace("READ_EXCEPT_<n>", &format!("READ_EXCEPT_{n}")))
        .collect();
    except_lines.extend(op_read_lines.iter().cloned());
    draft.replace_commented(anchor::READ_EXCEPT, except_lines)?;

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
        if dirs.is_some() {
            draft.enable(anchor::TMPDIR_GIT_FILE)?;
        }
        params.set("TMPDIR_REGEX", format!("^{}(/|$)", regex_literal(&tmp)));
        Some(tmp)
    } else {
        None
    };
    let cache = if policy.cache_root.is_empty() {
        None
    } else {
        let cache = folder_of("policy.cache_root", &policy.cache_root, &home)?;
        if dirs.is_some() {
            draft.enable(anchor::CACHE_GIT_FILE)?;
            params.set("CACHE_ROOT", cache.clone());
        }
        Some(cache)
    };
    let session_tmp_parent =
        session_tmp::parent(&policy.session_tmp_parent, tmp.as_deref(), &home, &backend)?;
    let disjoint_cache = dirs.as_ref().and_then(|dirs| {
        cache_root::disjoint_cache_root(
            cache.as_deref(),
            &cache_root::CacheDisjointInputs {
                home: &home,
                backend: &backend,
                roots: &roots,
                tmp: tmp.as_deref(),
                protected: &dirs.all(),
                read_denies: &read_denies,
                write_denies: &write_denies,
            },
        )
    });
    // The later .git allow must never reopen a workspace or a protected tree in either direction.
    let mut tmpdir_git_tmp: Option<&str> = None;
    if let (Some(dirs), Some(tmp)) = (&dirs, tmp.as_deref()) {
        let mut protected = roots.iter().chain(cache.iter()).chain([
            &dirs.agent_home,
            &dirs.git_dir,
            &dirs.git_common_dir,
            &dirs.hooks_dir,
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
    let git_dirs = dirs.as_ref().map_or(Vec::new(), |dirs| {
        vec![dirs.git_dir.as_str(), dirs.git_common_dir.as_str()]
    });
    let (mut write_folders, mut write_patterns) = (Vec::new(), Vec::new());
    let mut cache_exempt_patterns: Vec<bool> = Vec::new();
    let (mut inst_folders, mut prot_folders) = (Vec::new(), Vec::new());
    let (mut inst_patterns, mut prot_patterns) = (Vec::new(), Vec::new());
    // Repeat read-backed denies and any other write deny the disposable .git allow could reopen.
    // Only built-in git metadata is writable; TMPDIR_GIT_HOOKS_DENY already restores both hook rules.
    let (mut again_inst_folders, mut again_prot_folders) = (Vec::new(), Vec::new());
    let (mut again_inst_patterns, mut again_prot_patterns) = (Vec::new(), Vec::new());
    for spec in &write_denies {
        let operator = op_writes.contains(spec);
        let read_denied = read_denies.contains(spec);
        let instruction_only = !operator
            && !read_denied
            && listed.instruction_writes.contains(spec)
            && !listed.writes.contains(spec);
        // Strip bare `**/.git` and (when it came alongside `**/.git`, as `policy-engine` resolves it)
        // `git_dir`/`git_common_dir` from blanket write denies unless also read-denied, so normal git
        // index/objects/refs writes stay allowed while explicit standalone `git_dir` denies are kept.
        let stripped = dirs
            .as_ref()
            .is_some_and(|dirs| spec == GIT_PATTERN || (has_blanket_git && dirs.is_git_dir(spec)));
        if !operator
            && ((stripped && !read_denied)
                || covered_writes.contains(spec)
                || git_form_covered(spec, &git_dirs, &covered_writes))
        {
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
                    if operator
                        || read_denied
                        || repeat_tmp.is_some_and(|tmp| at_or_under(folder, tmp))
                    {
                        again_prot_folders.push(idx);
                    }
                }
                write_folders.push(folder.to_string());
            }
            None => {
                let idx = write_patterns.len();
                let cache_exempt = !operator
                    && disjoint_cache.is_some()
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
                    if operator || read_denied || repeat_tmp.is_some() {
                        again_prot_patterns.push(idx);
                    }
                }
                write_patterns.push(if operator {
                    subtree_regex(spec)
                } else {
                    glob_regex(spec)
                });
            }
        }
    }
    // An operator deny on the data folder, or on a worktree in it, leaves the worktree hidden with the rest.
    let op_denies = [op_reads.as_slice(), op_writes.as_slice()].concat();
    let worktree_roots: Vec<String> = match &dirs {
        Some(dirs) if !covers_apfs(&op_denies, &dirs.agent_home, &home) => roots
            .iter()
            .filter(|root| {
                is_managed_worktree(root, &dirs.agent_home)
                    && !read_folders.iter().any(|folder| at_or_under(root, folder))
                    && !write_folders.iter().any(|folder| at_or_under(root, folder))
                    && !covers_apfs(&op_denies, root, &home)
            })
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    let write_exceptions = match &dirs {
        Some(dirs) => exact_write_exceptions(
            &policy.write_exceptions,
            &home,
            &roots,
            &worktree_roots,
            &[&dirs.git_dir, &dirs.git_common_dir, &dirs.hooks_dir],
            &dirs.agent_home,
            &listed.instruction_writes,
            &listed.writes,
            &op_writes,
            &write_denies,
            &read_denies,
        )?,
        None => Vec::new(),
    };
    let write_except_ids = params.family("WRITE_EXCEPT", 0, &write_exceptions);
    let write_except_line =
        |n: usize| format!(r#"(allow file-write* (literal (param "WRITE_EXCEPT_{n}")))"#);
    // A read deny is kept from writes too, after every write allow, so no writable root reopens it. A path a read
    // exception names is left to the rules before: writable inside a writable root, and nowhere else.
    let mut next = op_read_base + op_reads.len();
    let (mut kept_folders, mut kept_patterns) = (Vec::new(), Vec::new());
    for spec in &other_reads {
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
    for (spec, n) in op_reads.iter().zip(&op_read_ids) {
        let clause = match whole_folder(spec) {
            Some(_) => anchor::WRITE_DENY,
            None => anchor::WRITE_DENY_REGEX,
        };
        tail_lines.push(unless_excepted(
            clause,
            "WRITE_DENY",
            &format!("READ_DENY_{n}"),
            &[],
        )?);
    }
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
    // Each is scoped to the worktree: outside it the rules above stand, with their own exceptions,
    // which an unscoped deny here would take back.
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
        let mut read_lines = Vec::new();
        for n in &read_folder_ids {
            read_lines.push(
                anchor::READ_DENY_SUBPATH.replace("READ_DENY_<n>", &format!("READ_DENY_{n}")),
            );
        }
        for n in &read_pattern_ids {
            read_lines
                .push(anchor::READ_DENY_REGEX.replace("READ_DENY_<n>", &format!("READ_DENY_{n}")));
        }
        wt_lines.extend(in_worktrees(&wt_read_ids, &read_lines)?);
        // Constrain replayed read exceptions strictly to authorized readable worktree subpaths so
        // an exception such as `**/.env.example` never reopens sibling worktrees or strict-read dirs.
        for wt in &wt_read_ids {
            for ex in &excepts {
                wt_lines.push(format!(
                    r#"(allow file-read* (require-all (subpath (param "WORKTREE_ROOT_{wt}")) (regex (param "READ_EXCEPT_{ex}"))))"#
                ));
            }
        }
        wt_lines.extend(in_worktrees(&wt_read_ids, &op_read_lines)?);
        let mut inst_lines = again(anchor::WRITE_DENY, &inst_folders, 0);
        inst_lines.extend(again_regex(&inst_patterns));
        wt_lines.extend(in_worktrees(&wt_ids, &inst_lines)?);
        for (&id, path) in write_except_ids.iter().zip(&write_exceptions) {
            if worktree_roots.iter().any(|wt| at_or_under(path, wt)) {
                wt_lines.push(write_except_line(id));
            }
        }
        let mut prot_lines = again(anchor::WRITE_DENY, &prot_folders, 0);
        prot_lines.extend(again_regex(&prot_patterns));
        wt_lines.extend(in_worktrees(&wt_ids, &prot_lines)?);
        draft.replace_commented(anchor::WORKTREE_WRITE, wt_lines)?;
    }
    // A path hidden from reads stays put: no rename or unlink of it or of a folder above it, in any writable root,
    // save a path a read exception names, such as `.env.example` under `**/.env.*`. The operator's have no such save.
    let pin = |spec: &str, pattern: fn(&str) -> String| {
        whole_folder(spec).map_or_else(
            || pattern(spec),
            |folder| format!("^{}(/|$)", regex_literal(folder.trim_end_matches('/'))),
        )
    };
    // The data folder's fixed rules hold it already, and leave a managed worktree inside it to its own rules.
    let fixed = |spec: &String| {
        covered_reads.contains(spec)
            && dirs
                .as_ref()
                .is_some_and(|dirs| whole_folder(spec) == Some(&dirs.agent_home))
    };
    let mut pins = Vec::new();
    let pinned_reads = other_reads.iter().filter(|spec| !fixed(spec));
    merge(
        &mut pins,
        listed
            .pins
            .iter()
            .chain(pinned_reads)
            .filter(|spec| !op_reads.contains(spec))
            .map(|spec| pin(spec, glob_regex))
            .collect(),
    );
    let op_pins: Vec<String> = op_reads
        .iter()
        .map(|spec| pin(spec, subtree_regex))
        .collect();
    let pin_ids = params.family("CRED_PIN", 0, &pins);
    let op_pin_ids = params.family("CRED_PIN", pins.len(), &op_pins);
    let pin_lines = |ids: Vec<usize>, excepts: &[usize]| {
        ids.into_iter()
            .map(|n| {
                unless_excepted(
                    anchor::CRED_PIN,
                    "CRED_PIN",
                    &format!("CRED_PIN_{n}"),
                    excepts,
                )
            })
            .collect::<Result<Vec<_>, _>>()
    };
    draft.append_lines(anchor::CRED_PIN, pin_lines(pin_ids, &excepts)?)?;
    draft.append_lines(anchor::CRED_PIN, pin_lines(op_pin_ids, &[])?)?;
    if let Some(parent) = &session_tmp_parent {
        params.set("SESSION_TMP_PARENT", parent.clone());
        for clause in anchor::SESSION_TMP_PARENT {
            draft.append_lines(clause, [clause.to_string()])?;
        }
    }
    let mut targets: Vec<&str> = read_denies
        .iter()
        .chain(&write_denies)
        .filter_map(|spec| literal_folder(spec))
        .collect();
    if let Some(dirs) = &dirs {
        targets.extend(dirs.all());
    }
    if dirs.is_some() || policy.strict_reads {
        targets.push(&home);
    }
    let mut guards = rename_guards(&roots, &targets);
    if let Some(parent) = &session_tmp_parent {
        guards.extend(session_tmp::rename_guards(&roots, parent));
    }
    let guards: Vec<String> = guards.into_iter().collect();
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

/// The folder a rename of which would move what `spec` denies: the one it names whole, or for a rooted pattern the
/// last folder before its first `*` or `?`. A pattern that starts with `**/` holds wherever a folder goes.
fn literal_folder(spec: &str) -> Option<&str> {
    whole_folder(spec).or_else(|| {
        let literal = &spec[..spec.find(['*', '?'])?];
        let (folder, _) = literal.rsplit_once('/')?;
        (!folder.is_empty()).then_some(folder)
    })
}

/// An operator pattern's regex: what it names and everything under it, as a whole folder's subpath rule covers.
fn subtree_regex(spec: &str) -> String {
    glob_regex(&format!("{}/**", spec.strip_suffix("/**").unwrap_or(spec)))
}

/// Whether one of `specs` covers `path` as APFS compares names, through its `/private` and data volume aliases too.
fn covers_apfs(specs: &[String], path: &str, home: &str) -> bool {
    let root = Path::new("/");
    MatchDenies::new(specs, root, MatchMode::Apfs, Some(Path::new(home)))
        .matches(&Form::of(root, Path::new(path)))
        || specs
            .iter()
            .filter_map(|spec| whole_folder(spec))
            .any(|folder| cache_root::at_or_under_apfs(path, folder))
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

/// Each of `lines`, a rule with one filter, once per worktree of `ids`, holding only inside that worktree. A filter
/// that is a `require-all` already takes the worktree as one more part.
fn in_worktrees(ids: &[usize], lines: &[String]) -> Result<Vec<String>, SandboxError> {
    let mut out = Vec::with_capacity(ids.len() * lines.len());
    for n in ids {
        for line in lines {
            let (start, end) = filter_span(line)
                .ok_or_else(|| drift(format!("clause {line} has no filter to narrow")))?;
            let filter = &line[start..end];
            let parts = filter
                .strip_prefix("(require-all ")
                .and_then(|rest| rest.strip_suffix(')'))
                .unwrap_or(filter);
            out.push(format!(
                r#"{}(require-all (subpath (param "WORKTREE_ROOT_{n}")) {parts}){}"#,
                &line[..start],
                &line[end..]
            ));
        }
    }
    Ok(out)
}

/// Where the first expression inside `rule`'s own starts and ends: its filter. The renderer's clauses hold no
/// parenthesis in a string.
fn filter_span(rule: &str) -> Option<(usize, usize)> {
    let start = rule.find(" (")? + 1;
    let mut depth = 0usize;
    for (at, c) in rule[start..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some((start, start + at + 1));
        }
    }
    None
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
/// those inside `roots`, matching `instruction_writes`, and never covered by `protected_writes`, `operator_writes`,
/// other `write_denies`, `read_denies`, git metadata, or non-worktree `agent_home`. Without `instruction_writes`
/// nothing shows that a path is an instruction file, so any exception is refused.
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
    operator_writes: &[String],
    all_write_denies: &[String],
    read_denies: &[String],
) -> Result<Vec<String>, SandboxError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if instruction_writes.is_empty() {
        return Err(SandboxError::invalid_argument(
            "policy.write_exceptions",
            "the host rules name no instruction paths, so no exception can be checked against them",
        ));
    }
    let root = Path::new(roots.first().map_or("/", String::as_str));
    let home_path = Some(Path::new(home));
    let instructions = MatchDenies::new(instruction_writes, root, MatchMode::Exact, home_path);
    let mut blocked_patterns = protected_writes.to_vec();
    // Whatever else names it: an operator's own `**/AGENTS.md` is no instruction path an exception reopens.
    blocked_patterns.extend(operator_writes.iter().cloned());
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
        if !instructions.matches(&form) || blocked.matches(&form) {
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
