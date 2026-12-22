//! Spawn-time validation of `Plan::write_exceptions` for bubblewrap.
//!
//! Resolves each exact granted instruction path against disk at spawn time, failing closed on any symlink at
//! the granted name or any ancestor below its writable root, any changed canonical target, any non-file entry,
//! any path resolving outside `roots` or that no instruction rule names, or any path inside `git`, `hidden`,
//! `protected_paths`, `credential_paths`, a read deny, an operator's deny, or a non-instruction `plan.frozen` one.

use std::fs;
use std::path::{Path, PathBuf};

use crate::policy::{Denies, Form, MatchMode};

use super::{Covered, below, below_any, covered, in_roots, push, real};
use crate::linux::glob::{covers, is_glob};
use crate::linux::plan::{Plan, at_or_under, overlaps, shared_temp};

/// Resolve the sandbox-private cache root at spawn time and recheck disjointness against `HOME`, every other
/// root, `git`, `agent_home`, and outside `frozen`/`hidden` rules (rejecting any symlink at `cache_root` or
/// redirecting components so an alias to `$HOME` or another folder can never inherit the cache exemption).
pub(super) fn resolve_cache_root(plan: &Plan, roots: &[String], git: &[String]) -> Option<String> {
    let cache = plan.cache_root.as_ref().filter(|_| plan.host_mode)?;
    let meta = fs::symlink_metadata(cache).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let resolved = real(cache)?;
    if resolved == "/"
        || shared_temp(&resolved)
        || !Path::new(&resolved).is_dir()
        || !roots.contains(&resolved)
        || Path::new(&resolved).join(".git").exists()
    {
        return None;
    }
    let home = if !plan.home.is_empty() {
        Some(plan.home.clone())
    } else {
        std::env::var("HOME").ok().filter(|h| !h.is_empty())
    };
    if let Some(home) = home.as_deref() {
        let home_real = real(home);
        if resolved == home
            || at_or_under(home, &resolved)
            || home_real
                .as_deref()
                .is_some_and(|hr| resolved == hr || at_or_under(hr, &resolved))
        {
            return None;
        }
        if let Some(rel) = cache
            .strip_prefix(home.trim_end_matches('/'))
            .and_then(|rest| rest.strip_prefix('/'))
        {
            let hr = home_real.as_deref()?;
            if has_symlink_component(Path::new(hr), rel)
                || resolved != format!("{}/{rel}", hr.trim_end_matches('/'))
            {
                return None;
            }
        } else if resolved != *cache {
            return None;
        }
    } else if resolved != *cache {
        return None;
    }
    let overlaps_real = |path: &str| {
        let base = path.strip_suffix("/**").unwrap_or(path);
        overlaps(&resolved, base) || real(base).is_some_and(|other| overlaps(&resolved, &other))
    };
    if overlaps_real(&plan.backend)
        || plan
            .roots
            .iter()
            .filter(|root| *root != cache)
            .chain(plan.tmpdir.iter())
            .chain(&plan.git)
            .chain([&plan.agent_home])
            .filter(|path| !path.is_empty())
            .any(|path| overlaps_real(path))
        || roots
            .iter()
            .any(|root| root != &resolved && overlaps(&resolved, root))
        // A checkout discovered below the cache is not an alias of the workspace.
        // The plan's git dirs were already excluded above, including their real paths.
        || git.iter().any(|dir| at_or_under(&resolved, dir))
    {
        return None;
    }
    if plan
        .frozen
        .iter()
        .chain(&plan.hidden)
        .chain(&plan.operator_frozen)
        .chain(&plan.operator_hidden)
        .filter(|path| {
            path.starts_with('/') && !overlaps(path.strip_suffix("/**").unwrap_or(path), cache)
        })
        .any(|path| overlaps_real(path))
    {
        return None;
    }
    Some(resolved)
}

/// Resolve `plan.write_exceptions` at spawn time, failing closed on any symlink at or below the writable root,
/// any changed canonical target, any path outside `roots` or `instruction_paths`, inside `git` or `hidden`, or
/// matching `protected_paths`, `credential_paths`, `plan.hidden`, an operator's deny or a non-instruction
/// `plan.frozen` one (both as written and canonicalized through symlinks on disk). A plan without the rules that
/// prove an exception gets none.
pub(super) fn resolve_write_exceptions(
    plan: &Plan,
    roots: &[String],
    git: &[String],
    hidden: &[Covered],
    hidden_folders: &[String],
) -> Vec<String> {
    let Some(lists) = plan
        .write_rules
        .as_ref()
        .filter(|_| plan.host_mode && !plan.write_exceptions.is_empty())
    else {
        return Vec::new();
    };
    let backend = Path::new(&plan.backend);
    let home = Some(PathBuf::from(&plan.home))
        .filter(|home| !home.as_os_str().is_empty())
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .filter(|home| !home.as_os_str().is_empty());
    let home_str = home.as_deref().and_then(Path::to_str).unwrap_or("");
    let instructions = Denies::new(
        &lists.instruction_paths,
        backend,
        MatchMode::Exact,
        home.as_deref(),
    );
    // Every deny an instruction rule can't have put there. The agent's own folder is judged by the roots: only a
    // managed worktree inside it is one.
    let read_denies = plan
        .hidden
        .iter()
        .filter(|spec| plan.agent_home.is_empty() || **spec != plan.agent_home);
    let denies: Vec<String> = plan
        .operator_frozen
        .iter()
        .chain(&plan.operator_hidden)
        .chain(read_denies)
        .cloned()
        .collect();
    let blocked = {
        let expanded_instructions: Vec<String> = lists
            .instruction_paths
            .iter()
            .map(|p| expand_home_spec(p, home_str))
            .collect();
        let mut patterns = lists.protected_paths.clone();
        patterns.extend(lists.credential_paths.iter().cloned());
        let mut denied = denies.clone();
        denied.extend(
            (plan.frozen.iter())
                .filter(|spec| !expanded_instructions.contains(spec))
                .cloned(),
        );
        for spec in &denied {
            if !patterns.contains(spec) {
                patterns.push(spec.clone());
            }
            if spec.starts_with('/') {
                let base = spec.strip_suffix("/**").unwrap_or(spec);
                if !is_glob(base)
                    && let Some(canon) = canonical_missing(Path::new(base))
                {
                    let form = if spec.ends_with("/**") {
                        format!("{canon}/**")
                    } else {
                        canon
                    };
                    if !patterns.contains(&form) {
                        patterns.push(form);
                    }
                }
            }
        }
        // Canonicalize every existing denied path/glob on disk so an alias deny
        // (e.g. `alias/AGENTS.md` where `alias -> target`) preserves deny provenance over `target/AGENTS.md`.
        for resolved_deny in covered(Vec::new(), &denied, &[]) {
            if !patterns.contains(&resolved_deny.path) {
                patterns.push(resolved_deny.path);
            }
        }
        Denies::new(&patterns, backend, MatchMode::Apfs, home.as_deref())
    };
    let root_pairs: Vec<(&str, String)> = plan
        .roots
        .iter()
        .filter_map(|raw| real(raw).map(|canon| (raw.as_str(), canon)))
        .collect();

    let mut out = Vec::new();
    for ex in &plan.write_exceptions {
        let Some((root_real, rel)) = root_relative(ex, &root_pairs) else {
            continue;
        };
        if has_symlink_component(Path::new(&root_real), rel) {
            continue;
        }
        let expected = format!("{}/{rel}", root_real.trim_end_matches('/'));
        let resolved = match fs::symlink_metadata(&expected) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let Some(real_path) = real(&expected) else {
                    continue;
                };
                real_path
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(path) = canonical_missing(Path::new(&expected)) else {
                    continue;
                };
                path
            }
            Err(_) => continue,
        };
        if resolved != expected
            || !in_roots(&resolved, roots)
            || git
                .iter()
                .any(|dir| resolved == *dir || below(&resolved, dir))
            || below_any(&resolved, hidden_folders)
            || hidden.iter().any(|h| h.path == resolved)
        {
            continue;
        }
        let form = Form::of(backend, Path::new(&resolved));
        if !instructions.matches(&form) || blocked.matches(&form) || covers(&denies, &resolved) {
            continue;
        }
        push(&mut out, resolved);
    }
    out
}

/// Match `ex` against a planned root (raw or canonical) and return `(root_real, relative_tail)`.
fn root_relative<'a>(ex: &'a str, root_pairs: &[(&str, String)]) -> Option<(String, &'a str)> {
    for (raw, canon) in root_pairs {
        for base in [*raw, canon.as_str()] {
            if let Some(rel) = ex
                .strip_prefix(base.trim_end_matches('/'))
                .and_then(|rest| rest.strip_prefix('/'))
                .filter(|rel| !rel.is_empty())
            {
                return Some((canon.clone(), rel));
            }
        }
    }
    None
}

/// Returns `true` if any existing path component under `root` along `rel` is a symlink.
fn has_symlink_component(root: &Path, rel: &str) -> bool {
    let mut cur = root.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
            Err(_) => return true,
        }
    }
    false
}

fn expand_home_spec(spec: &str, home: &str) -> String {
    let expanded = match spec.strip_prefix('~') {
        Some(rest) if !home.is_empty() && (rest.is_empty() || rest.starts_with('/')) => {
            format!("{}{rest}", home.trim_end_matches('/'))
        }
        _ => spec.to_string(),
    };
    if expanded.len() > 1 {
        expanded.trim_end_matches('/').to_string()
    } else {
        expanded
    }
}

/// Resolve a non-existent path by canonicalizing its deepest existing ancestor, returning the canonical full path.
fn canonical_missing(path: &Path) -> Option<String> {
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            let base = fs::canonicalize(cur).ok()?;
            let full = tail.iter().rev().fold(base, |acc, part| acc.join(part));
            return full.into_os_string().into_string().ok();
        }
        tail.push(cur.file_name()?);
        cur = cur.parent()?;
    }
}
