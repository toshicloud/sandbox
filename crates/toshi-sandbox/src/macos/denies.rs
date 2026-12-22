//! The deny lists this build ships, as the specs the renderer writes with every session's own denies.
//!
//! The profile template holds no deny-list clause: `deny-lists.json`'s credential paths, for
//! reads, and protected paths, for writes, join the session's denies and render in one pass, a subpath for a
//! folder and a regex for a pattern. Surgical `.git` subpaths (`hooks/**`, `config`, `info/**`, etc.) also
//! cover the git dir and common git dir, while bare `**/.git` is omitted from blanket write denies so git
//! index/objects/refs stay writable (the template locks `.git` itself and pins `GIT_DIR` / `GIT_COMMON_DIR`).

use crate::PolicyRules;

use crate::macos::template::{Denies, Template};

/// The profile template this build ships: `macos-profile.sbpl`.
pub const PROFILE: &str = include_str!("macos-profile.sbpl");

/// Bare `.git` folder pattern: omitted from blanket write denies so surgical subpaths decide.
const GIT: &str = "**/.git";

/// The hooks folder's pattern, which also covers the resolved `core.hooksPath`.
const HOOKS: &str = "**/.git/hooks/**";

/// The data dir the template's own rules hide and protect, whatever the lists say.
const DATA_DIR: &str = "<TOSHI_AGENT_HOME>/**";

/// The shipped template with its deny lists, or why the lists don't parse.
pub fn template() -> Result<Template, String> {
    let lists = PolicyRules::bundled().map_err(str::to_owned)?;
    from_profile(PROFILE, lists)
}

pub(super) fn from_profile(profile: &str, lists: &PolicyRules) -> Result<Template, String> {
    Ok(Template::split(profile, [DATA_DIR], [DATA_DIR]).with_denies(from_shared(lists)?))
}

/// `template`'s text with the deny lists `lists` in place of its own.
pub(super) fn with_rules(template: &Template, lists: &PolicyRules) -> Result<Template, String> {
    Ok(template.with_rules(DATA_DIR, from_shared(lists)?))
}

/// The deny lists `text` holds, as specs.
#[cfg(test)]
pub(crate) fn parse(text: &str) -> Result<Denies, String> {
    PolicyRules::parse(text).and_then(|lists| from_shared(&lists))
}

fn push(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// The parsed deny lists as specs, or why they can't be: a `toshi_data` path group that is missing or empty. Lists
/// that hold no rule at all need no group.
pub(super) fn from_shared(lists: &PolicyRules) -> Result<Denies, String> {
    if lists.is_empty() {
        return Ok(Denies::default());
    }
    if lists
        .path_groups
        .get("toshi_data")
        .is_none_or(|dirs| dirs.is_empty())
    {
        return Err("path_groups.toshi_data is empty".to_string());
    }
    let reads = lists.credential_paths.clone();
    let mut writes = Vec::new();
    for pattern in lists.protected_paths.iter().cloned() {
        if pattern == GIT {
            continue;
        }
        let fixed = |rest: &&str| !rest.trim_end_matches("/**").contains(['*', '?']);
        if let Some(rest) = pattern.strip_prefix("**/.git/") {
            let direct = Some(rest).filter(fixed);
            let nested = rest.strip_prefix("**/").filter(fixed);
            if let Some(rest) = direct.or(nested) {
                push(&mut writes, format!("<GIT_DIR>/{rest}"));
                push(&mut writes, format!("<GIT_COMMON_DIR>/{rest}"));
            }
        }
        if pattern == HOOKS {
            push(&mut writes, "<HOOKS_DIR>/**".to_string());
        }
        push(&mut writes, pattern);
    }
    Ok(Denies {
        pins: reads.clone(),
        exceptions: lists.credential_path_exceptions.clone(),
        reads,
        writes,
        instruction_writes: lists.instruction_paths.clone(),
    })
}

#[cfg(test)]
mod tests;
