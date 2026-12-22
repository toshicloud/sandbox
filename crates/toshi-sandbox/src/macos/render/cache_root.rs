//! Pure APFS-aware disjointness validation for Seatbelt's `cache_root` workspace-glob exemption.
//!
//! Rendering never accesses the host filesystem directly (the host resolves
//! paths before calling `Prepare`). Because Seatbelt runs on macOS APFS (case-insensitive and Unicode-normalizing
//! by default, with `/private/{tmp,var,etc}` and `/System/Volumes/Data` aliases), disjointness against `HOME`,
//! `backend_root`, other `writable_roots`, `TMPDIR`, git/hooks folders, `agent_home`, and outside absolute deny
//! rules is checked with APFS-aware matching so case, Unicode, `/private`, or firmlink aliases fail closed.

use std::path::Path;

use crate::policy::{Denies as MatchDenies, Form, MatchMode};

use super::{at_or_under, shared_temp};

pub(super) struct CacheDisjointInputs<'a> {
    pub home: &'a str,
    pub backend: &'a str,
    pub roots: &'a [String],
    pub tmp: Option<&'a str>,
    pub protected: &'a [&'a str],
    pub read_denies: &'a [String],
    pub write_denies: &'a [String],
}

/// Returns `Some(cache)` only when `cache` is strictly disjoint from every workspace/protected tree under
/// APFS-aware comparison (case-folding, NFC/NFD, `/private/{tmp,var,etc}`, and `/System/Volumes/Data`).
pub(super) fn disjoint_cache_root<'a>(
    cache: Option<&'a str>,
    inputs: &CacheDisjointInputs<'_>,
) -> Option<&'a str> {
    let c = cache?;
    let norm_cand = norm_apfs(c);
    if norm_cand == "/" || shared_temp(c) || shared_temp(&norm_cand) {
        return None;
    }
    if !inputs.home.is_empty() && at_or_under_apfs(inputs.home, c) {
        return None;
    }
    if overlaps_apfs(c, inputs.backend) {
        return None;
    }
    if inputs
        .roots
        .iter()
        .filter(|other| other.as_str() != c)
        .map(String::as_str)
        .chain(inputs.tmp)
        .chain(inputs.protected.iter().copied())
        .filter(|other| !other.is_empty())
        .any(|other| overlaps_apfs(c, other))
    {
        return None;
    }
    // Reject outside absolute deny rules that alias `cache` through case, Unicode, `/private`, or firmlinks.
    if inputs
        .read_denies
        .iter()
        .chain(inputs.write_denies)
        .filter_map(|spec| {
            let base = spec.strip_suffix("/**").unwrap_or(spec);
            (base.starts_with('/') && !base.contains(['*', '?', '[', '{'])).then_some(base)
        })
        .filter(|base| !at_or_under(base, c) && !at_or_under(c, base))
        .any(|base| overlaps_apfs(c, base))
    {
        return None;
    }
    Some(c)
}

pub(super) fn norm_apfs(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let lowered = trimmed.to_lowercase();
    let mut s = lowered.as_str();
    if let Some(rest) = s.strip_prefix("/system/volumes/data")
        && rest.starts_with('/')
    {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("/private")
        && (rest == "/tmp"
            || rest.starts_with("/tmp/")
            || rest == "/var"
            || rest.starts_with("/var/")
            || rest == "/etc"
            || rest.starts_with("/etc/"))
    {
        s = rest;
    }
    s.to_string()
}

pub(super) fn at_or_under_apfs(path: &str, folder: &str) -> bool {
    let norm_path = norm_apfs(path);
    let norm_folder = norm_apfs(folder);
    if at_or_under(&norm_path, &norm_folder) {
        return true;
    }
    let root = Path::new("/");
    let clean_folder = folder.trim_end_matches('/');
    let patterns = [clean_folder.to_string(), format!("{clean_folder}/**")];
    let denies = MatchDenies::new(&patterns, root, MatchMode::Apfs, None);
    denies.matches(&Form::of(root, Path::new(path)))
}

pub(super) fn overlaps_apfs(a: &str, b: &str) -> bool {
    at_or_under_apfs(a, b) || at_or_under_apfs(b, a)
}
