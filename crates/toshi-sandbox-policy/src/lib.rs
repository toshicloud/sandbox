//! Zero-OS sandbox path validation, glob matching, APFS folding, read/write policy evaluation,
//! and environment hygiene helpers.
//!
//! Each validator returns a plain `Result<_, String>`: the string explains what is wrong, and
//! callers wrap it in their own error type with the field it came from.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

mod apfs;
pub mod env_hygiene;
pub mod glob;

pub use apfs::{
    DATA_PREFIX, DATA_PREFIX_EXACT, apfs_fold_path, apfs_fold_raw, apfs_path_starts_with,
    strip_data_prefix,
};
use glob::{fold_path, path_matches};

/// The port of the proxy URL `raw` names, when its host is one of `allowed_hosts`.
///
/// `raw` is the URL as written, with or without a scheme and path; a host with brackets, such as `[::1]`, is
/// compared with them. `host_err` is the error for a host outside `allowed_hosts`, so each platform words what
/// it can reach.
///
/// # Errors
///
/// `names no port` for a missing, non-numeric or zero port, and `host_err` for any other host.
pub fn proxy_port(raw: &str, allowed_hosts: &[&str], host_err: &str) -> Result<u16, String> {
    let authority = raw.split_once("://").map_or(raw, |(_, rest)| rest);
    let authority = authority.split('/').next().unwrap_or_default();
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| "names no port".to_string())?;
    if !allowed_hosts.contains(&host) {
        return Err(host_err.to_string());
    }
    match port.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err("names no port".to_string()),
    }
}

/// The absolute path an environment variable's value `raw` holds.
///
/// # Errors
///
/// As [`absolute`].
pub fn env_path(raw: &str) -> Result<String, String> {
    absolute(raw)
}

/// A path the host resolved, `raw`, as an absolute path.
///
/// # Errors
///
/// As [`absolute`].
pub fn host_path(raw: &str) -> Result<String, String> {
    absolute(raw)
}

/// A path spec as a rule compares it: an absolute path, or a pattern that starts with `**/`. A pattern loses its
/// trailing `/`s, as an absolute path does.
///
/// # Errors
///
/// When the path isn't absolute and doesn't start with `**/`, or a name in it is empty, `.` or `..`, or it holds
/// a NUL.
pub fn path_spec(raw: &str) -> Result<String, String> {
    match raw.strip_prefix("**/") {
        Some(rest) => clean(rest.trim_end_matches('/')).map(|()| raw.trim_end_matches('/').to_string()),
        None => absolute(raw),
    }
}

/// `raw` as an absolute path with no trailing `/` (but `/` itself).
///
/// # Errors
///
/// When `raw` doesn't start with `/`, or fails [`clean`].
pub fn absolute(raw: &str) -> Result<String, String> {
    let Some(rest) = raw.strip_prefix('/') else {
        return Err("isn't an absolute path".to_string());
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        return Ok("/".to_string());
    }
    clean(rest)?;
    Ok(format!("/{rest}"))
}

/// A path's names, none of them empty, `.` or `..`, and no NUL, which no argv can carry. A rule matches a path by
/// its names, so one written with `..` would deny nothing.
///
/// # Errors
///
/// What is wrong with `path`.
pub fn clean(path: &str) -> Result<(), String> {
    if path.contains('\0') {
        return Err("holds a NUL".to_string());
    }
    if path.split('/').any(|name| matches!(name, "" | "." | "..")) {
        return Err("has an empty, . or .. name".to_string());
    }
    Ok(())
}

/// Temp folders every program writes: a `TMPDIR` that is one of them, or holds one, is no session's own.
pub const SHARED_TEMP: [&str; 5] = ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/var/folders"];


/// Case/normalization strategy for sandbox path rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MatchMode {
    /// Exact byte-for-byte path matching (Linux and case-sensitive filesystems).
    Exact,
    /// Case-insensitive, NFD-normalized, firmlink-aware matching for macOS APFS denies.
    Apfs,
}

impl MatchMode {
    #[must_use]
    pub const fn platform() -> Self {
        if cfg!(target_os = "macos") { Self::Apfs } else { Self::Exact }
    }
}

/// Expand a leading `~` or `~/` against `home` (queried lazily); returns `None` for an empty
/// entry or a `~` entry when `home` answers `None`.
pub fn expand_home_with(entry: &str, home: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    let entry = entry.trim();
    if entry.is_empty() { return None; }
    if entry == "~" { return home(); }
    if let Some(rest) = entry.strip_prefix("~/") { return home().map(|home| home.join(rest)); }
    Some(PathBuf::from(entry))
}

/// The literal part of a policy entry before its first glob character (`*`, `?`, `[`), with `~/`
/// expanded against `home` and a relative entry joined under `root`.
#[must_use]
pub fn literal_prefix_with(entry: &str, root: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let expanded = expand_home_with(entry, || home.map(Path::to_path_buf))?;
    let text = expanded.to_string_lossy();
    let literal = text.find(['*', '?', '[']).map_or(&*text, |at| &text[..at]);
    let path = Path::new(literal.strip_prefix("./").unwrap_or(literal));
    Some(if path.is_absolute() { path.to_path_buf() } else { root.join(path) })
}

/// Validate a policy's `TMPDIR` as an additional session-private writable root.
pub fn session_tmpdir_with<F>(
    tmpdir: Option<&str>,
    homes: impl IntoIterator<Item = PathBuf>,
    expand_forms: F,
) -> Option<&str>
where
    F: Fn(&Path) -> Vec<PathBuf>,
{
    let raw = tmpdir?.trim();
    if !raw.starts_with('/') || raw.contains('\0') || raw.split('/').any(|segment| segment == "..") {
        return None;
    }
    let homes: Vec<PathBuf> = homes.into_iter().filter(|h| h.is_absolute()).flat_map(|h| expand_forms(&h)).collect();
    let shared: Vec<PathBuf> = SHARED_TEMP.iter().flat_map(|dir| expand_forms(Path::new(dir))).collect();
    let caches: Vec<PathBuf> = homes.iter().flat_map(|h| expand_forms(&h.join(".cache"))).collect();
    let forbidden = |dir: &PathBuf| shared.iter().chain(&homes).any(|held| held.starts_with(dir)) || caches.contains(dir);
    (!expand_forms(Path::new(raw)).iter().any(forbidden)).then_some(raw)
}


/// A candidate path as a rooted rule reads it: whole, and under the backend's root when it is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Form {
    pub absolute: String,
    pub under_root: Option<String>,
}

impl Form {
    #[must_use]
    pub fn of(root: &Path, candidate: &Path) -> Self {
        Self {
            absolute: candidate.to_string_lossy().into_owned(),
            under_root: candidate.strip_prefix(root).ok().map(|rel| rel.to_string_lossy().into_owned()),
        }
    }
}

#[derive(Clone, Debug)]
enum Cover {
    Everything,
    Glob(String),
}

impl Cover {
    fn new(pattern: &str) -> Self {
        if pattern == "/" { Self::Everything }
        else if pattern.ends_with("/**") { Self::Glob(pattern.to_owned()) }
        else { Self::Glob(format!("{pattern}/**")) }
    }
    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Everything => path.starts_with('/'),
            Self::Glob(glob) => path_matches(glob, path),
        }
    }
}

/// One rooted policy entry, expanded and normalized, covering a path and everything under it.
#[derive(Clone, Debug)]
pub struct Rule(RuleKind);

#[derive(Clone, Debug)]
enum RuleKind {
    Absolute(Cover),
    Relative { under_root: Cover, any_depth: Cover },
}

impl Rule {
    pub fn new(entry: &str, home: impl FnOnce() -> Option<PathBuf>) -> Option<Self> {
        Some(Self::from_pattern(&expand_home_with(entry, home)?.to_string_lossy()))
    }

    #[must_use]
    pub fn from_pattern(text: &str) -> Self {
        let trimmed = text.trim_end_matches('/');
        let pattern = if trimmed.is_empty() { "/" } else { trimmed };
        if pattern.starts_with('/') { return Self(RuleKind::Absolute(Cover::new(pattern))); }
        let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
        Self(RuleKind::Relative { under_root: Cover::new(pattern), any_depth: Cover::new(&format!("**/{pattern}")) })
    }

    #[must_use]
    pub fn matches(&self, form: &Form) -> bool {
        match &self.0 {
            RuleKind::Absolute(cover) => cover.matches(&form.absolute),
            RuleKind::Relative { under_root, any_depth } => {
                form.under_root.as_deref().is_some_and(|rel| under_root.matches(rel)) || any_depth.matches(&form.absolute)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct ApfsDenies {
    raw_root: PathBuf,
    alias_root: PathBuf,
    rules: Vec<Rule>,
}

/// Compiled rooted deny list with optional APFS folded mirror. Folded matches can only add to exact denies.
#[derive(Clone, Debug)]
pub struct Denies {
    exact: Vec<Rule>,
    apfs: Option<ApfsDenies>,
}

impl Denies {
    #[must_use]
    pub fn new(entries: &[String], root: &Path, mode: MatchMode, home: Option<&Path>) -> Self {
        let mut exact = Vec::new();
        let mut apfs = (mode == MatchMode::Apfs).then(|| ApfsDenies {
            raw_root: PathBuf::from(apfs_fold_raw(&root.to_string_lossy())),
            alias_root: PathBuf::from(apfs_fold_path(&root.to_string_lossy())),
            rules: Vec::new(),
        });
        for path in entries.iter().filter_map(|entry| expand_home_with(entry, || home.map(Path::to_path_buf))) {
            let text = path.to_string_lossy();
            exact.push(Rule::from_pattern(&text));
            if let Some(folded) = &mut apfs {
                let raw = apfs_fold_raw(&text);
                folded.rules.push(Rule::from_pattern(&raw));
                if let Some(alias) = strip_data_prefix(&raw, DATA_PREFIX) {
                    folded.rules.push(Rule::from_pattern(alias));
                }
            }
        }
        Self { exact, apfs }
    }

    #[must_use] pub fn is_empty(&self) -> bool { self.exact.is_empty() }
    #[must_use] pub fn has_apfs(&self) -> bool { self.apfs.is_some() }

    #[must_use]
    pub fn matches(&self, form: &Form) -> bool {
        self.exact.iter().any(|rule| rule.matches(form)) || self.apfs.as_ref().is_some_and(|folded| {
            let matches = |root: &Path, path: &str| {
                let candidate = Form::of(root, Path::new(path));
                folded.rules.iter().any(|rule| rule.matches(&candidate))
            };
            let raw = apfs_fold_raw(&form.absolute);
            matches(&folded.raw_root, &raw)
                || strip_data_prefix(&raw, DATA_PREFIX).is_some_and(|alias| matches(&folded.alias_root, alias))
        })
    }
}

/// Pure rooted read filter (`read_denies` less exact `read_exceptions`) for one backend root.
#[derive(Clone, Debug)]
pub struct RootedReadRules {
    root: PathBuf,
    denies: Denies,
    exceptions: Vec<Rule>,
}

impl RootedReadRules {
    #[must_use]
    pub fn new(read_denies: &[String], read_exceptions: &[String], root: &Path, mode: MatchMode, home: Option<&Path>) -> Self {
        Self {
            root: root.to_path_buf(),
            denies: Denies::new(read_denies, root, mode, home),
            exceptions: read_exceptions.iter().filter_map(|e| Rule::new(e, || home.map(Path::to_path_buf))).collect(),
        }
    }

    #[must_use] pub fn has_denies(&self) -> bool { !self.denies.is_empty() }

    #[must_use]
    pub fn denies(&self, candidate: &Path) -> bool {
        if !self.has_denies() { return false; }
        let form = Form::of(&self.root, candidate);
        self.denies.matches(&form) && !self.exempt(&form)
    }

    fn exempt(&self, form: &Form) -> bool {
        let matches = |form: &Form| self.exceptions.iter().any(|rule| rule.matches(form));
        matches(form) || (self.denies.has_apfs()
            && strip_data_prefix(&form.absolute, DATA_PREFIX_EXACT)
                .is_some_and(|path| matches(&Form::of(&self.root, Path::new(path)))))
    }
}

/// Exact-path write exceptions (no globs, no directory prefixes, no case-folding): matches only the exact
/// normalized path, or under APFS its `/System/Volumes/Data` firmlink alias.
#[derive(Clone, Debug, Default)]
pub struct ExactWriteExceptions {
    paths: HashSet<String>,
    apfs: bool,
}

impl ExactWriteExceptions {
    #[must_use]
    pub fn new(entries: &[String], mode: MatchMode, home: Option<&Path>) -> Self {
        let mut paths = HashSet::new();
        for raw in entries {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains(['*', '?', '[', '{']) || trimmed.contains(char::is_control) {
                continue;
            }
            let Some(expanded) = expand_home_with(trimmed, || home.map(Path::to_path_buf)) else { continue };
            if let Ok(clean) = absolute(&expanded.to_string_lossy()) && clean != "/" {
                paths.insert(clean);
            }
        }
        Self { paths, apfs: mode == MatchMode::Apfs }
    }

    #[must_use]
    pub fn exempts(&self, candidate: &Path) -> bool {
        if self.paths.is_empty() { return false; }
        let raw = candidate.to_string_lossy();
        let trimmed = raw.trim_end_matches('/');
        let path = if trimmed.is_empty() && raw.starts_with('/') { "/" } else { trimmed };
        self.paths.contains(path)
            || (self.apfs && strip_data_prefix(path, DATA_PREFIX_EXACT).is_some_and(|p| self.paths.contains(p)))
    }
}

/// Pure rooted write filter (`write_denies` less exact `write_exceptions`, never exempting `protected_denies`).
#[derive(Clone, Debug)]
pub struct RootedWriteRules {
    root: PathBuf,
    denies: Denies,
    protected: Denies,
    exceptions: ExactWriteExceptions,
}

impl RootedWriteRules {
    #[must_use]
    pub fn new(
        write_denies: &[String],
        protected_denies: &[String],
        write_exceptions: &[String],
        root: &Path,
        mode: MatchMode,
        home: Option<&Path>,
    ) -> Self {
        Self {
            root: root.to_path_buf(),
            denies: Denies::new(write_denies, root, mode, home),
            protected: Denies::new(protected_denies, root, mode, home),
            exceptions: ExactWriteExceptions::new(write_exceptions, mode, home),
        }
    }

    #[must_use]
    pub fn denies(&self, candidate: &Path) -> bool {
        if self.denies.is_empty() { return false; }
        let form = Form::of(&self.root, candidate);
        if self.protected.matches(&form) { return true; }
        self.denies.matches(&form) && !self.exceptions.exempts(candidate)
    }
}

/// Compiled rootless lexical path list backed by [`path_matches`] and an exact folder set.
#[derive(Clone, Debug, Default)]
pub struct LexicalList {
    root: bool,
    folders: HashSet<String>,
    globs: Vec<(String, Option<String>)>,
}

impl LexicalList {
    #[must_use]
    pub fn new(entries: &[String]) -> Self {
        let mut compiled = Self::default();
        for raw in entries { compiled.push(raw); }
        compiled
    }

    fn push(&mut self, raw: &str) {
        let entry = raw.trim();
        if entry.is_empty() { return; }
        let base = entry.trim_end_matches('/');
        if base.is_empty() { self.root = true; } else { self.folders.insert(base.to_owned()); }
        if !entry.contains('*') { return; }
        let mut stem = base;
        while let Some(shorter) = stem.strip_suffix("/**") { stem = shorter; }
        if !stem.contains('*') && !stem.is_empty() {
            self.folders.insert(stem.to_owned());
            return;
        }
        let below = (!entry.ends_with("/**")).then(|| format!("{base}/**"));
        self.globs.push((entry.to_owned(), below));
    }

    #[must_use] pub fn is_empty(&self) -> bool { !self.root && self.folders.is_empty() && self.globs.is_empty() }

    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        if self.root && path.starts_with('/') { return true; }
        let folder = |at: usize| self.folders.contains(&path[..at]);
        if folder(path.len()) || path.match_indices('/').any(|(at, _)| folder(at)) { return true; }
        self.globs.iter().any(|(entry, below)| {
            path_matches(entry, path) || below.as_deref().is_some_and(|pat| path_matches(pat, path))
        })
    }
}

/// Compiled rootless lexical deny list with optional APFS folded mirror.
#[derive(Clone, Debug)]
pub struct LexicalDenies {
    exact: LexicalList,
    apfs: Option<LexicalList>,
}

impl LexicalDenies {
    #[must_use]
    pub fn new(entries: &[String], mode: MatchMode) -> Self {
        let exact = LexicalList::new(entries);
        let apfs = (mode == MatchMode::Apfs).then(|| {
            let mut folded = LexicalList::default();
            for entry in entries.iter().map(|r| r.trim()).filter(|s| !s.is_empty()) {
                let raw = apfs_fold_raw(entry);
                folded.push(&raw);
                if let Some(alias) = strip_data_prefix(&raw, DATA_PREFIX) { folded.push(alias); }
            }
            folded
        });
        Self { exact, apfs }
    }

    #[must_use] pub fn is_empty(&self) -> bool { self.exact.is_empty() }
    #[must_use] pub fn has_apfs(&self) -> bool { self.apfs.is_some() }

    #[must_use]
    pub fn covers(&self, folded_path: &str) -> bool {
        self.exact.covers(folded_path) || self.apfs.as_ref().is_some_and(|folded| {
            let raw = apfs_fold_raw(folded_path);
            folded.covers(&raw) || strip_data_prefix(&raw, DATA_PREFIX).is_some_and(|alias| folded.covers(alias))
        })
    }
}

/// Pure rootless lexical read policy (`read_denies` less exact `read_exceptions`) with APFS support.
#[derive(Clone, Debug)]
pub struct LexicalReadPolicy {
    denies: LexicalDenies,
    exceptions: LexicalList,
}

impl LexicalReadPolicy {
    #[must_use]
    pub fn new(read_denies: &[String], read_exceptions: &[String], mode: MatchMode) -> Self {
        Self { denies: LexicalDenies::new(read_denies, mode), exceptions: LexicalList::new(read_exceptions) }
    }

    #[must_use]
    pub fn denies(&self, folded_path: &str) -> bool {
        if self.denies.is_empty() { return false; }
        self.denies.covers(folded_path) && !self.exempt(folded_path)
    }

    fn exempt(&self, folded_path: &str) -> bool {
        self.exceptions.covers(folded_path) || (self.denies.has_apfs()
            && strip_data_prefix(folded_path, DATA_PREFIX_EXACT).is_some_and(|alias| self.exceptions.covers(alias)))
    }
}


/// SHA-256 of a policy's read lists (`read_denies`, `read_exceptions`), length-delimited.
#[must_use]
pub fn read_lists_digest(read_denies: &[String], read_exceptions: &[String]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for list in [read_denies, read_exceptions] {
        hasher.update((list.len() as u64).to_le_bytes());
        for entry in list {
            hasher.update((entry.len() as u64).to_le_bytes());
            hasher.update(entry.as_bytes());
        }
    }
    hasher.finalize().into()
}

/// Whether `path`, lexically folded, lies inside `writable_roots` (or an optional validated
/// `session_tmpdir`), expanding `~` / `~/` roots against `home`. Returns `true` when `writable_roots` is empty.
#[must_use]
pub fn within_writable_roots_lexical(
    writable_roots: &[String],
    session_tmpdir: Option<&str>,
    path: &str,
    home: Option<&str>,
) -> bool {
    if writable_roots.is_empty() { return true; }
    let folded = fold_path(path);
    let trimmed = folded.trim_end_matches('/');
    let path = if trimmed.is_empty() { "/" } else { trimmed };
    writable_roots.iter().map(String::as_str).chain(session_tmpdir)
        .filter_map(|root| {
            let expanded = expand_home_with(root, || home.map(PathBuf::from))?;
            let folded = fold_path(&expanded.to_string_lossy());
            let trimmed = folded.trim_end_matches('/');
            Some(if trimmed.is_empty() { "/".to_owned() } else { trimmed.to_owned() })
        })
        .any(|root| {
            path == root || (root == "/" && path.starts_with('/'))
                || path.strip_prefix(root.as_str()).is_some_and(|rest| rest.starts_with('/'))
        })
}

#[cfg(test)]
mod tests;
