//! Validate paths and proxy URLs, and match rooted denies including APFS aliases.
pub use crate::PolicyRules;
use crate::glob::path_matches;
use std::path::{Path, PathBuf};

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
        Some(rest) => {
            clean(rest.trim_end_matches('/')).map(|()| raw.trim_end_matches('/').to_string())
        }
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
pub const SHARED_TEMP: [&str; 5] = [
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/private/var/tmp",
    "/var/folders",
];

/// Lowercase APFS firmlink prefix for `/System/Volumes/Data`.
pub const DATA_PREFIX: &str = "/system/volumes/data";
/// Exact-case APFS firmlink prefix for `/System/Volumes/Data`.
pub const DATA_PREFIX_EXACT: &str = "/System/Volumes/Data";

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
        if cfg!(target_os = "macos") {
            Self::Apfs
        } else {
            Self::Exact
        }
    }
}

/// Expand a leading `~` or `~/` against `home` (queried lazily); returns `None` for an empty
/// entry or a `~` entry when `home` answers `None`.
pub fn expand_home_with(entry: &str, home: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    if entry == "~" {
        return home();
    }
    if let Some(rest) = entry.strip_prefix("~/") {
        return home().map(|home| home.join(rest));
    }
    Some(PathBuf::from(entry))
}

/// Strip an exact `prefix` from `path` only at a `/` boundary (or full match -> `"/"`).
#[must_use]
pub fn strip_data_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    match path.strip_prefix(prefix)? {
        "" => Some("/"),
        rest => rest.starts_with('/').then_some(rest),
    }
}

/// Whether `path` starts with `prefix` under APFS folding and `/System/Volumes/Data` firmlink aliasing.
#[must_use]
pub fn apfs_path_starts_with(path: &Path, prefix: &Path) -> bool {
    let (path, prefix) = (
        apfs_fold_raw(&path.to_string_lossy()),
        apfs_fold_raw(&prefix.to_string_lossy()),
    );
    Path::new(&path).starts_with(&prefix)
        || Path::new(strip_data_prefix(&path, DATA_PREFIX).unwrap_or(&path))
            .starts_with(strip_data_prefix(&prefix, DATA_PREFIX).unwrap_or(&prefix))
}

/// Fold `path` for APFS deny comparisons and strip any `/System/Volumes/Data` firmlink prefix.
#[must_use]
pub fn apfs_fold_path(path: &str) -> String {
    let raw = apfs_fold_raw(path);
    match strip_data_prefix(&raw, DATA_PREFIX) {
        Some(alias) => alias.to_owned(),
        None => raw,
    }
}

/// A second spelling for deny comparisons only. Lowercase before decomposition so the Latin table
/// needs just one case; preserve the order of marks of equal class.
#[must_use]
pub fn apfs_fold_raw(path: &str) -> String {
    let mut chars = Vec::with_capacity(path.len());
    for c in path.chars() {
        match c {
            '\u{ad}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}' => {}
            '/' if chars.last() == Some(&'/') => {}
            'ß' | 'ẞ' => chars.extend(['s', 's']),
            'ς' => chars.push('σ'),
            'İ' => chars.extend(['i', '\u{307}']),
            _ => {
                for lower in c.to_lowercase() {
                    decompose(lower, &mut chars);
                }
            }
        }
    }
    for run in chars.chunk_by_mut(|_, next| combining_class(*next) != 0) {
        run.sort_by_key(|c| combining_class(*c));
    }
    chars.into_iter().collect()
}

fn decompose(c: char, out: &mut Vec<char>) {
    if ('가'..='힣').contains(&c) {
        let index = c as u32 - 0xac00;
        out.push(char::from_u32(0x1100 + index / (21 * 28)).unwrap());
        out.push(char::from_u32(0x1161 + index / 28 % 21).unwrap());
        if !index.is_multiple_of(28) {
            out.push(char::from_u32(0x11a7 + index % 28).unwrap());
        }
        return;
    }
    const ACCENTS: &[(&str, &str, char)] = &[
        ("àèìòù", "aeiou", '\u{300}'),
        ("áéíóúýćĺńŕśź", "aeiouyclnrsz", '\u{301}'),
        ("âêîôûĉĝĥĵŝŵŷ", "aeioucghjswy", '\u{302}'),
        ("ãñõĩũ", "anoiu", '\u{303}'),
        ("āēīōū", "aeiou", '\u{304}'),
        ("ăĕğĭŏŭ", "aegiou", '\u{306}'),
        ("ċėġż", "cegz", '\u{307}'),
        ("äëïöüÿ", "aeiouy", '\u{308}'),
        ("åů", "au", '\u{30a}'),
        ("őű", "ou", '\u{30b}'),
        ("čďěľňřšťž", "cdelnrstz", '\u{30c}'),
        ("ạẹịọụỵ", "aeiouy", '\u{323}'),
        ("çģķļņŗşţ", "cgklnrst", '\u{327}'),
        ("ąęįų", "aeiu", '\u{328}'),
    ];
    if matches!(c, 'à'..='ſ' | 'ạ'..='ỵ') {
        for &(letters, bases, mark) in ACCENTS {
            if let Some((_, base)) = letters
                .chars()
                .zip(bases.chars())
                .find(|&(letter, _)| letter == c)
            {
                out.extend([base, mark]);
                return;
            }
        }
    }
    match c {
        '\u{340}' => out.push('\u{300}'),
        '\u{341}' => out.push('\u{301}'),
        '\u{343}' => out.push('\u{313}'),
        '\u{344}' => out.extend(['\u{308}', '\u{301}']),
        _ => out.push(c),
    }
}

/// Canonical combining classes in the Combining Diacritical Marks block.
fn combining_class(c: char) -> u8 {
    if !('\u{300}'..='\u{36f}').contains(&c) {
        return 0;
    }
    match c as u32 {
        0x334..=0x338 => 1,
        0x321 | 0x322 | 0x327 | 0x328 => 202,
        0x31b => 216,
        0x316..=0x319
        | 0x31c..=0x320
        | 0x323..=0x326
        | 0x329..=0x333
        | 0x339..=0x33c
        | 0x347..=0x349
        | 0x34d
        | 0x34e
        | 0x353..=0x356
        | 0x359
        | 0x35a => 220,
        0x315 | 0x31a | 0x358 => 232,
        0x35c | 0x35f | 0x362 => 233,
        0x35d | 0x35e | 0x360 | 0x361 => 234,
        0x345 => 240,
        0x34f => 0,
        _ => 230,
    }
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
            under_root: candidate
                .strip_prefix(root)
                .ok()
                .map(|rel| rel.to_string_lossy().into_owned()),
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
        if pattern == "/" {
            Self::Everything
        } else if pattern.ends_with("/**") {
            Self::Glob(pattern.to_owned())
        } else {
            Self::Glob(format!("{pattern}/**"))
        }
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
        Some(Self::from_pattern(
            &expand_home_with(entry, home)?.to_string_lossy(),
        ))
    }

    #[must_use]
    pub fn from_pattern(text: &str) -> Self {
        let trimmed = text.trim_end_matches('/');
        let pattern = if trimmed.is_empty() { "/" } else { trimmed };
        if pattern.starts_with('/') {
            return Self(RuleKind::Absolute(Cover::new(pattern)));
        }
        let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
        Self(RuleKind::Relative {
            under_root: Cover::new(pattern),
            any_depth: Cover::new(&format!("**/{pattern}")),
        })
    }

    #[must_use]
    pub fn matches(&self, form: &Form) -> bool {
        match &self.0 {
            RuleKind::Absolute(cover) => cover.matches(&form.absolute),
            RuleKind::Relative {
                under_root,
                any_depth,
            } => {
                form.under_root
                    .as_deref()
                    .is_some_and(|rel| under_root.matches(rel))
                    || any_depth.matches(&form.absolute)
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
        for path in entries
            .iter()
            .filter_map(|entry| expand_home_with(entry, || home.map(Path::to_path_buf)))
        {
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

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }
    #[must_use]
    pub fn has_apfs(&self) -> bool {
        self.apfs.is_some()
    }

    #[must_use]
    pub fn matches(&self, form: &Form) -> bool {
        self.exact.iter().any(|rule| rule.matches(form))
            || self.apfs.as_ref().is_some_and(|folded| {
                let matches = |root: &Path, path: &str| {
                    let candidate = Form::of(root, Path::new(path));
                    folded.rules.iter().any(|rule| rule.matches(&candidate))
                };
                let raw = apfs_fold_raw(&form.absolute);
                matches(&folded.raw_root, &raw)
                    || strip_data_prefix(&raw, DATA_PREFIX)
                        .is_some_and(|alias| matches(&folded.alias_root, alias))
            })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const V4_ONLY: &[&str] = &["127.0.0.1", "localhost"];
    const V4_AND_V6: &[&str] = &["127.0.0.1", "localhost", "[::1]"];

    #[test]
    fn proxy_port_takes_only_the_hosts_it_is_given() {
        for url in [
            "http://127.0.0.1:3128",
            "localhost:3128",
            "http://localhost:3128/x",
        ] {
            assert_eq!(proxy_port(url, V4_ONLY, "off"), Ok(3128), "{url}");
        }
        assert_eq!(proxy_port("http://[::1]:3128/", V4_AND_V6, "off"), Ok(3128));
        assert_eq!(
            proxy_port("http://[::1]:3128", V4_ONLY, "off"),
            Err("off".to_string())
        );
        assert_eq!(
            proxy_port("http://10.0.0.2:3128", V4_AND_V6, "off"),
            Err("off".to_string())
        );
        for url in [
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:x",
            "http://127.0.0.1:70000",
        ] {
            assert_eq!(
                proxy_port(url, V4_AND_V6, "off"),
                Err("names no port".to_string()),
                "{url}"
            );
        }
    }

    #[test]
    fn a_double_star_pattern_loses_its_trailing_slashes() {
        assert_eq!(path_spec("**/secrets/"), Ok("**/secrets".to_string()));
        assert_eq!(path_spec("**/secrets//"), Ok("**/secrets".to_string()));
        assert_eq!(path_spec("**/secrets/**"), Ok("**/secrets/**".to_string()));
        assert_eq!(
            path_spec("/work/repo/.env/"),
            Ok("/work/repo/.env".to_string())
        );
        assert!(path_spec("**/a/../b").is_err());
        assert!(path_spec("relative").is_err());
    }

    #[test]
    fn absolute_and_clean_refuse_what_no_rule_could_match() {
        assert_eq!(absolute("/"), Ok("/".to_string()));
        assert_eq!(absolute("///"), Ok("/".to_string()));
        assert_eq!(absolute("/a/b//"), Ok("/a/b".to_string()));
        assert_eq!(absolute("a/b"), Err("isn't an absolute path".to_string()));
        for bad in ["/a//b", "/a/./b", "/a/..", "/a\0b"] {
            assert!(absolute(bad).is_err(), "{bad:?}");
        }
        assert_eq!(clean("a/b"), Ok(()));
        assert_eq!(clean("a\0"), Err("holds a NUL".to_string()));
        assert_eq!(clean("a//b"), Err("has an empty, . or .. name".to_string()));
        assert_eq!(env_path("/tmp/x/"), Ok("/tmp/x".to_string()));
        assert_eq!(host_path("/tmp/x/"), Ok("/tmp/x".to_string()));
        assert!(env_path("").is_err() && host_path("x").is_err());
    }
}
