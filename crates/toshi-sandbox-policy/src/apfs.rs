//! APFS case-folding, NFD decomposition, and `/System/Volumes/Data` firmlink helpers.

use std::path::Path;

/// Lowercase APFS firmlink prefix for `/System/Volumes/Data`.
pub const DATA_PREFIX: &str = "/system/volumes/data";
/// Exact-case APFS firmlink prefix for `/System/Volumes/Data`.
pub const DATA_PREFIX_EXACT: &str = "/System/Volumes/Data";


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
    let (path, prefix) = (apfs_fold_raw(&path.to_string_lossy()), apfs_fold_raw(&prefix.to_string_lossy()));
    Path::new(&path).starts_with(&prefix)
        || Path::new(strip_data_prefix(&path, DATA_PREFIX).unwrap_or(&path))
            .starts_with(strip_data_prefix(&prefix, DATA_PREFIX).unwrap_or(&prefix))
}

/// Fold `path` for APFS deny comparisons and strip any `/System/Volumes/Data` firmlink prefix.
#[must_use]
pub fn apfs_fold_path(path: &str) -> String {
    let raw = apfs_fold_raw(path);
    match strip_data_prefix(&raw, DATA_PREFIX) { Some(alias) => alias.to_owned(), None => raw }
}

/// A second spelling for deny comparisons only. Lowercase before decomposition so the Latin table
/// needs just one case; preserve the order of marks of equal class.
#[must_use]
pub fn apfs_fold_raw(path: &str) -> String {
    let mut chars = Vec::with_capacity(path.len());
    for c in path.chars() {
        match c {
            '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' => {}
            '/' if chars.last() == Some(&'/') => {}
            'ß' | 'ẞ' => chars.extend(['s', 's']),
            'ς' => chars.push('σ'),
            'İ' => chars.extend(['i', '\u{307}']),
            _ => for lower in c.to_lowercase() { decompose(lower, &mut chars); },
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
        if !index.is_multiple_of(28) { out.push(char::from_u32(0x11a7 + index % 28).unwrap()); }
        return;
    }
    const ACCENTS: &[(&str, &str, char)] = &[
        ("àèìòù", "aeiou", '\u{300}'), ("áéíóúýćĺńŕśź", "aeiouyclnrsz", '\u{301}'),
        ("âêîôûĉĝĥĵŝŵŷ", "aeioucghjswy", '\u{302}'), ("ãñõĩũ", "anoiu", '\u{303}'),
        ("āēīōū", "aeiou", '\u{304}'), ("ăĕğĭŏŭ", "aegiou", '\u{306}'),
        ("ċėġż", "cegz", '\u{307}'), ("äëïöüÿ", "aeiouy", '\u{308}'),
        ("åů", "au", '\u{30a}'), ("őű", "ou", '\u{30b}'),
        ("čďěľňřšťž", "cdelnrstz", '\u{30c}'), ("ạẹịọụỵ", "aeiouy", '\u{323}'),
        ("çģķļņŗşţ", "cgklnrst", '\u{327}'), ("ąęįų", "aeiu", '\u{328}'),
    ];
    if matches!(c, 'à'..='ſ' | 'ạ'..='ỵ') {
        for &(letters, bases, mark) in ACCENTS {
            if let Some((_, base)) = letters.chars().zip(bases.chars()).find(|&(letter, _)| letter == c) {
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
    if !('\u{300}'..='\u{36f}').contains(&c) { return 0; }
    match c as u32 {
        0x334..=0x338 => 1,
        0x321 | 0x322 | 0x327 | 0x328 => 202,
        0x31b => 216,
        0x316..=0x319 | 0x31c..=0x320 | 0x323..=0x326 | 0x329..=0x333 | 0x339..=0x33c
        | 0x347..=0x349 | 0x34d | 0x34e | 0x353..=0x356 | 0x359 | 0x35a => 220,
        0x315 | 0x31a | 0x358 => 232,
        0x35c | 0x35f | 0x362 => 233,
        0x35d | 0x35e | 0x360 | 0x361 => 234,
        0x345 => 240,
        0x34f => 0,
        _ => 230,
    }
}

