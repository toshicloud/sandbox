//! Path globs used by rooted deny rules.

/// One piece of a compiled path glob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Piece {
    /// `**/`: zero or more whole segments, each with its `/`. In extended glob mode only at the
    /// pattern's start or after a `/`.
    Dirs,
    /// `**` not followed by `/`: any characters, `/` included.
    All,
    /// `*`: any characters within one segment.
    Segment,
    /// `?` (only in extended glob mode): exactly one character other than `/`.
    One,
    /// A literal character.
    Literal(char),
}

/// Compile `pattern` into pieces. `allow_question` reads `?` as one non-`/` character rather than a
/// literal; `segment_boundary_dirs` reads `**/` as whole segments only at the pattern's start or
/// after a `/`, so `/w**/x` keeps its `/` (otherwise any `**/` spans whole segments).
fn compile(pattern: &str, allow_question: bool, segment_boundary_dirs: bool) -> Vec<Piece> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut pieces = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' && chars.get(i + 1) == Some(&'*') {
            let at_boundary = !segment_boundary_dirs || i == 0 || chars[i - 1] == '/';
            if at_boundary && chars.get(i + 2) == Some(&'/') {
                pieces.push(Piece::Dirs);
                i += 3;
            } else {
                pieces.push(Piece::All);
                i += 2;
            }
        } else if chars[i] == '*' {
            pieces.push(Piece::Segment);
            i += 1;
        } else if allow_question && chars[i] == '?' {
            pieces.push(Piece::One);
            i += 1;
        } else {
            pieces.push(Piece::Literal(chars[i]));
            i += 1;
        }
    }
    pieces
}

fn glob_at(pieces: &[Piece], text: &[char]) -> bool {
    let n = text.len();
    let mut dp = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    dp[0] = true;
    for &piece in pieces {
        next.fill(false);
        match piece {
            Piece::Literal(c) => {
                for j in 1..=n {
                    next[j] = dp[j - 1] && text[j - 1] == c;
                }
            }
            Piece::One => {
                for j in 1..=n {
                    next[j] = dp[j - 1] && text[j - 1] != '/';
                }
            }
            Piece::Segment => {
                next[0] = dp[0];
                for j in 1..=n {
                    next[j] = dp[j] || (text[j - 1] != '/' && next[j - 1]);
                }
            }
            Piece::All => {
                next[0] = dp[0];
                for j in 1..=n {
                    next[j] = dp[j] || next[j - 1];
                }
            }
            Piece::Dirs => {
                let mut seen = false;
                for j in 0..=n {
                    next[j] = dp[j] || (j > 0 && text[j - 1] == '/' && seen);
                    seen |= dp[j];
                }
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }
    dp[n]
}

/// Does the path glob `pattern` match the whole of `path`? A trailing `/**` also matches the
/// directory itself.
///
/// The common deny-list shapes (`lit`, `lit/**`, `**/lit`, `**/lit/**`) are answered without
/// allocating; every other pattern is pruned on its literal prefix and suffix before the compiled
/// matcher runs. Each `/**` stripped off the end is tried as its own pattern too.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == path;
    }
    if let Some(dir) = pattern.strip_suffix("/**")
        && !dir.contains('*')
    {
        return path == dir
            || (path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/'));
    }
    if let Some(rest) = pattern.strip_prefix("**/") {
        if !rest.contains('*') {
            return matches_dirs_tail(rest, path);
        }
        if let Some(dir) = rest.strip_suffix("/**")
            && !dir.contains('*')
        {
            return matches_dirs_tail(dir, path) || contains_segment_prefix(path, dir);
        }
        if let Some(answer) = star_edge_fast_path(rest, path) {
            return answer;
        }
    }
    // Shortest candidate first, then each `/**` added back: the order the recursion tried them in,
    // so a match on the bare directory short-circuits before any longer candidate runs.
    let mut len = pattern.len();
    while pattern[..len].ends_with("/**") {
        len -= 3;
    }
    while len <= pattern.len() {
        if path_matches_exact(&pattern[..len], path) {
            return true;
        }
        len += 3;
    }
    false
}

/// `**/{tail}` with a star-free `tail`: `path` ends with `tail`, and what comes before it is
/// empty or ends with `/`.
fn matches_dirs_tail(tail: &str, path: &str) -> bool {
    path.strip_suffix(tail)
        .is_some_and(|head| head.is_empty() || head.ends_with('/'))
}

/// The tail of a `**/` pattern when it is one star next to a star-free, slash-free literal:
/// `lit*` (a basename starts with `lit`), `*lit` (a basename ends with it), and each followed by
/// `/**` (any `/`-separated segment does, the last one included, since the bare `**/lit*` also
/// matches). `None` when `rest` is any other shape.
fn star_edge_fast_path(rest: &str, path: &str) -> Option<bool> {
    let plain = |lit: &str| !lit.contains('*') && !lit.contains('/');
    let (body, any_segment) = match rest.strip_suffix("/**") {
        Some(dir) => (dir, true),
        None => (rest, false),
    };
    if let Some(lit) = body.strip_suffix('*')
        && plain(lit)
    {
        return Some(edge_holds(path, any_segment, |segment| {
            segment.starts_with(lit)
        }));
    }
    if let Some(lit) = body.strip_prefix('*')
        && plain(lit)
    {
        return Some(edge_holds(path, any_segment, |segment| {
            segment.ends_with(lit)
        }));
    }
    None
}

/// `test` holds for the last `/`-separated segment of `path`, or for any segment when `any_segment`.
fn edge_holds(path: &str, any_segment: bool, test: impl Fn(&str) -> bool) -> bool {
    if any_segment {
        path.split('/').any(test)
    } else {
        test(path.rsplit('/').next().unwrap_or(path))
    }
}

/// `**/{dir}/` followed by anything, with a star-free `dir`: `dir` starts `path` or follows a `/`,
/// and a `/` follows it. Candidate starts are byte 0 and each byte after a `/`, which are always
/// char boundaries, so the byte comparison is exact for any UTF-8 `dir` (the empty one included).
fn contains_segment_prefix(path: &str, dir: &str) -> bool {
    let bytes = path.as_bytes();
    let dir = dir.as_bytes();
    std::iter::once(0)
        .chain(
            bytes
                .iter()
                .enumerate()
                .filter(|&(_, &byte)| byte == b'/')
                .map(|(at, _)| at + 1),
        )
        .any(|at| bytes[at..].starts_with(dir) && bytes.get(at + dir.len()) == Some(&b'/'))
}

/// The compiled glob alone, with no `/**` stripping. The characters before the first `*` compile
/// to literals that must start `path`, and those after the last `*` (but a leading `/` that a
/// `**/` may consume) to literals that must end it; both are checked before allocating.
fn path_matches_exact(pattern: &str, path: &str) -> bool {
    let Some(first_star) = pattern.find('*') else {
        return pattern == path;
    };
    if !path.starts_with(&pattern[..first_star]) {
        return false;
    }
    let after = pattern
        .rfind('*')
        .map_or("", |last_star| &pattern[last_star + 1..]);
    let suffix = after.strip_prefix('/').unwrap_or(after);
    if !path.ends_with(suffix) {
        return false;
    }
    let text: Vec<char> = path.chars().collect();
    glob_at(&compile(pattern, false, false), &text)
}

/// Whether `text` is a valid URI scheme prefix (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
#[must_use]
pub fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn path_root(path: &str) -> (&str, &str) {
    if let Some(at) = path.find("://")
        && is_scheme(&path[..at])
    {
        return path.split_at(at + 3);
    }
    match path.strip_prefix('/') {
        Some(rest) => ("/", rest),
        None => ("", path),
    }
}

/// Fold `path` lexically: drops `.` and empty segments (`//`), resolves `..` without escaping a
/// root (`/` or `<scheme>://`), and preserves a trailing `/`.
#[must_use]
pub fn fold_path(path: &str) -> String {
    let (prefix, rest) = path_root(path);
    let mut kept: Vec<&str> = Vec::new();
    for segment in rest.split('/') {
        match segment {
            "" | "." => {}
            ".." if kept.last().is_some_and(|last| *last != "..") => {
                kept.pop();
            }
            ".." if !prefix.is_empty() => {}
            _ => kept.push(segment),
        }
    }
    let mut folded = format!("{prefix}{}", kept.join("/"));
    if path.ends_with('/') && !kept.is_empty() {
        folded.push('/');
    }
    folded
}

#[cfg(test)]
mod tests {
    use super::{fold_path, is_scheme, path_matches};

    #[test]
    fn path_matches_handles_literals_dirs_and_wildcards() {
        assert!(path_matches("/a/b", "/a/b"));
        assert!(!path_matches("/a/b", "/a/bc"));
        assert!(path_matches("/a/**", "/a"));
        assert!(path_matches("/a/**", "/a/b/c"));
        assert!(!path_matches("/a/**", "/ab"));
        assert!(path_matches("**/.env", ".env"));
        assert!(path_matches("**/.env", "/w/proj/.env"));
        assert!(!path_matches("**/.env", "/w/proj/.env.local"));
        assert!(path_matches("**/.env.*", "/w/proj/.env.local"));
        assert!(path_matches("**/secrets/**", "secrets"));
        assert!(path_matches("**/secrets/**", "/a/secrets/k"));
        assert!(!path_matches("**/secrets/**", "/a/mysecrets/k"));
        assert!(path_matches("**/foo*", "/a/foobar"));
        assert!(!path_matches("**/foo*", "/a/bar/baz"));
        assert!(path_matches("**/*.key", "/a/id.key"));
        assert!(path_matches("**/*.key/**", "/a/id.key/sub"));
    }

    #[test]
    fn fold_path_normalizes_segments_and_preserves_roots() {
        assert!(is_scheme("https"));
        assert!(is_scheme("git+ssh"));
        assert!(!is_scheme("1http"));
        assert!(!is_scheme(""));
        assert_eq!(fold_path("/a/./b/../c//d/"), "/a/c/d/");
        assert_eq!(fold_path("/../../a"), "/a");
        assert_eq!(fold_path("a/../.."), "..");
        assert_eq!(fold_path("file://host/a/./b/../c"), "file://host/a/c");
        assert_eq!(fold_path("file:///a/./b/../c"), "file://a/c");
    }
}
