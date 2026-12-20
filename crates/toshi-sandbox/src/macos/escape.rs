//! The text the renderer writes into a profile, and the regexes it passes as parameters.
//!
//! Only a message and the log tag are ever substituted into a profile's text. [`sbpl_text`] makes either one
//! safe inside an SBPL string literal and on a `;` comment line at once, so neither can close the string or end
//! the comment. A path never reaches the text: it is a parameter's value, and a pattern becomes a regex value
//! through [`glob_regex`], which escapes every character it doesn't translate.

/// `text` as the body of an SBPL string literal that can also sit on a comment line: `\` and `"` are
/// backslash-escaped, and each control character, a line break included, becomes a space.
pub fn sbpl_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// `text` with every regex metacharacter escaped, so the regex matches it and nothing else.
pub fn regex_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if ".^$|()[]{}*+?\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Whether a path spec is a pattern: it holds `*` or `?`. Any other character is a path's own.
pub(crate) fn is_glob(spec: &str) -> bool {
    spec.contains(['*', '?'])
}

/// The folder a spec names whole: the spec itself when it isn't a pattern, its prefix when it ends in `/**` and
/// nothing before that is a pattern, and `None` for any other pattern.
pub(crate) fn whole_folder(spec: &str) -> Option<&str> {
    let folder = spec.strip_suffix("/**").unwrap_or(spec);
    (!is_glob(folder) && !folder.is_empty()).then_some(folder)
}

/// An anchored regex for a glob: `**/` is any run of folders, none included; a trailing `/**` is the folder and
/// everything under it; any other `**` is any text; `*` is any text within one name; `?` is one character of a
/// name. Every other character matches itself.
pub fn glob_regex(glob: &str) -> String {
    let mut out = String::from("^");
    let mut rest = glob;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("**/") {
            out.push_str("(.*/)?");
            rest = after;
        } else if rest == "/**" {
            out.push_str("(/.*)?");
            rest = "";
        } else if let Some(after) = rest.strip_prefix("**") {
            out.push_str(".*");
            rest = after;
        } else if let Some(after) = rest.strip_prefix('*') {
            out.push_str("[^/]*");
            rest = after;
        } else if let Some(after) = rest.strip_prefix('?') {
            out.push_str("[^/]");
            rest = after;
        } else {
            let next = rest
                .find(['*', '?', '/'])
                .map_or(rest.len(), |i| if i == 0 { 1 } else { i });
            let (literal, after) = rest.split_at(next);
            out.push_str(&regex_literal(literal));
            rest = after;
        }
    }
    out.push('$');
    out
}
